use crate::api::challenge_api::{issue_challenge, issue_web_challenge};
use crate::api::generation_api::gen_proof;
use crate::api::health_api::{health_check, ready_check};
use crate::api::ownership_api::{
    exchange_token, verify_ownership, verify_web_ownership, OwnershipVerificationState,
};
use crate::api::verification_api::verify_proof;
use crate::cfg::config::{Config, DeploymentType};
use crate::observability::{log_request, request_span};
use crate::services::access_token_grants::AccessTokenGrants;
use crate::services::access_token_issuer::AccessTokenIssuer;
use crate::services::challenge_generator::{DynChallengeGenerator, OsRngChallengeGenerator};
use crate::services::gateway_service::GatewayService;
use crate::services::jwt_auth::JwtKeyStore;
use crate::services::nonce_store::DynNonceStore;
use crate::services::ownership_proof_verifier::DynOwnershipProofVerifier;
use crate::services::proof_generator::{DynProofGenerator, SemaphoreProofGenerator};
use crate::services::proof_verifier::DynProofVerifier;
use crate::services::web_challenge_issuer::WebChallengeIssuer;
use crate::services::web_challenge_verifier::WebChallengeVerifier;
use axum::extract::FromRef;
use axum::http::{header, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Router};
use std::sync::Arc;
use telemetry_batteries::tracing::middleware::TraceLayer;
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Shared dependencies of the verify endpoints, built once in `main`.
/// Injectable so tests can substitute in-memory fakes.
#[derive(Clone)]
pub struct AppDeps {
    pub verifier: DynProofVerifier,
    pub nonce_store: DynNonceStore,
    pub gateway: Arc<GatewayService>,
    pub ownership_verifier: DynOwnershipProofVerifier,
    pub jwt_keys: Arc<JwtKeyStore>,
    pub access_tokens: Option<Arc<AccessTokenIssuer>>,
    pub web: Option<WebDeps>,
}

#[derive(Clone)]
pub struct WebDeps {
    pub challenge_issuer: Arc<WebChallengeIssuer>,
    pub challenge_verifier: Arc<WebChallengeVerifier>,
}

/// Shared application state cloned into each request by axum. Handlers pull the
/// individual pieces they need through `State<T>`, backed by the `FromRef` impls
/// below.
#[derive(Clone)]
pub struct AppState {
    cfg: Config,
    verifier: DynProofVerifier,
    nonce_store: DynNonceStore,
    challenge_generator: DynChallengeGenerator,
    gateway: Arc<GatewayService>,
    ownership_verifier: DynOwnershipProofVerifier,
    verification_slots: Arc<Semaphore>,
    jwt_keys: Arc<JwtKeyStore>,
}

impl FromRef<AppState> for AccessTokenGrants {
    fn from_ref(state: &AppState) -> Self {
        state.cfg.access_token_grants.clone()
    }
}

impl FromRef<AppState> for Config {
    fn from_ref(state: &AppState) -> Self {
        state.cfg.clone()
    }
}

impl FromRef<AppState> for DynProofVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.verifier.clone()
    }
}

impl FromRef<AppState> for DynNonceStore {
    fn from_ref(state: &AppState) -> Self {
        state.nonce_store.clone()
    }
}

impl FromRef<AppState> for DynChallengeGenerator {
    fn from_ref(state: &AppState) -> Self {
        state.challenge_generator.clone()
    }
}

impl FromRef<AppState> for Arc<GatewayService> {
    fn from_ref(state: &AppState) -> Self {
        state.gateway.clone()
    }
}

impl FromRef<AppState> for DynOwnershipProofVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.ownership_verifier.clone()
    }
}

impl FromRef<AppState> for Arc<Semaphore> {
    fn from_ref(state: &AppState) -> Self {
        state.verification_slots.clone()
    }
}

impl FromRef<AppState> for Arc<JwtKeyStore> {
    fn from_ref(state: &AppState) -> Self {
        state.jwt_keys.clone()
    }
}

impl FromRef<AppState> for OwnershipVerificationState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            verify_timeout: state.cfg.verify_timeout,
            gateway: state.gateway.clone(),
            verifier: state.ownership_verifier.clone(),
            verification_slots: state.verification_slots.clone(),
        }
    }
}

async fn access_token_metadata(
    Extension(issuer): Extension<Arc<AccessTokenIssuer>>,
) -> impl axum::response::IntoResponse {
    axum::Json(serde_json::json!({
        "issuer": issuer.origin(),
        "jwks_uri": format!("{}/.well-known/jwks.json", issuer.origin()),
    }))
}

async fn access_token_jwks(
    Extension(issuer): Extension<Arc<AccessTokenIssuer>>,
) -> impl axum::response::IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::CONTENT_TYPE, "application/jwk-set+json"),
        ],
        issuer.jwks(),
    )
}

/// Builds the axum `Router` for the configured deployment mode.
///
/// Native endpoints
///
/// * `POST /api/v1/verify` — verify a Semaphore inclusion proof against a challenge.
/// * `POST /token` — redeem a configured access proof when the issuer is enabled.
/// * `POST /api/v4/verify` — verify a 4.x ownership proof against a single-use
///   challenge. Requires a valid `Authorization: Bearer` JWT (ES256 or ML-DSA-65).
/// * `POST /api/v4/zkp/challenge/{challenge_type}` — issue a single-use native challenge.
/// * `POST /api/v1/gen` — optional, registered only when `enable_proof_gen_endpoint`.
///
/// Web endpoints
///
/// * `POST /api/v4/web/verify` — web ownership proof verification
///   and signed challenge redemption.
/// * `POST /api/v4/zkp/web-challenge/{challenge_type}` — issue a signed challenge.
///
/// Both modes serve the probes.
///
/// * `GET /health` — liveness (service name and version).
/// * `GET /ready` — readiness (nonce-store Redis `PING`).
///
/// The `TraceLayer` provides the per-request span and extracts Datadog trace
/// context from request headers. The inner logging middleware covers all
/// responses, including extractor rejections, and returns an `x-request-id`.
pub fn create_app(cfg: Config, deps: AppDeps) -> Router {
    let logging_config = cfg.clone();
    let enable_proof_gen_endpoint = cfg.enable_proof_gen_endpoint;
    let web_mode = cfg.deployment_type == DeploymentType::Web;
    let verification_slots = Arc::new(Semaphore::new(cfg.verification_concurrency.get()));
    let state = AppState {
        cfg,
        verifier: deps.verifier,
        nonce_store: deps.nonce_store,
        challenge_generator: Arc::new(OsRngChallengeGenerator),
        gateway: deps.gateway,
        ownership_verifier: deps.ownership_verifier,
        verification_slots,
        jwt_keys: deps.jwt_keys,
    };

    let mut app = Router::new();

    if web_mode {
        let web = deps.web.expect("web deployment requires web dependencies");
        let mut challenge = post(issue_web_challenge);
        if let Some(origin) = state.cfg.web_challenge_allowed_origin.clone() {
            let cors = CorsLayer::new()
                .allow_origin(AllowOrigin::list([origin]))
                .allow_methods([Method::POST])
                .allow_headers([header::CONTENT_TYPE]);
            challenge = challenge
                .options(|| async { StatusCode::NO_CONTENT })
                .route_layer(cors);
        }
        app = app
            .route(
                "/api/v4/zkp/web-challenge/{challenge_type}",
                challenge.with_state(web.challenge_issuer),
            )
            .route(
                "/api/v4/web/verify",
                post(verify_web_ownership).layer(Extension(web.challenge_verifier)),
            );
    } else {
        app = app
            .route("/api/v1/verify", post(verify_proof))
            .route("/api/v4/verify", post(verify_ownership))
            .route(
                "/api/v4/zkp/challenge/{challenge_type}",
                post(issue_challenge),
            );
        if let Some(issuer) = deps.access_tokens {
            app = app
                .route(
                    "/.well-known/oauth-authorization-server",
                    get(access_token_metadata),
                )
                .route("/.well-known/jwks.json", get(access_token_jwks))
                .route(
                    "/token",
                    post(exchange_token).layer(axum::middleware::map_response(
                        |mut response: axum::response::Response| async move {
                            response.headers_mut().insert(
                                header::CACHE_CONTROL,
                                header::HeaderValue::from_static("no-store"),
                            );
                            response
                        },
                    )),
                )
                .layer(Extension(issuer));
        }
        if enable_proof_gen_endpoint {
            let generator: DynProofGenerator = Arc::new(SemaphoreProofGenerator);
            app = app
                .route("/api/v1/gen", post(gen_proof))
                .layer(Extension(generator));
        }
    }

    app.route("/health", get(health_check))
        .route("/ready", get(ready_check))
        .layer(axum::middleware::from_fn_with_state(
            logging_config,
            log_request,
        ))
        .layer(TraceLayer::new().with_make_span(request_span))
        .with_state(state)
}
