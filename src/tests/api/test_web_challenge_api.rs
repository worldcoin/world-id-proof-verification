use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, header::CACHE_CONTROL, HeaderValue, Method, Request, StatusCode},
    response::Response,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use jsonwebtoken::{crypto, Algorithm, DecodingKey};
use serde_json::{json, Value};
use tower::ServiceExt;
use world_id_proof_verification::{
    app::create_app,
    models::challenge_model::{ChallengeId, Nonce, NonceObject},
    services::{
        nonce_store::{NonceStore, NonceStoreError, WebChallengeClaim},
        web_challenge_issuer::{WebChallengeAlgorithm, WebChallengeIssueError, WebChallengeSigner},
    },
};

use crate::tests::support::{
    body_json, body_string, create_web_app, deps_with, generate_p256_key, get, post_empty,
    test_config, MockNonceStore, RootVerdict, TestWebChallengeSigner, TEST_WEB_CHALLENGE_ISSUER,
    TEST_WEB_CHALLENGE_KEY_ID,
};

const ENROLLMENT_PATH: &str = "/api/v4/zkp/web-challenge/enrollment";
const MIGRATION_PATH: &str = "/api/v4/zkp/web-challenge/teedi_migration";
const CHALLENGE_PATHS: [&str; 2] = [ENROLLMENT_PATH, MIGRATION_PATH];
const SIGNUP_ORIGIN: &str = "https://signup.test";
const OTHER_ORIGIN: &str = "https://other.test";
const TOKEN_TYPE: &str = "world-id-web-challenge-v1+jwt";
const AUDIENCE: &str = "web-face-signup-service";
const LIFETIME_SECONDS: i64 = 3600;

struct UnusedNonceStore;

#[async_trait]
impl NonceStore for UnusedNonceStore {
    async fn put(
        &self,
        _id: &ChallengeId,
        _nonce: &NonceObject,
        _ttl: Duration,
    ) -> Result<(), NonceStoreError> {
        panic!("web challenge issuance called nonce store put")
    }

    async fn peek(&self, _id: &ChallengeId) -> Result<Option<NonceObject>, NonceStoreError> {
        panic!("web challenge issuance called nonce store peek")
    }

    async fn consume(&self, _id: &ChallengeId) -> Result<Option<NonceObject>, NonceStoreError> {
        panic!("web challenge issuance called nonce store consume")
    }

    async fn ping(&self) -> Result<(), NonceStoreError> {
        panic!("web challenge issuance called nonce store ping")
    }

    async fn is_web_challenge_claimed(&self, _nonce: Nonce) -> Result<bool, NonceStoreError> {
        panic!("web challenge issuance called replay store check")
    }

    async fn claim_web_challenge(
        &self,
        _nonce: Nonce,
        _expires_at: i64,
    ) -> Result<WebChallengeClaim, NonceStoreError> {
        panic!("web challenge issuance called replay store claim")
    }
}

struct FailingSigner;

#[async_trait]
impl WebChallengeSigner for FailingSigner {
    async fn sign(
        &self,
        _signing_input: &[u8],
        _algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError> {
        Err(WebChallengeIssueError::Timeout)
    }
}

struct UnusedSigner;

#[async_trait]
impl WebChallengeSigner for UnusedSigner {
    async fn sign(
        &self,
        _signing_input: &[u8],
        _algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError> {
        panic!("preflight called the signer")
    }
}

fn web_app(
    signer: impl WebChallengeSigner + 'static,
    store: impl NonceStore + 'static,
    public_key_pem: Vec<u8>,
    allowed_origin: Option<HeaderValue>,
) -> Router {
    let mut cfg = test_config();
    // Exercise web routing even when the native proof generator is enabled in config.
    cfg.enable_proof_gen_endpoint = true;
    cfg.web_challenge_allowed_origin = allowed_origin;
    create_web_app(
        cfg,
        deps_with(Arc::new(store), RootVerdict::Valid, true),
        signer,
        &public_key_pem,
    )
}

fn failing_web_app(store: impl NonceStore + 'static) -> Router {
    let key = generate_p256_key();
    web_app(FailingSigner, store, key.public_key_to_pem().unwrap(), None)
}

async fn browser_request(
    app: Router,
    method: Method,
    path: &str,
    origin: Option<&str>,
) -> Response {
    let mut request = Request::builder().method(method.clone()).uri(path);
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    if method == Method::OPTIONS {
        request = request
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type");
    }
    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn issue_and_verify(app: Router, public_key: &DecodingKey, challenge_type: &str) -> Nonce {
    let before = Utc::now().timestamp();
    let response = post_empty(app, &format!("/api/v4/zkp/web-challenge/{challenge_type}")).await;
    let after = Utc::now().timestamp();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");

    let body: Value = body_json(response).await;
    let token = body["challenge_token"]
        .as_str()
        .expect("compact token string");
    assert_eq!(body, json!({"version": 1, "challenge_token": token}));

    let (signing_input, encoded_signature) = token.rsplit_once('.').unwrap();
    let (encoded_header, encoded_claims) = signing_input.split_once('.').unwrap();
    assert!(crypto::verify(
        encoded_signature,
        signing_input.as_bytes(),
        public_key,
        Algorithm::ES256,
    )
    .unwrap());

    let protected: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded_header).unwrap()).unwrap();
    assert_eq!(
        protected,
        json!({"alg": "ES256", "kid": TEST_WEB_CHALLENGE_KEY_ID, "typ": TOKEN_TYPE})
    );

    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded_claims).unwrap()).unwrap();
    let issued_at = claims["iat"].as_i64().unwrap();
    assert!(
        (before..=after).contains(&issued_at),
        "unexpected iat {issued_at}"
    );
    let encoded_nonce = claims["nonce"].as_str().unwrap();
    let nonce: Nonce = encoded_nonce.parse().unwrap();
    assert_eq!(nonce.to_string(), encoded_nonce);
    assert_eq!(
        claims,
        json!({
            "iss": TEST_WEB_CHALLENGE_ISSUER,
            "aud": AUDIENCE,
            "challenge_type": challenge_type,
            "iat": issued_at,
            "exp": issued_at + LIFETIME_SECONDS,
            "nonce": encoded_nonce,
        }),
    );
    nonce
}

#[tokio::test]
async fn issues_fresh_signed_challenges_for_each_supported_type_without_app_attestation() {
    let key = generate_p256_key();
    let public_key_pem = key.public_key_to_pem().unwrap();
    let public_key = DecodingKey::from_ec_pem(&public_key_pem).unwrap();
    let app = web_app(
        TestWebChallengeSigner(key),
        UnusedNonceStore,
        public_key_pem,
        None,
    );

    for challenge_type in ["enrollment", "teedi_migration"] {
        let first = issue_and_verify(app.clone(), &public_key, challenge_type).await;
        let second = issue_and_verify(app.clone(), &public_key, challenge_type).await;
        assert_ne!(first, second);
    }
}

#[tokio::test]
async fn web_mode_rejects_unknown_challenge_types() {
    let app = failing_web_app(UnusedNonceStore);
    let response = post_empty(app, "/api/v4/zkp/web-challenge/not_a_real_type").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn web_mode_exposes_only_web_endpoints_and_probes() {
    let app = failing_web_app(MockNonceStore::empty());
    for path in [
        "/api/v1/verify",
        "/api/v4/verify",
        "/api/v4/zkp/challenge/enrollment",
        "/api/v1/gen",
    ] {
        let response = post_empty(app.clone(), path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }

    for path in ["/health", "/ready"] {
        let response = get(app.clone(), path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn native_mode_does_not_expose_web_challenge_route() {
    let deps = deps_with(Arc::new(UnusedNonceStore), RootVerdict::Valid, true);
    let mut cfg = test_config();
    cfg.web_challenge_allowed_origin = Some(HeaderValue::from_static(SIGNUP_ORIGIN));
    let app = create_app(cfg, deps);
    for path in CHALLENGE_PATHS {
        for method in [Method::POST, Method::OPTIONS] {
            let response = browser_request(app.clone(), method, path, Some(SIGNUP_ORIGIN)).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(!response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        }
    }
}

#[tokio::test]
async fn signer_failure_returns_503_without_token() {
    let response = post_empty(failing_web_app(UnusedNonceStore), ENROLLMENT_PATH).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_string(response).await.is_empty());
}

#[tokio::test]
async fn challenge_preflight_bypasses_the_signer_and_is_opt_in() {
    let key = generate_p256_key().public_key_to_pem().unwrap();
    let disabled = web_app(UnusedSigner, UnusedNonceStore, key.clone(), None);
    let enabled = web_app(
        UnusedSigner,
        UnusedNonceStore,
        key,
        Some(HeaderValue::from_static(SIGNUP_ORIGIN)),
    );
    for path in CHALLENGE_PATHS {
        let response =
            browser_request(disabled.clone(), Method::OPTIONS, path, Some(SIGNUP_ORIGIN)).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert!(!response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));

        let response =
            browser_request(enabled.clone(), Method::OPTIONS, path, Some(SIGNUP_ORIGIN)).await;
        assert!(response.status().is_success(), "{path}");
        let headers = response.headers();
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], SIGNUP_ORIGIN);
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "content-type"
        );
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
        assert!(body_string(response).await.is_empty());

        let response =
            browser_request(enabled.clone(), Method::OPTIONS, path, Some(OTHER_ORIGIN)).await;
        assert!(!response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
}

#[tokio::test]
async fn challenge_cors_covers_post_success_and_signing_errors() {
    let key = generate_p256_key();
    let public_key = key.public_key_to_pem().unwrap();
    let origin = Some(HeaderValue::from_static(SIGNUP_ORIGIN));
    let disabled = web_app(
        TestWebChallengeSigner(key.clone()),
        UnusedNonceStore,
        public_key.clone(),
        None,
    );
    let enabled = web_app(
        TestWebChallengeSigner(key),
        UnusedNonceStore,
        public_key.clone(),
        origin.clone(),
    );
    let failing = web_app(FailingSigner, UnusedNonceStore, public_key, origin);

    for path in CHALLENGE_PATHS {
        let response =
            browser_request(enabled.clone(), Method::POST, path, Some(SIGNUP_ORIGIN)).await;
        assert_eq!(response.status(), StatusCode::CREATED, "{path}");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            SIGNUP_ORIGIN
        );
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let body: Value = body_json(response).await;
        assert_eq!(body["version"], 1);
        assert!(body["challenge_token"].is_string());

        for (app, origin) in [
            (enabled.clone(), None),
            (enabled.clone(), Some(OTHER_ORIGIN)),
            (disabled.clone(), Some(SIGNUP_ORIGIN)),
        ] {
            let response = browser_request(app, Method::POST, path, origin).await;
            assert_eq!(response.status(), StatusCode::CREATED, "{path}");
            assert!(!response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        }

        let response =
            browser_request(failing.clone(), Method::POST, path, Some(SIGNUP_ORIGIN)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            SIGNUP_ORIGIN
        );
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert!(body_string(response).await.is_empty());
    }
}

#[tokio::test]
async fn challenge_cors_is_scoped_to_post_and_options_on_challenge_routes() {
    let key = generate_p256_key();
    let public_key = key.public_key_to_pem().unwrap();
    let app = web_app(
        TestWebChallengeSigner(key),
        UnusedNonceStore,
        public_key,
        Some(HeaderValue::from_static(SIGNUP_ORIGIN)),
    );
    for (method, path, status) in [
        (Method::GET, ENROLLMENT_PATH, StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, MIGRATION_PATH, StatusCode::METHOD_NOT_ALLOWED),
        (Method::POST, "/api/v4/web/verify", StatusCode::UNAUTHORIZED),
        (
            Method::OPTIONS,
            "/api/v4/web/verify",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let response = browser_request(app.clone(), method, path, Some(SIGNUP_ORIGIN)).await;
        assert_eq!(response.status(), status, "{path}");
        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "{path}"
        );
    }
}
