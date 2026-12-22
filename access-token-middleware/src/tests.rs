use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    body::{to_bytes, Body},
    http::{HeaderValue, Request},
    middleware,
    routing::get,
    Extension, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jwt_simple::prelude::{
    Claims, Duration, HeaderOptions, JWTClaims, MLDSA65KeyPair, MLDSAKeyPairLike,
};
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::Mutex, time};
use tower::ServiceExt;

use super::*;

const ISSUER: &str = "https://issuer.example";
const SUBJECT: &str = "0x0101010101010101010101010101010101010101010101010101010101010101";
const AUDIENCE: &str = "enrollment-service";
const SCOPE: &str = "enrollment:read";
const ACTIVE_KID: &str = "00000000-0000-0000-0000-00000000002a";
const NEXT_KID: &str = "00000000-0000-0000-0000-00000000002b";
const CUSTOM_HEADER: HeaderName = HeaderName::from_static("x-enrollment-token");

fn config(header_name: HeaderName) -> JwtAuthConfig {
    JwtAuthConfig {
        header_name,
        issuer: ISSUER.into(),
        jwks_url: format!("{ISSUER}/.well-known/jwks.json"),
        audience: AUDIENCE.into(),
        required_scope: SCOPE.into(),
    }
}

fn claims() -> JWTClaims<Value> {
    let mut claims = Claims::with_custom_claims(
        json!({"scope": format!("{SCOPE} enrollment:write"), "jti": "Zml4dHVyZS10b2tlbi1pZA"}),
        Duration::from_secs(300),
    )
    .with_issuer(ISSUER)
    .with_audience(AUDIENCE)
    .with_subject(SUBJECT);
    claims.invalid_before = claims.issued_at;
    claims
}

fn sign(key: &MLDSA65KeyPair, claims: JWTClaims<Value>, token_type: &str) -> String {
    key.sign_with_options(
        claims,
        &HeaderOptions {
            signature_type: Some(token_type.into()),
            ..HeaderOptions::default()
        },
    )
    .unwrap()
}

fn jwk(key: &MLDSA65KeyPair) -> Value {
    // Use the issuer's four JWK members, including the raw public key encoding.
    json!({
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "kid": key.key_id(),
        "pub": URL_SAFE_NO_PAD.encode(key.public_key().to_bytes()),
    })
}

struct TestJwks {
    url: Url,
    response: Arc<Mutex<(StatusCode, String)>>,
    requests: Arc<AtomicUsize>,
}

impl TestJwks {
    async fn start(keys: &[Value]) -> Self {
        let response = Arc::new(Mutex::new((
            StatusCode::OK,
            json!({"keys": keys}).to_string(),
        )));
        let requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/custom/jwks", listener.local_addr().unwrap());
        let routes = Router::new().route(
            "/custom/jwks",
            get({
                let response = response.clone();
                let requests = requests.clone();
                move || async move {
                    requests.fetch_add(1, Ordering::Relaxed);
                    response.lock().await.clone()
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        Self {
            url: Url::parse(&url).unwrap(),
            response,
            requests,
        }
    }

    fn auth(&self, header_name: HeaderName) -> JwtAuth {
        let mut auth = JwtAuth::new(config(header_name)).unwrap();
        // The public constructor requires HTTPS. The in-process fixture uses loopback HTTP.
        Arc::get_mut(&mut auth.0).unwrap().jwks = Jwks::new(self.url.clone()).unwrap();
        auth
    }

    fn app(&self, header_name: HeaderName) -> Router {
        Router::new().route(
            "/",
            get(|Extension(sub): Extension<VerifiedSubject>| async move { sub.as_str().to_owned() }),
        ).route_layer(middleware::from_fn_with_state(self.auth(header_name), authenticate))
    }

    fn fetches(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

async fn request(app: &Router, name: HeaderName, value: &str) -> Response {
    let request = Request::builder()
        .header(name, value)
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn advance_cache_clock(seconds: u64) {
    time::pause();
    time::advance(std::time::Duration::from_secs(seconds)).await;
    time::resume();
}

#[test]
fn rejects_untrusted_key_url_and_ambiguous_grants() {
    let mut config = config(CUSTOM_HEADER);
    config.jwks_url = "http://issuer.example/keys".into();
    assert!(matches!(JwtAuth::new(config), Err(ConfigError::JwksUrl)));
    let mut config = self::config(CUSTOM_HEADER);
    config.required_scope = "*".into();
    assert!(matches!(JwtAuth::new(config), Err(ConfigError::Grant)));
}

#[tokio::test]
async fn passes_verified_subject_to_handler_and_rejects_duplicate_headers() {
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = jwks.app(CUSTOM_HEADER);
    let token = sign(&key, claims(), TOKEN_TYPE);

    for value in [token.clone(), format!("Bearer {token}")] {
        let response = request(&app, CUSTOM_HEADER, &value).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(to_bytes(response.into_body(), 100).await.unwrap(), SUBJECT);
    }
    let mut duplicate = Request::new(Body::empty());
    for _ in 0..2 {
        duplicate
            .headers_mut()
            .append(CUSTOM_HEADER, HeaderValue::from_str(&token).unwrap());
    }
    assert_eq!(
        app.oneshot(duplicate).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(jwks.fetches(), 1);
}

#[tokio::test]
async fn optional_auth_preserves_upstream_subject_and_validates_supplied_credentials() {
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = Router::new()
        .route(
            "/",
            get(|subject: Option<Extension<VerifiedSubject>>| async move {
                subject.map(|Extension(sub)| sub.0).unwrap_or_default()
            }),
        )
        .route_layer(middleware::from_fn_with_state(
            jwks.auth(CUSTOM_HEADER),
            authenticate_optional,
        ));

    let response = app
        .clone()
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(to_bytes(response.into_body(), 100)
        .await
        .unwrap()
        .is_empty());

    let upstream = Request::builder()
        .extension(VerifiedSubject("upstream subject".into()))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(upstream).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 100).await.unwrap(),
        "upstream subject"
    );
    assert_eq!(jwks.fetches(), 0);

    let token = sign(&key, claims(), TOKEN_TYPE);
    let authenticated = Request::builder()
        .header(CUSTOM_HEADER, token)
        .extension(VerifiedSubject("upstream subject".into()))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(authenticated).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(to_bytes(response.into_body(), 100).await.unwrap(), SUBJECT);

    let unrelated = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let invalid = sign(&unrelated, claims(), TOKEN_TYPE);
    for value in ["", invalid.as_str()] {
        assert_eq!(
            request(&app, CUSTOM_HEADER, value).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn requires_bearer_and_validates_signature_and_claims() {
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let unrelated = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = jwks.app(header::AUTHORIZATION);
    let response = app
        .clone()
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let token = sign(&key, claims(), TOKEN_TYPE);
    assert_eq!(
        request(&app, header::AUTHORIZATION, &token).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, header::AUTHORIZATION, &format!("bEaReR {token}"))
            .await
            .status(),
        StatusCode::OK
    );

    let now = Clock::now_since_epoch();
    let mut expired = claims();
    expired.issued_at = Some(now - Duration::from_secs(300));
    expired.invalid_before = expired.issued_at;
    expired.expires_at = Some(now);
    let mut future = claims();
    future.invalid_before = Some(now + Duration::from_secs(30));
    let mut too_long = claims();
    too_long.expires_at = Some(now + Duration::from_secs(301));
    let mut no_subject = claims();
    no_subject.subject = None;
    let mut no_scope = claims();
    no_scope.custom = json!({});
    for (token, expected) in [
        (
            sign(&unrelated, claims(), TOKEN_TYPE),
            StatusCode::UNAUTHORIZED,
        ),
        (sign(&key, claims(), "JWT"), StatusCode::UNAUTHORIZED),
        (
            sign(
                &key,
                claims().with_issuer("https://other.example"),
                TOKEN_TYPE,
            ),
            StatusCode::UNAUTHORIZED,
        ),
        (
            sign(&key, claims().with_audience("other-service"), TOKEN_TYPE),
            StatusCode::UNAUTHORIZED,
        ),
        (sign(&key, expired, TOKEN_TYPE), StatusCode::UNAUTHORIZED),
        (sign(&key, future, TOKEN_TYPE), StatusCode::UNAUTHORIZED),
        (sign(&key, too_long, TOKEN_TYPE), StatusCode::UNAUTHORIZED),
        (sign(&key, no_subject, TOKEN_TYPE), StatusCode::UNAUTHORIZED),
        (sign(&key, no_scope, TOKEN_TYPE), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(&app, header::AUTHORIZATION, &format!("Bearer {token}"))
                .await
                .status(),
            expected
        );
    }
    assert_eq!(jwks.fetches(), 1);
}

#[tokio::test]
async fn requires_configured_audience_in_jwt_audience_arrays() {
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = jwks.app(header::AUTHORIZATION);

    for (audiences, scope, expected) in [
        (&[AUDIENCE][..], SCOPE, StatusCode::OK),
        (&["other-service", AUDIENCE][..], SCOPE, StatusCode::OK),
        (&["other-service"][..], SCOPE, StatusCode::UNAUTHORIZED),
        (&[AUDIENCE][..], "other-scope", StatusCode::FORBIDDEN),
    ] {
        let mut claims = claims().with_audiences(audiences.iter().copied().collect());
        claims.custom["scope"] = json!(scope);
        let token = sign(&key, claims, TOKEN_TYPE);
        assert_eq!(
            request(&app, header::AUTHORIZATION, &format!("Bearer {token}"))
                .await
                .status(),
            expected,
            "audiences {audiences:?}, scope {scope}"
        );
    }
}

#[tokio::test]
async fn caches_rotating_keys_and_recovers_after_a_jwks_outage() {
    let active = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let next = MLDSA65KeyPair::generate().with_key_id(NEXT_KID);
    let jwks = TestJwks::start(&[jwk(&active)]).await;
    let app = jwks.app(CUSTOM_HEADER);
    let active_token = sign(&active, claims(), TOKEN_TYPE);
    let next_token = sign(&next, claims(), TOKEN_TYPE);
    let check = async |token: &str| request(&app, CUSTOM_HEADER, token).await.status();

    let (active_status, next_status) = tokio::join!(check(&active_token), check(&next_token));
    assert_eq!(active_status, StatusCode::OK);
    assert_eq!(next_status, StatusCode::UNAUTHORIZED);
    assert_eq!(jwks.fetches(), 1);

    jwks.response.lock().await.1 = json!({"keys": [jwk(&active), jwk(&next)]}).to_string();
    advance_cache_clock(300).await;
    assert_eq!(check(&next_token).await, StatusCode::OK);
    assert_eq!(check(&active_token).await, StatusCode::OK);
    assert_eq!(jwks.fetches(), 2);

    *jwks.response.lock().await = (StatusCode::BAD_GATEWAY, String::new());
    advance_cache_clock(300).await;
    assert_eq!(check(&active_token).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(check(&next_token).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(jwks.fetches(), 3);

    *jwks.response.lock().await = (StatusCode::OK, json!({"keys": [jwk(&next)]}).to_string());
    advance_cache_clock(5).await;
    assert_eq!(check(&next_token).await, StatusCode::OK);
    assert_eq!(check(&active_token).await, StatusCode::UNAUTHORIZED);
    assert_eq!(jwks.fetches(), 4);
}
