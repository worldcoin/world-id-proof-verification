use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    body::{to_bytes, Body},
    http::Request,
    middleware,
    routing::get,
    Extension, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cadence::SpyMetricSink;
use jwt_simple::prelude::{
    Claims, Duration, HeaderOptions, JWTClaims, MLDSA65KeyPair, MLDSAKeyPairLike,
};
use metrics_exporter_statsd::{StatsdBuilder, StatsdRecorder};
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

// Capture the same DogStatsD packets that the service sends to the Datadog Agent.
fn dogstatsd_recorder() -> (StatsdRecorder, impl FnOnce() -> Vec<String>) {
    let (packets, sink) = SpyMetricSink::new();
    let recorder = StatsdBuilder::from("localhost", 8125)
        .with_sink(sink)
        .build(None)
        .unwrap();
    (recorder, move || {
        packets
            .try_iter()
            .map(|packet| String::from_utf8(packet).unwrap())
            .collect()
    })
}

fn assert_counters(packets: &[String], expected: &[(&str, &str, usize)]) {
    for &(counter, tags, count) in expected {
        let packet = format!("pvs.access_token.{counter}:1|c|#{tags}");
        assert_eq!(
            packets.iter().filter(|m| **m == packet).count(),
            count,
            "{packet}"
        );
    }
}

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
    Claims::with_custom_claims(
        json!({"scope": format!("{SCOPE} enrollment:write"), "jti": "Zml4dHVyZS10b2tlbi1pZA"}),
        Duration::from_secs(300),
    )
    .with_issuer(ISSUER)
    .with_audience(AUDIENCE)
    .with_subject(SUBJECT)
}

fn sign(key: &MLDSA65KeyPair, claims: JWTClaims<Value>) -> String {
    key.sign_with_options(
        claims,
        &HeaderOptions {
            signature_type: Some(TOKEN_TYPE.into()),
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

#[derive(Clone)]
struct TestJwks {
    url: Url,
    response: Arc<Mutex<(StatusCode, String)>>,
    requests: Arc<AtomicUsize>,
}

impl TestJwks {
    async fn start(keys: &[Value]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/custom/jwks", listener.local_addr().unwrap());
        let server = Self {
            url: Url::parse(&url).unwrap(),
            response: Arc::new(Mutex::new((
                StatusCode::OK,
                json!({"keys": keys}).to_string(),
            ))),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let routes = Router::new()
            .route("/custom/jwks", get(Self::serve))
            .with_state(server.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        server
    }

    async fn serve(State(server): State<Self>) -> (StatusCode, String) {
        server.requests.fetch_add(1, Ordering::Relaxed);
        server.response.lock().await.clone()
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

async fn assert_subject(response: Response, expected: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(to_bytes(response.into_body(), 100).await.unwrap(), expected);
}

async fn bearer_status(app: &Router, token: &str) -> StatusCode {
    request(app, header::AUTHORIZATION, &format!("Bearer {token}"))
        .await
        .status()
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
    let token = sign(&key, claims());

    for value in [token.clone(), format!("Bearer {token}")] {
        assert_subject(request(&app, CUSTOM_HEADER, &value).await, SUBJECT).await;
    }
    let duplicate = Request::builder()
        .header(CUSTOM_HEADER, &token)
        .header(CUSTOM_HEADER, &token)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(duplicate).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(jwks.fetches(), 1);
}

#[tokio::test]
async fn optional_auth_preserves_upstream_subject_and_validates_supplied_credentials() {
    let (recorder, packets) = dogstatsd_recorder();
    let _guard = metrics::set_default_local_recorder(&recorder);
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

    let anonymous = Request::new(Body::empty());
    assert_subject(app.clone().oneshot(anonymous).await.unwrap(), "").await;

    let upstream = Request::builder().extension(VerifiedSubject("upstream subject".into()));
    let response = app
        .clone()
        .oneshot(upstream.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_subject(response, "upstream subject").await;
    assert_eq!(jwks.fetches(), 0);

    let authenticated = Request::builder()
        .header(CUSTOM_HEADER, sign(&key, claims()))
        .extension(VerifiedSubject("upstream subject".into()))
        .body(Body::empty())
        .unwrap();
    assert_subject(app.clone().oneshot(authenticated).await.unwrap(), SUBJECT).await;

    let unrelated = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let invalid = sign(&unrelated, claims());
    for value in ["", invalid.as_str()] {
        assert_eq!(
            request(&app, CUSTOM_HEADER, value).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let mut wrong_scope = claims();
    wrong_scope.custom["scope"] = json!("another-scope");
    let forbidden = sign(&key, wrong_scope);
    assert_eq!(
        request(&app, CUSTOM_HEADER, &forbidden).await.status(),
        StatusCode::FORBIDDEN
    );

    let metrics = packets();
    assert_counters(
        &metrics,
        &[
            ("authentication", "mode:optional,outcome:skipped", 2),
            ("authentication", "mode:optional,outcome:accepted", 1),
            ("authentication", "mode:optional,outcome:unauthorized", 2),
            ("authentication", "mode:optional,outcome:forbidden", 1),
            ("rejection", "reason:malformed", 1),
            ("rejection", "reason:verification_failed", 1),
            ("rejection", "reason:insufficient_scope", 1),
        ],
    );
    assert_eq!(metrics.len(), 11); // Six decisions, three rejections and one refresh with duration.
}

#[tokio::test]
async fn requires_bearer_and_validates_signature_and_claims() {
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let unrelated = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = jwks.app(header::AUTHORIZATION);
    let missing = Request::new(Body::empty());
    let response = app.clone().oneshot(missing).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    let token = sign(&key, claims());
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
    let mut no_subject = claims();
    no_subject.subject = None;
    let mut no_issuer = claims();
    no_issuer.issuer = None;
    let mut no_audience = claims();
    no_audience.audiences = None;
    for (case, token) in [
        ("wrong key", sign(&unrelated, claims())),
        ("wrong type", key.sign(claims()).unwrap()),
        (
            "wrong issuer",
            sign(&key, claims().with_issuer("https://other.example")),
        ),
        (
            "wrong audience",
            sign(&key, claims().with_audience("other-service")),
        ),
        ("missing issuer", sign(&key, no_issuer)),
        ("missing audience", sign(&key, no_audience)),
        ("expired", sign(&key, expired)),
        ("not yet valid", sign(&key, future)),
        ("missing subject", sign(&key, no_subject)),
    ] {
        assert_eq!(
            bearer_status(&app, &token).await,
            StatusCode::UNAUTHORIZED,
            "{case}"
        );
    }
    let mut no_scope = claims();
    no_scope.custom = json!({});
    assert_eq!(
        bearer_status(&app, &sign(&key, no_scope)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(jwks.fetches(), 1);
}

#[test]
fn allows_activation_skew_and_enforces_signed_expiration() {
    let default = JwtAuth::new(config(CUSTOM_HEADER)).unwrap();
    let strict = JwtAuth::new_with_clock_skew_secs(config(CUSTOM_HEADER), 0).unwrap();
    let relaxed = JwtAuth::new_with_clock_skew_secs(config(CUSTOM_HEADER), 10).unwrap();
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let public_key = key.public_key();
    let now = UnixTimeStamp::from_secs(1_000);
    for (auth, issued, starts, expires, accepted) in [
        (&default, Some(1_004), Some(1_004), Some(1_064), true),
        (&default, Some(1_000), Some(1_005), Some(1_060), true),
        (&default, Some(1_006), Some(1_006), Some(1_066), false),
        (&default, Some(1_000), Some(1_006), Some(1_060), false),
        (&default, Some(990), Some(989), Some(1_050), false),
        (&default, Some(1_000), Some(1_003), Some(1_003), false),
        (&default, Some(941), Some(941), Some(1_001), true),
        (&default, Some(940), Some(940), Some(1_000), false),
        (&default, None, Some(990), Some(1_050), false),
        (&default, Some(990), None, Some(1_050), false),
        (&default, Some(990), Some(990), None, false),
        (&strict, Some(1_000), Some(1_000), Some(1_060), true),
        (&strict, Some(1_001), Some(1_001), Some(1_061), false),
        (&relaxed, Some(1_010), Some(1_010), Some(1_070), true),
        (&relaxed, Some(1_011), Some(1_011), Some(1_071), false),
        (&relaxed, Some(940), Some(940), Some(1_000), false),
        (&relaxed, Some(939), Some(939), Some(999), false),
    ] {
        let mut claims = claims();
        claims.issued_at = issued.map(UnixTimeStamp::from_secs);
        claims.invalid_before = starts.map(UnixTimeStamp::from_secs);
        claims.expires_at = expires.map(UnixTimeStamp::from_secs);
        let token = sign(&key, claims);
        let result = auth.0.verify(&token, &public_key, Some(now));
        if accepted {
            assert_eq!(result.unwrap().as_str(), SUBJECT);
        } else {
            assert!(
                matches!(result, Err(AuthError::Unauthorized("invalid_time"))),
                "expected invalid_time for iat={issued:?}, nbf={starts:?}, exp={expires:?}"
            );
        }
    }
}

#[tokio::test]
async fn cancellation_during_jwks_refresh_emits_no_decision() {
    let (recorder, packets) = dogstatsd_recorder();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let key = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let jwks = TestJwks::start(&[jwk(&key)]).await;
    let app = jwks.app(CUSTOM_HEADER);
    let token = sign(&key, claims());

    // Keep the mock response pending and cancel the request after its first poll.
    let _response = jwks.response.lock().await;
    tokio::select! {
        biased;
        _ = request(&app, CUSTOM_HEADER, &token) => panic!("expected the refresh to be pending"),
        _ = std::future::ready(()) => {}
    }

    assert!(packets().is_empty());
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
        let token = sign(&key, claims);
        assert_eq!(
            bearer_status(&app, &token).await,
            expected,
            "audiences {audiences:?}, scope {scope}"
        );
    }
}

#[tokio::test]
async fn caches_rotating_keys_and_recovers_after_a_jwks_outage() {
    let (recorder, packets) = dogstatsd_recorder();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let active = MLDSA65KeyPair::generate().with_key_id(ACTIVE_KID);
    let next = MLDSA65KeyPair::generate().with_key_id(NEXT_KID);
    let jwks = TestJwks::start(&[jwk(&active)]).await;
    let app = jwks.app(CUSTOM_HEADER);
    let active_token = sign(&active, claims());
    let next_token = sign(&next, claims());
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

    let metrics = packets();
    assert_counters(
        &metrics,
        &[
            ("authentication", "mode:required,outcome:accepted", 4),
            ("authentication", "mode:required,outcome:unauthorized", 2),
            ("authentication", "mode:required,outcome:unavailable", 2),
            ("rejection", "reason:unknown_kid", 2),
            ("jwks.refresh", "outcome:success", 3),
            ("jwks.refresh", "outcome:http_error", 1),
        ],
    );
    for (outcome, count) in [("success", 3), ("failure", 1)] {
        let suffix = format!("|d|#outcome:{outcome}");
        let durations = metrics.iter().filter_map(|metric| {
            metric
                .strip_prefix("pvs.access_token.jwks.refresh_duration_seconds:")?
                .strip_suffix(&suffix)
        });
        assert_eq!(durations.count(), count, "{outcome} distributions");
    }
}
