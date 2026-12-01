use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    http::{header::CACHE_CONTROL, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use openssl::{
    pkey::{PKey, Private, Public},
    sign::{Signer, Verifier},
};
use serde_json::{json, Value};
use world_id_proof_verification::{
    api::ownership_api::WebVerificationDeps,
    app::create_app,
    cfg::config::DeploymentType,
    models::challenge_model::{ChallengeId, Nonce, NonceObject},
    services::{
        nonce_store::{NonceStore, NonceStoreError, WebChallengeClaim, WebChallengeReplayStore},
        web_challenge_issuer::{WebChallengeIssueError, WebChallengeIssuer, WebChallengeSigner},
        web_challenge_verifier::WebChallengeVerifier,
    },
};

use crate::tests::support::{
    body_json, body_string, deps_with, get, post_empty, test_config, MockNonceStore, RootVerdict,
};

const ENROLLMENT_PATH: &str = "/api/v4/zkp/web-challenge/enrollment";
const ISSUER: &str = "https://web.test";
const KEY_ID: &str = "c0897bd7-8842-43cd-9a58-76b0e65d3979";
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
}

#[async_trait]
impl WebChallengeReplayStore for UnusedNonceStore {
    async fn is_claimed(&self, _nonce: Nonce) -> Result<bool, NonceStoreError> {
        panic!("web challenge issuance called replay store check")
    }

    async fn claim(
        &self,
        _nonce: Nonce,
        _expires_at: i64,
    ) -> Result<WebChallengeClaim, NonceStoreError> {
        panic!("web challenge issuance called replay store claim")
    }
}

struct TestSigner(PKey<Private>);

#[async_trait]
impl WebChallengeSigner for TestSigner {
    async fn sign(&self, signing_input: &[u8]) -> Result<[u8; 64], WebChallengeIssueError> {
        let mut signer = Signer::new_without_digest(&self.0).unwrap();
        let mut signature = [0; 64];
        assert_eq!(
            signer.sign_oneshot(&mut signature, signing_input).unwrap(),
            64
        );
        Ok(signature)
    }
}

struct FailingSigner;

#[async_trait]
impl WebChallengeSigner for FailingSigner {
    async fn sign(&self, _signing_input: &[u8]) -> Result<[u8; 64], WebChallengeIssueError> {
        Err(WebChallengeIssueError::Timeout)
    }
}

fn web_app(
    signer: impl WebChallengeSigner + 'static,
    store: impl NonceStore + 'static,
    public_key_pem: Vec<u8>,
) -> Router {
    let mut cfg = test_config();
    cfg.deployment_type = DeploymentType::Web;
    // Exercise web routing even when the native proof generator is enabled in config.
    cfg.enable_proof_gen_endpoint = true;
    let mut deps = deps_with(Arc::new(store), RootVerdict::Valid, true);
    deps.web_challenge_issuer = Some(Arc::new(WebChallengeIssuer::new(
        ISSUER.to_owned(),
        KEY_ID.to_owned(),
        Arc::new(signer),
    )));
    let public_key = std::str::from_utf8(&public_key_pem).unwrap();
    deps.web_verification = Some(WebVerificationDeps {
        challenge_verifier: Arc::new(
            WebChallengeVerifier::new(ISSUER, (KEY_ID.parse().unwrap(), public_key), None).unwrap(),
        ),
        replay_store: Arc::new(UnusedNonceStore),
    });
    create_app(cfg, deps)
}

fn failing_web_app(store: impl NonceStore + 'static) -> Router {
    let key = PKey::generate_ed25519().unwrap();
    web_app(FailingSigner, store, key.public_key_to_pem().unwrap())
}

async fn issue_and_verify(app: Router, public_key: &PKey<Public>, challenge_type: &str) -> Nonce {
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
    let signature = URL_SAFE_NO_PAD.decode(encoded_signature).unwrap();
    let mut verifier = Verifier::new_without_digest(public_key).unwrap();
    assert!(verifier
        .verify_oneshot(&signature, signing_input.as_bytes())
        .unwrap());

    let protected: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded_header).unwrap()).unwrap();
    assert_eq!(
        protected,
        json!({"alg": "Ed25519", "kid": KEY_ID, "typ": TOKEN_TYPE})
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
            "iss": ISSUER,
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
    let key = PKey::generate_ed25519().unwrap();
    let public_key =
        PKey::public_key_from_raw_bytes(&key.raw_public_key().unwrap(), openssl::pkey::Id::ED25519)
            .unwrap();
    let app = web_app(
        TestSigner(key),
        UnusedNonceStore,
        public_key.public_key_to_pem().unwrap(),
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
    let app = create_app(test_config(), deps);
    let response = post_empty(app, ENROLLMENT_PATH).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn signer_failure_returns_503_without_token() {
    let response = post_empty(failing_web_app(UnusedNonceStore), ENROLLMENT_PATH).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_string(response).await.is_empty());
}
