use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, OnceLock,
};

use crate::tests::support::{
    body_json, deps_with, encode_proof, post_empty, post_json, post_json_authed, test_config,
    valid_bearer, MockNonceStore, RootVerdict,
};
use async_trait::async_trait;
use axum::http::{header, StatusCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use openssl::pkey::{KeyType, PKey, Private};
use serde_json::{json, Value};
use uuid::Uuid;
use world_id_primitives::FieldElement;
use world_id_proof::{artifacts::ZkArtifactSource, ProofError, WhirR1CSProof};
use world_id_proof_verification::{
    app::{create_app, AppDeps},
    models::{
        challenge_model::{ChallengeId, ChallengeType, NonceObject},
        ownership_model::{CredentialSub, OwnershipProof, OwnershipVerificationRequest},
    },
    services::{
        access_token_issuer::AccessTokenIssuer,
        nonce_store::NonceStore,
        ownership_proof_verifier::OwnershipProofVerifier,
        web_challenge_issuer::{WebChallengeAlgorithm, WebChallengeIssueError, WebChallengeSigner},
    },
};

struct ExpectedVerifier(OnceLock<FieldElement>);
impl OwnershipProofVerifier for ExpectedVerifier {
    fn verify(
        &self,
        _proof: &OwnershipProof,
        nonce: FieldElement,
        subject: CredentialSub,
        context: FieldElement,
        _artifacts: &dyn ZkArtifactSource,
    ) -> Result<(), ProofError> {
        self.0.set(nonce).unwrap();
        assert_eq!(subject, FieldElement::from(7u64));
        assert_eq!(
            context,
            FieldElement::from_arbitrary_raw_bytes(b"migration_access")
        );
        Ok(())
    }
}

struct Signer {
    key: PKey<Private>,
    calls: AtomicUsize,
    fail: bool,
}

#[async_trait]
impl WebChallengeSigner for Signer {
    async fn sign(
        &self,
        input: &[u8],
        _algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(WebChallengeIssueError::Kms {
                http_status: Some(503),
            });
        }
        let mut signer = openssl::sign::Signer::new_without_digest(&self.key).unwrap();
        Ok(signer.sign_oneshot_to_vec(input).unwrap())
    }
}

fn token_deps(
    store: Arc<MockNonceStore>,
    root: RootVerdict,
    valid_proof: bool,
    fail_signing: bool,
) -> (AppDeps, Arc<Signer>) {
    let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[42; 32]).unwrap();
    let signer = Arc::new(Signer {
        key: key.clone(),
        calls: AtomicUsize::new(0),
        fail: fail_signing,
    });
    let keys = json!({"active": {"kid": Uuid::from_u128(42), "public_key": String::from_utf8(key.public_key_to_pem().unwrap()).unwrap()}});
    let mut deps = deps_with(store, root, valid_proof);
    deps.access_tokens = Some(Arc::new(
        AccessTokenIssuer::with_signer("https://issuer.example", &keys.to_string(), signer.clone())
            .unwrap(),
    ));
    (deps, signer)
}

fn nonce_object(challenge_type: ChallengeType) -> NonceObject {
    let now = Utc::now();
    NonceObject {
        nonce: FieldElement::from(123u64),
        challenge_type,
        created_at: now,
        expires_at: now + chrono::Duration::minutes(10),
        issuer: "test".into(),
    }
}

fn request(id: ChallengeId) -> OwnershipVerificationRequest {
    let proof = OwnershipProof {
        proof: WhirR1CSProof {
            narg_string: vec![1, 2, 3],
            hints: vec![4, 5],
            #[cfg(debug_assertions)]
            pattern: Vec::new(),
        },
        merkle_root: FieldElement::from(42u64),
    };
    OwnershipVerificationRequest {
        challenge_id: id,
        credential_sub: FieldElement::from(7u64).to_string(),
        proof: encode_proof(&proof),
    }
}

fn decode_payload(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

#[tokio::test]
async fn migration_exchange_issues_expected_grant_and_rejects_replay() {
    let store = Arc::new(MockNonceStore::empty());
    let (mut deps, signer) = token_deps(store.clone(), RootVerdict::Valid, true, false);
    let verifier = Arc::new(ExpectedVerifier(OnceLock::new()));
    deps.ownership_verifier = verifier.clone();
    let app = create_app(test_config(), deps);
    let issued = post_empty(app.clone(), "/api/v4/zkp/challenge/migration_access").await;
    assert_eq!(issued.status(), StatusCode::CREATED);
    let body: Value = body_json(issued).await;
    assert_eq!(body["challenge_type"], "migration_access");
    let id: ChallengeId = serde_json::from_value(body["challenge_id"].clone()).unwrap();
    let mut input = serde_json::to_value(request(id)).unwrap();
    input["credential_sub"] = json!(format!("{:064x}", 7));
    input["aud"] = json!(["other-service"]);
    input["scope"] = json!("enrollment");
    let response = post_json(app.clone(), "/token", &input).await;
    assert_eq!(verifier.0.get().unwrap().to_string(), body["nonce"]);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = body_json(response).await;
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 300);
    let token = body["access_token"].as_str().unwrap();
    let mut parts = token.split('.');
    let signing_input = format!("{}.{}", parts.next().unwrap(), parts.next().unwrap());
    let signature = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
    let public = PKey::public_key_from_pem(&signer.key.public_key_to_pem().unwrap()).unwrap();
    let mut verifier = openssl::sign::Verifier::new_without_digest(&public).unwrap();
    assert!(verifier
        .verify_oneshot(&signature, signing_input.as_bytes())
        .unwrap());
    let claims = decode_payload(token);
    assert_eq!(claims["sub"], FieldElement::from(7u64).to_string());
    assert_eq!(claims["aud"], json!(["di-migration-api"]));
    assert_eq!(claims["scope"], "migration");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        300
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert!(store.peek(&id).await.unwrap().is_none());
    let replay = post_json(app, "/token", &request(id)).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(replay.headers()[header::CACHE_CONTROL], "no-store");
    let error: Value = body_json(replay).await;
    assert_eq!(error["needs_new_challenge"], true);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn existing_challenge_types_cannot_issue_tokens() {
    for challenge_type in [ChallengeType::Enrollment, ChallengeType::TEEDIMigration] {
        let id = Uuid::new_v4();
        let store = Arc::new(MockNonceStore::with(id, nonce_object(challenge_type)));
        let (deps, signer) = token_deps(store.clone(), RootVerdict::Valid, true, false);
        let response = post_json(create_app(test_config(), deps), "/token", &request(id)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(store.peek(&id).await.unwrap().is_some());
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn invalid_proof_and_gateway_failure_preserve_challenge() {
    for (root, valid_proof, status) in [
        (RootVerdict::Valid, false, StatusCode::UNAUTHORIZED),
        (RootVerdict::Invalid, true, StatusCode::UNAUTHORIZED),
        (RootVerdict::Error, true, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let id = Uuid::new_v4();
        let store = Arc::new(MockNonceStore::with(
            id,
            nonce_object(ChallengeType::MigrationAccess),
        ));
        let (deps, signer) = token_deps(store.clone(), root, valid_proof, false);
        let response = post_json(create_app(test_config(), deps), "/token", &request(id)).await;
        assert_eq!(response.status(), status);
        let error: Value = body_json(response).await;
        assert_eq!(error["needs_new_challenge"], false);
        assert!(store.peek(&id).await.unwrap().is_some());
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn signer_failure_consumes_challenge_and_new_challenge_recovers() {
    let id = Uuid::new_v4();
    let store = Arc::new(MockNonceStore::with(
        id,
        nonce_object(ChallengeType::MigrationAccess),
    ));
    let (deps, signer) = token_deps(store.clone(), RootVerdict::Valid, true, true);
    let response = post_json(create_app(test_config(), deps), "/token", &request(id)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value = body_json(response).await;
    assert_eq!(error["needs_new_challenge"], true);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert!(store.peek(&id).await.unwrap().is_none());
    let (deps, _) = token_deps(store.clone(), RootVerdict::Valid, true, false);
    let app = create_app(test_config(), deps);
    let issued: Value =
        body_json(post_empty(app.clone(), "/api/v4/zkp/challenge/migration_access").await).await;
    let new_id: ChallengeId = serde_json::from_value(issued["challenge_id"].clone()).unwrap();
    assert_eq!(
        post_json(app, "/token", &request(new_id)).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn concurrent_exchange_only_signs_once() {
    let id = Uuid::new_v4();
    let store = Arc::new(MockNonceStore::with(
        id,
        nonce_object(ChallengeType::MigrationAccess),
    ));
    let (deps, signer) = token_deps(store, RootVerdict::Valid, true, false);
    let app = create_app(test_config(), deps);
    let req_a = request(id);
    let req_b = request(id);
    let (a, b) = futures_util::join!(
        post_json(app.clone(), "/token", &req_a),
        post_json(app, "/token", &req_b)
    );
    let statuses = [a.status(), b.status()];
    assert!(statuses.contains(&StatusCode::OK));
    assert!(statuses.contains(&StatusCode::UNAUTHORIZED));
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn migration_access_is_rejected_by_existing_verify() {
    let id = Uuid::new_v4();
    let store = Arc::new(MockNonceStore::with(
        id,
        nonce_object(ChallengeType::MigrationAccess),
    ));
    let (deps, _) = token_deps(store.clone(), RootVerdict::Valid, true, false);
    let response = post_json_authed(
        create_app(test_config(), deps),
        "/api/v4/verify",
        &request(id),
        &valid_bearer(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(store.peek(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn redis_failure_does_not_issue_token() {
    let (deps, signer) = token_deps(
        Arc::new(MockNonceStore::failing_peek()),
        RootVerdict::Valid,
        true,
        false,
    );
    let response = post_json(
        create_app(test_config(), deps),
        "/token",
        &request(Uuid::new_v4()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value = body_json(response).await;
    assert_eq!(error["needs_new_challenge"], false);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);

    let id = Uuid::new_v4();
    let store = Arc::new(MockNonceStore::with_failing_consume(
        id,
        nonce_object(ChallengeType::MigrationAccess),
    ));
    let (deps, signer) = token_deps(store, RootVerdict::Valid, true, false);
    let response = post_json(create_app(test_config(), deps), "/token", &request(id)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value = body_json(response).await;
    assert_eq!(error["needs_new_challenge"], true);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exchange_is_disabled_without_issuer() {
    let store = Arc::new(MockNonceStore::empty());
    let app = create_app(test_config(), deps_with(store, RootVerdict::Valid, true));
    assert_eq!(
        post_empty(app.clone(), "/api/v4/zkp/challenge/migration_access")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_json(app, "/token", &request(Uuid::new_v4()))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn malformed_proof_is_rejected_before_nonce_lookup() {
    let store = Arc::new(MockNonceStore::empty());
    let (deps, signer) = token_deps(store.clone(), RootVerdict::Valid, true, false);
    let mut body = request(Uuid::new_v4());
    body.proof = "invalid base64".into();
    let response = post_json(create_app(test_config(), deps), "/token", &body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: Value = body_json(response).await;
    assert_eq!(error["needs_new_challenge"], false);
    assert_eq!(store.peek_calls(), 0);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn web_deployment_does_not_expose_migration_access() {
    use crate::tests::support::{create_web_app, TestWebChallengeSigner};
    let key = crate::tests::support::generate_p256_key();
    let pem = key.public_key_to_pem().unwrap();
    let app = create_web_app(
        test_config(),
        deps_with(Arc::new(MockNonceStore::empty()), RootVerdict::Valid, true),
        TestWebChallengeSigner(key),
        &pem,
    );
    assert_eq!(
        post_empty(app.clone(), "/api/v4/zkp/web-challenge/migration_access")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_json(app, "/token", &request(Uuid::new_v4()))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn oversized_exchange_does_not_touch_redis() {
    let store = Arc::new(MockNonceStore::empty());
    let (deps, _) = token_deps(store.clone(), RootVerdict::Valid, true, false);
    let cfg = test_config();
    let mut body = request(Uuid::new_v4());
    body.proof = "A".repeat(cfg.max_body_bytes.as_u64() as usize);
    let response = post_json(create_app(cfg, deps), "/token", &body).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let error: Value = body_json(response).await;
    assert_eq!(error["needs_new_challenge"], false);
    assert_eq!(store.peek_calls(), 0);
}
