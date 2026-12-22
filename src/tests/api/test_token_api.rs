use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, OnceLock,
};

use crate::tests::support::{
    body_json, deps_with, encode_proof, mock_deps, post_empty, post_json, post_json_authed,
    test_config, valid_bearer, MockNonceStore, RootVerdict,
};
use api_types::{ChallengeResponse, TokenError, TokenResponse};
use async_trait::async_trait;
use axum::http::{header, StatusCode};
use axum::{response::Response, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use openssl::pkey::{KeyType, PKey, Private};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use world_id_primitives::FieldElement;
use world_id_proof::{artifacts::ZkArtifactSource, ProofError, WhirR1CSProof};
use world_id_proof_verification::{
    app::{create_app, AppDeps},
    models::{
        challenge_model::{ChallengeId, ChallengeType},
        ownership_model::{CredentialSub, OwnershipProof, OwnershipVerificationRequest},
    },
    services::{
        access_token_grants::AccessTokenGrants,
        access_token_issuer::AccessTokenIssuer,
        nonce_store::DynNonceStore,
        ownership_proof_verifier::OwnershipProofVerifier,
        web_challenge_issuer::{WebChallengeAlgorithm, WebChallengeIssueError, WebChallengeSigner},
    },
};

#[tokio::test]
async fn grants_require_an_issuer_at_startup() {
    let mut cfg = test_config();
    cfg.access_token_grants = migration_grants();
    let error = crate::run(cfg).await.unwrap_err();
    assert!(error.to_string().contains("ACCESS_TOKEN_GRANTS requires"));
}

#[tokio::test]
async fn pre_upgrade_access_challenge_requires_a_new_proof() {
    let app = TokenApp::new();
    let id = app.issue_migration().await.challenge_id;
    let mut record = app.store.consume(&id).await.unwrap().unwrap();
    record.grant_revision = None;
    app.store
        .put(&id, &record, std::time::Duration::from_secs(60))
        .await
        .unwrap();

    let response = app.post_token(&request(id)).await;

    let error = token_error(response, StatusCode::UNAUTHORIZED).await;
    assert!(error.needs_new_challenge);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn a_new_configured_access_type_uses_its_grant() {
    let grants: AccessTokenGrants = r#"{
            "migration_access":{"audiences":["di-migration-api"],"scopes":["migration"]},
            "signup_access":{"audiences":["signup-service","audit"],"scopes":["write","read"]}
        }"#
    .parse()
    .unwrap();
    let app = TokenApp::with_grants(mock_deps(), grants);
    let challenge = app.issue("signup_access".parse().unwrap()).await;

    let token = app.exchange(&request(challenge.challenge_id)).await;

    let claims = app.signer.verified_claims(&token);
    assert_eq!(claims.aud, ["audit", "signup-service"]);
    assert_eq!(claims.scope, "read write");
}

#[tokio::test]
async fn unconfigured_access_type_cannot_issue_a_challenge() {
    let app = TokenApp::new();

    let response = post_empty(app.router.clone(), "/api/v4/zkp/challenge/signup_access").await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn removed_grant_rejects_an_existing_challenge() {
    let store = Arc::new(MockNonceStore::empty());
    let issued_by = TokenApp::with_store(store.clone());
    let challenge = issued_by.issue_migration().await;
    let without_grant = TokenApp::with_grants(
        deps_with(store, RootVerdict::Valid, true),
        AccessTokenGrants::default(),
    );

    let response = without_grant
        .post_token(&request(challenge.challenge_id))
        .await;

    let error = token_error(response, StatusCode::UNAUTHORIZED).await;
    assert!(error.needs_new_challenge);
    assert!(without_grant.is_stored(&challenge).await);
    assert_eq!(without_grant.signer.calls(), 0);
}

#[tokio::test]
async fn changed_grant_rejects_an_existing_challenge() {
    let store = Arc::new(MockNonceStore::empty());
    let issued_by = TokenApp::with_store(store.clone());
    let challenge = issued_by.issue_migration().await;
    let changed_grants: AccessTokenGrants =
        r#"{"migration_access":{"audiences":["di-migration-api"],"scopes":["migration:write"]}}"#
            .parse()
            .unwrap();
    let changed = TokenApp::with_grants(deps_with(store, RootVerdict::Valid, true), changed_grants);

    let response = changed.post_token(&request(challenge.challenge_id)).await;

    let error = token_error(response, StatusCode::UNAUTHORIZED).await;
    assert!(error.needs_new_challenge);
    assert!(changed.is_stored(&challenge).await);
    assert_eq!(changed.signer.calls(), 0);
}

#[tokio::test]
async fn exchange_uses_the_issued_nonce_and_migration_context() {
    let verifier = Arc::new(RecordingVerifier::default());
    let mut deps = mock_deps();
    deps.ownership_verifier = verifier.clone();
    let app = TokenApp::with_deps(deps);
    let challenge = app.issue_migration().await;

    app.exchange(&request(challenge.challenge_id)).await;

    let inputs = verifier
        .inputs
        .get()
        .expect("proof verification was skipped");
    assert_eq!(inputs.nonce.to_string(), challenge.nonce);
    assert_eq!(inputs.subject, FieldElement::from(7u64));
    assert_eq!(
        inputs.context,
        FieldElement::from_arbitrary_raw_bytes(b"migration_access")
    );
}

#[tokio::test]
async fn exchange_returns_a_signed_five_minute_bearer_token() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;

    let token = app.exchange(&request(challenge.challenge_id)).await;

    assert_eq!(token.token_type, "Bearer");
    assert_eq!(token.expires_in, 300);
    let claims = app.signer.verified_claims(&token);
    assert_eq!(claims.exp - claims.iat, 300);
}

#[tokio::test]
async fn token_subject_is_canonical_even_when_the_input_omits_the_hex_prefix() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;
    let mut input = request(challenge.challenge_id);
    input.credential_sub = format!("{:064x}", 42);

    let token = app.exchange(&input).await;

    let claims = app.signer.verified_claims(&token);
    assert_eq!(claims.sub, format!("0x{:064x}", 42));
}

#[tokio::test]
async fn client_supplied_audience_and_scope_cannot_override_the_migration_grant() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;
    let mut input = serde_json::to_value(request(challenge.challenge_id)).unwrap();
    input["aud"] = json!(["other-service"]);
    input["scope"] = json!("enrollment");

    let token = app.exchange(&input).await;

    let claims = app.signer.verified_claims(&token);
    assert_eq!(claims.aud, ["di-migration-api"]);
    assert_eq!(claims.scope, "migration");
}

#[tokio::test]
async fn replay_requires_a_new_challenge_without_signing_again() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;
    let input = request(challenge.challenge_id);
    app.exchange(&input).await;
    assert!(!app.is_stored(&challenge).await);
    assert_eq!(app.signer.calls(), 1);

    let replay = app.post_token(&input).await;

    let error = token_error(replay, StatusCode::UNAUTHORIZED).await;
    assert!(error.needs_new_challenge);
    assert_eq!(app.signer.calls(), 1);
}

#[tokio::test]
async fn concurrent_exchange_only_signs_once() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;
    let input = request(challenge.challenge_id);

    let (a, b) = futures_util::join!(app.post_token(&input), app.post_token(&input));

    let statuses = [a.status(), b.status()];
    assert!(statuses.contains(&StatusCode::OK));
    assert!(statuses.contains(&StatusCode::UNAUTHORIZED));
    assert_eq!(app.signer.calls(), 1);
}

#[tokio::test]
async fn verification_challenges_cannot_issue_tokens() {
    for kind in [ChallengeType::Enrollment, ChallengeType::TEEDIMigration] {
        let app = TokenApp::new();
        let challenge = app.issue(kind).await;

        let response = app.post_token(&request(challenge.challenge_id)).await;

        let error = token_error(response, StatusCode::UNAUTHORIZED).await;
        assert!(error.needs_new_challenge);
        assert!(app.is_stored(&challenge).await);
        assert_eq!(app.signer.calls(), 0);
    }
}

#[tokio::test]
async fn migration_access_is_rejected_by_existing_verify() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;

    let response = post_json_authed(
        app.router.clone(),
        "/api/v4/verify",
        &request(challenge.challenge_id),
        &valid_bearer(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(app.is_stored(&challenge).await);
}

#[tokio::test]
async fn invalid_proof_preserves_the_challenge() {
    let mut deps = mock_deps();
    deps.ownership_verifier = Arc::new(crate::tests::support::MockOwnershipVerifier::new(false));
    assert_challenge_preserved(deps, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn unaccepted_root_preserves_the_challenge() {
    let deps = deps_with(
        Arc::new(MockNonceStore::empty()),
        RootVerdict::Invalid,
        true,
    );
    assert_challenge_preserved(deps, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn gateway_outage_preserves_the_challenge() {
    let deps = deps_with(Arc::new(MockNonceStore::empty()), RootVerdict::Error, true);
    assert_challenge_preserved(deps, StatusCode::SERVICE_UNAVAILABLE).await;
}

async fn assert_challenge_preserved(deps: AppDeps, status: StatusCode) {
    let app = TokenApp::with_deps(deps);
    let challenge = app.issue_migration().await;

    let response = app.post_token(&request(challenge.challenge_id)).await;

    let error = token_error(response, status).await;
    assert!(!error.needs_new_challenge);
    assert!(app.is_stored(&challenge).await);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn redis_lookup_failure_allows_retry() {
    let app = TokenApp::with_store(Arc::new(MockNonceStore::failing_peek()));
    let challenge = app.issue_migration().await;

    let response = app.post_token(&request(challenge.challenge_id)).await;

    let error = token_error(response, StatusCode::SERVICE_UNAVAILABLE).await;
    assert!(!error.needs_new_challenge);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn uncertain_redis_redemption_requires_a_new_challenge() {
    let app = TokenApp::with_store(Arc::new(MockNonceStore::failing_consume()));
    let challenge = app.issue_migration().await;

    let response = app.post_token(&request(challenge.challenge_id)).await;

    let error = token_error(response, StatusCode::SERVICE_UNAVAILABLE).await;
    assert!(error.needs_new_challenge);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn signing_failure_consumes_the_challenge_but_a_fresh_one_works() {
    let app = TokenApp::new();
    let challenge = app.issue_migration().await;
    app.signer.fail_next_call();

    let response = app.post_token(&request(challenge.challenge_id)).await;

    let error = token_error(response, StatusCode::SERVICE_UNAVAILABLE).await;
    assert!(error.needs_new_challenge);
    assert!(!app.is_stored(&challenge).await);
    assert_eq!(app.signer.calls(), 1);

    let fresh = app.issue_migration().await;
    app.exchange(&request(fresh.challenge_id)).await;
    assert_eq!(app.signer.calls(), 2);
}

#[tokio::test]
async fn malformed_proof_is_rejected_before_nonce_lookup() {
    let mut input = request(Uuid::new_v4());
    input.proof = "invalid base64".into();
    assert_rejected_before_lookup(input, StatusCode::BAD_REQUEST).await;
}

#[tokio::test]
async fn oversized_exchange_is_rejected_before_nonce_lookup() {
    let mut input = request(Uuid::new_v4());
    input.proof = "A".repeat(test_config().max_body_bytes.as_u64() as usize);
    assert_rejected_before_lookup(input, StatusCode::PAYLOAD_TOO_LARGE).await;
}

async fn assert_rejected_before_lookup(input: OwnershipVerificationRequest, status: StatusCode) {
    let store = Arc::new(MockNonceStore::empty());
    let app = TokenApp::with_store(store.clone());

    let error = token_error(app.post_token(&input).await, status).await;

    assert!(!error.needs_new_challenge);
    assert_eq!(store.peek_calls(), 0);
    assert_eq!(app.signer.calls(), 0);
}

#[tokio::test]
async fn exchange_is_disabled_without_issuer() {
    let app = create_app(test_config(), mock_deps());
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
async fn web_deployment_does_not_expose_migration_access() {
    use crate::tests::support::{create_web_app, TestWebChallengeSigner};
    let key = crate::tests::support::generate_p256_key();
    let pem = key.public_key_to_pem().unwrap();
    let app = create_web_app(
        test_config(),
        mock_deps(),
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

struct TokenApp {
    router: Router,
    store: DynNonceStore,
    signer: Arc<Signer>,
}

impl TokenApp {
    fn new() -> Self {
        Self::with_deps(mock_deps())
    }

    fn with_store(store: Arc<MockNonceStore>) -> Self {
        Self::with_deps(deps_with(store, RootVerdict::Valid, true))
    }

    fn with_deps(deps: AppDeps) -> Self {
        Self::with_grants(deps, migration_grants())
    }

    fn with_grants(mut deps: AppDeps, grants: AccessTokenGrants) -> Self {
        let signer = Arc::new(Signer::new());
        deps.access_tokens = Some(Arc::new(signer.issuer()));
        let mut cfg = test_config();
        cfg.access_token_grants = grants;
        Self {
            store: deps.nonce_store.clone(),
            router: create_app(cfg, deps),
            signer,
        }
    }

    async fn issue_migration(&self) -> ChallengeResponse {
        self.issue("migration_access".parse().unwrap()).await
    }

    async fn issue(&self, kind: ChallengeType) -> ChallengeResponse {
        let path = format!("/api/v4/zkp/challenge/{kind}");
        let response = post_empty(self.router.clone(), &path).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let challenge: ChallengeResponse = body_json(response).await;
        assert_eq!(challenge.challenge_type, kind);
        challenge
    }

    async fn is_stored(&self, challenge: &ChallengeResponse) -> bool {
        self.store
            .peek(&challenge.challenge_id)
            .await
            .unwrap()
            .is_some()
    }

    async fn post_token(&self, input: &impl Serialize) -> Response {
        let response = post_json(self.router.clone(), "/token", input).await;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        response
    }

    async fn exchange(&self, input: &impl Serialize) -> TokenResponse {
        let response = self.post_token(input).await;
        assert_eq!(response.status(), StatusCode::OK);
        body_json(response).await
    }
}

async fn token_error(response: Response, status: StatusCode) -> TokenError {
    assert_eq!(response.status(), status);
    body_json(response).await
}

fn migration_grants() -> AccessTokenGrants {
    r#"{"migration_access":{"audiences":["di-migration-api"],"scopes":["migration"]}}"#
        .parse()
        .unwrap()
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

#[derive(Default)]
struct RecordingVerifier {
    inputs: OnceLock<ProofInputs>,
}

struct ProofInputs {
    nonce: FieldElement,
    subject: CredentialSub,
    context: FieldElement,
}

impl OwnershipProofVerifier for RecordingVerifier {
    fn verify(
        &self,
        _proof: &OwnershipProof,
        nonce: FieldElement,
        subject: CredentialSub,
        context: FieldElement,
        _artifacts: &dyn ZkArtifactSource,
    ) -> Result<(), ProofError> {
        assert!(self
            .inputs
            .set(ProofInputs {
                nonce,
                subject,
                context
            })
            .is_ok());
        Ok(())
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    aud: Vec<String>,
    scope: String,
    exp: i64,
    iat: i64,
}

struct Signer {
    key: PKey<Private>,
    calls: AtomicUsize,
    fail_next: AtomicBool,
}

#[async_trait]
impl WebChallengeSigner for Signer {
    async fn sign(
        &self,
        input: &[u8],
        _algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(WebChallengeIssueError::Kms {
                http_status: Some(503),
            });
        }
        let mut signer = openssl::sign::Signer::new_without_digest(&self.key).unwrap();
        Ok(signer.sign_oneshot_to_vec(input).unwrap())
    }
}

impl Signer {
    fn new() -> Self {
        Self {
            key: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[42; 32]).unwrap(),
            calls: AtomicUsize::new(0),
            fail_next: AtomicBool::new(false),
        }
    }

    fn issuer(self: &Arc<Self>) -> AccessTokenIssuer {
        let public_key = String::from_utf8(self.key.public_key_to_pem().unwrap()).unwrap();
        let keys = json!({"active": {"kid": Uuid::from_u128(42), "public_key": public_key}});
        AccessTokenIssuer::with_signer("https://issuer.example", &keys.to_string(), self.clone())
            .unwrap()
    }

    fn fail_next_call(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn verified_claims(&self, token: &TokenResponse) -> Claims {
        let (input, signature) = token.access_token.rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        let mut verifier = openssl::sign::Verifier::new_without_digest(&self.key).unwrap();
        assert!(verifier
            .verify_oneshot(&signature, input.as_bytes())
            .unwrap());

        let (_, payload) = input.split_once('.').unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }
}
