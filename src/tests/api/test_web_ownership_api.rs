use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use aws_sdk_kms::config::retry::RetryConfig;
use axum::{http::StatusCode, response::Response, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use serde_json::{json, Value};
use tokio::sync::Barrier;
use world_id_primitives::FieldElement;
use world_id_proof::{artifacts::ZkArtifactSource, ProofError, WhirR1CSProof};
use world_id_proof_verification::{
    app::create_app,
    models::{
        challenge_model::{ChallengeId, ChallengeType, Nonce, NonceObject},
        ownership_model::{CredentialSub, OwnershipProof},
    },
    services::{
        nonce_store::{NonceStore, NonceStoreError, WebChallengeClaim},
        ownership_proof_verifier::OwnershipProofVerifier,
        web_challenge_issuer::{KmsWebChallengeSigner, WebChallengeIssuer},
        web_challenge_verifier::WebChallengeVerifier,
    },
};

use crate::tests::support::{
    body_json, create_web_app, deps_with_verifier, encode_proof, generate_p256_key, mock_deps,
    post_empty, post_json_authed, post_raw_authed, sign_token, svc_a_current_priv,
    svc_a_previous_priv, test_config, valid_bearer, RootVerdict, TestWebChallengeSigner, TEST_SVC,
};

const VERIFY_PATH: &str = "/api/v4/web/verify";
const WEB_ENROLLMENT_CONTEXT: &[u8] = b"web|enrollment";

#[derive(Default)]
struct TestWebNonceStore {
    claims: Mutex<Vec<(Nonce, i64)>>,
    claim_attempts: Mutex<Vec<(Nonce, i64)>>,
    expire_at_claim: bool,
    fail: bool,
    fail_check: bool,
    check_barrier: Option<Barrier>,
}

#[async_trait]
impl NonceStore for TestWebNonceStore {
    async fn put(
        &self,
        _id: &ChallengeId,
        _nonce: &NonceObject,
        _ttl: Duration,
    ) -> Result<(), NonceStoreError> {
        panic!("web ownership verification called nonce store put")
    }

    async fn peek(&self, _id: &ChallengeId) -> Result<Option<NonceObject>, NonceStoreError> {
        panic!("web ownership verification called nonce store peek")
    }

    async fn consume(&self, _id: &ChallengeId) -> Result<Option<NonceObject>, NonceStoreError> {
        panic!("web ownership verification called nonce store consume")
    }

    async fn ping(&self) -> Result<(), NonceStoreError> {
        panic!("web ownership verification called nonce store ping")
    }

    async fn is_web_challenge_claimed(&self, nonce: Nonce) -> Result<bool, NonceStoreError> {
        if self.fail_check {
            return Err(NonceStoreError::Backend("mock replay check failure".into()));
        }
        let claimed = self
            .claims
            .lock()
            .unwrap()
            .iter()
            .any(|(claimed, _)| *claimed == nonce);
        if let Some(barrier) = &self.check_barrier {
            barrier.wait().await;
        }
        Ok(claimed)
    }

    async fn claim_web_challenge(
        &self,
        nonce: Nonce,
        expires_at: i64,
    ) -> Result<WebChallengeClaim, NonceStoreError> {
        self.claim_attempts
            .lock()
            .unwrap()
            .push((nonce, expires_at));
        if self.fail {
            return Err(NonceStoreError::Backend("mock replay store failure".into()));
        }
        if self.expire_at_claim {
            return Ok(WebChallengeClaim::Expired);
        }
        let mut claims = self.claims.lock().unwrap();
        if claims.iter().any(|(claimed, _)| *claimed == nonce) {
            Ok(WebChallengeClaim::AlreadyClaimed)
        } else {
            claims.push((nonce, expires_at));
            Ok(WebChallengeClaim::Claimed)
        }
    }
}

fn credential_sub() -> FieldElement {
    FieldElement::from(7u64)
}

// Encode the expected public inputs into a test proof so the same fake can
// distinguish proofs prepared for different challenges and credential subjects.
fn sample_proof(nonce: Nonce, context: FieldElement) -> OwnershipProof {
    OwnershipProof {
        proof: WhirR1CSProof {
            narg_string: nonce.to_string().into_bytes(),
            hints: context.to_string().into_bytes(),
            #[cfg(debug_assertions)]
            pattern: Vec::new(),
        },
        merkle_root: FieldElement::from(42u64),
    }
}

struct BindingVerifier;

impl OwnershipProofVerifier for BindingVerifier {
    fn verify(
        &self,
        proof: &OwnershipProof,
        nonce: FieldElement,
        sub: CredentialSub,
        context: FieldElement,
        _artifacts: &dyn ZkArtifactSource,
    ) -> Result<(), ProofError> {
        if sub == credential_sub() && proof == &sample_proof(nonce, context) {
            Ok(())
        } else {
            Err(ProofError::Verification(
                "mock public input mismatch".into(),
            ))
        }
    }
}

fn web_app(root: RootVerdict, nonce_store: Arc<TestWebNonceStore>) -> Router {
    let key = generate_p256_key();
    let public_key = key.public_key_to_pem().unwrap();
    create_web_app(
        test_config(),
        deps_with_verifier(nonce_store, root, Arc::new(BindingVerifier)),
        TestWebChallengeSigner(key),
        &public_key,
    )
}

async fn issue(app: Router, challenge_type: ChallengeType) -> (String, Nonce, i64) {
    let path = format!("/api/v4/zkp/web-challenge/{}", challenge_type.as_str());
    let response = post_empty(app, &path).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value = body_json(response).await;
    let token = body["challenge_token"].as_str().unwrap();
    let claims = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    let claims: Value = serde_json::from_slice(&claims).unwrap();
    (
        token.to_owned(),
        claims["nonce"].as_str().unwrap().parse().unwrap(),
        claims["exp"].as_i64().unwrap(),
    )
}

fn request(token: &str, nonce: Nonce, context: &[u8]) -> Value {
    let context = FieldElement::from_arbitrary_raw_bytes(context);
    json!({
        "challenge_token": token,
        "credential_sub": credential_sub().to_string(),
        "proof": encode_proof(&sample_proof(nonce, context)),
    })
}

async fn assert_rejected(response: Response) {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json::<Value>(response).await,
        json!({ "msg": "proof_rejected" })
    );
}

#[tokio::test]
async fn web_verify_requires_a_configured_service_before_parsing_the_body() {
    let store = Arc::new(TestWebNonceStore::default());
    let app = web_app(RootVerdict::Valid, store.clone());

    let response = post_empty(app.clone(), VERIFY_PATH).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json::<Value>(response).await,
        json!({ "msg": "unauthorized" })
    );

    let unknown_bearer = format!(
        "Bearer {}",
        sign_token("unconfigured-service", svc_a_current_priv(), 3600, None)
    );
    let response = post_raw_authed(app.clone(), VERIFY_PATH, b"{".to_vec(), &unknown_bearer).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json::<Value>(response).await,
        json!({ "msg": "unauthorized" })
    );

    let legacy = format!(
        "Bearer {}",
        sign_token(TEST_SVC, svc_a_previous_priv(), 3600, None)
    );
    for bearer in [valid_bearer(), legacy] {
        let response = post_raw_authed(app.clone(), VERIFY_PATH, b"{".to_vec(), &bearer).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert!(store.claims.lock().unwrap().is_empty());
}

#[tokio::test]
async fn native_deployment_does_not_expose_web_verification() {
    let app = create_app(test_config(), mock_deps());
    let response = post_empty(app, VERIFY_PATH).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn issued_web_enrollment_challenge_binds_the_proof_to_the_nonce_context_and_subject() {
    let store = Arc::new(TestWebNonceStore::default());
    let app = web_app(RootVerdict::Valid, store.clone());
    let bearer = valid_bearer();
    let (enrollment_token, enrollment_nonce, enrollment_exp) =
        issue(app.clone(), ChallengeType::Enrollment).await;
    let (migration_token, migration_nonce, _) =
        issue(app.clone(), ChallengeType::TEEDIMigration).await;

    let wrong_nonce = request(&enrollment_token, migration_nonce, WEB_ENROLLMENT_CONTEXT);
    let wrong_context = request(&enrollment_token, enrollment_nonce, b"enrollment");
    let mut wrong_subject = request(&enrollment_token, enrollment_nonce, WEB_ENROLLMENT_CONTEXT);
    wrong_subject["credential_sub"] = json!(FieldElement::from(8u64).to_string());
    let invalid_token = request("invalid", enrollment_nonce, WEB_ENROLLMENT_CONTEXT);
    let unsupported_challenge = request(&migration_token, migration_nonce, WEB_ENROLLMENT_CONTEXT);
    for rejected in [
        wrong_nonce,
        wrong_context,
        wrong_subject,
        invalid_token,
        unsupported_challenge,
    ] {
        assert_rejected(post_json_authed(app.clone(), VERIFY_PATH, &rejected, &bearer).await).await;
    }
    assert!(store.claims.lock().unwrap().is_empty());

    let request = request(&enrollment_token, enrollment_nonce, WEB_ENROLLMENT_CONTEXT);
    assert!(request["proof"].as_str().unwrap().ends_with('='));
    let response = post_json_authed(app, VERIFY_PATH, &request, &bearer).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body_json::<Value>(response).await,
        json!({ "msg": "proof_accepted", "credential_sub": credential_sub().to_string() })
    );
    assert_eq!(
        *store.claims.lock().unwrap(),
        vec![(enrollment_nonce, enrollment_exp)]
    );
}

#[tokio::test]
async fn ml_dsa_65_challenge_can_be_redeemed_only_once() {
    let key = openssl::pkey::PKey::private_key_from_seed(
        None,
        openssl::pkey::KeyType::ML_DSA_65,
        None,
        &[4; 32],
    )
    .unwrap();
    let public_key = key.public_key_to_pem().unwrap();
    let app = create_web_app(
        test_config(),
        deps_with_verifier(
            Arc::new(TestWebNonceStore::default()),
            RootVerdict::Valid,
            Arc::new(BindingVerifier),
        ),
        TestWebChallengeSigner(key),
        &public_key,
    );
    let (token, nonce, _) = issue(app.clone(), ChallengeType::Enrollment).await;
    assert!(token.len() > 4096);
    let request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);
    let bearer = valid_bearer();
    let response = post_json_authed(app.clone(), VERIFY_PATH, &request, &bearer).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_rejected(post_json_authed(app, VERIFY_PATH, &request, &bearer).await).await;
}

#[tokio::test]
async fn redeemed_challenge_is_rejected_before_decoding_proof() {
    let store = Arc::new(TestWebNonceStore::default());
    let app = web_app(RootVerdict::Valid, store.clone());
    let bearer = valid_bearer();
    let (token, nonce, expires_at) = issue(app.clone(), ChallengeType::Enrollment).await;
    let mut request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);

    let response = post_json_authed(app.clone(), VERIFY_PATH, &request, &bearer).await;
    assert_eq!(response.status(), StatusCode::OK);

    request["proof"] = json!("invalid base64");
    assert_rejected(post_json_authed(app, VERIFY_PATH, &request, &bearer).await).await;
    assert_eq!(*store.claims.lock().unwrap(), vec![(nonce, expires_at)]);
}

#[tokio::test]
async fn concurrent_redemption_accepts_exactly_one_request() {
    let store = Arc::new(TestWebNonceStore {
        check_barrier: Some(Barrier::new(2)),
        ..TestWebNonceStore::default()
    });
    let app = web_app(RootVerdict::Valid, store.clone());
    let bearer = valid_bearer();
    let (token, nonce, expires_at) = issue(app.clone(), ChallengeType::Enrollment).await;
    let request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);

    let (first, second) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            post_json_authed(app.clone(), VERIFY_PATH, &request, &bearer),
            post_json_authed(app, VERIFY_PATH, &request, &bearer),
        )
    })
    .await
    .expect("both replay checks and claims must complete");
    let (accepted, rejected) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_rejected(rejected).await;
    assert_eq!(
        *store.claim_attempts.lock().unwrap(),
        vec![(nonce, expires_at); 2]
    );
    assert_eq!(*store.claims.lock().unwrap(), vec![(nonce, expires_at)]);
}

#[tokio::test]
async fn expired_claim_is_rejected_after_proof_verification() {
    let store = Arc::new(TestWebNonceStore {
        expire_at_claim: true,
        ..TestWebNonceStore::default()
    });
    let app = web_app(RootVerdict::Valid, store.clone());
    let (token, nonce, expires_at) = issue(app.clone(), ChallengeType::Enrollment).await;
    let request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);
    let response = post_json_authed(app, VERIFY_PATH, &request, &valid_bearer()).await;
    assert_rejected(response).await;
    assert_eq!(
        *store.claim_attempts.lock().unwrap(),
        vec![(nonce, expires_at)]
    );
    assert!(store.claims.lock().unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires dedicated AWS credentials and a configured P-256 or ML-DSA-65 KMS key"]
async fn kms_signed_web_challenge_verifies_locally() {
    let issuer = std::env::var("WEB_CHALLENGE_ISSUER")
        .unwrap_or_else(|_| panic!("WEB_CHALLENGE_ISSUER is required"));
    let key_id = std::env::var("WEB_CHALLENGE_SIGNING_KEY_ID")
        .unwrap_or_else(|_| panic!("WEB_CHALLENGE_SIGNING_KEY_ID is required"))
        .parse::<uuid::Uuid>()
        .unwrap_or_else(|_| panic!("WEB_CHALLENGE_SIGNING_KEY_ID must be a UUID"));
    let public_key = std::env::var("WEB_CHALLENGE_SIGNING_KEY_PUBLIC_KEY")
        .unwrap_or_else(|_| panic!("WEB_CHALLENGE_SIGNING_KEY_PUBLIC_KEY is required"));

    let verifier = WebChallengeVerifier::new(&issuer, (key_id, &public_key), None)
        .unwrap_or_else(|_| panic!("failed to load web challenge trust"));
    let aws = tokio::time::timeout(
        Duration::from_secs(10),
        aws_config::defaults(aws_config::BehaviorVersion::latest())
            .retry_config(RetryConfig::disabled())
            .load(),
    )
    .await
    .expect("AWS configuration loading timed out");
    assert!(aws.region().is_some(), "an AWS region is required");

    let signer = KmsWebChallengeSigner::new(aws_sdk_kms::Client::new(&aws), key_id.to_string());
    let issuer = WebChallengeIssuer::new(
        issuer,
        key_id.to_string(),
        Arc::new(signer),
        verifier.signing_algorithm(),
    );
    let token = issuer
        .issue(ChallengeType::Enrollment)
        .await
        .expect("KMS challenge signing failed");
    assert!(
        verifier.verify(&token, Utc::now().timestamp()).is_ok(),
        "KMS challenge failed local verification"
    );
}

#[tokio::test]
async fn invalid_roots_and_gateway_outages_do_not_claim_the_challenge() {
    let store = Arc::new(TestWebNonceStore::default());
    let bearer = valid_bearer();
    for verdict in [RootVerdict::Invalid, RootVerdict::Error] {
        let app = web_app(verdict, store.clone());
        let (token, nonce, _) = issue(app.clone(), ChallengeType::Enrollment).await;
        let request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);
        let response = post_json_authed(app, VERIFY_PATH, &request, &bearer).await;
        match verdict {
            RootVerdict::Invalid => assert_rejected(response).await,
            RootVerdict::Error => assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE),
            RootVerdict::Valid => unreachable!(),
        }
    }
    assert!(store.claims.lock().unwrap().is_empty());
}

#[tokio::test]
async fn replay_check_outage_returns_service_unavailable_before_decoding_proof() {
    let store = Arc::new(TestWebNonceStore {
        fail_check: true,
        ..TestWebNonceStore::default()
    });
    let app = web_app(RootVerdict::Valid, store.clone());
    let (token, nonce, _) = issue(app.clone(), ChallengeType::Enrollment).await;
    let mut request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);
    request["proof"] = json!("invalid base64");
    let response = post_json_authed(app, VERIFY_PATH, &request, &valid_bearer()).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(store.claims.lock().unwrap().is_empty());
}

#[tokio::test]
async fn replay_store_outage_returns_service_unavailable() {
    let app = web_app(
        RootVerdict::Valid,
        Arc::new(TestWebNonceStore {
            fail: true,
            ..TestWebNonceStore::default()
        }),
    );
    let (token, nonce, _) = issue(app.clone(), ChallengeType::Enrollment).await;
    let request = request(&token, nonce, WEB_ENROLLMENT_CONTEXT);
    let response = post_json_authed(app, VERIFY_PATH, &request, &valid_bearer()).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn oversized_request_is_rejected_without_claiming_the_challenge() {
    let store = Arc::new(TestWebNonceStore::default());
    let app = web_app(RootVerdict::Valid, store.clone());
    let body = vec![b' '; test_config().max_body_bytes.as_u64() as usize + 1];
    let response = post_raw_authed(app, VERIFY_PATH, body, &valid_bearer()).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(store.claims.lock().unwrap().is_empty());
}
