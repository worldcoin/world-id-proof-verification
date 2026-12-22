use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use api_types::{ChallengeResponse, VerificationRequest};
use attested_request::{
    Platform, Verifier,
    test_util::{SoftwareSigner, TestClaims, TestIssuer, test_key},
    token::{IssuerKeys, TokenVerifier},
};
use attested_request_tower::AttestedRequestLayer;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    routing::post,
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use world_id_proof_verification_client::{
    ChallengeType, RetryPolicy, TokenClient, TokenClientError, TransportConfig,
};

#[tokio::test]
async fn challenge_rejects_a_different_type_than_requested() {
    let server = TestServer::start(&[]).await;
    let client = server.client(None);

    // The test endpoint returns enrollment for this request.
    let result = client
        .challenge(
            ChallengeType::TEEDIMigration,
            &server.integrity_token,
            server.signer.clone(),
        )
        .await;

    assert!(matches!(result, Err(TokenClientError::WrongChallengeType)));
}

#[tokio::test]
async fn challenge_accepts_a_future_access_type() {
    let server = TestServer::start(&[]).await;
    let client = server.client(None);
    let access_type: ChallengeType = "recovery_access".parse().unwrap();

    let challenge = server.challenge(&client, access_type.clone()).await;

    assert_eq!(challenge.challenge_type, access_type);
}

#[tokio::test]
async fn server_decides_whether_an_enrollment_challenge_can_be_redeemed() {
    let server = TestServer::start(&[Reply::InvalidProof]).await;
    let client = server.client(None);
    let challenge = server.challenge(&client, ChallengeType::Enrollment).await;
    assert_eq!(challenge.challenge_type, ChallengeType::Enrollment);

    let result = server.exchange(&client, &challenge).await;

    assert!(matches!(
        result,
        Err(TokenClientError::Response {
            status: StatusCode::UNAUTHORIZED,
            ..
        })
    ));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn replayable_failure_retries_with_the_same_signed_body() {
    let server = TestServer::start(&[Reply::Retryable, Reply::Success]).await;
    let client = server.client(Some(short_retry_policy()));
    let challenge = server
        .challenge(&client, "migration_access".parse().unwrap())
        .await;

    let response = server.exchange(&client, &challenge).await.unwrap();

    assert_eq!(response.access_token, "signed.token.example");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
}

#[tokio::test]
async fn without_a_retry_policy_transient_failure_returns_after_one_attempt() {
    let server = TestServer::start(&[Reply::Retryable]).await;
    let client = server.client(None);
    let challenge = server
        .challenge(&client, "migration_access".parse().unwrap())
        .await;

    let Err(error) = server.exchange(&client, &challenge).await else {
        panic!("expected a transient failure");
    };

    assert!(!error.needs_new_challenge());
    assert_eq!(error.retry_after(), None);
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn consumed_challenge_returns_a_recovery_delay_without_retrying() {
    let server = TestServer::start(&[Reply::Consumed]).await;
    let client = server.client(Some(short_retry_policy()));
    let challenge = server
        .challenge(&client, "migration_access".parse().unwrap())
        .await;

    let Err(error) = server.exchange(&client, &challenge).await else {
        panic!("expected a consumed challenge");
    };

    assert!(error.needs_new_challenge());
    assert_eq!(error.retry_after(), Some(Duration::from_millis(1)));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn rejected_proof_does_not_retry() {
    let server = TestServer::start(&[Reply::InvalidProof]).await;
    let client = server.client(Some(short_retry_policy()));
    let challenge = server
        .challenge(&client, "migration_access".parse().unwrap())
        .await;

    let Err(error) = server.exchange(&client, &challenge).await else {
        panic!("expected a rejected proof");
    };

    assert!(!error.needs_new_challenge());
    assert_eq!(error.retry_after(), None);
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn retry_budget_includes_the_first_attempt() {
    let server = TestServer::start(&[Reply::Retryable, Reply::Retryable, Reply::Success]).await;
    let client = server.client(Some(short_retry_policy()));
    let challenge = server
        .challenge(&client, "migration_access".parse().unwrap())
        .await;

    let Err(error) = server.exchange(&client, &challenge).await else {
        panic!("client exceeded the two-attempt budget");
    };

    assert!(!error.needs_new_challenge());
    assert_eq!(error.retry_after(), None);
    assert_eq!(server.requests().len(), 2);
}

#[derive(Clone, Copy)]
enum Reply {
    Success,
    Retryable,
    Consumed,
    InvalidProof,
}

struct ServerState {
    replies: &'static [Reply],
    requests: Mutex<Vec<Bytes>>,
}

async fn challenge(Path(kind): Path<String>) -> (StatusCode, Json<Value>) {
    let returned_type = if kind == "teedi_migration" {
        "enrollment"
    } else {
        &kind
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "challenge_id": "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31",
            "nonce": "nonce",
            "challenge_type": returned_type,
            "expires_at": chrono::Utc::now() + chrono::Duration::minutes(1),
        })),
    )
}

async fn exchange(State(state): State<Arc<ServerState>>, body: Bytes) -> (StatusCode, Json<Value>) {
    let request: VerificationRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(request.credential_sub, "subject");
    let mut requests = state.requests.lock().unwrap();
    requests.push(body);
    let reply = state
        .replies
        .get(requests.len() - 1)
        .expect("unexpected exchange attempt");
    match reply {
        Reply::Success => (
            StatusCode::OK,
            Json(json!({
                "access_token": "signed.token.example",
                "token_type": "Bearer",
                "expires_in": 300,
            })),
        ),
        Reply::InvalidProof => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "msg": "proof_rejected", "needs_new_challenge": false,
            })),
        ),
        Reply::Retryable | Reply::Consumed => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "msg": "service_unavailable", "needs_new_challenge": matches!(reply, Reply::Consumed),
            })),
        ),
    }
}

struct TestServer {
    transport: TransportConfig,
    signer: Arc<SoftwareSigner>,
    integrity_token: String,
    state: Arc<ServerState>,
    task: JoinHandle<()>,
}

impl TestServer {
    async fn start(replies: &'static [Reply]) -> Self {
        let issuer = TestIssuer::new("issuer");
        let keys: Arc<dyn IssuerKeys> = Arc::new(issuer.keys());
        let tokens =
            TokenVerifier::new([("issuer".to_owned(), keys)], ["audience".to_owned()]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let verifier = Verifier::builder(tokens, &authority)
            .scheme("http")
            .build()
            .unwrap();
        let state = Arc::new(ServerState {
            replies,
            requests: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/api/v4/zkp/challenge/{kind}", post(challenge))
            .route("/token", post(exchange))
            .with_state(Arc::clone(&state))
            .layer(AttestedRequestLayer::new(Arc::new(verifier)));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let signer = Arc::new(SoftwareSigner::new(test_key("device"), Platform::Android));
        let integrity_token = issuer.mint(&TestClaims::valid(
            "audience",
            Platform::Android,
            signer.verifying_key(),
            SystemTime::now(),
        ));
        let transport = TransportConfig::builder()
            .host(format!("http://{authority}"))
            .build()
            .unwrap();
        Self {
            transport,
            signer,
            integrity_token,
            state,
            task,
        }
    }

    fn client(&self, retries: Option<RetryPolicy>) -> TokenClient {
        TokenClient::new(self.transport.clone(), retries).unwrap()
    }

    async fn challenge(&self, client: &TokenClient, kind: ChallengeType) -> ChallengeResponse {
        client
            .challenge(kind, &self.integrity_token, self.signer.clone())
            .await
            .unwrap()
    }

    async fn exchange(
        &self,
        client: &TokenClient,
        challenge: &ChallengeResponse,
    ) -> Result<api_types::TokenResponse, TokenClientError> {
        let request = VerificationRequest {
            challenge_id: challenge.challenge_id,
            credential_sub: "subject".into(),
            proof: "proof".into(),
        };
        client
            .exchange_token(
                challenge,
                &request,
                &self.integrity_token,
                self.signer.clone(),
            )
            .await
    }

    fn requests(&self) -> Vec<Bytes> {
        self.state.requests.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn short_retry_policy() -> RetryPolicy {
    RetryPolicy::builder()
        .max_attempts(2)
        .initial_backoff(Duration::from_millis(1))
        .max_backoff(Duration::from_millis(1))
        .build()
        .unwrap()
}
