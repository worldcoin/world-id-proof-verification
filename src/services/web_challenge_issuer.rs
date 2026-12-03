use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use aws_sdk_kms::error::SdkError;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use rand::rngs::OsRng;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::instrument::WithSubscriber;

use crate::models::challenge_model::{ChallengeType, Nonce};

const CHALLENGE_TTL_SECONDS: i64 = 3600;
const MAX_IN_FLIGHT_SIGNS: usize = 16;
const SIGNING_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum WebChallengeIssueError {
    #[error("web challenge signing capacity exhausted")]
    Busy,
    #[error("web challenge signing timed out")]
    Timeout,
    #[error("KMS Sign failed (HTTP status: {http_status:?})")]
    Kms { http_status: Option<u16> },
    #[error("KMS Sign response did not contain a 64-byte signature")]
    InvalidSignature,
    #[error("could not encode the web challenge")]
    Encode(#[from] serde_json::Error),
}

impl WebChallengeIssueError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Kms { .. } => "kms",
            Self::InvalidSignature => "invalid_signature",
            Self::Encode(_) => "encode",
        }
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Busy | Self::Timeout | Self::Kms { .. } | Self::InvalidSignature
        )
    }
}

#[async_trait]
pub trait WebChallengeSigner: Send + Sync {
    async fn sign(&self, signing_input: &[u8]) -> Result<[u8; 64], WebChallengeIssueError>;
}

pub struct KmsWebChallengeSigner {
    client: aws_sdk_kms::Client,
    key_id: String,
}

impl KmsWebChallengeSigner {
    pub fn new(client: aws_sdk_kms::Client, key_id: String) -> Self {
        Self { client, key_id }
    }
}

#[async_trait]
impl WebChallengeSigner for KmsWebChallengeSigner {
    async fn sign(&self, signing_input: &[u8]) -> Result<[u8; 64], WebChallengeIssueError> {
        let output = self
            .client
            .sign()
            .key_id(&self.key_id)
            .message(Blob::new(signing_input))
            .message_type(MessageType::Raw)
            .signing_algorithm(SigningAlgorithmSpec::Ed25519Sha512)
            .send()
            // The SDK can trace the serialized request and signature at TRACE.
            .with_subscriber(tracing::Dispatch::none())
            .await
            .map_err(|error| match error {
                SdkError::TimeoutError(_) => WebChallengeIssueError::Timeout,
                _ => WebChallengeIssueError::Kms {
                    // Keep the status without retaining the SDK response or its contents.
                    http_status: error
                        .raw_response()
                        .map(|response| response.status().as_u16()),
                },
            })?;

        output
            .signature()
            .and_then(|signature| signature.as_ref().try_into().ok())
            .ok_or(WebChallengeIssueError::InvalidSignature)
    }
}

#[derive(Serialize)]
struct ProtectedHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    aud: &'static str,
    challenge_type: ChallengeType,
    nonce: Nonce,
    iat: i64,
    exp: i64,
}

pub struct WebChallengeIssuer {
    issuer: String,
    key_id: String,
    signer: Arc<dyn WebChallengeSigner>,
    in_flight: Semaphore,
}

impl WebChallengeIssuer {
    pub fn new(issuer: String, key_id: String, signer: Arc<dyn WebChallengeSigner>) -> Self {
        Self {
            issuer,
            key_id,
            signer,
            in_flight: Semaphore::new(MAX_IN_FLIGHT_SIGNS),
        }
    }

    pub async fn issue(
        &self,
        challenge_type: ChallengeType,
    ) -> Result<String, WebChallengeIssueError> {
        let _permit = self
            .in_flight
            .try_acquire()
            .map_err(|_| WebChallengeIssueError::Busy)?;

        let header = ProtectedHeader {
            alg: "Ed25519",
            kid: &self.key_id,
            typ: "world-id-web-challenge-v1+jwt",
        };
        let iat = Utc::now().timestamp();
        let claims = Claims {
            iss: &self.issuer,
            aud: "web-face-signup-service",
            challenge_type,
            nonce: Nonce::random(&mut OsRng),
            iat,
            exp: iat + CHALLENGE_TTL_SECONDS,
        };
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header}.{claims}");
        let signing_start = Instant::now();
        let result = timeout(SIGNING_TIMEOUT, self.signer.sign(signing_input.as_bytes()))
            .await
            .unwrap_or(Err(WebChallengeIssueError::Timeout));
        let outcome = result
            .as_ref()
            .map_or_else(WebChallengeIssueError::kind, |_| "success");
        metrics::histogram!(
            "web_challenge.signing_duration_seconds",
            "histogram" => "distribution",
            "outcome" => outcome,
        )
        .record(signing_start.elapsed().as_secs_f64());
        let signature = result?;

        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{future::pending, task::Poll};

    use futures_util::poll;

    use super::*;

    struct PendingSigner;

    #[async_trait]
    impl WebChallengeSigner for PendingSigner {
        async fn sign(&self, _: &[u8]) -> Result<[u8; 64], WebChallengeIssueError> {
            pending().await
        }
    }

    #[tokio::test]
    async fn signing_saturation_fails_fast_and_cancellation_releases_capacity() {
        let issuer =
            WebChallengeIssuer::new("issuer".into(), "key".into(), Arc::new(PendingSigner));
        let _reserved = issuer
            .in_flight
            .try_acquire_many((MAX_IN_FLIGHT_SIGNS - 1) as u32)
            .unwrap();

        let challenge_type = ChallengeType::Enrollment;
        let mut signing = Box::pin(issuer.issue(challenge_type));
        assert!(poll!(&mut signing).is_pending());
        assert!(matches!(
            poll!(Box::pin(issuer.issue(challenge_type))),
            Poll::Ready(Err(WebChallengeIssueError::Busy))
        ));

        drop(signing);
        assert!(poll!(Box::pin(issuer.issue(challenge_type))).is_pending());
    }
}
