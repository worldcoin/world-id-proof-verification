use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use aws_sdk_kms::error::SdkError;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use openssl::ecdsa::EcdsaSig;
use rand::rngs::OsRng;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::instrument::WithSubscriber;

use crate::models::challenge_model::{ChallengeType, Nonce};

pub(super) const CHALLENGE_TTL_SECONDS: i64 = 3600;
pub(super) const CHALLENGE_TOKEN_TYPE: &str = "world-id-web-challenge-v1+jwt";
pub(super) const CHALLENGE_AUDIENCE: &str = "web-face-signup-service";
pub(super) const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const MAX_IN_FLIGHT_SIGNS: usize = 16;
const SIGNING_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum WebChallengeAlgorithm {
    Es256,
    MlDsa65,
}

impl WebChallengeAlgorithm {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

#[derive(Debug, Error)]
pub enum WebChallengeIssueError {
    #[error("web challenge signing capacity exhausted")]
    Busy,
    #[error("web challenge signing timed out")]
    Timeout,
    #[error("KMS Sign failed (HTTP status: {http_status:?})")]
    Kms { http_status: Option<u16> },
    #[error("web challenge signer returned an invalid signature")]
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
    /// Signs the JWS signing input, returning DER-encoded ECDSA or raw ML-DSA-65 bytes.
    async fn sign(
        &self,
        signing_input: &[u8],
        algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError>;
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
    async fn sign(
        &self,
        signing_input: &[u8],
        algorithm: WebChallengeAlgorithm,
    ) -> Result<Vec<u8>, WebChallengeIssueError> {
        let signing_algorithm = match algorithm {
            WebChallengeAlgorithm::Es256 => SigningAlgorithmSpec::EcdsaSha256,
            WebChallengeAlgorithm::MlDsa65 => SigningAlgorithmSpec::MlDsaShake256,
        };
        let output = self
            .client
            .sign()
            .key_id(&self.key_id)
            .message(Blob::new(signing_input))
            .message_type(MessageType::Raw)
            .signing_algorithm(signing_algorithm)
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
            .signature
            .map(Blob::into_inner)
            .ok_or(WebChallengeIssueError::InvalidSignature)
    }
}

fn encode_es256_signature(der: &[u8]) -> Result<[u8; 64], WebChallengeIssueError> {
    let signature =
        EcdsaSig::from_der(der).map_err(|_| WebChallengeIssueError::InvalidSignature)?;
    let (r, s) = (signature.r(), signature.s());
    if r.is_negative() || s.is_negative() || r.num_bits() == 0 || s.num_bits() == 0 {
        return Err(WebChallengeIssueError::InvalidSignature);
    }

    // ES256 compact JWS uses two fixed-width, big-endian integers.
    let mut encoded = [0; 64];
    let (encoded_r, encoded_s) = encoded.split_at_mut(32);
    for (component, bytes) in [(r, encoded_r), (s, encoded_s)] {
        bytes.copy_from_slice(
            &component
                .to_vec_padded(32)
                .map_err(|_| WebChallengeIssueError::InvalidSignature)?,
        );
    }
    Ok(encoded)
}

#[derive(Serialize)]
struct ProtectedHeader<'a> {
    typ: &'static str,
    alg: &'static str,
    kid: &'a str,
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
    algorithm: WebChallengeAlgorithm,
    in_flight: Semaphore,
}

impl WebChallengeIssuer {
    pub fn new(
        issuer: String,
        key_id: String,
        signer: Arc<dyn WebChallengeSigner>,
        algorithm: WebChallengeAlgorithm,
    ) -> Self {
        Self {
            issuer,
            key_id,
            signer,
            algorithm,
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
            typ: CHALLENGE_TOKEN_TYPE,
            alg: self.algorithm.as_str(),
            kid: &self.key_id,
        };
        let iat = Utc::now().timestamp();
        let claims = Claims {
            iss: &self.issuer,
            aud: CHALLENGE_AUDIENCE,
            challenge_type,
            nonce: Nonce::random(&mut OsRng),
            iat,
            exp: iat + CHALLENGE_TTL_SECONDS,
        };
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header}.{claims}");
        let signing_start = Instant::now();
        let result = timeout(
            SIGNING_TIMEOUT,
            self.signer.sign(signing_input.as_bytes(), self.algorithm),
        )
        .await
        .unwrap_or(Err(WebChallengeIssueError::Timeout))
        .and_then(|signature| match self.algorithm {
            WebChallengeAlgorithm::Es256 => Ok(encode_es256_signature(&signature)?.to_vec()),
            WebChallengeAlgorithm::MlDsa65 if signature.len() == ML_DSA_65_SIGNATURE_BYTES => {
                Ok(signature)
            }
            WebChallengeAlgorithm::MlDsa65 => Err(WebChallengeIssueError::InvalidSignature),
        });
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
    use openssl::bn::BigNum;

    use super::*;

    struct PendingSigner;

    #[async_trait]
    impl WebChallengeSigner for PendingSigner {
        async fn sign(
            &self,
            _: &[u8],
            _: WebChallengeAlgorithm,
        ) -> Result<Vec<u8>, WebChallengeIssueError> {
            pending().await
        }
    }

    struct MlDsa65Signer(usize);

    #[async_trait]
    impl WebChallengeSigner for MlDsa65Signer {
        async fn sign(
            &self,
            signing_input: &[u8],
            algorithm: WebChallengeAlgorithm,
        ) -> Result<Vec<u8>, WebChallengeIssueError> {
            assert_eq!(algorithm, WebChallengeAlgorithm::MlDsa65);
            let (header, _) = std::str::from_utf8(signing_input)
                .unwrap()
                .split_once('.')
                .unwrap();
            let header: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
            assert_eq!(
                header,
                serde_json::json!({
                    "typ": CHALLENGE_TOKEN_TYPE,
                    "alg": "ML-DSA-65",
                    "kid": "key",
                })
            );
            Ok(vec![0xA5; self.0])
        }
    }

    #[test]
    fn encodes_es256_signature_with_fixed_width_components() {
        let mut r = [0; 32];
        r[0] = 0x80;
        let signature = EcdsaSig::from_private_components(
            BigNum::from_slice(&r).unwrap(),
            BigNum::from_u32(1).unwrap(),
        )
        .unwrap();
        let der = signature.to_der().unwrap();
        let mut expected = [0; 64];
        expected[..32].copy_from_slice(&r);
        expected[63] = 1;
        assert_eq!(encode_es256_signature(&der).unwrap(), expected);
    }

    #[test]
    fn rejects_invalid_der_signature() {
        assert!(matches!(
            encode_es256_signature(&[0; 64]),
            Err(WebChallengeIssueError::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn issues_ml_dsa_65_challenge_with_raw_signature() {
        let issuer = WebChallengeIssuer::new(
            "issuer".into(),
            "key".into(),
            Arc::new(MlDsa65Signer(3309)),
            WebChallengeAlgorithm::MlDsa65,
        );
        let token = issuer.issue(ChallengeType::Enrollment).await.unwrap();
        let (_, signature) = token.rsplit_once('.').unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(signature).unwrap(), vec![0xA5; 3309]);
    }

    #[tokio::test]
    async fn rejects_ml_dsa_65_signatures_of_incorrect_length() {
        for length in [3308, 3310] {
            let issuer = WebChallengeIssuer::new(
                "issuer".into(),
                "key".into(),
                Arc::new(MlDsa65Signer(length)),
                WebChallengeAlgorithm::MlDsa65,
            );
            assert!(matches!(
                issuer.issue(ChallengeType::Enrollment).await,
                Err(WebChallengeIssueError::InvalidSignature)
            ));
        }
    }

    #[tokio::test]
    async fn signing_saturation_fails_fast_and_cancellation_releases_capacity() {
        let issuer = WebChallengeIssuer::new(
            "issuer".into(),
            "key".into(),
            Arc::new(PendingSigner),
            WebChallengeAlgorithm::Es256,
        );
        let _reserved = issuer
            .in_flight
            .try_acquire_many((MAX_IN_FLIGHT_SIGNS - 1) as u32)
            .unwrap();

        let challenge_type = ChallengeType::Enrollment;
        let mut signing = Box::pin(issuer.issue(challenge_type.clone()));
        assert!(poll!(&mut signing).is_pending());
        assert!(matches!(
            poll!(Box::pin(issuer.issue(challenge_type.clone()))),
            Poll::Ready(Err(WebChallengeIssueError::Busy))
        ));

        drop(signing);
        assert!(poll!(Box::pin(issuer.issue(challenge_type))).is_pending());
    }
}
