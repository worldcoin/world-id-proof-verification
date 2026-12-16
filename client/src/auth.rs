//! Short-lived JWTs signed by AWS KMS for service-to-service authentication.
//!
//! Supports ES256 and ML-DSA-65 with a five-minute token lifetime.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use aws_sdk_kms::{
    primitives::Blob,
    types::{MessageType, SigningAlgorithmSpec},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use tokio::sync::Mutex;

const TOKEN_LIFETIME: Duration = Duration::from_secs(5 * 60);
const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Re-sign this long before `exp` so the server still accepts the token.
const REFRESH_SKEW: Duration = Duration::from_secs(30);
/// Bounds a KMS `Sign`, including retries. `token` holds the cache mutex across
/// that call, so the KMS client is rebuilt with this operation timeout.
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);

#[async_trait]
pub trait AuthProvider: Send + Sync {
    async fn token(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>>;
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("KMS key ID must not be empty")]
    MissingKeyId,
    #[error("failed to encode JWT claims: {0}")]
    Encode(#[source] serde_json::Error),
    #[error("KMS sign failed: {0}")]
    KmsSign(String),
    #[error("KMS returned an empty signature")]
    EmptySignature,
    #[error("failed to parse DER signature")]
    InvalidDer,
}

#[derive(Clone, Copy)]
enum JwtAlgorithm {
    Es256,
    MlDsa65,
}

impl JwtAlgorithm {
    fn jose_name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    fn kms_algorithm(self) -> SigningAlgorithmSpec {
        match self {
            Self::Es256 => SigningAlgorithmSpec::EcdsaSha256,
            Self::MlDsa65 => SigningAlgorithmSpec::MlDsaShake256,
        }
    }
}

#[async_trait]
trait JwtSigner: Send + Sync {
    async fn sign(
        &self,
        algorithm: JwtAlgorithm,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, AuthError>;
}

struct KmsSigner {
    client: aws_sdk_kms::Client,
    key_id: String,
}

#[async_trait]
impl JwtSigner for KmsSigner {
    async fn sign(
        &self,
        algorithm: JwtAlgorithm,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, AuthError> {
        let output = self
            .client
            .sign()
            .key_id(&self.key_id)
            .message(Blob::new(signing_input))
            .message_type(MessageType::Raw)
            .signing_algorithm(algorithm.kms_algorithm())
            .send()
            .await
            .map_err(|error| AuthError::KmsSign(error.to_string()))?;
        output
            .signature
            .map(|signature| signature.into_inner())
            .ok_or(AuthError::EmptySignature)
    }
}

struct CachedToken {
    token: String,
    /// Sign again once `SystemTime::now()` reaches this instant.
    refresh_at: SystemTime,
}

/// Issues KMS-signed JWTs with `sub` and `exp` using one signing key.
///
/// A token is reused until [`REFRESH_SKEW`] before its `exp`, so a burst of
/// verify calls shares one KMS signature.
pub struct JwtAuthProvider {
    signer: Arc<dyn JwtSigner>,
    algorithm: JwtAlgorithm,
    subject: String,
    lifetime: Duration,
    cache: Mutex<Option<CachedToken>>,
}

impl JwtAuthProvider {
    /// Issues ES256 bearer JWTs using an AWS KMS `ECC_NIST_P256` key.
    pub fn new(
        kms: aws_sdk_kms::Client,
        kms_key_id: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::with_algorithm(kms, kms_key_id, subject, JwtAlgorithm::Es256)
    }

    /// Issues ML-DSA-65 bearer JWTs using an AWS KMS `ML_DSA_65` key.
    pub fn new_ml_dsa_65(
        kms: aws_sdk_kms::Client,
        kms_key_id: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::with_algorithm(kms, kms_key_id, subject, JwtAlgorithm::MlDsa65)
    }

    fn with_algorithm(
        kms: aws_sdk_kms::Client,
        kms_key_id: impl Into<String>,
        subject: impl Into<String>,
        algorithm: JwtAlgorithm,
    ) -> Result<Self, AuthError> {
        let kms_key_id = kms_key_id.into();
        if kms_key_id.is_empty() {
            return Err(AuthError::MissingKeyId);
        }
        Ok(Self {
            signer: Arc::new(KmsSigner {
                client: with_sign_timeout(kms),
                key_id: kms_key_id,
            }),
            algorithm,
            subject: subject.into(),
            lifetime: TOKEN_LIFETIME,
            cache: Mutex::new(None),
        })
    }

    async fn generate_token(&self) -> Result<CachedToken, AuthError> {
        let now = SystemTime::now();
        let exp = now
            .checked_add(self.lifetime)
            .unwrap_or(now)
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let refresh_at = now
            .checked_add(self.lifetime)
            .and_then(|exp| exp.checked_sub(REFRESH_SKEW))
            .unwrap_or(now);

        #[derive(Serialize)]
        struct Header {
            alg: &'static str,
            typ: &'static str,
        }
        #[derive(Serialize)]
        struct Claims<'a> {
            sub: &'a str,
            exp: u64,
        }

        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Header {
            alg: self.algorithm.jose_name(),
            typ: "JWT",
        })?);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Claims {
            sub: &self.subject,
            exp,
        })?);
        let signing_input = format!("{header}.{claims}");
        let signature = self
            .signer
            .sign(self.algorithm, signing_input.as_bytes())
            .await?;
        let signature = match self.algorithm {
            JwtAlgorithm::Es256 => URL_SAFE_NO_PAD.encode(der_to_jws(&signature)?),
            JwtAlgorithm::MlDsa65 if signature.len() == ML_DSA_65_SIGNATURE_LEN => {
                URL_SAFE_NO_PAD.encode(signature)
            }
            JwtAlgorithm::MlDsa65 => {
                return Err(AuthError::KmsSign(format!(
                    "KMS returned a {}-byte signature, expected {ML_DSA_65_SIGNATURE_LEN} bytes for ML-DSA-65",
                    signature.len()
                )));
            }
        };
        Ok(CachedToken {
            token: format!("{signing_input}.{signature}"),
            refresh_at,
        })
    }
}

impl From<serde_json::Error> for AuthError {
    fn from(error: serde_json::Error) -> Self {
        Self::Encode(error)
    }
}

#[async_trait]
impl AuthProvider for JwtAuthProvider {
    async fn token(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && SystemTime::now() < cached.refresh_at
        {
            return Ok(cached.token.clone());
        }
        let issued = self.generate_token().await?;
        let token = issued.token.clone();
        *cache = Some(issued);
        Ok(token)
    }
}

fn with_sign_timeout(client: aws_sdk_kms::Client) -> aws_sdk_kms::Client {
    let timeout = aws_sdk_kms::config::timeout::TimeoutConfig::builder()
        .operation_timeout(SIGN_TIMEOUT)
        .operation_attempt_timeout(SIGN_TIMEOUT)
        .build();
    aws_sdk_kms::Client::from_conf(client.config().to_builder().timeout_config(timeout).build())
}

/// Converts a DER-encoded ECDSA signature to JWS `R || S` (64 bytes for P-256).
fn der_to_jws(der: &[u8]) -> Result<[u8; 64], AuthError> {
    let signature = p256::ecdsa::Signature::from_der(der).map_err(|_| AuthError::InvalidDer)?;
    Ok(signature.to_bytes().into())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    // SEQUENCE { INTEGER 1, INTEGER 1 }
    const TEST_ES256_DER: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    const TEST_ML_DSA_65_SIGNATURE: [u8; ML_DSA_65_SIGNATURE_LEN] = [0x9f; ML_DSA_65_SIGNATURE_LEN];

    struct CountingSigner {
        signature: Vec<u8>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl JwtSigner for CountingSigner {
        async fn sign(
            &self,
            _algorithm: JwtAlgorithm,
            _signing_input: &[u8],
        ) -> Result<Vec<u8>, AuthError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.signature.clone())
        }
    }

    fn provider(calls: Arc<AtomicUsize>, lifetime: Duration) -> JwtAuthProvider {
        let mut provider = JwtAuthProvider::new(dummy_kms(), "test-key", "example-client").unwrap();
        provider.signer = Arc::new(CountingSigner {
            signature: TEST_ES256_DER.to_vec(),
            calls,
        });
        provider.lifetime = lifetime;
        provider
    }

    fn dummy_kms() -> aws_sdk_kms::Client {
        aws_sdk_kms::Client::from_conf(
            aws_sdk_kms::Config::builder()
                .region(aws_sdk_kms::config::Region::new("us-east-1"))
                .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
                .credentials_provider(aws_sdk_kms::config::Credentials::new(
                    "test", "test", None, None, "test",
                ))
                .build(),
        )
    }

    #[test]
    fn der_to_jws_pads_r_and_s_to_32_bytes() {
        let jws = der_to_jws(&TEST_ES256_DER).unwrap();
        assert_eq!(jws.len(), 64);
        assert_eq!(&jws[..31], &[0; 31]);
        assert_eq!(jws[31], 1);
        assert_eq!(&jws[32..63], &[0; 31]);
        assert_eq!(jws[63], 1);
    }

    #[test]
    fn der_to_jws_strips_sign_padding() {
        // INTEGER 0x80 is encoded as 00 80.
        let der = [0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x00, 0x81];
        let jws = der_to_jws(&der).unwrap();
        assert_eq!(jws[31], 0x80);
        assert_eq!(jws[63], 0x81);
        assert_eq!(&jws[..31], &[0; 31]);
        assert_eq!(&jws[32..63], &[0; 31]);
    }

    #[test]
    fn der_to_jws_rejects_trailing_bytes() {
        let mut der = TEST_ES256_DER.to_vec();
        der.push(0x00);
        assert!(matches!(der_to_jws(&der), Err(AuthError::InvalidDer)));
    }

    #[tokio::test]
    async fn ml_dsa_65_rejects_signatures_of_the_wrong_size() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut provider =
            JwtAuthProvider::new_ml_dsa_65(dummy_kms(), "test-key", "example-client").unwrap();
        for actual in [0, ML_DSA_65_SIGNATURE_LEN - 1, ML_DSA_65_SIGNATURE_LEN + 1] {
            provider.signer = Arc::new(CountingSigner {
                signature: vec![0; actual],
                calls: Arc::clone(&calls),
            });
            let error = AuthProvider::token(&provider).await.unwrap_err();
            assert!(matches!(
                error.downcast_ref::<AuthError>(),
                Some(AuthError::KmsSign(message)) if message.contains(&format!("{actual}-byte signature"))
            ));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn constructors_reject_an_empty_key_id() {
        assert!(matches!(
            JwtAuthProvider::new(dummy_kms(), "", "example-client"),
            Err(AuthError::MissingKeyId)
        ));
        assert!(matches!(
            JwtAuthProvider::new_ml_dsa_65(dummy_kms(), "", "example-client"),
            Err(AuthError::MissingKeyId)
        ));
    }

    #[tokio::test]
    async fn constructors_issue_jwts_with_the_selected_algorithm() {
        let es256 = provider(Arc::new(AtomicUsize::new(0)), TOKEN_LIFETIME);
        let mut ml_dsa_65 =
            JwtAuthProvider::new_ml_dsa_65(dummy_kms(), "test-key", "example-client").unwrap();
        ml_dsa_65.signer = Arc::new(CountingSigner {
            signature: TEST_ML_DSA_65_SIGNATURE.to_vec(),
            calls: Arc::new(AtomicUsize::new(0)),
        });

        assert_token(&es256, "ES256", &der_to_jws(&TEST_ES256_DER).unwrap()).await;
        assert_token(&ml_dsa_65, "ML-DSA-65", &TEST_ML_DSA_65_SIGNATURE).await;
    }

    async fn assert_token(provider: &JwtAuthProvider, algorithm: &str, expected_signature: &[u8]) {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let token = AuthProvider::token(provider).await.unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;

        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, serde_json::json!({"alg": algorithm, "typ": "JWT"}));

        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["sub"], "example-client");
        let exp = claims["exp"].as_u64().unwrap();
        assert!(
            (before..=after).contains(&exp),
            "exp {exp} not in {before}..={after}"
        );

        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(signature, expected_signature);
    }

    #[tokio::test]
    async fn token_is_reused_until_refresh() {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = provider(Arc::clone(&calls), TOKEN_LIFETIME);
        let first = AuthProvider::token(&provider).await.unwrap();
        let second = AuthProvider::token(&provider).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn token_is_resigned_when_the_lifetime_is_inside_the_refresh_skew() {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = provider(Arc::clone(&calls), REFRESH_SKEW);
        AuthProvider::token(&provider).await.unwrap();
        AuthProvider::token(&provider).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn sign_timeout_is_set_on_the_kms_client() {
        let client = with_sign_timeout(dummy_kms());
        let timeout = client.config().timeout_config().unwrap();
        assert_eq!(timeout.operation_timeout(), Some(SIGN_TIMEOUT));
        assert_eq!(timeout.operation_attempt_timeout(), Some(SIGN_TIMEOUT));
    }
}
