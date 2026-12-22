use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use eyre::{ensure, Context};
use openssl::pkey::{KeyType, PKey, Public};
use openssl::sign::Verifier;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;
use world_id_primitives::FieldElement;

use super::access_token_grants::{AccessTokenGrant, AccessTokenGrants};
use super::web_challenge_issuer::{
    KmsWebChallengeSigner, WebChallengeAlgorithm, WebChallengeIssueError, WebChallengeSigner,
    ML_DSA_65_SIGNATURE_BYTES,
};

const TOKEN_TYPE: &str = "world-id-access-v1+jwt";
const ALGORITHM: WebChallengeAlgorithm = WebChallengeAlgorithm::MlDsa65;
pub(crate) const TTL_SECONDS: i64 = 300;
const MAX_IN_FLIGHT_SIGNS: usize = 16;
const SIGNING_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_KMS_MESSAGE_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum AccessTokenIssueError {
    #[error("invalid access token audience or scope")]
    InvalidGrant,
    #[error("access token signing input exceeds the KMS limit")]
    MessageTooLarge,
    #[error("access token signing capacity exhausted")]
    Busy,
    #[error("access token signing timed out")]
    Timeout,
    #[error("access token KMS signing failed")]
    Sign(#[from] WebChallengeIssueError),
    #[error("access token signature did not verify against the configured key")]
    InvalidSignature,
    #[error("could not generate an access token ID")]
    Random(#[source] rand::Error),
    #[error("could not encode the access token")]
    Encode(#[from] serde_json::Error),
}

impl AccessTokenIssueError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidGrant => "invalid_grant",
            Self::MessageTooLarge => "message_too_large",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Sign(error) => error.kind(),
            Self::InvalidSignature => "invalid_signature",
            Self::Random(_) => "random",
            Self::Encode(_) => "encode",
        }
    }
}

#[derive(Serialize)]
struct ProtectedHeader {
    typ: &'static str,
    alg: &'static str,
    kid: Uuid,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: FieldElement,
    aud: &'a [&'a str],
    scope: &'a str,
    iat: i64,
    nbf: i64,
    exp: i64,
    jti: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyConfig {
    kid: Uuid,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    signing_key_alias: Option<String>,
    active: PublicKeyConfig,
    rotation: Option<PublicKeyConfig>,
}

impl PublicKeyConfig {
    fn parse(&self) -> eyre::Result<PKey<Public>> {
        ensure!(!self.kid.is_nil(), "invalid access-token KMS key UUID");
        let key = PKey::public_key_from_pem(self.public_key.as_bytes())
            .wrap_err("invalid access-token SPKI PEM")?;
        ensure!(
            key.is_a(KeyType::ML_DSA_65),
            "expected an ML-DSA-65 public key"
        );
        Ok(key)
    }
}

fn jwk(kid: Uuid, key: &PKey<Public>) -> eyre::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "kty": "AKP", "alg": "ML-DSA-65", "kid": kid,
        "pub": URL_SAFE_NO_PAD.encode(key.raw_public_key()?),
    }))
}

pub struct AccessTokenIssuer {
    jwks: Bytes,
    issuer: String,
    key_id: Uuid,
    signer: Arc<dyn WebChallengeSigner>,
    public_key: PKey<Public>,
    in_flight: Semaphore,
}

impl AccessTokenIssuer {
    pub async fn from_config(origin: &str, keys: &str) -> eyre::Result<Self> {
        let aws = timeout(
            Duration::from_secs(10),
            aws_config::defaults(aws_config::BehaviorVersion::latest())
                .retry_config(aws_sdk_kms::config::retry::RetryConfig::disabled())
                .load(),
        )
        .await
        .wrap_err("access-token AWS configuration timed out")?;
        ensure!(
            aws.region().is_some(),
            "AWS region is required for access-token signing"
        );
        Self::new(origin, keys, aws_sdk_kms::Client::new(&aws))
    }

    pub fn new(origin: &str, keys: &str, client: aws_sdk_kms::Client) -> eyre::Result<Self> {
        let keys: Keys = serde_json::from_str(keys).wrap_err("invalid ACCESS_TOKEN_KEYS")?;
        let signing_key = match &keys.signing_key_alias {
            Some(alias) => {
                ensure!(
                    alias.starts_with("alias/") && alias.len() > "alias/".len(),
                    "expected an access-token KMS alias starting with alias/"
                );
                alias.clone()
            }
            None => keys.active.kid.to_string(),
        };
        Self::from_keys(
            origin,
            keys,
            Arc::new(KmsWebChallengeSigner::new(client, signing_key)),
        )
    }

    pub fn with_signer(
        origin: &str,
        keys: &str,
        signer: Arc<dyn WebChallengeSigner>,
    ) -> eyre::Result<Self> {
        Self::from_keys(
            origin,
            serde_json::from_str(keys).wrap_err("invalid ACCESS_TOKEN_KEYS")?,
            signer,
        )
    }

    fn from_keys(
        origin: &str,
        keys: Keys,
        signer: Arc<dyn WebChallengeSigner>,
    ) -> eyre::Result<Self> {
        let key_id = keys.active.kid;
        let public_key = keys.active.parse()?;
        let mut published = vec![jwk(key_id, &public_key)?];
        if let Some(rotation) = keys.rotation {
            let other = rotation.parse()?;
            ensure!(
                rotation.kid != key_id && !public_key.public_eq(&other),
                "access-token rotation requires distinct key IDs and public keys"
            );
            published.push(jwk(rotation.kid, &other)?);
        }
        Ok(Self {
            jwks: serde_json::to_vec(&serde_json::json!({"keys": published}))?.into(),
            issuer: origin.to_owned(),
            key_id,
            signer,
            public_key,
            in_flight: Semaphore::new(MAX_IN_FLIGHT_SIGNS),
        })
    }

    pub fn origin(&self) -> &str {
        &self.issuer
    }

    pub fn jwks(&self) -> Bytes {
        self.jwks.clone()
    }

    /// Check the encoded KMS input for each grant before serving challenges.
    /// Subject, key ID and token ID have fixed wire lengths.
    pub fn validate_grants(&self, grants: &AccessTokenGrants) -> eyre::Result<()> {
        for (kind, grant) in grants.iter() {
            let audiences: Vec<_> = grant.audiences.iter().map(String::as_str).collect();
            self.signing_input(FieldElement::ONE, &audiences, &grant.scope, [0; 16])
                .wrap_err_with(|| format!("invalid access-token grant for {kind}"))?;
        }
        Ok(())
    }

    pub(crate) async fn issue_grant(
        &self,
        subject: FieldElement,
        grant: &AccessTokenGrant,
    ) -> Result<String, AccessTokenIssueError> {
        let audiences: Vec<_> = grant.audiences.iter().map(String::as_str).collect();
        self.issue(subject, &audiences, &grant.scope).await
    }

    fn signing_input(
        &self,
        subject: FieldElement,
        audience: &[&str],
        scope: &str,
        token_id: [u8; 16],
    ) -> Result<String, AccessTokenIssueError> {
        let header = ProtectedHeader {
            typ: TOKEN_TYPE,
            alg: ALGORITHM.as_str(),
            kid: self.key_id,
        };
        let iat = Utc::now().timestamp();
        let claims = Claims {
            iss: &self.issuer,
            sub: subject,
            aud: audience,
            scope,
            iat,
            nbf: iat,
            exp: iat + TTL_SECONDS,
            jti: URL_SAFE_NO_PAD.encode(token_id),
        };
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header}.{claims}");
        if signing_input.len() > MAX_KMS_MESSAGE_BYTES {
            return Err(AccessTokenIssueError::MessageTooLarge);
        }

        Ok(signing_input)
    }

    /// Issues a token for the subject and grants already authorized by the caller.
    pub async fn issue(
        &self,
        subject: FieldElement,
        audience: &[&str],
        scope: &str,
    ) -> Result<String, AccessTokenIssueError> {
        let start = Instant::now();
        let result = self.issue_inner(subject, audience, scope).await;
        let outcome = result
            .as_ref()
            .map_or_else(AccessTokenIssueError::kind, |_| "success");
        metrics::histogram!(
            "access_token.issuance_duration_seconds",
            "histogram" => "distribution",
            "outcome" => outcome,
        )
        .record(start.elapsed().as_secs_f64());
        result
    }

    async fn issue_inner(
        &self,
        subject: FieldElement,
        audience: &[&str],
        scope: &str,
    ) -> Result<String, AccessTokenIssueError> {
        let grant_len = audience
            .iter()
            .fold(scope.len(), |len, aud| len.saturating_add(aud.len()));
        if grant_len > MAX_KMS_MESSAGE_BYTES {
            return Err(AccessTokenIssueError::MessageTooLarge);
        }
        if audience.is_empty()
            || !audience.iter().all(|aud| valid_grant(aud))
            || !scope.split(' ').all(valid_grant)
        {
            return Err(AccessTokenIssueError::InvalidGrant);
        }

        let _permit = self
            .in_flight
            .try_acquire()
            .map_err(|_| AccessTokenIssueError::Busy)?;
        let mut token_id = [0; 16];
        OsRng
            .try_fill_bytes(&mut token_id)
            .map_err(AccessTokenIssueError::Random)?;
        let signing_input = self.signing_input(subject, audience, scope, token_id)?;

        let signature = timeout(
            SIGNING_TIMEOUT,
            self.signer.sign(signing_input.as_bytes(), ALGORITHM),
        )
        .await
        .map_err(|_| AccessTokenIssueError::Timeout)??;
        if signature.len() != ML_DSA_65_SIGNATURE_BYTES
            || !self.public_key.is_a(KeyType::ML_DSA_65)
            || !Verifier::new_without_digest(&self.public_key)
                .and_then(|mut verifier| {
                    verifier.verify_oneshot(&signature, signing_input.as_bytes())
                })
                .map_err(|_| AccessTokenIssueError::InvalidSignature)?
        {
            return Err(AccessTokenIssueError::InvalidSignature);
        }

        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        ))
    }
}

pub(crate) fn valid_grant(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'*'))
}

#[cfg(test)]
mod tests {
    use openssl::{pkey::Private, sign::Signer};
    use serde_json::{json, Value};

    use super::*;

    struct LocalSigner(PKey<Private>);

    #[async_trait::async_trait]
    impl WebChallengeSigner for LocalSigner {
        async fn sign(
            &self,
            signing_input: &[u8],
            algorithm: WebChallengeAlgorithm,
        ) -> Result<Vec<u8>, WebChallengeIssueError> {
            assert_eq!(algorithm, ALGORITHM);
            Ok(Signer::new_without_digest(&self.0)
                .unwrap()
                .sign_oneshot_to_vec(signing_input)
                .unwrap())
        }
    }

    fn test_key(seed: u8) -> PKey<Private> {
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap()
    }

    fn test_issuer(key: PKey<Private>) -> AccessTokenIssuer {
        AccessTokenIssuer::from_keys(
            "https://issuer.example",
            Keys {
                signing_key_alias: None,
                active: PublicKeyConfig {
                    kid: Uuid::from_u128(42),
                    public_key: String::from_utf8(key.public_key_to_pem().unwrap()).unwrap(),
                },
                rotation: None,
            },
            Arc::new(LocalSigner(test_key(1))),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn issues_access_token_with_canonical_claims_and_verifiable_signature() {
        let issuer = test_issuer(test_key(1));
        let subject = FieldElement::from_be_bytes(&[1; 32]).unwrap();
        let before = Utc::now().timestamp();
        let token = issuer
            .issue(subject, &["service", "second"], "read write")
            .await
            .unwrap();
        use jwt_simple::prelude::{MLDSA65PublicKey, MLDSAPublicKeyLike, NoCustomClaims};
        let published: Value = serde_json::from_slice(&issuer.jwks()).unwrap();
        let raw = URL_SAFE_NO_PAD
            .decode(published["keys"][0]["pub"].as_str().unwrap())
            .unwrap();
        MLDSA65PublicKey::from_bytes(&raw)
            .unwrap()
            .verify_token::<NoCustomClaims>(&token, None)
            .unwrap();

        let (input, _) = token.rsplit_once('.').unwrap();
        let (header, claims) = input.split_once('.').unwrap();
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
        let iat = claims["iat"].as_i64().unwrap();
        assert!((before..=Utc::now().timestamp()).contains(&iat));
        let jti = claims["jti"].as_str().unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(jti).unwrap().len(), 16);
        assert_eq!(
            header,
            json!({
                "typ": "world-id-access-v1+jwt",
                "alg": "ML-DSA-65",
                "kid": "00000000-0000-0000-0000-00000000002a",
            })
        );
        assert_eq!(
            claims,
            json!({
                "iss": "https://issuer.example",
                "sub": format!("0x{}", "01".repeat(32)),
                "aud": ["service", "second"],
                "scope": "read write",
                "iat": iat,
                "nbf": iat,
                "exp": iat + 300,
                "jti": jti,
            })
        );
    }

    #[test]
    fn oversized_configured_grant_is_rejected_before_signing() {
        let grants = json!({"large_access": {"audiences": ["a".repeat(3000)], "scopes": ["read"]}});
        let issuer = test_issuer(test_key(1));
        let error = issuer
            .validate_grants(&grants.to_string().parse().unwrap())
            .unwrap_err();
        assert!(error.to_string().contains("large_access"));
    }

    #[tokio::test]
    async fn access_token_signing_sheds_load_and_bounds_message_size() {
        let issuer = test_issuer(test_key(1));
        let oversized = "a".repeat(MAX_KMS_MESSAGE_BYTES);
        assert!(matches!(
            issuer.issue(FieldElement::ONE, &[&oversized], "read").await,
            Err(AccessTokenIssueError::MessageTooLarge)
        ));
        let _permits = issuer
            .in_flight
            .try_acquire_many(MAX_IN_FLIGHT_SIGNS as u32)
            .unwrap();
        assert!(matches!(
            issuer.issue(FieldElement::ONE, &["service"], "read").await,
            Err(AccessTokenIssueError::Busy)
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_grants_and_mismatched_signing_key() {
        let issuer = test_issuer(test_key(2));
        let subject = FieldElement::from_be_bytes(&[1; 32]).unwrap();
        assert!(matches!(
            issuer.issue(subject, &[], "read").await,
            Err(AccessTokenIssueError::InvalidGrant)
        ));
        for (audience, scope) in [
            ("", "read"),
            ("any service", "read"),
            ("service*", "read"),
            ("service", ""),
            ("service", "*"),
            ("service", "read  write"),
            ("service", "read\twrite"),
        ] {
            assert!(matches!(
                issuer.issue(subject, &[audience], scope).await,
                Err(AccessTokenIssueError::InvalidGrant)
            ));
        }
        assert!(matches!(
            issuer.issue(subject, &["service"], "read").await,
            Err(AccessTokenIssueError::InvalidSignature)
        ));
    }
}
