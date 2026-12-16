//! JWT auth for ownership verification: ES256 and ML-DSA-65 bearer tokens verified against
//! per-service public keys configured at startup (no JWKS).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use api_types::{VerificationMsg, VerificationResult};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::{header::AUTHORIZATION, request::Parts, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use eyre::{bail, Context};
use jsonwebtoken::{crypto, Algorithm, DecodingKey};
use openssl::nid::Nid;
use openssl::pkey::{KeyType, PKey, Public};
use openssl::sign::Verifier;
use serde::Deserialize;
use serde_json::Value;
use tracing::warn;

const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const LEEWAY_SECONDS: u64 = 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServiceKeys {
    current: String,
    previous: Option<String>,
}

enum TrustedKey {
    Es256(DecodingKey),
    MlDsa65(PKey<Public>),
}

impl TrustedKey {
    fn from_pem(pem: &str) -> eyre::Result<Self> {
        let key = PKey::public_key_from_pem(pem.as_bytes())?;
        if key.is_a(KeyType::ML_DSA_65) {
            return Ok(Self::MlDsa65(key));
        }
        if key.ec_key().ok().and_then(|ec| ec.group().curve_name()) == Some(Nid::X9_62_PRIME256V1) {
            return Ok(Self::Es256(DecodingKey::from_ec_pem(pem.as_bytes())?));
        }
        bail!("expected a P-256 or ML-DSA-65 public key")
    }
}

struct ServiceKeys {
    current: TrustedKey,
    previous: Option<TrustedKey>,
}

impl ServiceKeys {
    fn verify_signature(
        &self,
        alg: &str,
        signing_input: &[u8],
        signature: &str,
    ) -> Result<(), AuthError> {
        for key in std::iter::once(&self.current).chain(self.previous.iter()) {
            let verified = match (alg, key) {
                ("ES256", TrustedKey::Es256(key)) => {
                    crypto::verify(signature, signing_input, key, Algorithm::ES256)
                        .map_err(|_| AuthError::Malformed)?
                }
                ("ML-DSA-65", TrustedKey::MlDsa65(key)) => {
                    let signature = data_encoding::BASE64URL_NOPAD
                        .decode(signature.as_bytes())
                        .map_err(|_| AuthError::Malformed)?;
                    if signature.len() != ML_DSA_65_SIGNATURE_BYTES {
                        return Err(AuthError::BadSignature);
                    }
                    Verifier::new_without_digest(key)
                        .and_then(|mut verifier| verifier.verify_oneshot(&signature, signing_input))
                        .map_err(|_| AuthError::ValidationFailed)?
                }
                _ => continue,
            };
            if verified {
                return Ok(());
            }
        }
        Err(AuthError::BadSignature)
    }
}

/// Trusted public keys keyed by service name (`sub`), built once at startup.
pub struct JwtKeyStore {
    keys: HashMap<String, ServiceKeys>,
}

/// Rejection reason. All map to a coarse `401`; the variant only tags telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    MissingToken,
    BadScheme,
    Malformed,
    BadAlg,
    MissingSub,
    InvalidClaims,
    MissingOrInvalidExp,
    UnknownSub,
    BadSignature,
    Expired,
    NotYetValid,
    ValidationFailed,
}

impl AuthError {
    pub fn class(self) -> &'static str {
        match self {
            AuthError::MissingToken => "missing_token",
            AuthError::BadScheme => "bad_scheme",
            AuthError::Malformed => "malformed",
            AuthError::BadAlg => "bad_alg",
            AuthError::MissingSub => "missing_sub",
            AuthError::InvalidClaims => "invalid_claims",
            AuthError::MissingOrInvalidExp => "missing_or_invalid_exp",
            AuthError::UnknownSub => "unknown_sub",
            AuthError::BadSignature => "bad_signature",
            AuthError::Expired => "expired",
            AuthError::NotYetValid => "not_yet_valid",
            AuthError::ValidationFailed => "validation_failed",
        }
    }

    /// Static explanations only: never echo JWT contents or library errors
    /// that may include values from an untrusted claim.
    fn reason(self) -> &'static str {
        match self {
            Self::MissingToken => "Authorization header or bearer token is missing",
            Self::BadScheme => "Authorization header must use Bearer <jwt>",
            Self::Malformed => "JWT structure, encoding, or JSON is malformed",
            Self::BadAlg => "JWT algorithm is unsupported; expected ES256 or ML-DSA-65",
            Self::MissingSub => "JWT is missing the required sub claim",
            Self::InvalidClaims => {
                "JWT claims must be an object with a string sub and a numeric nbf if present"
            }
            Self::MissingOrInvalidExp => "JWT exp claim is missing or is not a valid numeric date",
            Self::UnknownSub => "JWT sub has no configured trusted public keys",
            Self::BadSignature => {
                "JWT signature did not verify against the configured keys for sub"
            }
            Self::Expired => "JWT has expired beyond the 60-second clock-skew allowance",
            Self::NotYetValid => {
                "JWT nbf is in the future beyond the 60-second clock-skew allowance"
            }
            Self::ValidationFailed => "JWT validation failed with an unexpected validator error",
        }
    }
}

impl JwtKeyStore {
    /// Parses P-256 or ML-DSA-65 SPKI PEMs in `{service: {current: <PEM>, previous?: <PEM>}}`.
    pub fn from_json(raw: &str) -> eyre::Result<Self> {
        let parsed: HashMap<String, RawServiceKeys> = serde_json::from_str(raw).wrap_err(
            "jwt_trusted_keys must be a JSON object of {service: {current, previous?}}",
        )?;
        if parsed.is_empty() {
            bail!("jwt_trusted_keys must configure at least one trusted service key");
        }

        let mut keys = HashMap::with_capacity(parsed.len());
        for (sub, raw_keys) in parsed {
            let parse_key = |slot: &str, pem: &str| {
                TrustedKey::from_pem(pem)
                    .wrap_err_with(|| format!("invalid `{slot}` public key for service {sub:?}"))
            };
            let current = parse_key("current", &raw_keys.current)?;
            let previous = raw_keys
                .previous
                .as_deref()
                .map(|pem| parse_key("previous", pem))
                .transpose()?;
            keys.insert(sub, ServiceKeys { current, previous });
        }
        Ok(Self { keys })
    }

    pub fn authenticate(&self, token: &str) -> Result<String, AuthError> {
        let (signing_input, encoded_signature) =
            token.rsplit_once('.').ok_or(AuthError::Malformed)?;
        let (header, payload) = signing_input.split_once('.').ok_or(AuthError::Malformed)?;

        let header = decode_json_segment(header)?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(AuthError::Malformed)?;
        if !matches!(alg, "ES256" | "ML-DSA-65") {
            return Err(AuthError::BadAlg);
        }
        // No critical JOSE extensions are supported. JWTs use base64url payloads.
        if header.get("crit").is_some()
            || header
                .get("b64")
                .is_some_and(|b64| b64.as_bool() != Some(true))
        {
            return Err(AuthError::Malformed);
        }

        let claims = decode_json_segment(payload)?;
        let claims = claims.as_object().ok_or(AuthError::InvalidClaims)?;
        // The unverified subject selects the trusted keys for the signature check.
        let sub = claims
            .get("sub")
            .ok_or(AuthError::MissingSub)?
            .as_str()
            .ok_or(AuthError::InvalidClaims)?;
        let service_keys = self.keys.get(sub).ok_or(AuthError::UnknownSub)?;

        service_keys.verify_signature(alg, signing_input.as_bytes(), encoded_signature)?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::ValidationFailed)?
            .as_secs();
        let exp = claims
            .get("exp")
            .and_then(numeric_date)
            .ok_or(AuthError::MissingOrInvalidExp)?;
        if exp < now.saturating_sub(LEEWAY_SECONDS) {
            return Err(AuthError::Expired);
        }
        if let Some(nbf) = claims.get("nbf") {
            let nbf = numeric_date(nbf).ok_or(AuthError::InvalidClaims)?;
            if nbf > now.saturating_add(LEEWAY_SECONDS) {
                return Err(AuthError::NotYetValid);
            }
        }
        Ok(sub.to_owned())
    }
}

fn decode_json_segment(segment: &str) -> Result<Value, AuthError> {
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(segment.as_bytes())
        .map_err(|_| AuthError::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| AuthError::Malformed)
}

fn numeric_date(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        let seconds = value.as_f64()?;
        // Match the existing rounding for fractional NumericDates.
        (seconds >= 0.0 && seconds < u64::MAX as f64).then(|| seconds.round() as u64)
    })
}

fn reject(err: AuthError) -> Response {
    let class = err.class();
    metrics::counter!("verify_auth.rejected", "class" => class).increment(1);
    let span = tracing::Span::current();
    span.record("auth.outcome", "rejected");
    span.record("auth.error_kind", class);
    warn!(
        event = "authentication_rejected",
        stage = "authentication",
        error_kind = class,
        reason = err.reason(),
        http.status_code = 401,
        "request rejected because authentication failed"
    );
    (
        StatusCode::UNAUTHORIZED,
        Json(VerificationResult {
            msg: VerificationMsg::Unauthorized,
        }),
    )
        .into_response()
}

/// Guards a route: a handler taking this argument requires a valid token, one
/// without it is unauthenticated. Carries the authenticated `sub`.
#[derive(Debug, Clone)]
pub struct AuthenticatedService(pub String);

impl<S> FromRequestParts<S> for AuthenticatedService
where
    Arc<JwtKeyStore>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let store = Arc::<JwtKeyStore>::from_ref(state);

        let token = match parts.headers.get(AUTHORIZATION) {
            None => return Err(reject(AuthError::MissingToken)),
            Some(value) => {
                let raw = value.to_str().map_err(|_| reject(AuthError::BadScheme))?;
                match raw.split_once(' ') {
                    Some((scheme, token)) if scheme.eq_ignore_ascii_case("Bearer") => {
                        let token = token.trim();
                        if token.is_empty() {
                            return Err(reject(AuthError::MissingToken));
                        }
                        token
                    }
                    _ => return Err(reject(AuthError::BadScheme)),
                }
            }
        };

        match store.authenticate(token) {
            Ok(sub) => {
                tracing::Span::current().record("auth.outcome", "accepted");
                metrics::counter!("verify_auth.accepted", "sub" => sub.clone()).increment(1);
                Ok(AuthenticatedService(sub))
            }
            Err(err) => Err(reject(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public_key_pem(key_type: KeyType) -> String {
        let key = PKey::private_key_from_seed(None, key_type, None, &[42; 32]).unwrap();
        String::from_utf8(key.public_key_to_pem().unwrap()).unwrap()
    }

    #[test]
    fn empty_map_is_rejected() {
        assert!(JwtKeyStore::from_json("{}").is_err());
    }

    #[test]
    fn non_json_is_rejected() {
        assert!(JwtKeyStore::from_json("not json").is_err());
    }

    #[test]
    fn invalid_pem_is_rejected() {
        let raw =
            r#"{"svc":{"current":"-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----"}}"#;
        assert!(JwtKeyStore::from_json(raw).is_err());
    }

    #[test]
    fn current_only_entry_is_valid() {
        let pem = public_key_pem(KeyType::ML_DSA_65);
        let raw = serde_json::json!({"svc": {"current": pem}});
        let store = JwtKeyStore::from_json(&raw.to_string()).expect("valid config");
        assert!(store.keys["svc"].previous.is_none());
    }

    #[test]
    fn current_and_previous_entries_load_both_keys() {
        let pem = public_key_pem(KeyType::ML_DSA_65);
        let raw = serde_json::json!({"svc": {"current": pem, "previous": pem}});
        let store = JwtKeyStore::from_json(&raw.to_string()).expect("valid config");
        assert!(store.keys["svc"].previous.is_some());
    }

    #[test]
    fn other_key_algorithms_are_rejected_in_both_slots() {
        let ml_dsa_65_pem = public_key_pem(KeyType::ML_DSA_65);
        for pem in [
            public_key_pem(KeyType::ML_DSA_44),
            String::from_utf8(
                PKey::ec_gen("secp384r1")
                    .unwrap()
                    .public_key_to_pem()
                    .unwrap(),
            )
            .unwrap(),
        ] {
            for (current, previous) in [(&ml_dsa_65_pem, &pem), (&pem, &ml_dsa_65_pem)] {
                let raw = serde_json::json!({"svc": {"current": current, "previous": previous}});
                assert!(JwtKeyStore::from_json(&raw.to_string()).is_err());
            }
        }
    }
}
