//! Wire types for the World ID 4.x proof verification HTTP API.
//!
//! The service and its client both use these structs, so a field added on one
//! side is the same field the other side serializes.

use std::fmt;

use axum::{Json, http::StatusCode, response::IntoResponse, response::Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Native access names are extensible. Only the server can authorize a grant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChallengeType {
    Enrollment,
    TEEDIMigration,
    Access(AccessChallengeType),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccessChallengeType(String);

impl std::str::FromStr for ChallengeType {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "enrollment" => Ok(Self::Enrollment),
            "teedi_migration" => Ok(Self::TEEDIMigration),
            _ if name.len() <= 64
                && name.ends_with("_access")
                && name.starts_with(|c: char| c.is_ascii_lowercase())
                && !name.contains("__")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') =>
            {
                Ok(Self::Access(AccessChallengeType(name.to_owned())))
            }
            _ => Err(
                "expected a verification challenge or a lowercase *_access name of at most 64 bytes",
            ),
        }
    }
}

impl ChallengeType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Enrollment => "enrollment",
            Self::TEEDIMigration => "teedi_migration",
            Self::Access(name) => &name.0,
        }
    }
}

impl Serialize for ChallengeType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ChallengeType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ChallengeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str((*self).as_str())
    }
}

/// A challenge issued by `POST /api/v4/zkp/challenge/{challenge_type}`.
/// `expires_at` is advisory; the Redis key TTL is the authority on expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: uuid::Uuid,
    pub nonce: String,
    pub challenge_type: ChallengeType,
    pub expires_at: DateTime<Utc>,
}

/// A signed challenge issued on the web deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebChallengeResponse {
    pub version: u8,
    pub challenge_token: String,
}

/// Body of `POST /api/v4/verify` and `POST /token`.
///
/// The freshness nonce and challenge type are not in this body. Both live in
/// the challenge stored under `challenge_id`. `proof` is standard padded
/// base64 of the wallet's ownership-proof CBOR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRequest {
    pub challenge_id: uuid::Uuid,
    pub credential_sub: String,
    pub proof: String,
}

/// Successful exchange. Avoid deriving Debug on bearer credentials.
#[derive(Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenError {
    pub msg: String,
    /// False permits reuse if the challenge is still live. The proof may need correction.
    pub needs_new_challenge: bool,
}

/// Body of `POST /api/v4/web/verify`. Forward the compact token unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebVerificationRequest {
    pub challenge_token: String,
    pub credential_sub: String,
    pub proof: String,
}

/// `msg` on a verify response, including the auth extractor's rejection.
///
/// The verify handler returns `proof_accepted` or `proof_rejected`. A rejected
/// JWT uses the same body shape with `unauthorized`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationMsg {
    #[serde(rename = "proof_accepted")]
    ProofAccepted,
    #[serde(rename = "proof_rejected")]
    ProofRejected,
    #[serde(rename = "unauthorized")]
    Unauthorized,
}

/// JSON body `{"msg": ...}` returned by verify and by the verify auth layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub msg: VerificationMsg,
}

/// Successful web ownership verification and challenge redemption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebVerificationResult {
    pub msg: VerificationMsg,
    pub credential_sub: String,
}

impl IntoResponse for crate::VerificationResult {
    fn into_response(self) -> Response {
        let status = match self.msg {
            VerificationMsg::ProofAccepted => StatusCode::OK,
            VerificationMsg::ProofRejected => StatusCode::UNAUTHORIZED,
            VerificationMsg::Unauthorized => StatusCode::UNAUTHORIZED,
        };
        (status, Json(self)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_challenge_names_are_validated_on_the_wire() {
        for name in ["migration_access", "future_v2_access"] {
            let kind = name.parse::<ChallengeType>().unwrap();
            assert!(matches!(kind, ChallengeType::Access(_)));
            assert_eq!(serde_json::to_value(&kind).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<ChallengeType>(name.into()).unwrap(),
                kind
            );
        }
        for name in [
            "_access",
            "Mixed_access",
            "1_access",
            "a__access",
            "a/b_access",
            "unknown",
            &format!("{}_access", "a".repeat(58)),
        ] {
            assert!(serde_json::from_value::<ChallengeType>(name.into()).is_err());
        }
    }

    #[test]
    fn verification_msgs_use_the_service_wire_names() {
        assert_eq!(
            serde_json::to_string(&VerificationMsg::ProofAccepted).unwrap(),
            "\"proof_accepted\""
        );
        assert_eq!(
            serde_json::to_string(&VerificationMsg::ProofRejected).unwrap(),
            "\"proof_rejected\""
        );
        assert_eq!(
            serde_json::to_string(&VerificationMsg::Unauthorized).unwrap(),
            "\"unauthorized\""
        );
    }

    #[test]
    fn challenge_round_trips_with_canonical_field_encoding() {
        let challenge = ChallengeResponse {
            challenge_id: "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31".parse().unwrap(),
            nonce: world_id_primitives::FieldElement::ONE.to_string(),
            challenge_type: ChallengeType::TEEDIMigration,
            expires_at: DateTime::parse_from_rfc3339("2026-09-28T15:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        };
        let json = serde_json::to_value(&challenge).unwrap();
        assert_eq!(json["challenge_type"], "teedi_migration");
        assert_eq!(json["nonce"], format!("0x{}1", "0".repeat(63)));
        let decoded: ChallengeResponse = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, challenge);
    }
}
