use std::collections::HashMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use openssl::{
    error::ErrorStack,
    pkey::{Id, PKey, Public},
    sign::Verifier,
};
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

use crate::models::challenge_model::{ChallengeType, Nonce};

use super::web_challenge_issuer::{
    CHALLENGE_ALGORITHM, CHALLENGE_AUDIENCE, CHALLENGE_TOKEN_TYPE, CHALLENGE_TTL_SECONDS,
};

const MAX_TOKEN_BYTES: usize = 4096;
const MAX_CLOCK_SKEW_SECONDS: i64 = 60;
const SIGNATURE_BYTES: usize = 64;

#[derive(Debug, Error)]
pub enum WebChallengeKeyConfigError {
    #[error("web challenge issuer is empty")]
    EmptyIssuer,
    #[error("web challenge signing and rotation keys share key ID {0}")]
    DuplicateKeyId(Uuid),
    #[error("web challenge key {kid} is not a valid SPKI PEM public key")]
    InvalidPublicKey {
        kid: Uuid,
        #[source]
        source: ErrorStack,
    },
    #[error("web challenge key {0} is not an Ed25519 public key")]
    InvalidKeyAlgorithm(Uuid),
}

#[derive(Debug, Error)]
pub enum WebChallengeVerificationError {
    #[error("malformed compact web challenge token")]
    MalformedToken,
    #[error("invalid web challenge protected header")]
    InvalidHeader,
    #[error("unknown web challenge key")]
    UnknownKey,
    #[error("invalid web challenge signature")]
    InvalidSignature,
    #[error("web challenge signature verification failed")]
    SignatureVerification(#[source] ErrorStack),
    #[error("invalid web challenge claims")]
    InvalidClaims,
    #[error("web challenge has expired")]
    Expired,
    #[error("web challenge was issued in the future")]
    IssuedInFuture,
}

impl WebChallengeVerificationError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::MalformedToken => "malformed_token",
            Self::InvalidHeader => "invalid_header",
            Self::UnknownKey => "unknown_key",
            Self::InvalidSignature => "invalid_signature",
            Self::SignatureVerification(_) => "signature_verification",
            Self::InvalidClaims => "invalid_claims",
            Self::Expired => "expired",
            Self::IssuedInFuture => "issued_in_future",
        }
    }
}

#[derive(Debug)]
pub struct VerifiedWebChallenge {
    pub nonce: Nonce,
    pub exp: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    kid: Uuid,
    typ: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    challenge_type: ChallengeType,
    nonce: String,
    iat: i64,
    exp: i64,
}

pub struct WebChallengeVerifier {
    issuer: String,
    keys: HashMap<Uuid, PKey<Public>>,
}

impl WebChallengeVerifier {
    pub fn new(
        issuer: &str,
        signing_key: (Uuid, &str),
        rotation_key: Option<(Uuid, &str)>,
    ) -> Result<Self, WebChallengeKeyConfigError> {
        if issuer.trim().is_empty() {
            return Err(WebChallengeKeyConfigError::EmptyIssuer);
        }

        if rotation_key.is_some_and(|(kid, _)| kid == signing_key.0) {
            return Err(WebChallengeKeyConfigError::DuplicateKeyId(signing_key.0));
        }

        let mut keys = HashMap::with_capacity(2);
        for (kid, pem) in std::iter::once(signing_key).chain(rotation_key) {
            let key = PKey::public_key_from_pem(pem.as_bytes())
                .map_err(|source| WebChallengeKeyConfigError::InvalidPublicKey { kid, source })?;
            if key.id() != Id::ED25519 {
                return Err(WebChallengeKeyConfigError::InvalidKeyAlgorithm(kid));
            }
            keys.insert(kid, key);
        }

        Ok(Self {
            issuer: issuer.to_owned(),
            keys,
        })
    }

    pub fn verify(
        &self,
        challenge_token: &str,
        now: i64,
    ) -> Result<VerifiedWebChallenge, WebChallengeVerificationError> {
        use WebChallengeVerificationError as Error;

        if challenge_token.len() > MAX_TOKEN_BYTES {
            return Err(Error::MalformedToken);
        }
        let (signing_input, encoded_signature) = challenge_token
            .rsplit_once('.')
            .ok_or(Error::MalformedToken)?;
        let (encoded_header, encoded_claims) =
            signing_input.split_once('.').ok_or(Error::MalformedToken)?;
        if encoded_header.is_empty()
            || encoded_claims.is_empty()
            || encoded_signature.is_empty()
            || encoded_claims.contains('.')
        {
            return Err(Error::MalformedToken);
        }

        let header = URL_SAFE_NO_PAD
            .decode(encoded_header)
            .map_err(|_| Error::MalformedToken)?;
        // Serde also accepts positional arrays for structs. JWS uses JSON objects.
        if !header.trim_ascii_start().starts_with(b"{") {
            return Err(Error::InvalidHeader);
        }
        let header: ProtectedHeader =
            serde_json::from_slice(&header).map_err(|_| Error::InvalidHeader)?;
        if header.alg != CHALLENGE_ALGORITHM || header.typ != CHALLENGE_TOKEN_TYPE {
            return Err(Error::InvalidHeader);
        }
        let key = self.keys.get(&header.kid).ok_or(Error::UnknownKey)?;

        let claims = URL_SAFE_NO_PAD
            .decode(encoded_claims)
            .map_err(|_| Error::MalformedToken)?;
        let signature = URL_SAFE_NO_PAD
            .decode(encoded_signature)
            .map_err(|_| Error::MalformedToken)?;
        if signature.len() != SIGNATURE_BYTES {
            return Err(Error::InvalidSignature);
        }
        let mut verifier =
            Verifier::new_without_digest(key).map_err(Error::SignatureVerification)?;
        if !verifier
            .verify_oneshot(&signature, signing_input.as_bytes())
            .map_err(Error::SignatureVerification)?
        {
            return Err(Error::InvalidSignature);
        }

        if !claims.trim_ascii_start().starts_with(b"{") {
            return Err(Error::InvalidClaims);
        }
        let claims: Claims = serde_json::from_slice(&claims).map_err(|_| Error::InvalidClaims)?;
        if claims.iss != self.issuer
            || claims.aud != CHALLENGE_AUDIENCE
            || claims.challenge_type != ChallengeType::Enrollment
            || claims.iat.checked_add(CHALLENGE_TTL_SECONDS) != Some(claims.exp)
        {
            return Err(Error::InvalidClaims);
        }
        if claims.iat > now.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
            return Err(Error::IssuedInFuture);
        }
        if now >= claims.exp {
            return Err(Error::Expired);
        }

        let nonce: Nonce = claims.nonce.parse().map_err(|_| Error::InvalidClaims)?;
        if nonce.to_string() != claims.nonce {
            return Err(Error::InvalidClaims);
        }

        Ok(VerifiedWebChallenge {
            nonce,
            exp: claims.exp,
        })
    }
}

#[cfg(test)]
mod tests {
    use openssl::{pkey::Private, sign::Signer};
    use serde_json::{json, Value};

    use super::*;

    const ISSUER: &str = "https://web.test";
    const FIRST_KID: Uuid = uuid::uuid!("c0897bd7-8842-43cd-9a58-76b0e65d3979");
    const SECOND_KID: Uuid = uuid::uuid!("742e875d-e8ac-4a2d-bded-fe2328142bf0");
    const NOW: i64 = 1_800_000_000;

    fn public_pem(key: &PKey<Private>) -> String {
        String::from_utf8(key.public_key_to_pem().unwrap()).unwrap()
    }

    fn header(kid: Uuid) -> Value {
        json!({"alg": "Ed25519", "kid": kid, "typ": "world-id-web-challenge-v1+jwt"})
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "aud": "web-face-signup-service",
            "challenge_type": "enrollment",
            "nonce": Nonce::ONE.to_string(),
            "iat": NOW,
            "exp": NOW + 3600,
        })
    }

    fn sign(key: &PKey<Private>, header: &str, claims: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut signer = Signer::new_without_digest(key).unwrap();
        let signature = signer.sign_oneshot_to_vec(input.as_bytes()).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn setup() -> (WebChallengeVerifier, PKey<Private>) {
        let key = PKey::generate_ed25519().unwrap();
        let verifier =
            WebChallengeVerifier::new(ISSUER, (FIRST_KID, &public_pem(&key)), None).unwrap();
        (verifier, key)
    }

    #[test]
    fn verifies_tokens_from_both_keys_during_rotation() {
        let first = PKey::generate_ed25519().unwrap();
        let second = PKey::generate_ed25519().unwrap();
        let first_pem = public_pem(&first);
        let second_pem = public_pem(&second);
        let first_public = (FIRST_KID, first_pem.as_str());
        let second_public = (SECOND_KID, second_pem.as_str());

        let claims_json = serde_json::to_string_pretty(&claims()).unwrap();
        let first_token = sign(&first, &header(FIRST_KID).to_string(), &claims_json);
        let second_token = sign(&second, &header(SECOND_KID).to_string(), &claims_json);
        let wrong_key = sign(&second, &header(FIRST_KID).to_string(), &claims_json);
        for (signing_key, rotation_key) in
            [(first_public, second_public), (second_public, first_public)]
        {
            let verifier =
                WebChallengeVerifier::new(ISSUER, signing_key, Some(rotation_key)).unwrap();
            for token in [&first_token, &second_token] {
                let verified = verifier.verify(token, NOW).unwrap();
                assert_eq!(verified.nonce, Nonce::ONE);
                assert_eq!(verified.exp, NOW + 3600);
            }
            assert_eq!(
                verifier.verify(&wrong_key, NOW).unwrap_err().kind(),
                "invalid_signature"
            );
        }
    }

    #[test]
    fn rejects_duplicate_ids_and_invalid_pems() {
        let key = PKey::generate_ed25519().unwrap();
        let pem = public_pem(&key);
        let signing_key = (FIRST_KID, pem.as_str());
        assert!(matches!(
            WebChallengeVerifier::new(ISSUER, signing_key, Some(signing_key)),
            Err(WebChallengeKeyConfigError::DuplicateKeyId(FIRST_KID))
        ));

        let wrong_algorithm = PKey::generate_x25519().unwrap();
        assert!(matches!(
            WebChallengeVerifier::new(
                ISSUER,
                signing_key,
                Some((SECOND_KID, &public_pem(&wrong_algorithm)))
            ),
            Err(WebChallengeKeyConfigError::InvalidKeyAlgorithm(SECOND_KID))
        ));
        assert!(matches!(
            WebChallengeVerifier::new(ISSUER, (FIRST_KID, "invalid PEM"), None),
            Err(WebChallengeKeyConfigError::InvalidPublicKey { kid: FIRST_KID, .. })
        ));
    }

    #[test]
    fn rejects_malformed_and_tampered_tokens() {
        let (verifier, key) = setup();
        let token = sign(&key, &header(FIRST_KID).to_string(), &claims().to_string());
        for malformed in [
            "",
            "a.b",
            "a.b.c.d",
            ".e30.e30",
            &format!("{token}="),
            &"a".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            assert_eq!(
                verifier.verify(malformed, NOW).unwrap_err().kind(),
                "malformed_token"
            );
        }

        let (input, signature) = token.rsplit_once('.').unwrap();
        let (header, _) = input.split_once('.').unwrap();
        let mut changed_claims = claims();
        changed_claims["nonce"] = json!(format!("0x{}2", "0".repeat(63)));
        let changed_claims = URL_SAFE_NO_PAD.encode(changed_claims.to_string());
        let tampered = format!("{header}.{changed_claims}.{signature}");
        assert_eq!(
            verifier.verify(&tampered, NOW).unwrap_err().kind(),
            "invalid_signature"
        );
    }

    #[test]
    fn requires_a_recognized_key_and_the_v1_protected_header() {
        let (verifier, key) = setup();
        let claims_json = claims().to_string();
        let token = sign(&key, &header(SECOND_KID).to_string(), &claims_json);
        assert_eq!(
            verifier.verify(&token, NOW).unwrap_err().kind(),
            "unknown_key"
        );

        for (field, value) in [
            ("alg", "EdDSA"),
            ("typ", "JWT"),
            ("kid", "not-a-uuid"),
            ("jku", "https://keys.test"),
        ] {
            let mut invalid_header = header(FIRST_KID);
            invalid_header[field] = json!(value);
            let token = sign(&key, &invalid_header.to_string(), &claims_json);
            assert_eq!(
                verifier.verify(&token, NOW).unwrap_err().kind(),
                "invalid_header"
            );
        }

        let valid_header = header(FIRST_KID).to_string();
        let duplicate = format!(r#"{{"alg":"Ed25519",{}"#, &valid_header[1..]);
        let array = json!(["Ed25519", FIRST_KID, "world-id-web-challenge-v1+jwt"]);
        for invalid in [duplicate, array.to_string()] {
            let token = sign(&key, &invalid, &claims_json);
            assert_eq!(
                verifier.verify(&token, NOW).unwrap_err().kind(),
                "invalid_header"
            );
        }
    }

    #[test]
    fn requires_exact_enrollment_claims() {
        let (verifier, key) = setup();
        let header_json = header(FIRST_KID).to_string();
        for (field, value) in [
            ("iss", json!("https://other.test")),
            ("aud", json!(["web-face-signup-service"])),
            ("challenge_type", json!("teedi_migration")),
            ("nonce", json!("0x1")),
            ("nonce", json!(format!("0x{}A", "0".repeat(63)))),
            ("nonce", json!(format!("0x{}", "f".repeat(64)))),
            ("iat", json!(i64::MAX)),
            ("exp", json!(NOW + 3599)),
        ] {
            let mut invalid_claims = claims();
            invalid_claims[field] = value;
            let token = sign(&key, &header_json, &invalid_claims.to_string());
            assert_eq!(
                verifier.verify(&token, NOW).unwrap_err().kind(),
                "invalid_claims"
            );
        }

        let valid_claims = claims().to_string();
        let duplicate = format!(r#"{{"iat":{NOW},{}"#, &valid_claims[1..]);
        let array = json!([
            ISSUER,
            "web-face-signup-service",
            "enrollment",
            Nonce::ONE.to_string(),
            NOW,
            NOW + 3600,
        ]);
        for invalid in [duplicate, array.to_string()] {
            let token = sign(&key, &header_json, &invalid);
            assert_eq!(
                verifier.verify(&token, NOW).unwrap_err().kind(),
                "invalid_claims"
            );
        }
    }

    #[test]
    fn bounds_future_issuance_and_expires_at_exp() {
        let (verifier, key) = setup();
        let token = sign(&key, &header(FIRST_KID).to_string(), &claims().to_string());
        assert!(verifier.verify(&token, NOW - 60).is_ok());
        assert!(verifier.verify(&token, NOW + 3599).is_ok());
        assert_eq!(
            verifier.verify(&token, NOW - 61).unwrap_err().kind(),
            "issued_in_future"
        );
        assert_eq!(
            verifier.verify(&token, NOW + 3600).unwrap_err().kind(),
            "expired"
        );
    }
}
