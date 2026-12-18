use std::collections::HashMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{crypto, Algorithm, DecodingKey};
use openssl::{
    nid::Nid,
    pkey::{KeyType, PKey, Public},
    sign::Verifier,
};
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

use crate::models::challenge_model::{ChallengeType, Nonce};

use super::web_challenge_issuer::{
    WebChallengeAlgorithm, CHALLENGE_AUDIENCE, CHALLENGE_TOKEN_TYPE, CHALLENGE_TTL_SECONDS,
    ML_DSA_65_SIGNATURE_BYTES,
};

const MAX_TOKEN_BYTES: usize = 8 * 1024;
const ES256_SIGNATURE_BYTES: usize = 64;
const MAX_CLOCK_SKEW_SECONDS: i64 = 60;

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
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("web challenge key {0} is not a P-256 or ML-DSA-65 public key")]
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

enum VerificationKey {
    Es256(DecodingKey),
    MlDsa65(PKey<Public>),
}

impl VerificationKey {
    fn from_pem(kid: Uuid, pem: &str) -> Result<Self, WebChallengeKeyConfigError> {
        let key = PKey::public_key_from_pem(pem.as_bytes()).map_err(|source| {
            WebChallengeKeyConfigError::InvalidPublicKey {
                kid,
                source: Box::new(source),
            }
        })?;
        if key.is_a(KeyType::ML_DSA_65) {
            return Ok(Self::MlDsa65(key));
        }
        if key.ec_key().ok().and_then(|ec| ec.group().curve_name()) != Some(Nid::X9_62_PRIME256V1) {
            return Err(WebChallengeKeyConfigError::InvalidKeyAlgorithm(kid));
        }
        DecodingKey::from_ec_pem(pem.as_bytes())
            .map(Self::Es256)
            .map_err(|source| WebChallengeKeyConfigError::InvalidPublicKey {
                kid,
                source: Box::new(source),
            })
    }

    fn algorithm(&self) -> WebChallengeAlgorithm {
        match self {
            Self::Es256(_) => WebChallengeAlgorithm::Es256,
            Self::MlDsa65(_) => WebChallengeAlgorithm::MlDsa65,
        }
    }
}

pub struct WebChallengeVerifier {
    issuer: String,
    keys: HashMap<Uuid, VerificationKey>,
    signing_algorithm: WebChallengeAlgorithm,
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
        let key = VerificationKey::from_pem(signing_key.0, signing_key.1)?;
        let signing_algorithm = key.algorithm();
        keys.insert(signing_key.0, key);
        if let Some((kid, pem)) = rotation_key {
            keys.insert(kid, VerificationKey::from_pem(kid, pem)?);
        }

        Ok(Self {
            issuer: issuer.to_owned(),
            keys,
            signing_algorithm,
        })
    }

    pub fn signing_algorithm(&self) -> WebChallengeAlgorithm {
        self.signing_algorithm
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
        if header.typ != CHALLENGE_TOKEN_TYPE {
            return Err(Error::InvalidHeader);
        }
        let key = self.keys.get(&header.kid).ok_or(Error::UnknownKey)?;
        if header.alg != key.algorithm().as_str() {
            return Err(Error::InvalidHeader);
        }

        let claims = URL_SAFE_NO_PAD
            .decode(encoded_claims)
            .map_err(|_| Error::MalformedToken)?;
        if !claims.trim_ascii_start().starts_with(b"{") {
            return Err(Error::InvalidClaims);
        }
        let signature = URL_SAFE_NO_PAD
            .decode(encoded_signature)
            .map_err(|_| Error::MalformedToken)?;
        let message = signing_input.as_bytes();
        let signature_valid = match key {
            VerificationKey::Es256(key) => {
                signature.len() == ES256_SIGNATURE_BYTES
                    && crypto::verify(encoded_signature, message, key, Algorithm::ES256)
                        .map_err(|_| Error::InvalidSignature)?
            }
            VerificationKey::MlDsa65(key) => {
                signature.len() == ML_DSA_65_SIGNATURE_BYTES
                    && Verifier::new_without_digest(key)
                        .and_then(|mut verifier| verifier.verify_oneshot(&signature, message))
                        .map_err(|_| Error::InvalidSignature)?
            }
        };
        if !signature_valid {
            return Err(Error::InvalidSignature);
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
    use jsonwebtoken::EncodingKey;
    use openssl::{
        ec::{EcGroup, EcKey},
        pkey::Private,
        sign::Signer,
    };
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
        json!({"alg": "ES256", "kid": kid, "typ": "world-id-web-challenge-v1+jwt"})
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
        let signature = if key.is_a(KeyType::ML_DSA_65) {
            let signature = Signer::new_without_digest(key)
                .unwrap()
                .sign_oneshot_to_vec(input.as_bytes())
                .unwrap();
            URL_SAFE_NO_PAD.encode(signature)
        } else {
            let pem = key.private_key_to_pem_pkcs8().unwrap();
            crypto::sign(
                input.as_bytes(),
                &EncodingKey::from_ec_pem(&pem).unwrap(),
                Algorithm::ES256,
            )
            .unwrap()
        };
        format!("{input}.{signature}")
    }

    fn generate_key(curve: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn setup() -> (WebChallengeVerifier, PKey<Private>) {
        let key = generate_key(Nid::X9_62_PRIME256V1);
        let verifier =
            WebChallengeVerifier::new(ISSUER, (FIRST_KID, &public_pem(&key)), None).unwrap();
        (verifier, key)
    }

    #[test]
    fn verifies_tokens_from_both_keys_during_rotation() {
        let first = generate_key(Nid::X9_62_PRIME256V1);
        let second = generate_key(Nid::X9_62_PRIME256V1);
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
    fn verifies_mixed_keys_with_either_algorithm_active() {
        let es256 = generate_key(Nid::X9_62_PRIME256V1);
        let ml_dsa =
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[42; 32]).unwrap();
        let es256_pem = public_pem(&es256);
        let ml_dsa_pem = public_pem(&ml_dsa);
        let es256_public = (FIRST_KID, es256_pem.as_str());
        let ml_dsa_public = (SECOND_KID, ml_dsa_pem.as_str());

        let claims_json = claims().to_string();
        let es256_token = sign(&es256, &header(FIRST_KID).to_string(), &claims_json);
        let mut ml_dsa_header = header(SECOND_KID);
        ml_dsa_header["alg"] = json!("ML-DSA-65");
        let ml_dsa_token = sign(&ml_dsa, &ml_dsa_header.to_string(), &claims_json);
        assert!(ml_dsa_token.len() > 4096);

        for (active, rotation, algorithm) in [
            (es256_public, ml_dsa_public, WebChallengeAlgorithm::Es256),
            (ml_dsa_public, es256_public, WebChallengeAlgorithm::MlDsa65),
        ] {
            let verifier = WebChallengeVerifier::new(ISSUER, active, Some(rotation)).unwrap();
            assert_eq!(verifier.signing_algorithm(), algorithm);
            assert_eq!(
                verifier.verify(&es256_token, NOW).unwrap().nonce,
                Nonce::ONE
            );
            let verified = verifier.verify(&ml_dsa_token, NOW).unwrap();
            assert_eq!(verified.nonce, Nonce::ONE);
            assert_eq!(verified.exp, NOW + 3600);

            let mut wrong_alg = ml_dsa_header.clone();
            wrong_alg["alg"] = json!("ES256");
            let mut wrong_kid = ml_dsa_header.clone();
            wrong_kid["kid"] = json!(FIRST_KID);
            for header in [wrong_alg, wrong_kid] {
                let token = sign(&ml_dsa, &header.to_string(), &claims_json);
                assert!(matches!(
                    verifier.verify(&token, NOW),
                    Err(WebChallengeVerificationError::InvalidHeader)
                ));
            }

            for token in [&es256_token, &ml_dsa_token] {
                let (input, signature) = token.rsplit_once('.').unwrap();
                let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
                signature[0] ^= 1;
                let invalid = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&signature));
                assert!(matches!(
                    verifier.verify(&invalid, NOW),
                    Err(WebChallengeVerificationError::InvalidSignature)
                ));

                signature.pop();
                let truncated = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&signature));
                assert!(matches!(
                    verifier.verify(&truncated, NOW),
                    Err(WebChallengeVerificationError::InvalidSignature)
                ));
            }
        }
    }

    #[test]
    fn rejects_duplicate_ids_and_invalid_pems() {
        let key = generate_key(Nid::X9_62_PRIME256V1);
        let pem = public_pem(&key);
        let signing_key = (FIRST_KID, pem.as_str());
        assert!(matches!(
            WebChallengeVerifier::new(ISSUER, signing_key, Some(signing_key)),
            Err(WebChallengeKeyConfigError::DuplicateKeyId(FIRST_KID))
        ));

        for wrong_key in [
            PKey::generate_ed25519().unwrap(),
            generate_key(Nid::SECP384R1),
            PKey::private_key_from_seed(None, KeyType::ML_DSA_44, None, &[42; 32]).unwrap(),
        ] {
            assert!(matches!(
                WebChallengeVerifier::new(
                    ISSUER,
                    signing_key,
                    Some((SECOND_KID, &public_pem(&wrong_key)))
                ),
                Err(WebChallengeKeyConfigError::InvalidKeyAlgorithm(SECOND_KID))
            ));
        }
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
            ("alg", "Ed25519"),
            ("alg", "ES384"),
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
        let duplicate = format!(r#"{{"alg":"ES256",{}"#, &valid_header[1..]);
        let array = json!(["ES256", FIRST_KID, "world-id-web-challenge-v1+jwt"]);
        let mut object_alg = header(FIRST_KID);
        object_alg["alg"] = json!({"ES256": null});
        for invalid in [duplicate, array.to_string(), object_alg.to_string()] {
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
