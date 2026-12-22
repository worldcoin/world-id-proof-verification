use std::sync::Arc;

use aws_sdk_kms::{config::Region, Client, Config};
use axum::http::{header, StatusCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jwt_simple::prelude::{
    MLDSA65PublicKey, MLDSAPublicKeyLike, NoCustomClaims, VerificationOptions,
};
use openssl::pkey::{KeyType, PKey};
use serde_json::{json, Value};
use uuid::Uuid;
use world_id_primitives::FieldElement;
use world_id_proof_verification::{
    app::create_app, services::access_token_issuer::AccessTokenIssuer,
};

use crate::tests::support::{body_json, get, mock_deps, test_config};

const ORIGIN: &str = "https://issuer.example";
const JWKS: &str = "/.well-known/jwks.json";
const METADATA: &str = "/.well-known/oauth-authorization-server";

fn key(seed: u8) -> Value {
    let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap();
    json!({"kid": Uuid::from_u128(seed.into()), "public_key": String::from_utf8(key.public_key_to_pem().unwrap()).unwrap()})
}

fn issuer(keys: Value) -> eyre::Result<AccessTokenIssuer> {
    let client = Client::from_conf(
        Config::builder()
            .behavior_version_latest()
            .region(Region::new("eu-central-1"))
            .build(),
    );
    AccessTokenIssuer::new(ORIGIN, &keys.to_string(), client)
}

#[tokio::test]
async fn access_token_discovery_is_opt_in_and_supports_rotation() {
    let app = create_app(test_config(), mock_deps());
    for path in [JWKS, METADATA] {
        assert_eq!(get(app.clone(), path).await.status(), StatusCode::NOT_FOUND);
    }

    for (active, rotation) in [(1, None), (1, Some(2)), (2, Some(1))] {
        let mut deps = mock_deps();
        deps.access_tokens = Some(Arc::new(
            issuer(json!({
                "signing_key_alias": "alias/enrollment",
                "active": key(active),
                "rotation": rotation.map(key)
            }))
            .unwrap(),
        ));
        let app = create_app(test_config(), deps);
        let metadata: Value = body_json(get(app.clone(), METADATA).await).await;
        assert_eq!(
            metadata,
            json!({"issuer":ORIGIN,"jwks_uri":format!("{ORIGIN}{JWKS}")})
        );
        let response = get(app, JWKS).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=300"
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/jwk-set+json"
        );
        let body: Value = body_json(response).await;
        let keys = body["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1 + usize::from(rotation.is_some()));
        for (entry, seed) in keys.iter().zip(std::iter::once(active).chain(rotation)) {
            let raw = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
                .unwrap()
                .raw_public_key()
                .unwrap();
            assert_eq!(raw.len(), 1952);
            assert_eq!(
                *entry,
                json!({"kty":"AKP","alg":"ML-DSA-65","kid":Uuid::from_u128(seed.into()),"pub":URL_SAFE_NO_PAD.encode(raw)})
            );
        }
    }
}

#[tokio::test]
async fn access_token_invalid_keys_are_rejected() {
    let mut duplicate_id = key(2);
    duplicate_id["kid"] = key(1)["kid"].clone();
    let mut wrong_algorithm = key(1);
    wrong_algorithm["public_key"] = Value::String(
        String::from_utf8(
            PKey::generate_ed25519()
                .unwrap()
                .public_key_to_pem()
                .unwrap(),
        )
        .unwrap(),
    );
    assert!(issuer(json!({"active":key(1),"rotation":duplicate_id})).is_err());
    assert!(issuer(json!({"active":key(1),"signing_key_alias":"alias/"})).is_err());
    assert!(issuer(json!({"active":wrong_algorithm})).is_err());
}

#[tokio::test]
#[ignore = "requires the stage access-token configuration and KMS signing permission"]
async fn kms_signed_access_token_verifies_with_published_jwks() {
    let origin = std::env::var("ACCESS_TOKEN_ISSUER").unwrap();
    let keys = std::env::var("ACCESS_TOKEN_KEYS").unwrap();
    let issuer = Arc::new(
        AccessTokenIssuer::from_config(&origin, &keys)
            .await
            .unwrap(),
    );
    let token = issuer
        .issue(FieldElement::ONE, &["interop-test"], "test")
        .await
        .unwrap();
    let mut deps = mock_deps();
    deps.access_tokens = Some(issuer);
    let jwks: Value = body_json(get(create_app(test_config(), deps), JWKS).await).await;
    let active = &jwks["keys"][0];
    let raw = URL_SAFE_NO_PAD
        .decode(active["pub"].as_str().unwrap())
        .unwrap();
    let options = VerificationOptions {
        required_key_id: Some(active["kid"].as_str().unwrap().to_owned()),
        required_signature_type: Some("world-id-access-v1+jwt".into()),
        allowed_issuers: Some([origin].into()),
        allowed_audiences: Some(["interop-test".to_owned()].into()),
        ..Default::default()
    };
    let claims = MLDSA65PublicKey::from_bytes(&raw)
        .unwrap()
        .verify_token::<NoCustomClaims>(&token, Some(options))
        .unwrap();
    assert_eq!(claims.subject, Some(FieldElement::ONE.to_string()));
}
