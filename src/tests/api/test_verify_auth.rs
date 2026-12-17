//! JWT auth on `POST /api/v4/verify`. Both auth failure and a passing
//! request over the empty mock store return `401`, so they are told apart by
//! body: `unauthorized` (rejected) vs `proof_rejected` (auth passed, handler ran).

#[cfg(test)]
mod verify_auth_endpoint {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use axum::response::Response;
    use chrono::Utc;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use openssl::{
        pkey::{PKey, Private},
        sign::Signer,
    };
    use serde_json::json;
    use world_id_primitives::FieldElement;
    use world_id_proof::WhirR1CSProof;
    use world_id_proof_verification::{
        app::create_app,
        models::{
            challenge_model::ChallengeId,
            ownership_model::{OwnershipProof, OwnershipVerificationRequest},
        },
        services::jwt_auth::{AuthError, JwtKeyStore},
    };

    use crate::tests::support::{
        attacker_priv, body_json, deps_with, encode_proof, generate_p256_key, get, mock_deps,
        post_empty, post_json, post_json_authed, sign_token, sign_token_claims, svc_a_current_priv,
        svc_a_previous_priv, svc_b_current_priv, test_config, test_jwt_keys, valid_bearer,
        MockNonceStore, RootVerdict, TEST_SVC, TEST_SVC_B,
    };

    const VERIFY: &str = "/api/v4/verify";

    fn sample_request() -> OwnershipVerificationRequest {
        OwnershipVerificationRequest {
            challenge_id: ChallengeId::new_v4(),
            credential_sub: FieldElement::from(7u64).to_string(),
            proof: encode_proof(&OwnershipProof {
                proof: WhirR1CSProof {
                    narg_string: vec![1, 2, 3, 4],
                    hints: vec![9, 8, 7],
                    #[cfg(debug_assertions)]
                    pattern: Vec::new(),
                },
                merkle_root: FieldElement::from(42u64),
            }),
        }
    }

    fn app() -> axum::Router {
        create_app(test_config(), mock_deps())
    }

    async fn msg_of(resp: Response) -> String {
        let body: serde_json::Value = body_json(resp).await;
        body["msg"].as_str().unwrap_or_default().to_string()
    }

    fn bearer(sub: &str, key: &PKey<Private>) -> String {
        format!("Bearer {}", sign_token(sub, key, 3600, None))
    }

    #[tokio::test]
    async fn missing_token_is_unauthorized() {
        let resp = post_json(app(), VERIFY, &sample_request()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn auth_rejection_wins_over_malformed_body() {
        let mut req = sample_request();
        req.proof = "!!!not-base64!!!".to_string();
        let resp = post_json(app(), VERIFY, &req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn wrong_scheme_is_unauthorized() {
        let token = sign_token(TEST_SVC, svc_a_current_priv(), 3600, None);
        let resp =
            post_json_authed(app(), VERIFY, &sample_request(), &format!("Basic {token}")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn malformed_token_is_unauthorized() {
        let resp = post_json_authed(app(), VERIFY, &sample_request(), "Bearer not.a.jwt").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[test]
    fn es256_accepts_short_and_full_jwt_media_types() {
        let keys = test_jwt_keys();
        let pem = svc_a_previous_priv().private_key_to_pem_pkcs8().unwrap();
        let key = EncodingKey::from_ec_pem(&pem).unwrap();
        let claims = json!({"sub": TEST_SVC, "exp": Utc::now().timestamp() + 3600});
        for typ in ["JWT", "application/jwt", "Application/JWT"] {
            let mut header = Header::new(Algorithm::ES256);
            header.typ = Some(typ.to_owned());
            let token = encode(&header, &claims, &key).unwrap();
            assert_eq!(keys.authenticate(&token).as_deref(), Ok(TEST_SVC), "{typ}");
        }
    }

    #[test]
    fn both_algorithms_support_same_type_rotation_and_retirement() {
        let pem =
            |key: &PKey<Private>| String::from_utf8(key.public_key_to_pem().unwrap()).unwrap();
        for (current, previous) in [
            (svc_a_current_priv(), svc_b_current_priv()),
            (svc_a_previous_priv(), &generate_p256_key()),
        ] {
            let keys = json!({TEST_SVC: {"current": pem(current), "previous": pem(previous)}});
            let rotating = JwtKeyStore::from_json(&keys.to_string()).unwrap();
            let old = sign_token(TEST_SVC, previous, 3600, None);
            let new = sign_token(TEST_SVC, current, 3600, None);
            assert_eq!(rotating.authenticate(&old).unwrap(), TEST_SVC);
            assert_eq!(rotating.authenticate(&new).unwrap(), TEST_SVC);

            let keys = json!({TEST_SVC: {"current": pem(current)}});
            let retired = JwtKeyStore::from_json(&keys.to_string()).unwrap();
            assert_eq!(retired.authenticate(&old), Err(AuthError::BadSignature));
            assert_eq!(retired.authenticate(&new).unwrap(), TEST_SVC);
        }
    }

    #[tokio::test]
    async fn valid_ml_dsa_signatures_cannot_override_the_header_policy() {
        let app = app();
        let base64 = data_encoding::BASE64URL_NOPAD;
        let claims = json!({"sub": TEST_SVC, "exp": Utc::now().timestamp() + 3600});
        let payload = base64.encode(claims.to_string().as_bytes());
        for header in [
            json!({"alg": "ES256"}),
            json!({"alg": "ML-DSA-65", "crit": []}),
            json!({"alg": "ML-DSA-65", "crit": ["ext"], "ext": true}),
            json!({"alg": "ML-DSA-65", "b64": false}),
            json!({"alg": "ML-DSA-65", "typ": "service-token"}),
        ] {
            let input = format!("{}.{payload}", base64.encode(header.to_string().as_bytes()));
            let signature = Signer::new_without_digest(svc_a_current_priv())
                .unwrap()
                .sign_oneshot_to_vec(input.as_bytes())
                .unwrap();
            let token = format!("Bearer {input}.{}", base64.encode(&signature));
            let resp = post_json_authed(app.clone(), VERIFY, &sample_request(), &token).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(msg_of(resp).await, "unauthorized");
        }
    }

    #[test]
    fn both_algorithms_require_valid_claims_and_enforce_clock_skew() {
        let keys = test_jwt_keys();
        let now = Utc::now().timestamp();
        for key in [svc_a_current_priv(), svc_a_previous_priv()] {
            for claims in [
                json!({"sub": TEST_SVC}),
                json!({"sub": TEST_SVC, "exp": now - 90}),
                json!({"sub": TEST_SVC, "exp": now + 300, "nbf": now + 90}),
                json!({"sub": TEST_SVC, "exp": now + 300, "iat": now + 90}),
                json!({"sub": TEST_SVC, "exp": now + 300, "nbf": -0.5}),
                json!({"sub": TEST_SVC, "exp": now + 300, "aud": 42}),
                json!({"sub": TEST_SVC, "exp": 1e30}),
            ] {
                assert!(
                    keys.authenticate(&sign_token_claims(&claims, key)).is_err(),
                    "accepted invalid test claims {claims}"
                );
            }
            assert_eq!(
                keys.authenticate(&sign_token(TEST_SVC, key, -30, None))
                    .unwrap(),
                TEST_SVC
            );
        }
    }

    #[test]
    fn truncated_and_extended_signatures_are_rejected() {
        let keys = test_jwt_keys();
        let base64 = data_encoding::BASE64URL_NOPAD;
        for key in [svc_a_current_priv(), svc_a_previous_priv()] {
            let token = sign_token(TEST_SVC, key, 300, None);
            let (input, sig) = token.rsplit_once('.').unwrap();
            let mut signature = base64.decode(sig.as_bytes()).unwrap();
            signature.push(0);
            for bytes in [&signature[..], &signature[..signature.len() - 2]] {
                let token = format!("{input}.{}", base64.encode(bytes));
                assert_eq!(keys.authenticate(&token), Err(AuthError::BadSignature));
            }
        }
    }

    #[tokio::test]
    async fn none_algorithm_is_unauthorized() {
        // Hand-crafted unsigned token: header {"alg":"none"}, empty signature.
        let header = data_encoding::BASE64URL_NOPAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = data_encoding::BASE64URL_NOPAD
            .encode(format!(r#"{{"sub":"{TEST_SVC}","exp":9999999999}}"#).as_bytes());
        let token = format!("{header}.{payload}.");
        let resp =
            post_json_authed(app(), VERIFY, &sample_request(), &format!("Bearer {token}")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn unknown_sub_is_unauthorized() {
        let resp = post_json_authed(
            app(),
            VERIFY,
            &sample_request(),
            &bearer("ghost", svc_a_current_priv()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn expired_token_is_unauthorized() {
        let token = format!(
            "Bearer {}",
            sign_token(TEST_SVC, svc_a_current_priv(), -120, None)
        );
        let resp = post_json_authed(app(), VERIFY, &sample_request(), &token).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn not_yet_valid_token_is_unauthorized() {
        let token = format!(
            "Bearer {}",
            sign_token(TEST_SVC, svc_a_current_priv(), 7200, Some(3600))
        );
        let resp = post_json_authed(app(), VERIFY, &sample_request(), &token).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn wrong_key_for_sub_is_unauthorized() {
        let resp = post_json_authed(
            app(),
            VERIFY,
            &sample_request(),
            &bearer(TEST_SVC, attacker_priv()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(msg_of(resp).await, "unauthorized");
    }

    #[tokio::test]
    async fn cross_sub_impersonation_is_unauthorized() {
        let app = app();
        for key in [svc_a_current_priv(), svc_a_previous_priv()] {
            let token = bearer(TEST_SVC_B, key);
            let resp = post_json_authed(app.clone(), VERIFY, &sample_request(), &token).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(msg_of(resp).await, "unauthorized");
        }
    }

    #[tokio::test]
    async fn ml_dsa_and_legacy_es256_tokens_for_the_same_subject_pass_auth() {
        let app = app();
        for token in [valid_bearer(), bearer(TEST_SVC, svc_a_previous_priv())] {
            let resp = post_json_authed(app.clone(), VERIFY, &sample_request(), &token).await;
            assert_eq!(msg_of(resp).await, "proof_rejected");
        }
    }

    #[tokio::test]
    async fn fractional_numeric_dates_within_clock_skew_pass_auth() {
        let now = Utc::now().timestamp() as f64;
        let claims = json!({"sub": TEST_SVC, "exp": now + 3600.25, "nbf": now + 30.25});
        let token = sign_token_claims(&claims, svc_a_current_priv());
        let resp =
            post_json_authed(app(), VERIFY, &sample_request(), &format!("Bearer {token}")).await;
        assert_eq!(msg_of(resp).await, "proof_rejected");
    }

    #[tokio::test]
    async fn lowercase_bearer_scheme_passes_auth() {
        let token = format!(
            "bearer {}",
            sign_token(TEST_SVC, svc_a_current_priv(), 3600, None)
        );
        let resp = post_json_authed(app(), VERIFY, &sample_request(), &token).await;
        assert_eq!(msg_of(resp).await, "proof_rejected");
    }

    #[tokio::test]
    async fn service_b_current_key_token_passes_auth() {
        let token = bearer(TEST_SVC_B, svc_b_current_priv());
        let resp = post_json_authed(app(), VERIFY, &sample_request(), &token).await;
        assert_eq!(msg_of(resp).await, "proof_rejected");
    }

    #[tokio::test]
    async fn rejected_auth_never_touches_the_nonce_store() {
        let store = Arc::new(MockNonceStore::empty());
        let deps = deps_with(store.clone(), RootVerdict::Valid, true);
        let app = create_app(test_config(), deps);

        let resp = post_json(app, VERIFY, &sample_request()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(store.peek_calls(), 0);
        assert_eq!(store.consume_calls(), 0);
    }

    #[tokio::test]
    async fn challenge_route_is_open_without_a_token() {
        let issued = post_empty(app(), "/api/v4/zkp/challenge/enrollment").await;
        assert_eq!(issued.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn health_is_open_without_a_token() {
        let resp = get(app(), "/health").await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejection_body_is_uniform_across_classes() {
        let cases = [
            "Bearer not.a.jwt".to_string(),
            format!(
                "Bearer {}",
                sign_token(TEST_SVC, svc_a_current_priv(), -120, None)
            ),
            bearer(TEST_SVC, attacker_priv()),
            bearer("ghost", svc_a_current_priv()),
        ];
        for token in cases {
            let resp = post_json_authed(app(), VERIFY, &sample_request(), &token).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(msg_of(resp).await, "unauthorized");
        }
    }
}
