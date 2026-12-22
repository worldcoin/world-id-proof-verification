# World ID access-token middleware

Use this crate in an Axum 0.8 service to authenticate enrollment access tokens
issued by World ID Proof Verification. Depend on the crate by path or pin the
Git dependency to a commit that contains it.

The verifier uses the ML-DSA-65 public keys and five-minute token profile
introduced in [PVS PR #45](https://github.com/worldcoin/world-id-proof-verification/pull/45).

```toml
[dependencies]
world-id-access-token-middleware = { git = "https://github.com/worldcoin/world-id-proof-verification", rev = "<commit>" }
```

Configure the canonical issuer origin, its HTTPS JWKS URL, the audience and
scope your route requires, and the request header that carries the token. Use
`Bearer <jwt>` with `Authorization`. A custom header accepts either a raw
JWT or `Bearer <jwt>`.

The configured audience can match a JWT's string audience or an entry in its
audience array.

```rust
use axum::{http::header::AUTHORIZATION, middleware, routing::get, Extension, Router};
use world_id_access_token_middleware::{authenticate, JwtAuth, JwtAuthConfig, VerifiedSubject};

async fn enrollment(Extension(subject): Extension<VerifiedSubject>) {
    // Use subject.as_str() to resolve the authorized enrollment, and check
    // that it matches the record this request is trying to access.
    let _subject = subject.as_str();
}

fn routes() -> Result<Router, world_id_access_token_middleware::ConfigError> {
    let auth = JwtAuth::new(JwtAuthConfig {
        header_name: AUTHORIZATION,
        issuer: "https://pvs.example.com".into(),
        jwks_url: "https://pvs.example.com/.well-known/jwks.json".into(),
        audience: "enrollment-service".into(),
        required_scope: "enrollment:read".into(),
    })?;

    Ok(Router::new()
        .route("/enrollment", get(enrollment))
        .route_layer(middleware::from_fn_with_state(auth, authenticate)))
}
```

The middleware returns `401` for missing or invalid credentials, `403` for
insufficient scope, and `503` when it needs a fresh key set and the JWKS cannot
be loaded. A valid token supplies `Extension<VerifiedSubject>` to downstream
middleware and handlers. The consuming service is responsible for matching
the subject to the target record and applying its existing authorization checks.

For routes that also serve anonymous requests, use
`middleware::from_fn_with_state(auth, authenticate_optional)`. A missing
configured header lets the request through with its existing extensions.
A supplied header goes through the same checks and returns the same errors
as with required authentication. Use
`Option<Extension<VerifiedSubject>>` in handlers on these routes.

Construct `JwtAuth` once for a set of routes that share the same configuration.
Clones share a five-minute JWKS cache. The first request with a recognizable
token header loads the keys. Requests refresh the cache after expiry, with a
two-second fetch deadline and a five-second cooldown on fetch failure. Unknown
key IDs in a fresh cache return `401`. Publish new keys at least one cache
lifetime before issuing tokens with them.
