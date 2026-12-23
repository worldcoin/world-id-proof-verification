# Proof verification client

`Client::verify()` uses its service JWT provider. `JwtAuthProvider::new` uses
an AWS KMS `ECC_NIST_P256` key for ES256 bearer JWTs.
`JwtAuthProvider::new_ml_dsa_65` uses an AWS KMS `ML_DSA_65` key for
ML-DSA-65 bearer JWTs. Both constructors take a KMS client, key ID, and subject.
Each provider signs with the key selected at construction.

`Client::challenge()` requires an integrity token and matching request signer on
every call.

```rust,ignore
let client = Client::new(config, service_jwt_provider)?;
let challenge = client
    .challenge(ChallengeType::Enrollment, &integrity_token, signer)
    .await?;
```

`config.host` is the request origin. `signer` is an `Arc<S>` implementing `Signer`;
its key must match the token's `cnf.jwk`. The signer receives a SHA-256 prehash:
Android returns DER-encoded ECDSA, iOS an App Attest assertion. Orb-tools can
reuse its IntegrityForge token and adapt `sign_digest()` to this interface.

Each call signs the URL and empty body using `attested-request` and attaches its headers.
Signing errors propagate before sending. `config.timeout` bounds HTTP; hardware signers
must bound their own operations. Redirects and automatic retries are disabled.

## One-key stage example

The example generates a request key and five-minute integrity token in memory:

```sh
CI_CANONICAL_REQUEST_SIGNING_PRIVATE_KEY_PATH=/path/to/orb-tools/.keys/ag_priv.pem \
  cargo run -p world-id-proof-verification-client --example signed_challenge
```

Alternatively, `CI_CANONICAL_REQUEST_SIGNING_PRIVATE_KEY` supplies PEM contents.
The default file is `.keys/ag_priv.pem` in the working directory. The key must be
an unencrypted PKCS#8 P-256 CI issuer key. Temporary PEM buffers are zeroized.

The example targets `https://app.stage.orb.worldcoin.org`, using issuer
`ci.attestation.worldcoin.dev`, key ID `test-integrity-kid`, and audience
`app.stage.orb.worldcoin.org`. Its public key must already be trusted by the proxy;
private keys stay with the caller. This issuer helper is example-only.

Validated against `attested-request` and test middleware `0.1.1`, and
`worldcoin/attested-proxy@9b42aae0c1818baa03d6189c447af61fa59810d8`.
Proxy replay storage is disabled: request signatures remain reusable within the
configured freshness window.

## Access token client

`TokenClient` accepts a `ChallengeType` on each challenge request and signs
both the challenge and proof exchange without a service JWT. PVS decides which
stored challenge types can be redeemed at `POST /token` and which grants they
authorize. The initial server configuration enables only `migration_access`.
Access challenge names such as `enrollment_access` can be parsed without a client release.

```rust,ignore
use std::{sync::Arc, time::Duration};
use world_id_proof_verification_client::{ChallengeType, TokenClient, RetryPolicy, TransportConfig};

let transport = TransportConfig::builder()
    .host("https://app.stage.orb.worldcoin.org")
    .timeout(Duration::from_secs(10))
    .connect_timeout(Duration::from_secs(2))
    .pool_max_idle_per_host(4)
    .build()?;
let retries = RetryPolicy::builder()
    .max_attempts(3)
    .initial_backoff(Duration::from_millis(200))
    .max_backoff(Duration::from_secs(2))
    .jitter(true)
    .build()?;
let client = TokenClient::new(transport, Some(retries))?;

let challenge_type: ChallengeType = "migration_access".parse()?;
let challenge = client
    .challenge(challenge_type, &integrity_token, Arc::clone(&signer))
    .await?;
let proof = generate_ownership_proof(&challenge).await?;
let token = client.exchange_token(&challenge, &proof, &integrity_token, signer).await?;
```

For a single attempt, use `TokenClient::new(transport, None)?`.
Use an HTTPS origin. HTTP is accepted only for localhost and loopback IPs.
Challenge and token responses are limited to 16 KiB. An oversized exchange
response requires a new challenge.

Transport defaults are a 30-second HTTP timeout, a 3-second connection timeout
and four idle connections per host. The request signer must bound its own work.
The retry builder defaults to three total attempts, 200 ms initial backoff,
a 2-second cap and jitter disabled.

With a policy, the client retries only a `503` carrying
`needs_new_challenge: false` while the challenge remains live. Each attempt signs
the exact JSON body again. For a fresh challenge, the application owns the delay
and proof regeneration. A missing response also requires a fresh challenge.

```rust,ignore
match client.exchange_token(&challenge, &proof, &integrity_token, signer).await {
    Ok(token) => use_token(token).await,
    Err(error) if error.needs_new_challenge() => {
        if let Some(delay) = error.retry_after() {
            tokio::time::sleep(delay).await;
        }
        // Return control to the caller.
        Err(error)
    }
    Err(error) => Err(error),
}
```
