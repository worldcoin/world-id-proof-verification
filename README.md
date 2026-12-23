![](assets/header.jpg)

# World ID Proof Verification Service

A small HTTP service that verifies **World ID** proofs. The native API verifies
Semaphore inclusion proofs and v4 ownership proofs. The web API verifies v4
ownership proofs for web enrollment. The service uses
[`axum`](https://github.com/tokio-rs/axum) and emits Datadog traces and metrics
through `telemetry-batteries`.

[Native](#native) · [Web](#web) · [Build and run](#build)

## Native

The default deployment mode is `DEPLOYMENT_TYPE=native`.

### Native endpoints

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/api/v1/verify` | Verify a Semaphore inclusion proof against a challenge timestamp. |
| `POST` | `/api/v4/zkp/challenge/{challenge_type}` | Issue a Redis-backed challenge for `enrollment`, `teedi_migration` or a configured `*_access` type. See [challenge request signing](#challenge-request-signing). |
| `POST` | `/token` | Exchange a configured access proof for a five-minute bearer token when the native issuer is configured. |
| `POST` | `/api/v4/verify` | Verify a v4 ownership proof using a challenge UUID. Requires a [service JWT](#authentication). |
| `POST` | `/api/v1/gen` | Generate a test proof when `ENABLE_PROOF_GEN_ENDPOINT=true`. |

### Access grants

`ACCESS_TOKEN_GRANTS` maps native challenge types to permissions. The default
`{}` disables access challenges while a configured issuer still serves discovery
and JWKS. Native staging configures one grant.

```json
{"migration_access":{"audiences":["di-migration-api"],"scopes":["migration"]}}
```

Names must start with a lowercase ASCII letter, end in `_access` and contain
at most 64 lowercase letters, digits or single underscores. Each grant requires
a configured issuer and nonempty lists of distinct audiences and scopes.
PVS sorts both lists, emits `aud` as an array and joins scopes with spaces.
Clients select a challenge type. Permissions come exclusively from the server.

PVS stores a fingerprint of the normalized grant with the nonce. Exchange
requires a new challenge if the fingerprint is absent, the grant changed or
the grant was removed. Reordering entries preserves outstanding challenges.
Roll out support to all replicas before enabling a grant. When revoking a
grant, block the affected traffic until all replicas have the new policy.
Previously signed tokens remain valid until expiry.

### Migration access

Before exposing the native exchange, enforce attestation through `attested-proxy`
for **both** POSTs below, prevent direct origin access and apply edge request and
body limits. PVS relies on the proxy for attestation. No backend service JWT is required for either POST.

1. Request `POST /api/v4/zkp/challenge/migration_access`. Generate the v4 proof
   with the returned nonce and the context derived from the bytes of
   `migration_access` using `FieldElement::from_arbitrary_raw_bytes`.
2. Send `POST /token` with the [native verification envelope](#native-ownership-verification).
   The stored challenge type selects the grant. PVS checks the proof and root,
   atomically redeems the challenge and signs only for the redemption winner.

A successful exchange returns `200` with `Cache-Control: no-store` and
`{"access_token":"<JWT>","token_type":"Bearer","expires_in":300}`.
The JWT carries the verified subject as lowercase 32-byte hex with a `0x`
prefix, `"aud":["di-migration-api"]` and `"scope":"migration"`.
The API authorizes each operation against that subject and scope.

Exchange errors also use `no-store` and include `msg` and `needs_new_challenge`.
Only retry the same proof after a `503` with `needs_new_challenge: false`
while the challenge remains live. Correct invalid evidence before resubmitting.
A wrong challenge type, expiry, replay, uncertain redemption or signing failure
requires a new challenge and proof. Treat missing responses the same way.
See the [Rust client examples](client/README.md) for retry configuration.

During rollback, block migration challenge and exchange traffic at ingress
while keeping issuer metadata and JWKS available for outstanding tokens.

### Access-token issuer

Set `ACCESS_TOKEN_ISSUER` to the canonical HTTPS origin without a trailing slash,
`AWS_REGION` to the KMS region, and `ACCESS_TOKEN_KEYS` to JSON with the
dedicated ML-DSA-65 signing key UUID and its public SPKI PEM. For example,

```json
{"signing_key_alias":"alias/world_id_proof_verification_access_token_signing_ml_dsa_65","active":{"kid":"3bf9929e-7261-46ae-aa58-c266b85a2c39","public_key":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}}
```

Native staging reads this JSON from `application-config.ACCESS_TOKEN_KEYS`.
KMS signs using `signing_key_alias` when configured and the active UUID otherwise.
The JWT and JWKS always use the UUID as `kid`. Keep the alias target in sync
with the active public key. PVS rejects signatures from a mismatched key.

The native service publishes issuer metadata at `GET /.well-known/oauth-authorization-server`
and a public key set at `GET /.well-known/jwks.json`. Allow both GET paths through
the issuer proxy. The service builds the key set at startup. Signing requires
`kms:Sign` with `ML_DSA_SHAKE_256` and `RAW`. The proof exchange supplies a
verified subject and server-authorized audience and scopes to the issuer.

To rotate keys, add a `rotation` object with the next UUID and PEM. Wait until
all replicas publish both keys and consumer caches have refreshed (JWKS max-age
is 300 seconds). Swap the active and rotation objects. Retain the former key for
at least 300 seconds plus permitted clock skew after its last issuance. To roll
back during the overlap, swap the objects again and repeat the retention window.

With stage configuration and signing permission, run
`cargo test --locked --bin world-id-proof-verification kms_signed_access_token_verifies_with_published_jwks -- --ignored`.

Rust services can validate these tokens with the
[Axum access-token middleware](access-token-middleware/README.md).

### Semaphore verification

A client submits a proof and an RFC 3339 challenge timestamp. The service
checks the timestamp before verifying the proof.

1. Rejects timestamps that are in the future (beyond a small clock-skew tolerance).
2. Rejects timestamps older than `RESPONSE_DURATION_SECONDS` (default 300s).
3. Verifies the [Semaphore](https://semaphore.pse.dev/) inclusion proof using
   [`semaphore-rs`](https://crates.io/crates/semaphore-rs).

It responds with one of: `proof_accepted`, `proof_rejected`, `old_timestamp`,
`timestamp_is_in_the_future`, or `wrong_timestamp_format`.

### Native ownership verification

Challenge issuance stores a nonce by UUID in Redis using `SET NX EX`.
`POST /api/v4/verify` looks up that nonce and verifies the proof for the stored
challenge type. After the proof passes, an atomic `GETDEL` consumes the nonce
and lets only the winning request return `200 {"msg":"proof_accepted"}`.
An invalid proof or unaccepted root leaves a valid challenge available until
expiry. Rejected evidence returns `401 {"msg":"proof_rejected"}`. A gateway or
Redis failure returns `503`.

The request body is `{"challenge_id": "<uuid>", "credential_sub": "0x<64 hex>",
"proof": "<base64>"}`, where `proof` is the CBOR encoding of the WIP-103
`OwnershipProof` (walletkit's `OwnershipProof::encode()`) in standard, padded
base64 — ~760 KiB for a real proof. A blob that fails base64 or CBOR decoding
gets a coarse `400`; an oversized body or proof component gets `413`.

### Authentication

Backend callers of the v4 verification endpoints authenticate with a service JWT.
The accepted public keys are configured in `JWT_TRUSTED_KEYS`.

- **Transport.** `Authorization: Bearer <jwt>`.
- **Algorithm.** The JWS protected header must specify `ES256` (P-256) or
  `ML-DSA-65` (RFC 9964). No `kid` is required.
- **Claims.** The verifier requires `sub` (the calling service's name) and
  `exp`. It checks `nbf` and `iat` when present and allows 60 seconds of clock
  skew. The verifier accepts any well-formed `iss` and `aud` values.
- **Validation.** The service uses `jwt-simple` with its `pure-rust` feature
  for bearer signatures and claims. If present, `typ` must be `JWT`,
  `application/jwt`, or a value ending in `+JWT` (case-insensitive).
  Critical extensions and unencoded payloads are unsupported.
- **Identity binding.** `JWT_TRUSTED_KEYS` maps each service name to its
  SPKI public keys. A signature must verify with a key matching both the
  token's `sub` and its `alg`. The verifier determines each key's algorithm at startup.
- **Key rotation.** The required `current` and optional `previous` keys may
  use the same or different algorithms. Deploy the compatible verifier with
  existing keys first. Then load both keys on every affected replica before
  switching the caller's signing key and algorithm. To roll back, switch the
  caller back while both keys are trusted. Remove the old key after its last
  token expires, including the clock-skew allowance.
- **Rejection.** Missing, malformed, wrong-algorithm, unknown-`sub`,
  wrong-signature, expired, or not-yet-valid tokens all get a coarse `401`
  (`{"msg":"unauthorized"}`) that never discloses which check failed; the failure
  class is emitted in structured logs and as a metric tag. A rejected request never touches the
  nonce store, gateway, or verifier.
- **Fail-closed boot.** The service refuses to start unless `JWT_TRUSTED_KEYS`
  configures at least one valid key.

Client-side token minting (e.g. signing via AWS KMS) is the caller's
responsibility and lives outside this service.

### Challenge request signing

The default [stage values](deploy/stage/orb-stage-v2-eu-central-1/values-world-id-proof-verification.yaml)
enable `attested-proxy` for both challenge issuance and token exchange.

When the proxy is enabled, challenge requests must follow its signing profile,
using HTTPS authority `app.stage.orb.worldcoin.org`; unsigned requests are rejected.
Other existing endpoints retain their authentication.
The application binds to loopback to prevent bypassing the proxy. JWKS failures
reject challenges without removing verification traffic. Replay storage is
disabled: signatures can be reused within the 300-second freshness window
(60-second future clock skew).

The Rust client's `challenge(type, token, signer)` signs each request using the
supplied integrity token and matching request key. The stage CI example needs
only the CI issuer private key and generates request credentials in memory. See
[client usage and CI setup](client/README.md).

### Example

```bash
curl -i -X POST http://localhost:8080/api/v1/verify \
  -H 'Content-Type: application/json' \
  -d '{ "challenge": "2026-06-16T12:00:00Z", "...": "proof fields" }'

curl -i http://localhost:8080/health
```

## Web

Set `DEPLOYMENT_TYPE=web` to serve the web API and health probes.

### Web endpoints

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/api/v4/zkp/web-challenge/{challenge_type}` | Issue a signed web challenge for `enrollment` or `teedi_migration`. |
| `POST` | `/api/v4/web/verify` | Verify a web enrollment ownership proof and redeem its challenge. Requires a trusted backend caller JWT. |

### Web challenges

An empty `POST /api/v4/zkp/web-challenge/{challenge_type}` returns `201 Created`
with `{"version":1,"challenge_token":"<compact JWS>"}`. The signed payload
includes the requested `challenge_type` (`enrollment` or `teedi_migration`)
and a fresh `nonce`. The token expires after one hour. Issuance uses KMS and
makes zero nonce-store calls.

For web enrollment, the browser reads `nonce` from the signed payload,
generates the ownership proof for `web|enrollment`, and forwards the original
token as `world_id_challenge_token`.

Set `WEB_CHALLENGE_ALLOWED_ORIGIN` to the browser application's canonical HTTPS origin
(for example, `https://signup.example.com` without a trailing slash) to enable
CORS for `POST /api/v4/zkp/web-challenge/{challenge_type}` and its `OPTIONS` preflight.
The preflight permits the `Content-Type` request header. Leave the setting
unset to serve the endpoint without CORS. This setting applies only in web mode.

### Web ownership verification

`POST /api/v4/web/verify` requires a service JWT whose `sub` is configured in the web
deployment's `JWT_TRUSTED_KEYS` and whose signature matches a
[trusted key for that subject](#authentication).
The JSON request carries `challenge_token` verbatim, `credential_sub` as
canonical field-element hex, and `proof` as standard padded base64 of the
ownership proof CBOR.

The verifier validates the signed enrollment challenge and checks Redis for
a prior claim before decoding and verifying the proof for `web|enrollment`.
After the proof passes, Redis uses its own clock to check expiry and claim the
nonce in one atomic operation. The claim is stored until the signed expiry.
A successful claim returns
`200 {"msg":"proof_accepted","credential_sub":"<verified subject>"}`.
`401` carries `unauthorized` for service auth or `proof_rejected` for rejected
evidence or replay. Malformed input returns `400`, oversized input returns
`413`, and a dependency or capacity failure returns `503`.

### Web signing configuration

Set `WEB_CHALLENGE_ISSUER` to the web deployment's canonical HTTPS origin,
`AWS_REGION` to the signing key's region, `WEB_CHALLENGE_SIGNING_KEY_ID` to its
KMS UUID and `WEB_CHALLENGE_SIGNING_KEY_PUBLIC_KEY` to its SPKI PEM. The active
public key determines the JWS algorithm and the KMS signing permission required.

| KMS key spec | JWS algorithm | KMS signing algorithm (RAW) |
|---|---|---|
| `ECC_NIST_P256` | `ES256` | `ECDSA_SHA_256` |
| `ML_DSA_65` | `ML-DSA-65` | `ML_DSA_SHAKE_256` |

For rotation, deploy dual-algorithm verification first. Keep ES256 active and
configure `WEB_CHALLENGE_SIGNING_KEY_ROTATION_ID` and
`WEB_CHALLENGE_SIGNING_KEY_ROTATION_PUBLIC_KEY` with the ML-DSA-65 UUID and PEM.
Once all verifiers trust both keys and consumers accept challenges up to 8 KiB,
swap the active and rotation pairs to issue ML-DSA-65. Keep the previous key
trusted for one hour after its last issuance. To roll back, swap the pairs back
and retain both keys for the same overlap.

With the web challenge settings and authorized AWS credentials, run the KMS
interoperability check:

```bash
cargo test --locked --bin world-id-proof-verification \
  kms_signed_web_challenge_verifies_locally -- --ignored
```

## Health probes

Both deployment modes serve these probes.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/health` | Return service name and version for liveness. |
| `GET` | `/ready` | Return `200` when Redis answers `PING` and `503` otherwise. |

## Build

Requires a Rust toolchain (the project is built and tested against **Rust 1.98.1**) and the usual
system build dependencies (`build-essential`, `libssl-dev`, `pkg-config`). OpenSSL is built
vendored, so no system OpenSSL dev headers are strictly required at link time.

The v4 ownership verifier uses `world-id-proof`'s `embed-ownership-verifier` feature, whose
build script compiles the bundled Noir ownership circuit. This makes the **Noir toolchain
(`nargo`, v1.0.0-beta.26) a build-time requirement**, and the build fetches the circuit's
Noir dependencies from git, so network access is needed at build time. Install with:

```bash
curl -fsSL https://raw.githubusercontent.com/noir-lang/noirup/main/install -o /tmp/noirup-install.sh
bash /tmp/noirup-install.sh
noirup --version 1.0.0-beta.26
```

```bash
cargo build --release
```

Ownership verification uses `world-id-proof` and `world-id-primitives` **0.22.0**
(ProveKit **1.0.3**, Noir **1.0.0-beta.26**). The HTTP request/response format is
unchanged. Compared with 0.18.0, the ownership circuit removes the public tree-depth
input and changes the signature domain from `WIP103` to `WORLD-ID/WIP-103/SIGN`.
**Proofs and signatures generated for 0.18.0 are incompatible**; the earlier 0.14.0
proof format is also unsupported. Coordinate compatible 0.22.0 prover artifacts
with callers before deployment. Avoid mixed verifier versions during rollout;
rolling back also requires matching the callers' prover version.
`cargo test --release --locked --example verify_bench` checks a real 0.22.0 proof's CBOR
roundtrip, input binding, tamper rejection, and compatibility with the existing size limits.

### Known limitation: ownership verification in debug builds

In debug builds (`cargo run`), a valid ownership proof received over HTTP can panic during
verification and return **503**. ProveKit's debug verifier expects a transcript interaction
`pattern`, but that diagnostic metadata is deliberately omitted when proofs are serialized.
Decoding the normal wire format therefore leaves the pattern empty and triggers an upstream
assertion. For local end-to-end ownership verification, use `cargo run --release`.
The Docker image already uses a release build, where these debug checks are compiled out.

The debug ownership-proof regression test restores the original in-memory pattern after
decoding, so it does not cover this HTTP failure. The release regression test verifies the
serialized proof without restoring metadata. Fixing debug verification is deferred until the
upstream verifier supports absent diagnostic metadata while retaining its cryptographic checks.

## Run

```bash
# Defaults are production-oriented; override via flags or environment variables.
cargo run --release
# binary then listens on 0.0.0.0:8080
```

Configuration is read from CLI flags or environment variables (see `src/cfg/config.rs`):

| Env var                      | Default       | Description                                                  |
|------------------------------|---------------|--------------------------------------------------------------|
| `SRV_ENV`                    | `prod`        | Deployment environment (`prod`, `staging`, `dev`).           |
| `SRV_NAME`                   | crate name    | Service name reported by `/health` and telemetry.            |
| `SRV_VERSION`                | crate version | Service version reported by `/health`.                       |
| `DEPLOYMENT_TYPE`            | `native`      | Selects the native or web API. Both modes serve health probes. |
| `HTTP_ADDR`                  | `0.0.0.0:8080` | HTTP listener address. |
| `DD_AGENT_HOST`              | `127.0.0.1`   | Datadog agent host.                                          |
| `DD_AGENT_PORT`              | `8126`        | Datadog APM trace-intake port.                              |
| `DD_STATSD_PORT`             | `8125`        | DogStatsD metrics port.                                     |
| `RESPONSE_DURATION_SECONDS`  | `300`         | Max accepted age (seconds) of a challenge timestamp.        |
| `RUST_LOG`                   | `info`        | Log level.                                                  |
| `ENABLE_PROOF_GEN_ENDPOINT`  | `false`       | Enable the test-only `POST /api/v1/gen` endpoint in native mode. |
| `REDIS_URL`                  | `redis://127.0.0.1:6379` | Redis connection URL for native nonces and web redemption markers. Supports optional AUTH (`redis://:password@host`) and TLS (`rediss://`). |
| `REDIS_COMMAND_TIMEOUT_MS`   | `2000`        | Per-command (and connect) Redis deadline, in ms. Bounds how long a slow/unreachable Redis blocks a request before it **fails closed**. |
| `GATEWAY_URL`                | — (required)  | Base URL of the World ID gateway exposing `GET /is-valid-root`. **No default** — the service refuses to start if unset. Must point at a real gateway, not this service's own bind port (`8080`). |
| `GATEWAY_TIMEOUT`            | `2s`          | Per-request deadline for the gateway call (humantime, e.g. `2s`, `500ms`). |
| `JWT_TRUSTED_KEYS`           | — (required)  | Trusted P-256 or ML-DSA-65 keys for backend callers of the ownership verification routes. Maps each service name (`sub`) to `{"current": "<PEM SPKI>", "previous"?: "<PEM SPKI>"}` in JSON. Validated at startup. See [Authentication](#authentication). |

A Datadog agent is expected at `DD_AGENT_HOST` for telemetry export.

## Local development

Bring up Redis using the provided Compose file, which exposes it on localhost
port 6380. Copy `env.local.example` to `env.local` to configure the Rust service
with the matching `REDIS_URL`. Load this configuration through direnv before
starting the service; `.envrc` reads `env.local`. Compose starts Redis but does
not load configuration into a separately launched Rust process.

```bash
cp env.local.example env.local
docker compose up -d redis      # start Redis (published on 6380)
docker compose ps               # confirm it is healthy
docker compose down             # stop and remove it when done
```

## Test

```bash
cargo test
```

Some nonce-store tests need a live Redis. Start it first (the tests default to
`redis://127.0.0.1:6380`, matching the Compose port); set `REDIS_URL` to point
elsewhere:

```bash
docker compose up -d redis
cargo test
```

CI runs a Redis service container on the same port, so these tests execute on
every build.

## Lint

CI enforces formatting and a zero-warnings clippy bar. Run the same checks locally:

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
```

## Supply chain

Dependencies are audited (`cargo audit`) and policy-checked (`cargo deny check`, see `deny.toml`)
in CI. The `semaphore-rs` crate — which performs the actual proof verification — is pinned to an
exact version so the cryptographic verification path cannot float across releases.

## Container

```bash
docker build -t world-id-proof-verification .
```

To build a PR branch for stage testing, open a non-draft PR from a branch in
this repository. After the existing CI checks pass, **Build PR image for stage
(manual approval)** waits for approval of the `stage-manual` environment.
In the PR's **CI** run, choose **Review deployments**, select `stage-manual`,
and approve when ready to test. No workflow inputs or merge to `main` are needed.
Fork PRs cannot publish images or push pins.

Configure `stage-manual` under **Settings > Environments** with the six
users in `.github/CODEOWNERS` as required reviewers, self-review allowed,
admin bypass disabled, and no deployment branch restrictions
(PR runs use pull-request refs).
An environment name alone does not enforce approval; required reviewers
must be configured before running this workflow. Keep this reviewer list
in sync when code owners change. One code owner's approval releases the job.

The approved job builds the exact PR head commit and publishes
`ghcr.io/worldcoin/world-id-proof-verification:<pr-head-sha>`, leaving `latest`
unchanged. After successful publication, **Pin PR image for stage** pushes a
`chore(stage): pin ...` commit updating only the stage application image.
The pin references the built commit, not the later pin commit. If the PR branch
changes during the build, the pin push fails; use the newer commit's CI run.

To deploy it for testing, configure the stage ArgoCD application to read that
branch and its
`deploy/stage/orb-stage-v2-eu-central-1/values-world-id-proof-verification.yaml`
values file. The workflow does not change ArgoCD's target revision.

## License

[MIT](./LICENSE)
