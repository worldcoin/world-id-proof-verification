use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use crate::services::access_token_grants::AccessTokenGrants;
use axum::http::HeaderValue;
use clap::{Parser, ValueEnum};
use reqwest::Url;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum DeploymentType {
    #[default]
    Native,
    Web,
}

fn parse_https_origin(value: &str) -> Result<String, &'static str> {
    let url = Url::parse(value).map_err(|_| "expected a canonical HTTPS origin")?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != value {
        return Err("expected a canonical HTTPS origin");
    }
    Ok(value.to_string())
}

fn parse_challenge_origin(value: &str) -> Result<HeaderValue, &'static str> {
    HeaderValue::try_from(parse_https_origin(value)?)
        .map_err(|_| "expected a canonical HTTPS origin")
}

/// A struct representing the configuration options for the proof verification service.
///
/// The `Config` struct contains the following fields:
///
/// * `srv_env`: A `String` representing the environment in which the service is running (e.g. "prod", "staging", "dev").
/// * `srv_name`: A `String` representing the name of the service.
/// * `srv_version`: A `String` representing the version of the service.
/// * `dd_agent_host`: A `String` representing the hostname or IP address of the Datadog agent.
/// * `dd_agent_port`: A `String` representing the Datadog Agent APM trace-intake port.
/// * `dd_statsd_port`: A `String` representing the DogStatsD metrics port.
/// * `response_duration_seconds`: An `i64` representing the maximum accepted age (in seconds) of a challenge timestamp.
/// * `verification_concurrency`: A `NonZeroUsize` bounding how many ZK proof verifications run concurrently.
/// * `rust_log`: A `String` representing the log level for the Rust logging system.
/// * `enable_proof_gen_endpoint`: A `bool` toggling the staging/test-only proof-generation endpoint.
/// * `redis_url`: A `String` Redis connection URL for the single-use nonce store (`redis://` or `rediss://`, optional AUTH).
/// * `redis_command_timeout_ms`: A `u64` bounding each Redis command and the initial connect, in milliseconds.
/// * `challenge_ttl`: A `Duration` challenge lifetime; the Redis key TTL at issuance, humantime-parsed (default "10m").
/// * `gateway_url`: A `String` base URL of the World ID gateway exposing `GET /is-valid-root` (required; no default).
/// * `gateway_timeout`: A `Duration` bounding each gateway request, parsed from a humantime string (e.g. "2s").
/// * `max_body_bytes`: A `bytesize::ByteSize` hard ceiling on request body size, enforced before the body is buffered/parsed.
/// * `verify_timeout`: A `Duration` bounding the CPU-pool ZK verification call, humantime-parsed (default "5s").
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use world_id_proof_verification::cfg::config::Config;
///
/// let config = Config {
///     http_addr: "0.0.0.0:8080".parse().unwrap(),
///     srv_env: "prod".to_string(),
///     srv_name: "world-id-proof-verification".to_string(),
///     srv_version: "1.0.0".to_string(),
///     deployment_type: Default::default(),
///     web_challenge_issuer: None,
///     web_challenge_allowed_origin: None,
///     web_challenge_signing_key_id: None,
///     web_challenge_signing_key_public_key: None,
///     web_challenge_signing_key_rotation_id: None,
///     web_challenge_signing_key_rotation_public_key: None,
///     access_token_issuer: None,
///     access_token_keys: None,
///     access_token_grants: Default::default(),
///     dd_agent_host: "localhost".to_string(),
///     dd_agent_port: "8126".to_string(),
///     dd_statsd_port: "8125".to_string(),
///     response_duration_seconds: 300,
///     verification_concurrency: std::num::NonZeroUsize::new(2).unwrap(),
///     rust_log: "info".to_string(),
///     enable_proof_gen_endpoint: false,
///     redis_url: "redis://127.0.0.1:6379".to_string(),
///     redis_command_timeout_ms: 2000,
///     challenge_ttl: Duration::from_secs(600),
///     gateway_url: "https://gateway.example.com".to_string(),
///     gateway_timeout: Duration::from_secs(2),
///     jwt_trusted_keys: r#"{"svc":{"current":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}}"#.to_string(),
///     max_body_bytes: bytesize::ByteSize::mib(1),
///     verify_timeout: Duration::from_secs(5),
/// };
/// assert_eq!(config.srv_env, "prod");
/// assert_eq!(config.srv_name, "world-id-proof-verification");
/// assert_eq!(config.srv_version, "1.0.0");
/// assert_eq!(config.dd_agent_host, "localhost");
/// assert_eq!(config.dd_agent_port, "8126");
/// assert_eq!(config.dd_statsd_port, "8125");
/// assert_eq!(config.response_duration_seconds, 300);
/// assert_eq!(config.verification_concurrency.get(), 2);
/// assert_eq!(config.rust_log, "info");
/// assert_eq!(config.enable_proof_gen_endpoint, false);
/// assert_eq!(config.redis_url, "redis://127.0.0.1:6379");
/// assert_eq!(config.redis_command_timeout_ms, 2000);
/// assert_eq!(config.challenge_ttl, Duration::from_secs(600));
/// assert_eq!(config.gateway_url, "https://gateway.example.com");
/// assert_eq!(config.gateway_timeout, Duration::from_secs(2));
/// assert!(config.jwt_trusted_keys.contains("svc"));
/// ```
#[derive(Clone, Debug, Parser)]
pub struct Config {
    /// HTTP listener address; bind to loopback behind attested-proxy.
    #[arg(long, env, default_value = "0.0.0.0:8080")]
    pub http_addr: SocketAddr,
    #[arg(long, env, default_value = "prod")]
    pub srv_env: String,
    #[arg(long, env, default_value = option_env!("CARGO_PKG_NAME"))]
    pub srv_name: String,
    #[arg(long, env, default_value = option_env!("CARGO_PKG_VERSION"))]
    pub srv_version: String,
    #[arg(long, env, value_enum, default_value = "native")]
    pub deployment_type: DeploymentType,
    /// HTTPS origin of the native access-token issuer.
    #[arg(long, env, requires = "access_token_keys", value_parser = parse_https_origin)]
    pub access_token_issuer: Option<String>,
    /// Active and optional rotation KMS UUID and SPKI PEM pairs as JSON.
    #[arg(long, env, requires = "access_token_issuer")]
    pub access_token_keys: Option<String>,
    /// JSON mapping native access challenge names to audiences and scopes.
    #[arg(long, env, default_value = "{}")]
    pub access_token_grants: AccessTokenGrants,
    /// Canonical public HTTPS origin used as the signed web challenge issuer.
    #[arg(long, env, required_if_eq("deployment_type", "web"), value_parser = parse_https_origin)]
    pub web_challenge_issuer: Option<String>,
    /// Canonical HTTPS browser origin allowed to read web challenge responses.
    #[arg(long, env, value_parser = parse_challenge_origin)]
    pub web_challenge_allowed_origin: Option<HeaderValue>,
    /// Immutable KMS key UUID, used both to sign and as the protected JWS kid.
    #[arg(long, env, required_if_eq("deployment_type", "web"))]
    pub web_challenge_signing_key_id: Option<Uuid>,
    /// P-256 or ML-DSA-65 SPKI PEM public key for the active KMS signing key.
    #[arg(
        long,
        env,
        required_if_eq("deployment_type", "web"),
        allow_hyphen_values = true
    )]
    pub web_challenge_signing_key_public_key: Option<String>,
    /// Additional KMS key UUID trusted during web signing key rotation.
    #[arg(long, env, requires = "web_challenge_signing_key_rotation_public_key")]
    pub web_challenge_signing_key_rotation_id: Option<Uuid>,
    /// P-256 or ML-DSA-65 SPKI PEM public key for the rotation key ID.
    #[arg(
        long,
        env,
        requires = "web_challenge_signing_key_rotation_id",
        allow_hyphen_values = true
    )]
    pub web_challenge_signing_key_rotation_public_key: Option<String>,
    #[arg(long, env, default_value = "127.0.0.1")]
    pub dd_agent_host: String,
    /// Datadog Agent APM trace-intake port (used for spans/traces).
    #[arg(long, env, default_value = "8126")]
    pub dd_agent_port: String,
    /// DogStatsD metrics port. Metrics go here, not to the trace port.
    #[arg(long, env, default_value = "8125")]
    pub dd_statsd_port: String,
    #[arg(long, env, value_parser = clap::value_parser!(i64).range(1..), default_value = "300")]
    pub response_duration_seconds: i64,
    /// Max concurrent ZK verifications; bounds CPU so a flood can't starve the
    /// runtime. Raise per deployment for higher throughput.
    #[arg(long, env, default_value = "2")]
    pub verification_concurrency: NonZeroUsize,
    #[arg(long, env, default_value = "info")]
    pub rust_log: String,
    #[arg(long, env, default_value = "false")]
    pub enable_proof_gen_endpoint: bool,
    /// Nonce-store Redis URL; carries scheme, optional AUTH and TLS (`rediss://`).
    #[arg(long, env, default_value = "redis://127.0.0.1:6379")]
    pub redis_url: String,
    /// Per-command and connect deadline for Redis, in milliseconds.
    #[arg(long, env, value_parser = clap::value_parser!(u64).range(1..), default_value = "2000")]
    pub redis_command_timeout_ms: u64,
    /// Challenge lifetime, applied as the Redis key TTL at issuance. Parsed from
    /// a humantime string (e.g. "10m", "600s"). The stored `expires_at` is
    /// advisory; this TTL is the authority.
    #[arg(long, env, value_parser = humantime::parse_duration, default_value = "10m")]
    pub challenge_ttl: Duration,
    /// Base URL of the World ID gateway exposing `GET /is-valid-root`, the
    /// source of truth for accepted Merkle roots.
    #[arg(long, env)]
    pub gateway_url: String,
    /// Per-request deadline for the gateway call, as a humantime string (e.g. "2s", "500ms").
    #[arg(long, env, value_parser = humantime::parse_duration, default_value = "2s")]
    pub gateway_timeout: Duration,
    /// Trusted P-256 or ML-DSA-65 public keys for the ownership verification
    /// routes, as JSON `{"svc":{"current":"<PEM SPKI>","previous"?:"<PEM SPKI>"}}`.
    /// Required and validated at startup.
    #[arg(long, env)]
    pub jwt_trusted_keys: String,
    /// Hard ceiling on request body size, enforced before the body is fully
    /// buffered or parsed. A real ownership proof measured on staging is
    /// 760,619 bytes base64, so 1 MiB leaves ~28% headroom. Accepts a plain
    /// byte count or a human-readable size (e.g. "512KiB", "1MB").
    #[arg(long, env, value_parser = clap::value_parser!(bytesize::ByteSize), default_value = "1 MiB")]
    pub max_body_bytes: bytesize::ByteSize,
    /// Deadline for the CPU-pool ZK verification call, humantime-parsed.
    #[arg(long, env, value_parser = humantime::parse_duration, default_value = "5s")]
    pub verify_timeout: Duration,
}

pub const TREE_DEPTH: usize = 30;

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn web_deployment_requires_issuer_and_signing_key_pair() {
        let args = [
            "svc",
            "--gateway-url",
            "http://gateway.test",
            "--jwt-trusted-keys",
            "{}",
        ];
        let native = Config::try_parse_from(args).unwrap();
        assert_eq!(native.deployment_type, DeploymentType::Native);
        assert!(native.web_challenge_issuer.is_none());
        assert!(native.web_challenge_signing_key_id.is_none());
        assert!(native.web_challenge_signing_key_public_key.is_none());
        assert_eq!(
            Config::try_parse_from(args.into_iter().chain(["--deployment-type", "unknown"]))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidValue
        );

        let web_args = args.into_iter().chain(["--deployment-type", "web"]);
        let issuer = ["--web-challenge-issuer", "https://web-verifier.example.org"];
        let key = [
            "--web-challenge-signing-key-id",
            "b192fbaa-1a54-4b54-a4b3-c04488a3a624",
        ];
        for incomplete in [issuer, key] {
            assert_eq!(
                Config::try_parse_from(web_args.clone().chain(incomplete))
                    .unwrap_err()
                    .kind(),
                ErrorKind::MissingRequiredArgument
            );
        }

        let web_args = web_args.chain(issuer).chain(key);
        assert_eq!(
            Config::try_parse_from(web_args.clone()).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        let public_key = [
            "--web-challenge-signing-key-public-key",
            "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----",
        ];
        let web_args = web_args.chain(public_key);
        let web = Config::try_parse_from(web_args.clone()).unwrap();
        assert_eq!(web.deployment_type, DeploymentType::Web);
        assert_eq!(web.web_challenge_issuer.as_deref(), Some(issuer[1]));
        assert_eq!(
            web.web_challenge_signing_key_id.unwrap().to_string(),
            key[1]
        );
        assert_eq!(
            web.web_challenge_signing_key_public_key.as_deref(),
            Some(public_key[1])
        );

        let rotation_id = [
            "--web-challenge-signing-key-rotation-id",
            "19412113-2e93-445e-bf11-a70c65f082e8",
        ];
        let rotation_public_key = [
            "--web-challenge-signing-key-rotation-public-key",
            "-----BEGIN PUBLIC KEY-----\nrotation\n-----END PUBLIC KEY-----",
        ];
        for incomplete in [rotation_id, rotation_public_key] {
            assert_eq!(
                Config::try_parse_from(web_args.clone().chain(incomplete))
                    .unwrap_err()
                    .kind(),
                ErrorKind::MissingRequiredArgument
            );
        }
        let web =
            Config::try_parse_from(web_args.chain(rotation_id).chain(rotation_public_key)).unwrap();
        assert_eq!(
            web.web_challenge_signing_key_rotation_id
                .unwrap()
                .to_string(),
            rotation_id[1]
        );
        assert_eq!(
            web.web_challenge_signing_key_rotation_public_key.as_deref(),
            Some(rotation_public_key[1])
        );
    }

    #[test]
    fn web_issuer_requires_a_canonical_https_origin() {
        for invalid in [
            "http://web-verifier.example.org",
            "https://web-verifier.example.org/enrollment",
            "https://user@web-verifier.example.org",
            "https://web-verifier.example.org?q=1",
        ] {
            assert!(parse_https_origin(invalid).is_err());
        }
    }

    #[test]
    fn web_challenge_allowed_origin_is_optional_and_validated() {
        let args = [
            "svc",
            "--gateway-url",
            "http://gateway.test",
            "--jwt-trusted-keys",
            "{}",
        ];
        let args = args.into_iter().chain(["--web-challenge-allowed-origin"]);
        let origin = "https://signup.example.org";
        let config = Config::try_parse_from(args.clone().chain([origin])).unwrap();
        assert_eq!(
            config.web_challenge_allowed_origin,
            Some(HeaderValue::from_static(origin))
        );

        for invalid in [
            "",
            "*",
            "null",
            "http://signup.example.org",
            "https://signup.example.org/",
            "https://signup.example.org:443",
            "https://Signup.example.org",
            "https://signup.example.org,https://other.example.org",
        ] {
            assert_eq!(
                Config::try_parse_from(args.clone().chain([invalid]))
                    .unwrap_err()
                    .kind(),
                ErrorKind::ValueValidation
            );
        }
    }

    #[test]
    fn http_listener_preserves_default_and_supports_loopback() {
        let args = [
            "svc",
            "--gateway-url",
            "http://gateway.test",
            "--jwt-trusted-keys",
            "{}",
        ];
        let default = Config::try_parse_from(args).unwrap();
        assert_eq!(default.http_addr, "0.0.0.0:8080".parse().unwrap());
        let cfg = Config::try_parse_from(args.into_iter().chain(["--http-addr", "127.0.0.1:8000"]))
            .unwrap();
        assert_eq!(cfg.http_addr, "127.0.0.1:8000".parse().unwrap());
        assert!(
            Config::try_parse_from(args.into_iter().chain(["--http-addr", "invalid"])).is_err()
        );
    }
}
