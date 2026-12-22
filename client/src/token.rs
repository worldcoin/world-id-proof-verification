use std::{sync::Arc, time::Duration};

use crate::client::{ChallengeError, read_attested_response, request_challenge, sign_attested};
use api_types::{ChallengeResponse, ChallengeType, TokenError, TokenResponse, VerificationRequest};
use attested_request::sign::Signer;
use rand::Rng;
use reqwest::{StatusCode, Url};

const TOKEN_PATH: &str = "/token";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("host must be an HTTPS origin or a local HTTP origin")]
    InvalidHost,
    #[error("timeout and connect timeout must be nonzero")]
    InvalidTimeout,
    #[error("retry policy requires attempts >= 2 and 0 < initial backoff <= maximum backoff")]
    InvalidRetryPolicy,
    #[error("failed to build HTTP client: {0}")]
    Http(#[from] reqwest::Error),
}

#[derive(Clone, Debug)]
pub struct TransportConfig {
    host: Url,
    timeout: Duration,
    connect_timeout: Duration,
    pool_max_idle_per_host: usize,
}

#[derive(Default)]
pub struct TransportConfigBuilder {
    host: Option<String>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    pool_max_idle_per_host: Option<usize>,
}

impl TransportConfig {
    pub fn builder() -> TransportConfigBuilder {
        TransportConfigBuilder::default()
    }
}

impl TransportConfigBuilder {
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }
    pub fn pool_max_idle_per_host(mut self, size: usize) -> Self {
        self.pool_max_idle_per_host = Some(size);
        self
    }
    pub fn build(self) -> Result<TransportConfig, ConfigError> {
        let host = Url::parse(self.host.as_deref().ok_or(ConfigError::InvalidHost)?)
            .map_err(|_| ConfigError::InvalidHost)?;
        let name = host.host_str().ok_or(ConfigError::InvalidHost)?;
        let local = matches!(name, "localhost" | "[::1]")
            || name
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !(host.scheme() == "https" || (host.scheme() == "http" && local))
            || host.path() != "/"
            || host.query().is_some()
            || host.fragment().is_some()
            || !host.username().is_empty()
            || host.password().is_some()
        {
            return Err(ConfigError::InvalidHost);
        }
        let timeout = self.timeout.unwrap_or(Duration::from_secs(30));
        let connect_timeout = self.connect_timeout.unwrap_or(Duration::from_secs(3));
        if timeout.is_zero() || connect_timeout.is_zero() {
            return Err(ConfigError::InvalidTimeout);
        }
        Ok(TransportConfig {
            host,
            timeout,
            connect_timeout,
            pool_max_idle_per_host: self.pool_max_idle_per_host.unwrap_or(4),
        })
    }
}

#[derive(Clone, Debug)]
pub struct RetryPolicy {
    max_attempts: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
    jitter: bool,
}

#[derive(Default)]
pub struct RetryPolicyBuilder {
    max_attempts: Option<u32>,
    initial_backoff: Option<Duration>,
    max_backoff: Option<Duration>,
    jitter: bool,
}

impl RetryPolicy {
    pub fn builder() -> RetryPolicyBuilder {
        RetryPolicyBuilder::default()
    }
    fn delay(&self, attempt: u32) -> Duration {
        let factor = 1u32 << (attempt - 1).min(31);
        let ceiling = self
            .initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff);
        if self.jitter {
            rand::thread_rng().gen_range(Duration::ZERO..=ceiling)
        } else {
            ceiling
        }
    }
}

impl RetryPolicyBuilder {
    pub fn max_attempts(mut self, value: u32) -> Self {
        self.max_attempts = Some(value);
        self
    }
    pub fn initial_backoff(mut self, value: Duration) -> Self {
        self.initial_backoff = Some(value);
        self
    }
    pub fn max_backoff(mut self, value: Duration) -> Self {
        self.max_backoff = Some(value);
        self
    }
    pub fn jitter(mut self, value: bool) -> Self {
        self.jitter = value;
        self
    }
    pub fn build(self) -> Result<RetryPolicy, ConfigError> {
        let max_attempts = self.max_attempts.unwrap_or(3);
        let initial_backoff = self.initial_backoff.unwrap_or(Duration::from_millis(200));
        let max_backoff = self.max_backoff.unwrap_or(Duration::from_secs(2));
        if max_attempts < 2 || initial_backoff.is_zero() || initial_backoff > max_backoff {
            return Err(ConfigError::InvalidRetryPolicy);
        }
        Ok(RetryPolicy {
            max_attempts,
            initial_backoff,
            max_backoff,
            jitter: self.jitter,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TokenClientError {
    #[error(transparent)]
    Challenge(#[from] ChallengeError),
    #[error("exchange outcome unknown: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("PVS returned {status}")]
    Response {
        status: StatusCode,
        msg: String,
        needs_new_challenge: bool,
        retry_after: Option<Duration>,
    },
    #[error("token response exceeded the size limit")]
    ResponseTooLarge,
    #[error("PVS returned an invalid response: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("challenge expired before exchange")]
    ExpiredChallenge,
    #[error("returned challenge type differs from requested type")]
    WrongChallengeType,
    #[error("request challenge ID differs from issued challenge")]
    ChallengeMismatch,
}

impl TokenClientError {
    /// Suggested delay before starting over. The caller owns proof regeneration.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Response { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
    /// Unknown exchange outcomes require starting over.
    pub fn needs_new_challenge(&self) -> bool {
        match self {
            Self::Response {
                needs_new_challenge,
                ..
            } => *needs_new_challenge,
            _ => true,
        }
    }
}

/// Requests attested challenges and exchanges proofs for server-authorized grants.
pub struct TokenClient {
    http: reqwest::Client,
    host: Url,
    retry_policy: Option<RetryPolicy>,
}

impl TokenClient {
    pub fn new(
        transport: TransportConfig,
        retry_policy: Option<RetryPolicy>,
    ) -> Result<Self, ConfigError> {
        let http = reqwest::Client::builder()
            .timeout(transport.timeout)
            .connect_timeout(transport.connect_timeout)
            .pool_max_idle_per_host(transport.pool_max_idle_per_host)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self {
            http,
            host: transport.host,
            retry_policy,
        })
    }

    pub async fn challenge<S>(
        &self,
        challenge_type: ChallengeType,
        integrity_token: &str,
        signer: Arc<S>,
    ) -> Result<ChallengeResponse, TokenClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let challenge = request_challenge(
            &self.http,
            &self.host,
            challenge_type.clone(),
            integrity_token,
            signer,
        )
        .await?;
        if challenge.challenge_type != challenge_type {
            return Err(TokenClientError::WrongChallengeType);
        }
        Ok(challenge)
    }

    /// Signs every exchange attempt. Only an explicit replayable 503 can trigger a retry.
    pub async fn exchange_token<S>(
        &self,
        challenge: &ChallengeResponse,
        proof: &VerificationRequest,
        integrity_token: &str,
        signer: Arc<S>,
    ) -> Result<TokenResponse, TokenClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        if challenge.challenge_id != proof.challenge_id {
            return Err(TokenClientError::ChallengeMismatch);
        }
        let attempts = self
            .retry_policy
            .as_ref()
            .map_or(1, |policy| policy.max_attempts);
        for attempt in 1..=attempts {
            if challenge.expires_at <= chrono::Utc::now() {
                return Err(TokenClientError::ExpiredChallenge);
            }
            let mut url = self.host.clone();
            url.set_path(TOKEN_PATH);
            let request = self.http.post(url).json(proof).build()?;
            let signed = sign_attested(request, integrity_token, Arc::clone(&signer)).await?;
            let response = self.http.execute(signed).await?;
            let status = response.status();
            let body = read_attested_response(response)
                .await?
                .ok_or(TokenClientError::ResponseTooLarge)?;
            if status == StatusCode::OK {
                return Ok(serde_json::from_slice(&body)?);
            }
            let mut error = response_error(status, &body);
            let Some(policy) = &self.retry_policy else {
                return Err(error);
            };
            let delay = policy.delay(attempt);
            if let TokenClientError::Response {
                needs_new_challenge: true,
                retry_after,
                ..
            } = &mut error
            {
                *retry_after = Some(delay);
                return Err(error);
            }
            if status != StatusCode::SERVICE_UNAVAILABLE || attempt == attempts {
                return Err(error);
            }
            let remaining = (challenge.expires_at - chrono::Utc::now())
                .to_std()
                .unwrap_or_default();
            if delay >= remaining {
                return Err(error);
            }
            tokio::time::sleep(delay).await;
        }
        unreachable!()
    }
}

fn response_error(status: StatusCode, body: &[u8]) -> TokenClientError {
    match serde_json::from_slice::<TokenError>(body) {
        Ok(error)
            if matches!(
                error.msg.as_str(),
                "malformed_request"
                    | "request_too_large"
                    | "proof_rejected"
                    | "service_unavailable"
            ) =>
        {
            TokenClientError::Response {
                status,
                msg: error.msg,
                needs_new_challenge: error.needs_new_challenge,
                retry_after: None,
            }
        }
        _ => TokenClientError::Response {
            status,
            msg: "unexpected response".into(),
            needs_new_challenge: true,
            retry_after: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_only_allowed_on_loopback() {
        for origin in [
            "https://example.test",
            "http://localhost:8000",
            "http://127.0.0.1",
            "http://[::1]",
        ] {
            TransportConfig::builder().host(origin).build().unwrap();
        }
        for origin in [
            "http://example.test",
            "http://localhost.example.test",
            "http://192.168.0.1",
            "http://[::]",
            "ftp://localhost",
        ] {
            assert!(
                matches!(
                    TransportConfig::builder().host(origin).build(),
                    Err(ConfigError::InvalidHost)
                ),
                "{origin}"
            );
        }
    }

    #[test]
    fn configuration_rejects_invalid_values() {
        assert!(matches!(
            TransportConfig::builder()
                .host("https://example.test/path")
                .build(),
            Err(ConfigError::InvalidHost)
        ));
        assert!(matches!(
            TransportConfig::builder()
                .host("https://example.test")
                .timeout(Duration::ZERO)
                .build(),
            Err(ConfigError::InvalidTimeout)
        ));
        assert!(matches!(
            RetryPolicy::builder().max_attempts(1).build(),
            Err(ConfigError::InvalidRetryPolicy)
        ));
    }

    #[test]
    fn backoff_grows_until_capped() {
        let policy = RetryPolicy::builder()
            .initial_backoff(Duration::from_millis(100))
            .max_backoff(Duration::from_millis(300))
            .build()
            .unwrap();
        assert_eq!(policy.delay(1), Duration::from_millis(100));
        assert_eq!(policy.delay(2), Duration::from_millis(200));
        assert_eq!(policy.delay(3), Duration::from_millis(300));
    }

    #[test]
    fn recovery_indicator_fails_closed_for_unknown_errors() {
        assert!(response_error(StatusCode::SERVICE_UNAVAILABLE, b"").needs_new_challenge());
        assert!(TokenClientError::ExpiredChallenge.needs_new_challenge());
        assert!(
            !TokenClientError::Response {
                status: StatusCode::SERVICE_UNAVAILABLE,
                msg: "service_unavailable".into(),
                needs_new_challenge: false,
                retry_after: None
            }
            .needs_new_challenge()
        );
    }
}
