use std::{collections::HashMap, sync::Arc, time::Duration};

use jwt_simple::prelude::{MLDSA65PublicKey, MLDSAPublicKeyLike};
use reqwest::{header, Client, StatusCode, Url};
use serde::Deserialize;
use serde_json::value::RawValue;
use thiserror::Error;
use tokio::{sync::Mutex, time::Instant};

use super::AuthError;

const CACHE_TTL: Duration = Duration::from_secs(300);
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_JWKS_BYTES: usize = 32 * 1024;

type Keys = HashMap<String, Arc<MLDSA65PublicKey>>;

pub(super) struct Jwks {
    url: Url,
    client: Client,
    cache: Mutex<Cache>,
}

struct Cache {
    keys: Option<Keys>,
    refresh_after: Instant,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Box<RawValue>>,
}

#[derive(Debug, Error)]
enum FetchError {
    #[error("JWKS HTTP transport failed")]
    Transport(#[from] reqwest::Error),
    #[error("JWKS HTTP response returned {0}")]
    Status(StatusCode),
    #[error("JWKS response exceeded the size limit")]
    Size,
    #[error("JWKS response did not contain a valid set of ML-DSA-65 public keys")]
    InvalidSet,
}

impl FetchError {
    fn outcome(&self) -> &'static str {
        match self {
            Self::Transport(error) if error.is_timeout() => "timeout",
            Self::Transport(_) => "transport_error",
            Self::Status(_) => "http_error",
            Self::Size => "oversized",
            Self::InvalidSet => "invalid_set",
        }
    }
}

impl Jwks {
    pub(super) fn new(url: Url) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self {
            url,
            client,
            cache: Mutex::new(Cache {
                keys: None,
                refresh_after: Instant::now(),
            }),
        })
    }

    pub(super) async fn key(&self, kid: &str) -> Result<Arc<MLDSA65PublicKey>, AuthError> {
        // Hold one lock through refresh so concurrent requests share its result.
        let mut cache = self.cache.lock().await;
        if Instant::now() >= cache.refresh_after {
            let started = Instant::now();
            cache.keys = None;
            // Throttle new attempts even if the request doing the fetch is cancelled.
            cache.refresh_after = started + FAILURE_COOLDOWN;
            let result = self.fetch().await;
            let elapsed = started.elapsed().as_secs_f64();
            let (outcome, duration_outcome) = match result {
                Ok(keys) => {
                    cache.keys = Some(keys);
                    cache.refresh_after = Instant::now() + CACHE_TTL;
                    ("success", "success")
                }
                Err(error) => {
                    cache.refresh_after = Instant::now() + FAILURE_COOLDOWN;
                    let outcome = error.outcome();
                    tracing::warn!(%error, outcome, "could not refresh access-token signing keys");
                    (outcome, "failure")
                }
            };
            metrics::counter!("pvs.access_token.jwks.refresh", "outcome" => outcome).increment(1);
            metrics::histogram!(
                "pvs.access_token.jwks.refresh_duration_seconds",
                "histogram" => "distribution",
                "outcome" => duration_outcome,
            )
            .record(elapsed);
        }
        let keys = cache.keys.as_ref().ok_or(AuthError::Unavailable)?;
        keys.get(kid)
            .cloned()
            .ok_or(AuthError::Unauthorized("unknown_kid"))
    }

    async fn fetch(&self) -> Result<Keys, FetchError> {
        let mut response = self
            .client
            .get(self.url.clone())
            .header(header::CACHE_CONTROL, "no-cache")
            .send()
            .await?;
        if response.status() != StatusCode::OK {
            return Err(FetchError::Status(response.status()));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_JWKS_BYTES - body.len() {
                return Err(FetchError::Size);
            }
            body.extend_from_slice(&chunk);
        }
        parse_keys(&body)
    }
}

fn parse_keys(body: &[u8]) -> Result<Keys, FetchError> {
    let set: KeySet = serde_json::from_slice(body).map_err(|_| FetchError::InvalidSet)?;
    let mut keys = HashMap::new();
    for jwk in set.keys {
        let key = MLDSA65PublicKey::from_jwk(jwk.get()).map_err(|_| FetchError::InvalidSet)?;
        let kid = key
            .key_id()
            .as_ref()
            .filter(|kid| !kid.is_empty())
            .ok_or(FetchError::InvalidSet)?;
        if keys.insert(kid.clone(), Arc::new(key)).is_some() {
            return Err(FetchError::InvalidSet);
        }
    }
    if keys.is_empty() {
        return Err(FetchError::InvalidSet);
    }
    Ok(keys)
}
