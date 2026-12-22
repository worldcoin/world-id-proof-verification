#![doc = include_str!("../README.md")]

use std::{collections::HashSet, sync::Arc};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jwt_simple::{
    prelude::{
        Clock, Duration, MLDSA65PublicKey, MLDSAPublicKeyLike, Token, UnixTimeStamp,
        VerificationOptions,
    },
    JWTError,
};
use reqwest::Url;
use serde::Deserialize;
use thiserror::Error;

mod jwks;

#[cfg(test)]
mod tests;

use jwks::Jwks;

const TOKEN_TYPE: &str = "world-id-access-v1+jwt";
const ALGORITHM: &str = "ML-DSA-65";
const DEFAULT_CLOCK_SKEW_SECS: u16 = 5;
// Allow the issuer's 4 KiB KMS signing input plus the encoded ML-DSA-65 signature.
const MAX_TOKEN_BYTES: usize = 9 * 1024;

/// Trusted configuration for routes that require the same audience and scope.
pub struct JwtAuthConfig {
    pub header_name: HeaderName,
    pub issuer: String,
    pub jwks_url: String,
    pub audience: String,
    pub required_scope: String,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("expected the issuer to be a canonical HTTPS origin")]
    Issuer,
    #[error("expected an absolute HTTPS JWKS URL without credentials or a fragment")]
    JwksUrl,
    #[error("expected an exact audience and a single required scope")]
    Grant,
    #[error("could not initialize the JWKS HTTP client")]
    Client(#[source] reqwest::Error),
}

/// Cloneable Axum middleware state. Clones share the same JWKS cache.
#[derive(Clone)]
pub struct JwtAuth(Arc<AuthState>);

struct AuthState {
    header_name: HeaderName,
    required_scope: String,
    verification: VerificationOptions,
    jwks: Jwks,
}

/// The authenticated JWT subject, available as an Axum request extension.
#[derive(Clone)]
pub struct VerifiedSubject(String);

impl VerifiedSubject {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Deserialize)]
struct Grants {
    scope: Option<String>,
}

#[derive(Debug)]
enum AuthError {
    Unauthorized(&'static str),
    InsufficientScope,
    Unavailable,
}

impl From<jwt_simple::Error> for AuthError {
    fn from(error: jwt_simple::Error) -> Self {
        use JWTError::*;
        let reason = match error.downcast_ref::<JWTError>() {
            Some(ClockDrift | TokenNotValidYet | TokenHasExpired) => "invalid_time",
            Some(RequiredIssuerMissing | RequiredIssuerMismatch) => "wrong_issuer",
            Some(RequiredAudienceMissing | RequiredAudienceMismatch) => "wrong_audience",
            _ => "verification_failed",
        };
        Self::Unauthorized(reason)
    }
}

impl JwtAuth {
    /// Creates a verifier with five seconds of activation skew. Keys are fetched on demand.
    pub fn new(config: JwtAuthConfig) -> Result<Self, ConfigError> {
        Self::new_with_clock_skew_secs(config, DEFAULT_CLOCK_SKEW_SECS)
    }

    /// Allows `iat` and `nbf` to be up to `seconds` in the future. Zero disables
    /// the allowance. Tokens always expire at the signed `exp`.
    pub fn new_with_clock_skew_secs(
        config: JwtAuthConfig,
        seconds: u16,
    ) -> Result<Self, ConfigError> {
        let issuer = Url::parse(&config.issuer).map_err(|_| ConfigError::Issuer)?;
        if issuer.scheme() != "https" || issuer.origin().ascii_serialization() != config.issuer {
            return Err(ConfigError::Issuer);
        }

        let jwks_url = Url::parse(&config.jwks_url).map_err(|_| ConfigError::JwksUrl)?;
        if jwks_url.scheme() != "https"
            || !jwks_url.username().is_empty()
            || jwks_url.password().is_some()
            || jwks_url.fragment().is_some()
        {
            return Err(ConfigError::JwksUrl);
        }
        if !valid_grant(&config.audience) || !valid_grant(&config.required_scope) {
            return Err(ConfigError::Grant);
        }

        Ok(Self(Arc::new(AuthState {
            header_name: config.header_name,
            required_scope: config.required_scope,
            verification: VerificationOptions {
                allowed_issuers: Some(HashSet::from([config.issuer])),
                allowed_audiences: Some(HashSet::from([config.audience])),
                time_tolerance: Some(Duration::from_secs(seconds.into())),
                max_token_length: Some(MAX_TOKEN_BYTES),
                ..Default::default()
            },
            jwks: Jwks::new(jwks_url).map_err(ConfigError::Client)?,
        })))
    }
}

/// Use with `axum::middleware::from_fn_with_state` to protect selected routes.
pub async fn authenticate(State(auth): State<JwtAuth>, request: Request, next: Next) -> Response {
    authenticate_request(auth, request, next, false).await
}

/// Authenticate when the configured header is present. Otherwise, pass the
/// request through with its existing extensions.
pub async fn authenticate_optional(
    State(auth): State<JwtAuth>,
    request: Request,
    next: Next,
) -> Response {
    authenticate_request(auth, request, next, true).await
}

async fn authenticate_request(
    auth: JwtAuth,
    mut request: Request,
    next: Next,
    optional: bool,
) -> Response {
    let mode = if optional { "optional" } else { "required" };
    if optional && !request.headers().contains_key(&auth.0.header_name) {
        metrics::counter!("pvs.access_token.authentication", "mode" => mode, "outcome" => "skipped")
            .increment(1);
        return next.run(request).await;
    }

    let (outcome, rejection) = match auth.0.authorize(request.headers()).await {
        Ok(subject) => {
            request.extensions_mut().insert(subject);
            ("accepted", None)
        }
        Err(AuthError::Unauthorized(reason)) => {
            metrics::counter!("pvs.access_token.rejection", "reason" => reason).increment(1);
            let response = (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
            );
            ("unauthorized", Some(response.into_response()))
        }
        Err(AuthError::InsufficientScope) => {
            metrics::counter!("pvs.access_token.rejection", "reason" => "insufficient_scope")
                .increment(1);
            ("forbidden", Some(StatusCode::FORBIDDEN.into_response()))
        }
        Err(AuthError::Unavailable) => (
            "unavailable",
            Some(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        ),
    };

    metrics::counter!("pvs.access_token.authentication", "mode" => mode, "outcome" => outcome)
        .increment(1);
    match rejection {
        Some(response) => response,
        None => next.run(request).await,
    }
}

impl AuthState {
    async fn authorize(&self, headers: &HeaderMap) -> Result<VerifiedSubject, AuthError> {
        const MALFORMED: AuthError = AuthError::Unauthorized("malformed");
        let mut values = headers.get_all(&self.header_name).iter();
        let value = values
            .next()
            .ok_or(AuthError::Unauthorized("missing_header"))?;
        if values.next().is_some() {
            return Err(MALFORMED);
        }
        let value = value.to_str().map_err(|_| MALFORMED)?;
        let token = token_from_header(value, &self.header_name).ok_or(MALFORMED)?;
        let metadata = Token::decode_metadata(token).map_err(|_| MALFORMED)?;
        if metadata.algorithm() != ALGORITHM || metadata.signature_type() != Some(TOKEN_TYPE) {
            return Err(MALFORMED);
        }
        let kid = metadata
            .key_id()
            .filter(|kid| !kid.is_empty())
            .ok_or(MALFORMED)?;
        let key = self.jwks.key(kid).await?;
        self.verify(token, &key, None)
    }

    fn verify(
        &self,
        token: &str,
        key: &MLDSA65PublicKey,
        artificial_time: Option<UnixTimeStamp>,
    ) -> Result<VerifiedSubject, AuthError> {
        let mut options = self.verification.clone();
        options.artificial_time = artificial_time;
        let claims = key.verify_token::<Grants>(token, Some(options))?;

        let (Some(issued), Some(starts), Some(expires)) =
            (claims.issued_at, claims.invalid_before, claims.expires_at)
        else {
            return Err(AuthError::Unauthorized("invalid_time"));
        };
        // jwt-simple also applies the activation tolerance to expiration.
        let now = artificial_time.unwrap_or_else(Clock::now_since_epoch);
        if issued > starts || starts >= expires || now >= expires {
            return Err(AuthError::Unauthorized("invalid_time"));
        }
        let subject = claims
            .subject
            .filter(|sub| !sub.trim().is_empty())
            .ok_or(AuthError::Unauthorized("malformed"))?;
        let scope = claims.custom.scope.unwrap_or_default();
        if !scope.split(' ').all(valid_grant) || !scope.split(' ').any(|s| s == self.required_scope)
        {
            return Err(AuthError::InsufficientScope);
        }

        Ok(VerifiedSubject(subject))
    }
}

fn token_from_header<'a>(value: &'a str, name: &HeaderName) -> Option<&'a str> {
    if value.len() > MAX_TOKEN_BYTES + "Bearer ".len() {
        return None;
    }
    let token = match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("Bearer") => {
            token.trim_start_matches(' ')
        }
        None if *name != header::AUTHORIZATION => value,
        _ => return None,
    };
    let (protected, rest) = token.split_once('.')?;
    let (claims, signature) = rest.split_once('.')?;
    let valid_segment = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    (token.len() <= MAX_TOKEN_BYTES
        && [protected, claims, signature]
            .into_iter()
            .all(valid_segment))
    .then_some(token)
}

fn valid_grant(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'*'))
}
