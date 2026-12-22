#![doc = include_str!("../README.md")]

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jwt_simple::prelude::{Audiences, Clock, MLDSAPublicKeyLike, Token, VerificationOptions};
use reqwest::Url;
use serde::Deserialize;
use thiserror::Error;

mod jwks;

#[cfg(test)]
mod tests;

use jwks::Jwks;

const TOKEN_TYPE: &str = "world-id-access-v1+jwt";
const ALGORITHM: &str = "ML-DSA-65";
const TOKEN_LIFETIME_SECS: u64 = 300;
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
    issuer: String,
    audience: String,
    required_scope: String,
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

impl JwtAuth {
    /// Validates configuration and creates a verifier. Keys are fetched on demand.
    pub fn new(config: JwtAuthConfig) -> Result<Self, ConfigError> {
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
            issuer: config.issuer,
            audience: config.audience,
            required_scope: config.required_scope,
            jwks: Jwks::new(jwks_url).map_err(ConfigError::Client)?,
        })))
    }
}

/// Use with `axum::middleware::from_fn_with_state` to protect selected routes.
pub async fn authenticate(
    State(auth): State<JwtAuth>,
    mut request: Request,
    next: Next,
) -> Response {
    match auth.0.authorize(request.headers()).await {
        Ok(subject) => {
            request.extensions_mut().insert(subject);
            next.run(request).await
        }
        Err(StatusCode::UNAUTHORIZED) => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response(),
        Err(status) => status.into_response(),
    }
}

/// Authenticate when the configured header is present. Otherwise, pass the
/// request through with its existing extensions.
pub async fn authenticate_optional(
    State(auth): State<JwtAuth>,
    request: Request,
    next: Next,
) -> Response {
    if request.headers().contains_key(&auth.0.header_name) {
        return authenticate(State(auth), request, next).await;
    }

    next.run(request).await
}

impl AuthState {
    async fn authorize(&self, headers: &HeaderMap) -> Result<VerifiedSubject, StatusCode> {
        let invalid = StatusCode::UNAUTHORIZED;
        let token = token_from_header(headers, &self.header_name).ok_or(invalid)?;
        let metadata = Token::decode_metadata(token).map_err(|_| invalid)?;
        if metadata.algorithm() != ALGORITHM || metadata.signature_type() != Some(TOKEN_TYPE) {
            return Err(invalid);
        }
        let kid = metadata
            .key_id()
            .filter(|kid| !kid.is_empty())
            .ok_or(invalid)?;
        let key = self
            .jwks
            .key(kid)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(invalid)?;

        let options = VerificationOptions {
            time_tolerance: None,
            max_token_length: Some(MAX_TOKEN_BYTES),
            ..Default::default()
        };
        let claims = key
            .verify_token::<Grants>(token, Some(options))
            .map_err(|_| invalid)?;

        let issued = claims.issued_at.ok_or(invalid)?;
        let starts = claims.invalid_before.ok_or(invalid)?;
        let expires = claims.expires_at.ok_or(invalid)?;
        let subject = claims
            .subject
            .filter(|sub| !sub.trim().is_empty())
            .ok_or(invalid)?;
        let audience_matches = match claims.audiences.as_ref() {
            Some(Audiences::AsString(audience)) => audience == &self.audience,
            Some(Audiences::AsSet(audiences)) => audiences.contains(&self.audience),
            None => false,
        };
        if claims.issuer.as_deref() != Some(&self.issuer)
            || !audience_matches
            || starts < issued
            || Clock::now_since_epoch() >= expires
            || expires.as_secs().checked_sub(issued.as_secs()) != Some(TOKEN_LIFETIME_SECS)
        {
            return Err(invalid);
        }
        let mut scopes = claims
            .custom
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ');
        if !scopes.clone().all(valid_grant) || !scopes.any(|scope| scope == self.required_scope) {
            return Err(StatusCode::FORBIDDEN);
        }

        Ok(VerifiedSubject(subject))
    }
}

fn token_from_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() || value.len() > MAX_TOKEN_BYTES + "Bearer ".len() {
        return None;
    }
    let token = match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("Bearer") => {
            token.trim_start_matches(' ')
        }
        None if *name != header::AUTHORIZATION => value,
        _ => return None,
    };
    let mut segments = token.split('.');
    let (Some(protected), Some(claims), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let valid_segment = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if token.len() > MAX_TOKEN_BYTES
        || ![protected, claims, signature]
            .into_iter()
            .all(valid_segment)
    {
        return None;
    }
    Some(token)
}

fn valid_grant(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'*'))
}
