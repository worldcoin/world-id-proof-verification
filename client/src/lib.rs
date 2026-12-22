//! World ID 4.x client for world-id-proof-verification.
//!
//! [`Client::challenge`] signs with the supplied integrity token and [`Signer`].
//! [`Client::verify`] authenticates using the service JWT provider.

mod auth;
mod client;
mod token;

pub use api_types::{ChallengeType, TokenResponse};
pub use attested_request::sign::Signer;
pub use auth::{AuthError, AuthProvider, JwtAuthProvider};
pub use client::{
    ChallengeError, ChallengeResponse, Client, Config, Error, ProofVerificationClient, VERIFY_PATH,
    VerificationError, VerificationRequest,
};
pub use token::{
    ConfigError as TokenConfigError, RetryPolicy, RetryPolicyBuilder, TokenClient,
    TokenClientError, TransportConfig, TransportConfigBuilder,
};
