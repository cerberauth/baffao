//! Error types.
//!
//! Every error maps to a stable, non-sensitive [`ErrorCode`] that is safe to return to the
//! browser. The `Display` implementation may contain internal details and must only be
//! logged server-side.

use serde::Deserialize;

/// Result alias used across the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// OAuth 2.0 error response (RFC 6749 §4.1.2.1 and §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthError {
    /// Error code, e.g. `invalid_grant`.
    pub error: String,
    /// Human-readable description provided by the authorization server.
    #[serde(default)]
    pub error_description: Option<String>,
    /// URI with more information provided by the authorization server.
    #[serde(default)]
    pub error_uri: Option<String>,
}

impl OAuthError {
    /// Returns `true` for `invalid_grant`, which means the grant (e.g. the refresh token)
    /// is no longer usable.
    pub fn is_invalid_grant(&self) -> bool {
        self.error == "invalid_grant"
    }
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)?;
        if let Some(desc) = &self.error_description {
            write!(f, ": {desc}")?;
        }
        Ok(())
    }
}

/// Stable error codes exposed to clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Malformed or unacceptable request.
    InvalidRequest,
    /// No (valid) session.
    Unauthenticated,
    /// The session existed but can no longer be used (e.g. refresh token rejected).
    SessionExpired,
    /// CSRF defense rejected the request.
    CsrfViolation,
    /// Login transaction cookie missing or unknown.
    InvalidTransaction,
    /// `state` mismatch.
    InvalidState,
    /// `iss` authorization response parameter mismatch (mix-up attack defense).
    IssuerMismatch,
    /// The authorization server returned an error to the authorization request.
    AuthorizationDenied,
    /// The authorization server misbehaved (invalid token response, invalid ID Token, …).
    AuthorizationServerError,
    /// Requested scope is not allowed.
    InvalidScope,
    /// Requested resource is not allowed.
    InvalidTarget,
    /// No proxy route matches.
    RouteNotFound,
    /// HTTP method not allowed for the route.
    MethodNotAllowed,
    /// Payload too large.
    PayloadTooLarge,
    /// Upstream (resource server) failure.
    BadGateway,
    /// Too many requests.
    RateLimited,
    /// Request denied by policy.
    Forbidden,
    /// Temporary failure (e.g. lock contention).
    TemporarilyUnavailable,
    /// Anything else.
    ServerError,
}

impl ErrorCode {
    /// Machine readable code.
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::Unauthenticated => "unauthenticated",
            ErrorCode::SessionExpired => "session_expired",
            ErrorCode::CsrfViolation => "csrf_violation",
            ErrorCode::InvalidTransaction => "invalid_transaction",
            ErrorCode::InvalidState => "invalid_state",
            ErrorCode::IssuerMismatch => "issuer_mismatch",
            ErrorCode::AuthorizationDenied => "authorization_denied",
            ErrorCode::AuthorizationServerError => "authorization_server_error",
            ErrorCode::InvalidScope => "invalid_scope",
            ErrorCode::InvalidTarget => "invalid_target",
            ErrorCode::RouteNotFound => "route_not_found",
            ErrorCode::MethodNotAllowed => "method_not_allowed",
            ErrorCode::PayloadTooLarge => "payload_too_large",
            ErrorCode::BadGateway => "bad_gateway",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::TemporarilyUnavailable => "temporarily_unavailable",
            ErrorCode::ServerError => "server_error",
        }
    }

    /// Suggested HTTP status code.
    pub fn http_status(&self) -> u16 {
        match self {
            ErrorCode::InvalidRequest
            | ErrorCode::InvalidTransaction
            | ErrorCode::InvalidState
            | ErrorCode::IssuerMismatch
            | ErrorCode::AuthorizationDenied
            | ErrorCode::InvalidScope
            | ErrorCode::InvalidTarget => 400,
            ErrorCode::Unauthenticated | ErrorCode::SessionExpired => 401,
            ErrorCode::CsrfViolation | ErrorCode::Forbidden => 403,
            ErrorCode::RouteNotFound => 404,
            ErrorCode::MethodNotAllowed => 405,
            ErrorCode::PayloadTooLarge => 413,
            ErrorCode::RateLimited => 429,
            ErrorCode::AuthorizationServerError | ErrorCode::BadGateway => 502,
            ErrorCode::TemporarilyUnavailable => 503,
            ErrorCode::ServerError => 500,
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced by Baffao.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Invalid configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Malformed or unacceptable request.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// No session.
    #[error("unauthenticated")]
    Unauthenticated,
    /// Session can no longer be used.
    #[error("session expired: {0}")]
    SessionExpired(String),
    /// CSRF defense rejected the request.
    #[error("csrf violation: {0}")]
    Csrf(crate::csrf::CsrfViolation),
    /// Login transaction missing, expired or already used.
    #[error("login transaction not found")]
    InvalidTransaction,
    /// `state` mismatch.
    #[error("state mismatch")]
    InvalidState,
    /// `iss` mismatch or missing when required.
    #[error("issuer mismatch: {0}")]
    IssuerMismatch(String),
    /// Error returned in the authorization response.
    #[error("authorization response error: {0}")]
    AuthorizationResponse(OAuthError),
    /// Error returned by the token / revocation endpoint.
    #[error("token endpoint error: {0}")]
    OAuth(OAuthError),
    /// Token response does not conform to the spec or to our expectations.
    #[error("invalid token response: {0}")]
    InvalidTokenResponse(String),
    /// ID Token (or logout token) validation failed.
    #[error("invalid ID token: {0}")]
    InvalidIdToken(String),
    /// Authorization server metadata problem.
    #[error("authorization server metadata: {0}")]
    Metadata(String),
    /// Scope not allowed.
    #[error("scope not allowed: {0}")]
    ScopeNotAllowed(String),
    /// Resource indicator not allowed.
    #[error("resource not allowed: {0}")]
    ResourceNotAllowed(String),
    /// No proxy route matches the request path.
    #[error("no proxy route")]
    RouteNotFound,
    /// Method not allowed for the matched route.
    #[error("method not allowed")]
    MethodNotAllowed,
    /// Request path rejected (traversal, encoded separators, …).
    #[error("invalid path: {0}")]
    InvalidPath(&'static str),
    /// Payload too large.
    #[error("payload too large")]
    PayloadTooLarge,
    /// Upstream failure.
    #[error("upstream error: {0}")]
    Upstream(String),
    /// Rate limit exceeded.
    #[error("rate limited")]
    RateLimited,
    /// Denied by policy.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// Temporary failure.
    #[error("temporarily unavailable: {0}")]
    TemporarilyUnavailable(String),
    /// Transport error talking to the authorization server.
    #[error("http error: {0}")]
    Http(String),
    /// Storage backend error.
    #[error("storage error: {0}")]
    Storage(String),
    /// Cryptographic error (decryption failure, RNG failure, …).
    #[error("crypto error: {0}")]
    Crypto(String),
    /// Serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl Error {
    /// Stable code that may be returned to the browser.
    pub fn code(&self) -> ErrorCode {
        match self {
            Error::Config(_) => ErrorCode::ServerError,
            Error::InvalidRequest(_) | Error::InvalidPath(_) => ErrorCode::InvalidRequest,
            Error::Unauthenticated => ErrorCode::Unauthenticated,
            Error::SessionExpired(_) => ErrorCode::SessionExpired,
            Error::Csrf(_) => ErrorCode::CsrfViolation,
            Error::InvalidTransaction => ErrorCode::InvalidTransaction,
            Error::InvalidState => ErrorCode::InvalidState,
            Error::IssuerMismatch(_) => ErrorCode::IssuerMismatch,
            Error::AuthorizationResponse(_) => ErrorCode::AuthorizationDenied,
            Error::OAuth(_)
            | Error::InvalidTokenResponse(_)
            | Error::InvalidIdToken(_)
            | Error::Metadata(_)
            | Error::Http(_) => ErrorCode::AuthorizationServerError,
            Error::ScopeNotAllowed(_) => ErrorCode::InvalidScope,
            Error::ResourceNotAllowed(_) => ErrorCode::InvalidTarget,
            Error::RouteNotFound => ErrorCode::RouteNotFound,
            Error::MethodNotAllowed => ErrorCode::MethodNotAllowed,
            Error::PayloadTooLarge => ErrorCode::PayloadTooLarge,
            Error::Upstream(_) => ErrorCode::BadGateway,
            Error::RateLimited => ErrorCode::RateLimited,
            Error::Forbidden(_) => ErrorCode::Forbidden,
            Error::TemporarilyUnavailable(_) => ErrorCode::TemporarilyUnavailable,
            Error::Storage(_) | Error::Crypto(_) | Error::Serialization(_) => ErrorCode::ServerError,
        }
    }

    /// Returns `true` if the error means the refresh token is no longer valid.
    pub fn is_invalid_grant(&self) -> bool {
        matches!(self, Error::OAuth(e) if e.is_invalid_grant())
    }
}

/// Describes a JSON error without echoing input fragments (which may contain tokens).
pub(crate) fn redacted_json_error(e: &serde_json::Error) -> String {
    format!("{:?} error at line {} column {}", e.classify(), e.line(), e.column())
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serialization(redacted_json_error(&e))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_errors_do_not_echo_input() {
        let e = serde_json::from_str::<u32>(r#""secret-token-value""#).unwrap_err();
        assert!(!super::Error::from(e).to_string().contains("secret-token-value"));
    }
}
