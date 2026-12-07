/*!
# Baffao Core

Platform-agnostic building blocks for the two backend patterns of
[RFC 10017 "OAuth 2.0 for Browser-Based Applications"](https://www.rfc-editor.org/rfc/rfc10017.html):
the **Backend For Frontend** (§6.1) and the **Token-Mediating Backend** (§6.2).

This crate deliberately contains no web framework, no runtime-specific APIs (no `tokio`,
no `std::fs`) and no global state, so it can be embedded in other hosts (edge workers,
WASM, other HTTP frameworks). I/O is abstracted behind small traits:

| Trait | Purpose | Implementations here |
|---|---|---|
| [`http_client::HttpClient`] | Calls to the authorization server | [`http_client::ReqwestHttpClient`] (feature `reqwest`) |
| [`store::KvStore`] | TTL key/value storage (sessions, login transactions, locks, rate limits) | [`store::MemoryStore`], `store::RedisStore` (feature `redis`), `store::PostgresStore` (feature `postgres`) |
| [`client_auth::ClientAuthenticator`] | Client authentication at the token endpoint | `client_secret_basic`, `client_secret_post` |
| [`hooks::TokenRequestCustomizer`] | Extra headers/parameters on token endpoint calls | — |
| [`hooks::OutboundRequestSigner`] | Signing of requests sent to resource servers | — |
| [`events::AuditSink`] | Security event stream | [`events::TracingAuditSink`] |
| [`policy::RequestPolicy`] | Allow/deny decisions on incoming requests | — |

Security-relevant defaults follow RFC 10017 and RFC 9700: confidential client,
authorization code + PKCE (S256 only), opaque `state`, server-side login transactions,
`iss` validation (RFC 9207), ID Token validation with asymmetric algorithms only,
encrypted session storage, and exact-scope token caching.
*/

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod auth;
pub mod auth_server;
pub mod client_auth;
pub mod cookies;
pub mod crypto;
pub mod csrf;
pub mod error;
pub mod events;
pub mod hooks;
pub mod http_client;
pub mod identity;
pub mod jwk;
pub mod login_params;
pub mod oidc;
pub mod pkce;
pub mod policy;
pub mod proxy;
pub mod rate_limit;
pub mod secret;
pub mod session;
pub mod store;
pub mod token;
pub mod utils;

pub use error::{Error, ErrorCode, OAuthError, Result};

/// Marker trait: `Send + Sync` on native targets, nothing on `wasm32`.
///
/// Every pluggable trait of this crate uses it as a supertrait so that hosts with
/// single-threaded executors (e.g. WASM edge workers) can implement them with
/// non-`Send` futures and types.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

/// Marker trait: `Send + Sync` on native targets, nothing on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// Version of the crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Commonly used items.
pub mod prelude {
    pub use crate::auth::{AuthorizationRequest, AuthorizationResponse, OAuthClient, OAuthClientConfig, TokenResponse};
    pub use crate::auth_server::{AuthorizationServerMetadata, MetadataPolicy};
    pub use crate::client_auth::{
        ClientAuthenticator, ClientSecretBasic, ClientSecretPost, TokenEndpointAuthMethod, TokenEndpointRequest,
        TokenRequestKind,
    };
    pub use crate::cookies::CookieSettings;
    pub use crate::crypto::KeyRing;
    pub use crate::csrf::{CsrfMode, CsrfPolicy, CsrfViolation};
    pub use crate::error::{Error, ErrorCode, OAuthError, Result};
    pub use crate::events::{AuditEvent, AuditSink, EventContext};
    pub use crate::hooks::{OutboundRequest, OutboundRequestSigner, TokenRequestCustomizer};
    pub use crate::http_client::HttpClient;
    pub use crate::oidc::{IdTokenClaims, IdTokenValidator};
    pub use crate::policy::{PolicyDecision, RequestInfo, RequestPolicy};
    pub use crate::proxy::{ProxyRoute, ProxyRouteConfig, RouteTable};
    pub use crate::rate_limit::{RateLimit, RateLimiter};
    pub use crate::secret::{ExposeSecret, SecretString};
    pub use crate::session::{LoginTransaction, Session, SessionStore};
    pub use crate::store::{KvStore, MemoryStore};
    pub use crate::token::{AccessToken, RefreshToken, ScopeSet};
}
