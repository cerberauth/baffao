//! Extension hooks.
//!
//! These traits let other crates (for example sender-constrained token support) change
//! outgoing requests without forking the core:
//!
//! * [`TokenRequestCustomizer`] runs on every token / revocation endpoint request, after
//!   client authentication, and may add headers or form parameters.
//! * [`OutboundRequestSigner`] runs on every request proxied to a resource server, after
//!   the default `Authorization: Bearer` header is set, and may replace it or add
//!   headers (e.g. a proof-of-possession header).

use url::Url;

use crate::client_auth::TokenEndpointRequest;
use crate::error::Result;
use crate::token::AccessToken;
use crate::MaybeSendSync;

/// Customizes token endpoint requests.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait TokenRequestCustomizer: MaybeSendSync {
    /// Mutates the request before it is sent.
    async fn customize(&self, request: &mut TokenEndpointRequest) -> Result<()>;
}

/// A request about to be sent to a resource server.
#[derive(Debug)]
pub struct OutboundRequest<'a> {
    /// HTTP method.
    pub method: &'a http::Method,
    /// Target URL (already validated against the route allow-list).
    pub url: &'a Url,
    /// Headers; `Authorization` is pre-filled with `Bearer <token>`.
    pub headers: &'a mut http::HeaderMap,
    /// Access token used for the request.
    pub access_token: &'a AccessToken,
}

/// Signs or otherwise decorates outbound resource server requests.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait OutboundRequestSigner: MaybeSendSync {
    /// Mutates the outbound request.
    async fn sign(&self, request: OutboundRequest<'_>) -> Result<()>;
}
