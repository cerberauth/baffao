//! Request policies: pluggable allow/deny decisions evaluated before any handler runs
//! (e.g. IP access rules or anomaly detection provided by other crates).

use std::net::IpAddr;

use crate::MaybeSendSync;

/// Information about an incoming request.
#[derive(Debug)]
pub struct RequestInfo<'a> {
    /// Method.
    pub method: &'a http::Method,
    /// Path (no query string).
    pub path: &'a str,
    /// Request headers.
    pub headers: &'a http::HeaderMap,
    /// Client IP (resolved through trusted proxies).
    pub client_ip: Option<IpAddr>,
}

/// Policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Continue.
    Allow,
    /// Reject with an HTTP status and a stable error code.
    Deny {
        /// HTTP status code.
        status: u16,
        /// Stable error code returned to the client.
        code: String,
    },
}

/// Evaluates requests.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait RequestPolicy: MaybeSendSync {
    /// Decides whether the request may proceed.
    async fn evaluate(&self, request: &RequestInfo<'_>) -> PolicyDecision;
}
