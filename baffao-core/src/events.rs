//! Security event stream.
//!
//! The backend emits an [`AuditEvent`] for authentication, session, token and proxy
//! activity. Sinks receive every event; they must not fail the request and must never
//! receive secrets (events only carry hashes of session identifiers).

use std::net::IpAddr;

use serde::Serialize;

use crate::MaybeSendSync;

/// Context attached to every event.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EventContext {
    /// Client IP address (resolved through trusted proxies).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<IpAddr>,
    /// Hash of the session identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Subject of the session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Security-relevant event.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditEvent {
    /// Authorization request sent.
    LoginStarted,
    /// Session established.
    LoginSucceeded {
        /// Login method (`authorization_code`, or an extension method).
        method: String,
    },
    /// Login failed.
    LoginFailed {
        /// Stable error code.
        reason: String,
    },
    /// Tokens refreshed.
    TokenRefreshed {
        /// Token cache key (scope|resource).
        key: String,
    },
    /// Refresh failed.
    RefreshFailed {
        /// Stable error code.
        reason: String,
    },
    /// Session invalidated by the backend (expired / revoked refresh token).
    SessionInvalidated {
        /// Reason.
        reason: String,
    },
    /// User logout.
    Logout,
    /// Back-channel logout processed.
    BackchannelLogout {
        /// Number of local sessions terminated.
        sessions: usize,
    },
    /// Access token handed to the frontend (token-mediating backend).
    TokenIssued {
        /// Scope.
        scope: String,
        /// Resource.
        #[serde(skip_serializing_if = "Option::is_none")]
        resource: Option<String>,
    },
    /// Request proxied to a resource server.
    ProxyRequest {
        /// Route prefix.
        route: String,
        /// Method.
        method: String,
        /// Upstream status (0 when no response was received).
        status: u16,
    },
    /// CSRF check failed.
    CsrfRejected {
        /// Reason.
        reason: String,
    },
    /// Rate limit exceeded.
    RateLimited {
        /// Bucket name.
        bucket: String,
    },
    /// Request denied by a policy.
    PolicyDenied {
        /// Code.
        code: String,
    },
}

impl AuditEvent {
    /// Short name of the event type.
    pub fn kind(&self) -> &'static str {
        match self {
            AuditEvent::LoginStarted => "login_started",
            AuditEvent::LoginSucceeded { .. } => "login_succeeded",
            AuditEvent::LoginFailed { .. } => "login_failed",
            AuditEvent::TokenRefreshed { .. } => "token_refreshed",
            AuditEvent::RefreshFailed { .. } => "refresh_failed",
            AuditEvent::SessionInvalidated { .. } => "session_invalidated",
            AuditEvent::Logout => "logout",
            AuditEvent::BackchannelLogout { .. } => "backchannel_logout",
            AuditEvent::TokenIssued { .. } => "token_issued",
            AuditEvent::ProxyRequest { .. } => "proxy_request",
            AuditEvent::CsrfRejected { .. } => "csrf_rejected",
            AuditEvent::RateLimited { .. } => "rate_limited",
            AuditEvent::PolicyDenied { .. } => "policy_denied",
        }
    }
}

/// Receives security events.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait AuditSink: MaybeSendSync {
    /// Records an event. Must not panic; errors are the sink's responsibility.
    async fn record(&self, event: &AuditEvent, context: &EventContext);
}

/// Emits events as `tracing` events (target `baffao::events`, level `DEBUG`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingAuditSink;

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl AuditSink for TracingAuditSink {
    async fn record(&self, event: &AuditEvent, context: &EventContext) {
        tracing::debug!(
            target: "baffao::events",
            event = event.kind(),
            details = %serde_json::to_string(event).unwrap_or_default(),
            session = context.session.as_deref().unwrap_or(""),
            client_ip = ?context.client_ip,
        );
    }
}
