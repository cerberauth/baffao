//! CSRF middleware (RFC 10017 §6.1.3.3 / §6.2.3.3).
//!
//! Applied to every endpoint that returns session data or tokens, changes state, or
//! proxies to resource servers — for every HTTP method, GET included. CORS preflight
//! requests (`OPTIONS`) are answered by the CORS layer before reaching it.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use baffao_core::csrf::CsrfMode;
use baffao_core::events::AuditEvent;
use baffao_core::Error;

use super::LoadedSession;
use crate::client_ip::ClientIp;
use crate::error::ApiError;
use crate::state::Backend;

async fn check(backend: Backend, require_token: bool, mut req: Request, next: Next) -> Response {
    let policy = &backend.inner.csrf;
    let ip = req.extensions().get::<ClientIp>().copied().unwrap_or_default();
    let mut expected = None;
    if policy.mode == CsrfMode::Token && require_token {
        match backend.load_session(req.headers()).await {
            Ok(session) => {
                expected = session.as_ref().map(|s| backend.csrf_token(s));
                req.extensions_mut().insert(LoadedSession(session));
            }
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    if let Err(violation) = policy.check(req.method(), req.headers(), expected.as_deref()) {
        backend
            .emit(AuditEvent::CsrfRejected { reason: violation.to_string() }, &backend.event_context(ip, None))
            .await;
        return ApiError::from(Error::Csrf(violation)).into_response();
    }
    next.run(req).await
}

/// CSRF check; in token mode the session-bound token is required.
pub(crate) async fn csrf_strict(State(backend): State<Backend>, req: Request, next: Next) -> Response {
    check(backend, true, req, next).await
}

/// CSRF check for the session bootstrap endpoint: in token mode only the presence of
/// the header is required (the token is obtained from this endpoint).
pub(crate) async fn csrf_bootstrap(State(backend): State<Backend>, req: Request, next: Next) -> Response {
    check(backend, false, req, next).await
}
