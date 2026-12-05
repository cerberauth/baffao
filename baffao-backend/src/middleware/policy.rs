//! Request policy hook: evaluates every registered [`RequestPolicy`] before routing.
//!
//! [`RequestPolicy`]: baffao_core::policy::RequestPolicy

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use baffao_core::events::AuditEvent;
use baffao_core::policy::{PolicyDecision, RequestInfo};

use crate::client_ip::ClientIp;
use crate::state::Backend;

pub(crate) async fn policy_middleware(State(backend): State<Backend>, req: Request, next: Next) -> Response {
    if backend.inner.policies.is_empty() {
        return next.run(req).await;
    }
    let ip = req.extensions().get::<ClientIp>().copied().unwrap_or_default();
    let info = RequestInfo { method: req.method(), path: req.uri().path(), headers: req.headers(), client_ip: ip.0 };
    for policy in &backend.inner.policies {
        if let PolicyDecision::Deny { status, code } = policy.evaluate(&info).await {
            backend.emit(AuditEvent::PolicyDenied { code: code.clone() }, &backend.event_context(ip, None)).await;
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            let mut resp = (status, Json(serde_json::json!({ "error": code }))).into_response();
            resp.headers_mut()
                .insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
            return resp;
        }
    }
    next.run(req).await
}
