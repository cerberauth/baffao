//! Request handlers.

pub(crate) mod auth;
pub(crate) mod client;
pub(crate) mod tmb;

use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use baffao_core::session::Session;
use cookie::Cookie;

use crate::error::{append_cookies, ApiResult};
use crate::middleware::LoadedSession;
use crate::state::Backend;

/// Returns the session loaded by middleware, or loads it.
pub(crate) async fn current_session(
    backend: &Backend,
    loaded: Option<Extension<LoadedSession>>,
    headers: &HeaderMap,
) -> ApiResult<Option<Session>> {
    match loaded {
        Some(Extension(LoadedSession(s))) => Ok(s),
        None => Ok(backend.load_session(headers).await?),
    }
}

/// Adds cookies and `Cache-Control: no-store` to a response.
pub(crate) fn with_cookies(response: impl IntoResponse, cookies: &[Cookie<'static>]) -> Response {
    let mut response = response.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_cookies(headers, cookies);
    response
}

/// `GET /healthz`.
pub(crate) async fn health() -> &'static str {
    "ok"
}
