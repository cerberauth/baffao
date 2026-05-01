//! HTTP error responses: stable error codes only, details are logged server-side.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baffao_core::cookies::to_header_value;
use baffao_core::{Error, ErrorCode};
use cookie::Cookie;

/// An error response: `{"error": "<code>"}` with `Cache-Control: no-store`.
#[derive(Debug)]
pub struct ApiError {
    code: ErrorCode,
    status: StatusCode,
    cookies: Vec<Cookie<'static>>,
}

impl ApiError {
    /// Creates an error response for `code`.
    pub fn new(code: ErrorCode) -> Self {
        let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self { code, status, cookies: Vec::new() }
    }

    /// Overrides the status code.
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// Adds cookies to set (e.g. removal of a stale session cookie).
    pub fn with_cookies(mut self, cookies: impl IntoIterator<Item = Cookie<'static>>) -> Self {
        self.cookies.extend(cookies);
        self
    }

    /// Error code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let code = e.code();
        if code.http_status() >= 500 {
            tracing::error!(error = %e, code = %code, "request failed");
        } else {
            tracing::info!(error = %e, code = %code, "request rejected");
        }
        ApiError::new(code)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(serde_json::json!({ "error": self.code.as_str() }))).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        append_cookies(headers, &self.cookies);
        response
    }
}

/// Appends `Set-Cookie` headers.
pub(crate) fn append_cookies(headers: &mut axum::http::HeaderMap, cookies: &[Cookie<'static>]) {
    for c in cookies {
        match to_header_value(c) {
            Ok(v) => {
                headers.append(header::SET_COOKIE, v);
            }
            Err(e) => tracing::error!(error = %e, cookie = c.name(), "cannot serialize cookie"),
        }
    }
}

/// Result alias for handlers.
pub(crate) type ApiResult<T> = Result<T, ApiError>;
