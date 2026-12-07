//! BFF proxy (RFC 10017 §6.1.3.6): forwards allow-listed requests to resource servers
//! with the session's access token.

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use baffao_core::events::{AuditEvent, EventContext};
use baffao_core::hooks::OutboundRequest;
use baffao_core::proxy::ProxyRoute;
use baffao_core::token::AccessToken;
use baffao_core::Error;
use futures_util::StreamExt;
use url::Url;

use crate::client_ip::ClientIp;
use crate::config::{ForwardedPolicy, NEVER_FORWARDED_REQUEST_HEADERS, NEVER_RETURNED_RESPONSE_HEADERS};
use crate::error::{append_cookies, ApiError, ApiResult};
use crate::handlers::current_session;
use crate::middleware::LoadedSession;
use crate::state::Backend;
use crate::tokens::TokenRequest;

fn allowed(list: &[String], denied: &[&str], name: &HeaderName) -> bool {
    !denied.contains(&name.as_str()) && list.iter().any(|h| h.eq_ignore_ascii_case(name.as_str()))
}

/// Request headers forwarded upstream: the configured allow-list minus
/// [`NEVER_FORWARDED_REQUEST_HEADERS`].
pub(crate) fn forwardable_request_headers(allow: &[String], incoming: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in incoming {
        if allowed(allow, NEVER_FORWARDED_REQUEST_HEADERS, name) {
            headers.append(name.clone(), value.clone());
        }
    }
    headers
}

/// Response headers returned to the browser: the configured allow-list minus
/// [`NEVER_RETURNED_RESPONSE_HEADERS`].
pub(crate) fn returnable_response_headers(allow: &[String], upstream: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in upstream {
        if allowed(allow, NEVER_RETURNED_RESPONSE_HEADERS, name) {
            headers.append(name.clone(), value.clone());
        }
    }
    headers
}

fn is_invalid_token(resp: &reqwest::Response) -> bool {
    resp.status() == StatusCode::UNAUTHORIZED
        && resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("invalid_token"))
}

/// Proxy handler for `{base_path}{proxy.path}/…`.
pub(crate) async fn proxy(
    State(b): State<Backend>,
    ip: ClientIp,
    loaded: Option<Extension<LoadedSession>>,
    req: Request,
) -> ApiResult<Response> {
    let cfg = &b.config().proxy;
    let (parts, body) = req.into_parts();
    let Some(mut session) = current_session(&b, loaded, &parts.headers).await? else {
        let cookies = if b.sessions().has_cookie(&parts.headers) { b.sessions().removal_cookies() } else { Vec::new() };
        return Err(ApiError::from(Error::Unauthenticated).with_cookies(cookies));
    };
    b.rate_limit("proxy", b.config().rate_limit.proxy, ip, Some(&session)).await?;
    // The nested router strips the mount point; the path is still percent-encoded.
    let resolved = b.inner.routes.resolve(&parts.method, parts.uri.path(), parts.uri.query())?;
    let route = resolved.route;
    let url = resolved.url;
    let body = axum::body::to_bytes(body, cfg.max_request_body_bytes)
        .await
        .map_err(|_| ApiError::from(Error::PayloadTooLarge))?;
    let ctx = b.event_context(ip, Some(&session));

    let token_req = TokenRequest { scope: route.scope.as_ref(), resource: route.resource.as_deref(), rejected: None };
    let mut outcome = match b.access_token(&mut session, token_req, &ctx).await {
        Ok(o) => o,
        Err(e @ Error::SessionExpired(_)) => return Err(ApiError::from(e).with_cookies(b.sessions().removal_cookies())),
        Err(e) => return Err(e.into()),
    };
    let mut cookies = std::mem::take(&mut outcome.cookies);
    let mut upstream = send(&b, &parts.method, &url, &parts.headers, &body, &outcome.token, ip).await;

    if cfg.retry_on_invalid_token && session.refresh_token.is_some() && upstream.as_ref().is_ok_and(is_invalid_token) {
        let rejected = outcome.token.secret().to_owned();
        let retry_req = TokenRequest { rejected: Some(&rejected), ..token_req };
        match b.access_token(&mut session, retry_req, &ctx).await {
            Ok(o) => {
                cookies.extend(o.cookies);
                upstream = send(&b, &parts.method, &url, &parts.headers, &body, &o.token, ip).await;
            }
            Err(e @ Error::SessionExpired(_)) => {
                return Err(ApiError::from(e).with_cookies(b.sessions().removal_cookies()))
            }
            Err(e) => return Err(e.into()),
        }
    }

    let upstream = match upstream {
        Ok(r) => r,
        Err(e) => {
            emit(&b, &ctx, route, &parts.method, 0).await;
            return Err(ApiError::from(e).with_cookies(cookies));
        }
    };
    emit(&b, &ctx, route, &parts.method, upstream.status().as_u16()).await;
    let mut response = build_response(&b, upstream)?;
    append_cookies(response.headers_mut(), &cookies);
    Ok(response)
}

async fn emit(b: &Backend, ctx: &EventContext, route: &ProxyRoute, method: &Method, status: u16) {
    b.emit(AuditEvent::ProxyRequest { route: route.prefix.clone(), method: method.to_string(), status }, ctx).await;
}

async fn send(
    b: &Backend,
    method: &Method,
    url: &Url,
    incoming: &HeaderMap,
    body: &Bytes,
    token: &AccessToken,
    ip: ClientIp,
) -> Result<reqwest::Response, Error> {
    let cfg = &b.config().proxy;
    let mut headers = forwardable_request_headers(&cfg.forward_request_headers, incoming);
    if let Some(ip) = ip.0 {
        match cfg.forwarded {
            ForwardedPolicy::None => {}
            ForwardedPolicy::XForwardedFor => {
                headers.insert("x-forwarded-for", HeaderValue::from_str(&ip.to_string()).expect("ip"));
            }
            ForwardedPolicy::Forwarded => {
                let v = match ip {
                    std::net::IpAddr::V4(v4) => format!("for={v4}"),
                    std::net::IpAddr::V6(v6) => format!("for=\"[{v6}]\""),
                };
                headers.insert(header::FORWARDED, HeaderValue::from_str(&v).expect("ip"));
            }
        }
    }
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.secret()))
        .map_err(|_| Error::InvalidTokenResponse("access token is not a valid header value".into()))?;
    auth.set_sensitive(true);
    headers.insert(header::AUTHORIZATION, auth);
    for signer in &b.inner.signers {
        signer.sign(OutboundRequest { method, url, headers: &mut headers, access_token: token }).await?;
    }
    let mut req = b.inner.upstream.request(method.clone(), url.clone()).headers(headers);
    if !body.is_empty() || matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        req = req.body(body.clone());
    }
    req.send().await.map_err(|e| Error::Upstream(e.to_string()))
}

fn build_response(b: &Backend, upstream: reqwest::Response) -> ApiResult<Response> {
    let cfg = &b.config().proxy;
    let limit = cfg.max_response_body_bytes;
    if upstream.content_length().is_some_and(|l| l as usize > limit) {
        return Err(Error::Upstream("response too large".into()).into());
    }
    let status = upstream.status();
    let mut headers = returnable_response_headers(&cfg.forward_response_headers, upstream.headers());
    if let Some(len) = upstream.content_length() {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let mut seen = 0usize;
    let stream = upstream.bytes_stream().map(move |chunk| {
        let chunk = chunk.map_err(std::io::Error::other)?;
        seen += chunk.len();
        if seen > limit {
            return Err(std::io::Error::other("upstream response exceeds the size limit"));
        }
        Ok(chunk)
    });
    let mut response = (status, Body::from_stream(stream)).into_response();
    *response.headers_mut() = headers;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const NAMES: &[&str] = &[
        "cookie",
        "Cookie",
        "COOKIE",
        "authorization",
        "Authorization",
        "proxy-authorization",
        "x-forwarded-for",
        "forwarded",
        "host",
        "transfer-encoding",
        "set-cookie",
        "accept",
        "content-type",
        "x-request-id",
        "x-custom",
    ];

    fn header_map(pairs: &[(usize, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (i, v) in pairs {
            if let Ok(v) = HeaderValue::from_str(v) {
                h.append(HeaderName::from_bytes(NAMES[*i].as_bytes()).unwrap(), v);
            }
        }
        h
    }

    proptest! {
        /// Threat model invariant: browser credentials (`Cookie`, `Authorization`) and
        /// forwarding headers never reach an upstream, whatever the configuration.
        #[test]
        fn credentials_are_never_forwarded(
            allow in prop::collection::vec(prop::sample::select(NAMES), 0..8),
            incoming in prop::collection::vec((0..NAMES.len(), "[ -~]{0,16}"), 0..16),
        ) {
            let allow: Vec<String> = allow.into_iter().map(String::from).collect();
            let out = forwardable_request_headers(&allow, &header_map(&incoming));
            for name in out.keys() {
                prop_assert!(!NEVER_FORWARDED_REQUEST_HEADERS.contains(&name.as_str()), "{name} forwarded");
                prop_assert!(allow.iter().any(|a| a.eq_ignore_ascii_case(name.as_str())));
            }
        }

        /// Upstream `Set-Cookie` never reaches the browser.
        #[test]
        fn upstream_cookies_are_never_returned(
            allow in prop::collection::vec(prop::sample::select(NAMES), 0..8),
            upstream in prop::collection::vec((0..NAMES.len(), "[ -~]{0,16}"), 0..16),
        ) {
            let allow: Vec<String> = allow.into_iter().map(String::from).collect();
            let out = returnable_response_headers(&allow, &header_map(&upstream));
            for name in out.keys() {
                prop_assert!(!NEVER_RETURNED_RESPONSE_HEADERS.contains(&name.as_str()), "{name} returned");
            }
        }
    }
}
