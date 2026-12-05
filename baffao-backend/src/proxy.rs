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
use crate::config::ForwardedPolicy;
use crate::error::{append_cookies, ApiError, ApiResult};
use crate::handlers::current_session;
use crate::middleware::LoadedSession;
use crate::state::Backend;
use crate::tokens::TokenRequest;

fn allowed(list: &[String], name: &HeaderName) -> bool {
    list.iter().any(|h| h.eq_ignore_ascii_case(name.as_str()))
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
    let mut headers = HeaderMap::new();
    for (name, value) in incoming {
        if allowed(&cfg.forward_request_headers, name) {
            headers.append(name.clone(), value.clone());
        }
    }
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
    let mut headers = HeaderMap::new();
    for (name, value) in upstream.headers() {
        if allowed(&cfg.forward_response_headers, name) {
            headers.append(name.clone(), value.clone());
        }
    }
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
