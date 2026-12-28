//! Session-only mode (RFC 10017 §7.1): reverse proxy to a single upstream application that
//! receives the user identity (headers and/or a signed JWT) instead of OAuth tokens.

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use baffao_core::csrf::CsrfMode;
use baffao_core::events::AuditEvent;
use baffao_core::proxy::validate_path;
use baffao_core::token::ScopeSet;
use baffao_core::utils::validate_return_to;
use baffao_core::Error;
use futures_util::StreamExt;
use url::Url;

use crate::client_ip::ClientIp;
use crate::config::{
    ForwardedPolicy, UpstreamSettings, NEVER_FORWARDED_REQUEST_HEADERS, NEVER_RETURNED_RESPONSE_HEADERS,
};
use crate::error::{append_cookies, ApiError, ApiResult};
use crate::state::Backend;
use crate::tokens::TokenRequest;

pub(crate) fn under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    prefix.is_empty() || path == prefix || path.starts_with(&format!("{prefix}/"))
}

fn listed(list: &[String], name: &HeaderName) -> bool {
    list.iter().any(|h| h.eq_ignore_ascii_case(name.as_str()))
}

/// Names of the cookies that belong to Baffao (never forwarded, never set by the upstream).
fn is_baffao_cookie(b: &Backend, name: &str) -> bool {
    let cfg = b.config();
    let s = &cfg.session;
    name == s.transaction_cookie_name
        || (cfg.csrf.mode == CsrfMode::DoubleSubmit && name == cfg.csrf.cookie_name)
        || name == s.cookie_name
        || name.strip_prefix(&format!("{}.", s.cookie_name)).is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

/// The `Cookie` header of the application: the browser's cookies except Baffao's.
pub(crate) fn app_cookies(b: &Backend, incoming: &HeaderMap) -> Option<HeaderValue> {
    let cookies = incoming
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .filter(|c| !is_baffao_cookie(b, c.split_once('=').map_or(*c, |(n, _)| n.trim())))
        .collect::<Vec<_>>()
        .join("; ");
    HeaderValue::from_str(&cookies).ok().filter(|_| !cookies.is_empty())
}

/// Request headers sent upstream: the allow-list, minus credentials, hop-by-hop headers and
/// anything that looks like an identity header (anti-spoofing).
pub(crate) fn upstream_request_headers(b: &Backend, u: &UpstreamSettings, incoming: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in incoming {
        if listed(&u.forward_request_headers, name)
            && !NEVER_FORWARDED_REQUEST_HEADERS.contains(&name.as_str())
            && !u.is_identity_header(name.as_str())
        {
            headers.append(name.clone(), value.clone());
        }
    }
    if u.forward_cookies {
        if let Some(v) = app_cookies(b, incoming) {
            headers.insert(header::COOKIE, v);
        }
    }
    headers
}

pub(crate) fn is_navigation(method: &Method, headers: &HeaderMap) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    let get = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
    get("sec-fetch-mode").eq_ignore_ascii_case("navigate")
        || (get("sec-fetch-mode").is_empty() && get("accept").contains("text/html"))
}

/// Anonymous request to a protected path: navigations are redirected to the login
/// endpoint (coming back to the same page), other requests get `401`.
fn unauthenticated(b: &Backend, method: &Method, headers: &HeaderMap, path_and_query: &str) -> Response {
    let cookies = if b.sessions().has_cookie(headers) { b.removal_cookies() } else { Vec::new() };
    if !is_navigation(method, headers) {
        return ApiError::from(Error::Unauthenticated).with_cookies(cookies).into_response();
    }
    let cfg = b.config();
    let mut location = format!("{}/auth/login", cfg.base_path);
    if let Some(rt) = validate_return_to(path_and_query, &cfg.oauth.return_to_allowed_paths) {
        location.push_str("?return_to=");
        location.extend(url::form_urlencoded::byte_serialize(rt.as_bytes()));
    }
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, location)]).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_cookies(resp.headers_mut(), &cookies);
    resp
}

/// Fallback handler of the session mode: every request outside `base_path`.
pub(crate) async fn upstream_proxy(State(b): State<Backend>, ip: ClientIp, req: Request) -> Response {
    match proxy_inner(&b, ip, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn proxy_inner(b: &Backend, ip: ClientIp, req: Request) -> ApiResult<Response> {
    let cfg = b.config();
    let u = cfg.upstream.as_ref().ok_or_else(|| ApiError::from(Error::Config("no upstream".into())))?;
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    validate_path(path)?;
    let query = parts.uri.query();
    if query.is_some_and(|q| q.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'#')) {
        return Err(Error::InvalidPath("invalid query").into());
    }
    if let Err(violation) = b.inner.csrf.check_unsafe_request(&parts.method, &parts.headers) {
        b.emit(AuditEvent::CsrfRejected { reason: violation.to_string() }, &b.event_context(ip, None)).await;
        return Err(Error::Csrf(violation).into());
    }

    let mut session = b.load_session(&parts.headers).await?;
    let public = u.public_paths.iter().any(|p| under(path, p));
    if session.is_none() && !public {
        let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or(path);
        return Ok(unauthenticated(b, &parts.method, &parts.headers, pq));
    }
    b.rate_limit("proxy", cfg.rate_limit.proxy, ip, session.as_ref()).await?;
    let body = axum::body::to_bytes(body, cfg.proxy.max_request_body_bytes)
        .await
        .map_err(|_| ApiError::from(Error::PayloadTooLarge))?;

    let mut headers = upstream_request_headers(b, u, &parts.headers);
    let mut cookies = Vec::new();
    if let Some(s) = session.as_mut() {
        headers.extend(b.identity_headers(s)?);
        if let Some(route) = u.access_token_routes.iter().find(|r| under(path, &r.prefix)) {
            let scope: Option<ScopeSet> = (!route.scopes.is_empty()).then(|| route.scopes.iter().cloned().collect());
            let req = TokenRequest { scope: scope.as_ref(), resource: route.resource.as_deref(), rejected: None };
            let ctx = b.event_context(ip, Some(s));
            match b.access_token(s, req, &ctx).await {
                Ok(o) => {
                    cookies.extend(o.cookies);
                    let mut auth = HeaderValue::from_str(&format!("Bearer {}", o.token.secret()))
                        .map_err(|_| ApiError::from(Error::InvalidTokenResponse("access token".into())))?;
                    auth.set_sensitive(true);
                    headers.insert(header::AUTHORIZATION, auth);
                }
                Err(e @ Error::SessionExpired(_)) => {
                    return Err(ApiError::from(e).with_cookies(b.removal_cookies()));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    if let Some(ip) = ip.0 {
        match cfg.proxy.forwarded {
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

    let url = upstream_url(&u.url, path, query)?;
    let upstream = send(b, &parts.method, url, headers, body).await;
    let ctx = b.event_context(ip, session.as_ref());
    let status = upstream.as_ref().map(|r| r.status().as_u16()).unwrap_or(0);
    b.emit(AuditEvent::ProxyRequest { route: "upstream".into(), method: parts.method.to_string(), status }, &ctx).await;
    let upstream = upstream.map_err(|e| ApiError::from(e).with_cookies(cookies.clone()))?;
    let mut response = build_response(b, u, upstream)?;
    append_cookies(response.headers_mut(), &cookies);
    Ok(response)
}

fn upstream_url(base: &Url, path: &str, query: Option<&str>) -> Result<Url, Error> {
    let base_path = base.path().trim_end_matches('/');
    let mut url = base.clone();
    url.set_path(&format!("{base_path}{path}"));
    url.set_query(query.filter(|q| !q.is_empty()));
    let p = url.path();
    let under_base = p == base_path || base_path.is_empty() || p.starts_with(&format!("{base_path}/"));
    if url.origin() != base.origin() || !under_base {
        return Err(Error::InvalidPath("escapes upstream base"));
    }
    Ok(url)
}

async fn send(
    b: &Backend,
    method: &Method,
    url: Url,
    headers: HeaderMap,
    body: Bytes,
) -> Result<reqwest::Response, Error> {
    let mut req = b.inner.upstream.request(method.clone(), url).headers(headers);
    if !body.is_empty() || matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        req = req.body(body);
    }
    req.send().await.map_err(|e| Error::Upstream(e.to_string()))
}

fn build_response(b: &Backend, u: &UpstreamSettings, upstream: reqwest::Response) -> ApiResult<Response> {
    let limit = b.config().proxy.max_response_body_bytes;
    if upstream.content_length().is_some_and(|l| l as usize > limit) {
        return Err(Error::Upstream("response too large".into()).into());
    }
    let status = upstream.status();
    let mut headers = HeaderMap::new();
    for (name, value) in upstream.headers() {
        if listed(&u.forward_response_headers, name) && !NEVER_RETURNED_RESPONSE_HEADERS.contains(&name.as_str()) {
            headers.append(name.clone(), value.clone());
        }
    }
    if u.forward_cookies {
        for value in upstream.headers().get_all(header::SET_COOKIE) {
            let name = value.to_str().ok().and_then(|v| v.split_once('=')).map(|(n, _)| n.trim());
            if name.is_some_and(|n| !is_baffao_cookie(b, n) && !n.is_empty()) {
                headers.append(header::SET_COOKIE, value.clone());
            }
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

/// `GET {base_path}/jwks.json`: public keys of the identity JWT.
pub(crate) async fn jwks(State(b): State<Backend>) -> Response {
    let body = b.inner.identity_signer.as_ref().map(|s| s.jwks()).unwrap_or_else(|| serde_json::json!({"keys": []}));
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    resp
}
