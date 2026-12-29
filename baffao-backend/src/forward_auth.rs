//! Forward authentication for a reverse proxy (Nginx `auth_request`, Traefik `forwardAuth`):
//! the proxy forwards the requests itself and asks here whether each one has a session,
//! then copies the identity (and access token) of the answer onto it.
//!
//! The original request is described by `X-Forwarded-Method` and `X-Forwarded-Uri`; its
//! other headers are those of the subrequest.

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use baffao_core::events::AuditEvent;
use baffao_core::proxy::validate_path;
use baffao_core::token::ScopeSet;
use baffao_core::utils::validate_return_to;
use baffao_core::Error;

use crate::client_ip::ClientIp;
use crate::error::{append_cookies, ApiError, ApiResult};
use crate::session_proxy::{app_cookies, is_navigation, under};
use crate::state::Backend;
use crate::tokens::TokenRequest;

const METHOD_HEADER: &str = "x-forwarded-method";
const URI_HEADER: &str = "x-forwarded-uri";

/// How an anonymous page navigation is answered.
#[derive(Clone, Copy)]
enum Challenge {
    /// `302` to the login: the proxy relays the response to the browser (Traefik, Caddy).
    Redirect,
    /// `401` with the login URL in `Location`: Nginx `auth_request` only understands `2xx`,
    /// `401` and `403`.
    Unauthorized,
}

pub(crate) async fn forward_auth(State(b): State<Backend>, ip: ClientIp, req: Request) -> Response {
    check(&b, ip, req.headers(), Challenge::Redirect).await.unwrap_or_else(IntoResponse::into_response)
}

pub(crate) async fn auth_request(State(b): State<Backend>, ip: ClientIp, req: Request) -> Response {
    check(&b, ip, req.headers(), Challenge::Unauthorized).await.unwrap_or_else(IntoResponse::into_response)
}

/// The value of a header the proxy sets exactly once; anything else is refused.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Error> {
    let mut values = headers.get_all(name).iter();
    match (values.next().map(HeaderValue::to_str), values.next()) {
        (Some(Ok(v)), None) if !v.is_empty() => Ok(v),
        _ => Err(Error::InvalidRequest(format!("the proxy must send one {name} header"))),
    }
}

/// Anonymous request: navigations are sent to the login (coming back to the same page),
/// other requests get `401`. The login URL is absolute, because proxies resolve a relative
/// `Location` against the address of this listener.
fn unauthenticated(
    b: &Backend,
    method: &Method,
    headers: &HeaderMap,
    path_and_query: &str,
    challenge: Challenge,
) -> Response {
    let cookies = if b.sessions().has_cookie(headers) { b.removal_cookies() } else { Vec::new() };
    if !is_navigation(method, headers) {
        return ApiError::from(Error::Unauthenticated).with_cookies(cookies).into_response();
    }
    let cfg = b.config();
    let mut location = format!("{}{}/auth/login", cfg.public_origin(), cfg.base_path);
    if let Some(rt) = validate_return_to(path_and_query, &cfg.oauth.return_to_allowed_paths) {
        location.push_str("?return_to=");
        location.extend(url::form_urlencoded::byte_serialize(rt.as_bytes()));
    }
    let status = match challenge {
        Challenge::Redirect => StatusCode::FOUND,
        Challenge::Unauthorized => StatusCode::UNAUTHORIZED,
    };
    let mut resp = (status, [(header::LOCATION, location)]).into_response();
    append_cookies(resp.headers_mut(), &cookies);
    resp
}

async fn check(b: &Backend, ip: ClientIp, headers: &HeaderMap, challenge: Challenge) -> ApiResult<Response> {
    let cfg = b.config();
    let f = cfg.forward_auth.as_ref().ok_or_else(|| ApiError::from(Error::Config("forward_auth".into())))?;
    let method = Method::from_bytes(single(headers, METHOD_HEADER)?.as_bytes())
        .map_err(|_| Error::InvalidRequest("invalid original method".into()))?;
    let uri = single(headers, URI_HEADER)?;
    let path = uri.split_once('?').map_or(uri, |(path, _)| path);
    validate_path(path)?;

    if let Err(violation) = b.inner.csrf.check_unsafe_request(&method, headers) {
        b.emit(AuditEvent::CsrfRejected { reason: violation.to_string() }, &b.event_context(ip, None)).await;
        return Err(Error::Csrf(violation).into());
    }
    let Some(mut session) = b.load_session(headers).await? else {
        return Ok(unauthenticated(b, &method, headers, uri, challenge));
    };
    b.rate_limit("proxy", cfg.rate_limit.proxy, ip, Some(&session)).await?;

    let mut answer = b.identity_headers(&session)?;
    if let Some(route) = f.access_token_routes.iter().find(|r| under(path, &r.prefix)) {
        let scope: Option<ScopeSet> = (!route.scopes.is_empty()).then(|| route.scopes.iter().cloned().collect());
        let req = TokenRequest { scope: scope.as_ref(), resource: route.resource.as_deref(), rejected: None };
        let ctx = b.event_context(ip, Some(&session));
        match b.access_token(&mut session, req, &ctx).await {
            // Server sessions keep their identifier: the cookie of the browser stays valid.
            Ok(o) => {
                let mut auth = HeaderValue::from_str(&format!("Bearer {}", o.token.secret()))
                    .map_err(|_| ApiError::from(Error::InvalidTokenResponse("access token".into())))?;
                auth.set_sensitive(true);
                answer.insert(header::AUTHORIZATION, auth);
            }
            Err(Error::SessionExpired(_)) => return Ok(unauthenticated(b, &method, headers, uri, challenge)),
            Err(e) => return Err(e.into()),
        }
    }
    if f.forward_cookies {
        if let Some(v) = app_cookies(b, headers) {
            answer.insert(header::COOKIE, v);
        }
    }
    Ok((StatusCode::OK, answer).into_response())
}
