//! Login, callback, session check, logout and back-channel logout.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Form, Query, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use baffao_core::auth::AuthorizationResponse;
use baffao_core::crypto::id_hash;
use baffao_core::csrf::CsrfMode;
use baffao_core::events::AuditEvent;
use baffao_core::oidc::IdTokenCheck;
use baffao_core::session::IndexKind;
use baffao_core::utils::validate_return_to;
use baffao_core::Error;
use serde::Deserialize;
use serde_json::json;

use super::{current_session, with_cookies};
use crate::client_ip::ClientIp;
use crate::error::{ApiError, ApiResult};
use crate::middleware::LoadedSession;
use crate::state::Backend;

fn redirect(location: &str) -> ApiResult<Response> {
    let value = HeaderValue::from_str(location)
        .map_err(|_| ApiError::from(Error::InvalidRequest("invalid redirect".into())))?;
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, value)]).into_response())
}

#[derive(Deserialize)]
pub(crate) struct LoginParams {
    return_to: Option<String>,
}

/// `GET /auth/login`: starts the authorization code flow.
pub(crate) async fn login(
    State(b): State<Backend>,
    ip: ClientIp,
    Query(params): Query<LoginParams>,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    let cfg = b.config();
    b.rate_limit("login", cfg.rate_limit.login, ip, None).await?;
    let return_to = match params.return_to {
        Some(rt) => Some(
            validate_return_to(&rt, &cfg.oauth.return_to_allowed_paths)
                .ok_or_else(|| ApiError::from(Error::InvalidRequest("return_to not allowed".into())))?,
        ),
        None => None,
    };
    let login_params = cfg.oauth.allowed_login_params.from_query(query.as_deref().unwrap_or(""))?;
    let request = b.oauth().authorization_request_with_params(return_to, login_params)?;
    let cookie = b.inner.transactions.save(&request.transaction).await?;
    b.emit(AuditEvent::LoginStarted, &b.event_context(ip, None)).await;
    let location = HeaderValue::from_str(request.url.as_str())
        .map_err(|_| ApiError::from(Error::Config("authorization URL".into())))?;
    Ok(with_cookies((StatusCode::FOUND, [(header::LOCATION, location)]), &[cookie]))
}

/// `GET /auth/callback`: the redirect URI.
pub(crate) async fn callback(State(b): State<Backend>, ip: ClientIp, uri: Uri, headers: HeaderMap) -> Response {
    let removal = b.inner.transactions.removal();
    match callback_inner(&b, ip, &uri, &headers).await {
        Ok((location, mut cookies)) => {
            cookies.push(removal);
            match redirect(&location) {
                Ok(r) => with_cookies(r, &cookies),
                Err(e) => e.with_cookies(cookies).into_response(),
            }
        }
        Err(e) => {
            b.emit(AuditEvent::LoginFailed { reason: e.code().as_str().into() }, &b.event_context(ip, None)).await;
            let mut err = ApiError::from(e).with_cookies([removal]);
            if err.code() == baffao_core::ErrorCode::AuthorizationServerError {
                err = err.with_status(StatusCode::BAD_GATEWAY);
            }
            err.into_response()
        }
    }
}

async fn callback_inner(
    b: &Backend,
    ip: ClientIp,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(String, Vec<cookie::Cookie<'static>>), Error> {
    let cfg = b.config();
    b.rate_limit("callback", cfg.rate_limit.callback, ip, None).await?;
    let tx = b.inner.transactions.take(headers).await?.ok_or(Error::InvalidTransaction)?;
    let response = AuthorizationResponse::from_query(uri.query().unwrap_or(""))?;
    let code = b.oauth().validate_authorization_response(&tx, &response)?;
    let tokens = b.oauth().exchange_code(&code, &tx).await?;
    let check = IdTokenCheck { nonce: tx.nonce.as_deref(), code: Some(&code), ..Default::default() };
    let (_, cookies) = b
        .establish_session_inner(tokens, check, "authorization_code", ip, headers, Some(&tx.authorization_params))
        .await?;
    let location = tx.return_to.clone().unwrap_or_else(|| cfg.oauth.post_login_redirect.clone());
    Ok((location, cookies))
}

/// `GET /auth/check`: session status and exposed claims. Never returns tokens.
pub(crate) async fn check(
    State(b): State<Backend>,
    ip: ClientIp,
    loaded: Option<Extension<LoadedSession>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let session = current_session(&b, loaded, &headers).await?;
    b.rate_limit("check", b.config().rate_limit.check, ip, session.as_ref()).await?;
    Ok(match session {
        Some(s) => {
            let mut body = json!({
                "authenticated": true,
                "claims": s.claims,
                "expires_at": s.expires_at.unix_timestamp(),
            });
            if b.config().csrf.mode == CsrfMode::Token {
                body["csrf_token"] = b.csrf_token(&s).into();
            }
            let cookies: Vec<_> = b.csrf_cookie(&s, &headers).into_iter().collect();
            with_cookies(Json(body), &cookies)
        }
        None => {
            let cookies = if b.sessions().has_cookie(&headers) { b.removal_cookies() } else { Vec::new() };
            with_cookies(Json(json!({ "authenticated": false })), &cookies)
        }
    })
}

/// `POST /auth/logout`: revokes tokens at the AS, deletes the session and returns where
/// the browser should go next.
pub(crate) async fn logout(
    State(b): State<Backend>,
    ip: ClientIp,
    loaded: Option<Extension<LoadedSession>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let cfg = b.config();
    let session = current_session(&b, loaded, &headers).await?;
    b.rate_limit("logout", cfg.rate_limit.logout, ip, session.as_ref()).await?;
    let mut logout_url = cfg.oauth.post_logout_redirect.clone();
    let cookies = match &session {
        Some(s) => {
            if cfg.oauth.rp_initiated_logout {
                if let Some(url) =
                    b.oauth().end_session_url(s.id_token.as_ref(), cfg.oauth.post_logout_redirect_uri.as_ref())
                {
                    logout_url = url.to_string();
                }
            }
            let cookies = b.terminate_session(s).await?;
            b.emit(AuditEvent::Logout, &b.event_context(ip, Some(s))).await;
            cookies
        }
        None => b.removal_cookies(),
    };
    Ok(with_cookies(Json(json!({ "logout_url": logout_url })), &cookies))
}

/// `POST /auth/backchannel-logout`: OIDC Back-Channel Logout receiver.
pub(crate) async fn backchannel_logout(
    State(b): State<Backend>,
    ip: ClientIp,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let result: Result<usize, Error> = async {
        b.rate_limit("logout", b.config().rate_limit.logout, ip, None).await?;
        let token = form.get("logout_token").ok_or_else(|| Error::InvalidRequest("missing logout_token".into()))?;
        let validator = b.inner.id_tokens.as_ref().ok_or_else(|| Error::Config("OIDC is not enabled".into()))?;
        let claims = validator.validate_logout_token(token).await?;
        // Replay protection for the token lifetime window.
        let fresh = b
            .inner
            .kv
            .set_if_absent(&format!("bcl-jti:{}", id_hash(&claims.jti)), vec![1], Duration::from_secs(600))
            .await?;
        if !fresh {
            return Err(Error::InvalidIdToken("logout token replayed".into()));
        }
        let mut n = 0;
        if let Some(sid) = &claims.sid {
            n += b.revoke_indexed(IndexKind::Sid, sid).await?;
        }
        if let (Some(sub), None) = (&claims.sub, &claims.sid) {
            n += b.revoke_indexed(IndexKind::Sub, sub).await?;
        }
        Ok(n)
    }
    .await;
    match result {
        Ok(n) => {
            b.emit(AuditEvent::BackchannelLogout { sessions: n }, &b.event_context(ip, None)).await;
            with_cookies(StatusCode::OK, &[])
        }
        Err(e) => {
            tracing::info!(error = %e, "back-channel logout rejected");
            let status =
                if matches!(e, Error::RateLimited) { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::BAD_REQUEST };
            let mut r = (status, Json(json!({ "error": "invalid_request" }))).into_response();
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
    }
}
