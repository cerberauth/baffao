//! Token-Mediating Backend token endpoint (RFC 10017 §6.2).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use axum::{Extension, Json};
use baffao_core::events::AuditEvent;
use baffao_core::token::ScopeSet;
use baffao_core::Error;
use serde::Deserialize;
use serde_json::json;

use super::{current_session, with_cookies};
use crate::client_ip::ClientIp;
use crate::error::{ApiError, ApiResult};
use crate::middleware::LoadedSession;
use crate::state::Backend;
use crate::tokens::TokenRequest;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TokenBody {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

/// `POST /auth/token` with an optional JSON body `{"scope": "a b", "resource": "https://…"}`.
///
/// Returns an access token whose scope and resource exactly match the request; cached
/// tokens with broader scope are never returned (RFC 10017 §6.2.2.3).
pub(crate) async fn token(
    State(b): State<Backend>,
    ip: ClientIp,
    loaded: Option<Extension<LoadedSession>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let cfg = b.config();
    let mut session = match current_session(&b, loaded, &headers).await? {
        Some(s) => s,
        None => return Err(ApiError::from(Error::Unauthenticated).with_cookies(stale_cookies(&b, &headers))),
    };
    b.rate_limit("token", cfg.rate_limit.token, ip, Some(&session)).await?;

    let req: TokenBody = if body.is_empty() {
        TokenBody::default()
    } else {
        let json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")));
        if !json {
            return Err(Error::InvalidRequest("content-type must be application/json".into()).into());
        }
        serde_json::from_slice(&body).map_err(|_| Error::InvalidRequest("invalid JSON body".into()))?
    };

    let scope = match req.scope.as_deref().map(ScopeSet::parse) {
        Some(s) if s.is_empty() => None,
        Some(s) => {
            let allowed: ScopeSet = cfg.tmb.allowed_scopes.iter().cloned().collect();
            if !s.is_well_formed() || !s.is_subset(&allowed) || !s.is_subset(&session.granted_scope) {
                return Err(Error::ScopeNotAllowed(s.to_string()).into());
            }
            Some(s)
        }
        None => None,
    };
    if let Some(r) = &req.resource {
        if !cfg.tmb.allowed_resources.iter().any(|a| a == r) {
            return Err(Error::ResourceNotAllowed(r.clone()).into());
        }
    }

    let ctx = b.event_context(ip, Some(&session));
    let outcome = match b
        .access_token(
            &mut session,
            TokenRequest { scope: scope.as_ref(), resource: req.resource.as_deref(), rejected: None },
            &ctx,
        )
        .await
    {
        Ok(o) => o,
        Err(e @ Error::SessionExpired(_)) => return Err(ApiError::from(e).with_cookies(b.sessions().removal_cookies())),
        Err(e) => return Err(e.into()),
    };
    let token = outcome.token;
    b.emit(AuditEvent::TokenIssued { scope: token.scope.to_string(), resource: token.resource.clone() }, &ctx).await;
    let mut body = json!({
        "access_token": token.secret(),
        "token_type": token.token_type,
        "expires_in": token.expires_in_secs(),
        "scope": token.scope.to_string(),
    });
    if let Some(r) = &token.resource {
        body["resource"] = r.clone().into();
    }
    let mut response = with_cookies(Json(body), &outcome.cookies);
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

fn stale_cookies(b: &Backend, headers: &HeaderMap) -> Vec<cookie::Cookie<'static>> {
    if b.sessions().has_cookie(headers) {
        b.sessions().removal_cookies()
    } else {
        Vec::new()
    }
}
