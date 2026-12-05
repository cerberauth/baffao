//! Access token lifecycle: exact-scope caching, refresh with a per-session single-flight
//! lock, refresh-token rotation, session invalidation on `invalid_grant`.

use std::time::Duration;

use baffao_core::crypto::random_token;
use baffao_core::events::{AuditEvent, EventContext};
use baffao_core::oidc::IdTokenCheck;
use baffao_core::secret::ExposeSecret;
use baffao_core::session::Session;
use baffao_core::token::{token_cache_key, AccessToken, ScopeSet};
use baffao_core::{Error, Result};
use cookie::Cookie;

use crate::state::Backend;

const LOCK_TTL: Duration = Duration::from_secs(15);
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Token obtained for a request, and the cookies to set if the session changed.
pub(crate) struct TokenOutcome {
    pub token: AccessToken,
    pub cookies: Vec<Cookie<'static>>,
}

/// What the caller wants.
#[derive(Clone, Copy, Default)]
pub(crate) struct TokenRequest<'a> {
    /// Exact scope (`None` = token obtained at login).
    pub scope: Option<&'a ScopeSet>,
    /// Resource indicator.
    pub resource: Option<&'a str>,
    /// Token value known to be rejected by a resource server: refresh even if not expired.
    pub rejected: Option<&'a str>,
}

impl Backend {
    fn token_key(session: &Session, req: &TokenRequest<'_>) -> String {
        match (req.scope, req.resource) {
            (None, None) => session.default_token_key.clone(),
            (scope, resource) => token_cache_key(scope.unwrap_or(&session.granted_scope), resource),
        }
    }

    fn usable<'s>(&self, session: &'s Session, key: &str, rejected: Option<&str>) -> Option<&'s AccessToken> {
        let skew = time::Duration::seconds(self.config().oauth.refresh_skew_secs as i64);
        session
            .access_tokens
            .get(key)
            .filter(|t| !t.needs_refresh(skew))
            .filter(|t| rejected.is_none_or(|r| t.value.expose_secret() != r))
    }

    /// Returns an access token whose scope and resource exactly match the request,
    /// refreshing (and down-scoping) when needed. On `invalid_grant` the session is
    /// deleted and [`Error::SessionExpired`] is returned.
    pub(crate) async fn access_token(
        &self,
        session: &mut Session,
        req: TokenRequest<'_>,
        ctx: &EventContext,
    ) -> Result<TokenOutcome> {
        let key = Self::token_key(session, &req);
        if let Some(t) = self.usable(session, &key, req.rejected) {
            return Ok(TokenOutcome { token: t.clone(), cookies: Vec::new() });
        }
        if session.refresh_token.is_none() {
            return Err(if key == session.default_token_key {
                Error::SessionExpired("access token expired and no refresh token".into())
            } else {
                Error::ScopeNotAllowed(
                    "a refresh token is required to obtain a token for another scope or resource".into(),
                )
            });
        }

        // Single-flight: one refresh per session across all requests and instances.
        let lock_key = format!("lock:refresh:{}", session.id_hash());
        let lock_value = random_token(16).into_bytes();
        let deadline = tokio::time::Instant::now() + LOCK_WAIT;
        let mut backoff = Duration::from_millis(25);
        loop {
            if self.inner.kv.set_if_absent(&lock_key, lock_value.clone(), LOCK_TTL).await? {
                break;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_millis(250));
            if let Some(newer) = self.inner.sessions.reload(session).await? {
                *session = newer;
                if let Some(t) = self.usable(session, &key, req.rejected) {
                    let token = t.clone();
                    let cookies = self.inner.sessions.save(session).await?;
                    return Ok(TokenOutcome { token, cookies });
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::TemporarilyUnavailable("token refresh in progress".into()));
            }
        }

        let result = self.refresh_locked(session, &key, req, ctx).await;
        if let Err(e) = self.inner.kv.delete_if_equals(&lock_key, &lock_value).await {
            tracing::warn!(error = %e, "failed to release refresh lock");
        }
        result
    }

    async fn refresh_locked(
        &self,
        session: &mut Session,
        key: &str,
        req: TokenRequest<'_>,
        ctx: &EventContext,
    ) -> Result<TokenOutcome> {
        // Another request may have refreshed while we were acquiring the lock.
        if let Some(newer) = self.inner.sessions.reload(session).await? {
            *session = newer;
        }
        if let Some(t) = self.usable(session, key, req.rejected) {
            let token = t.clone();
            let cookies = self.inner.sessions.save(session).await?;
            return Ok(TokenOutcome { token, cookies });
        }
        let refresh_token =
            session.refresh_token.clone().ok_or_else(|| Error::SessionExpired("no refresh token".into()))?;
        let is_default = key == session.default_token_key;
        let (scope, resource) = if is_default {
            (None, session.default_access_token().and_then(|t| t.resource.clone()))
        } else {
            (req.scope.cloned(), req.resource.map(str::to_owned))
        };

        let response = match self
            .inner
            .oauth
            .refresh(&refresh_token, scope.as_ref(), resource.as_deref(), &session.granted_scope)
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_invalid_grant() => {
                // RFC 10017 §6.1.2.2 / §6.2.2.2: the session ends with the refresh token.
                self.inner.sessions.delete(session).await?;
                self.emit(AuditEvent::SessionInvalidated { reason: "invalid_grant".into() }, ctx).await;
                return Err(Error::SessionExpired("refresh token rejected".into()));
            }
            Err(e) => {
                self.emit(AuditEvent::RefreshFailed { reason: e.code().as_str().into() }, ctx).await;
                return Err(e);
            }
        };

        // Never hand out more than requested (RFC 10017 §6.2.2.3).
        if let Some(requested) = &scope {
            if !response.access_token.scope.is_subset(requested) {
                return Err(Error::InvalidTokenResponse(
                    "authorization server returned a broader scope than requested".into(),
                ));
            }
        }
        if let (Some(raw), Some(validator)) = (&response.id_token, &self.inner.id_tokens) {
            validator
                .validate(
                    raw.expose_secret(),
                    IdTokenCheck { subject: session.subject.as_deref(), ..Default::default() },
                )
                .await?;
            session.id_token = response.id_token.clone();
        }
        session.access_tokens.insert(key.to_owned(), response.access_token.clone());
        if let Some(rt) = response.refresh_token {
            if let Some(exp) = rt.expires_at {
                session.cap_expiry(exp);
            }
            session.refresh_token = Some(rt);
        }
        session.prune_expired_tokens();
        let cookies = self.inner.sessions.save(session).await?;
        self.emit(AuditEvent::TokenRefreshed { key: key.to_owned() }, ctx).await;
        Ok(TokenOutcome { token: response.access_token, cookies })
    }
}
