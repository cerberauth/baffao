//! Shared backend state and the public API used by handlers and extensions.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use baffao_core::auth::{OAuthClient, TokenResponse};
use baffao_core::cookies::read_cookie;
use baffao_core::csrf::{session_token, signed_token, verify_signed_token, CsrfMode, CsrfPolicy, CsrfViolation};
use baffao_core::events::{AuditEvent, AuditSink, EventContext};
use baffao_core::hooks::OutboundRequestSigner;
use baffao_core::identity::{claim_header_name, encode_claim_value, IdentitySigner};
use baffao_core::oidc::{IdTokenCheck, IdTokenValidator};
use baffao_core::policy::RequestPolicy;
use baffao_core::proxy::RouteTable;
use baffao_core::rate_limit::{RateLimit, RateLimiter};
use baffao_core::secret::ExposeSecret;
use baffao_core::session::{IndexKind, Session, SessionIndex, SessionStore, TransactionStore};
use baffao_core::store::KvStore;
use baffao_core::{Error, Result};
use cookie::Cookie;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::client_ip::ClientIp;
use crate::config::{BackendConfig, Mode};
use crate::login_method::LoginMethod;

pub(crate) struct Inner {
    pub config: BackendConfig,
    pub oauth: OAuthClient,
    pub id_tokens: Option<IdTokenValidator>,
    pub sessions: Arc<dyn SessionStore>,
    pub transactions: TransactionStore,
    pub index: Option<SessionIndex>,
    pub kv: Arc<dyn KvStore>,
    pub csrf: CsrfPolicy,
    pub csrf_key: zeroize::Zeroizing<[u8; 32]>,
    pub routes: RouteTable,
    pub upstream: reqwest::Client,
    pub limiter: Option<RateLimiter>,
    pub sinks: Vec<Arc<dyn AuditSink>>,
    pub policies: Vec<Arc<dyn RequestPolicy>>,
    pub signers: Vec<Arc<dyn OutboundRequestSigner>>,
    pub login_methods: Vec<Arc<dyn LoginMethod>>,
    pub identity_signer: Option<IdentitySigner>,
}

/// Session extension holding the identity claims sent to a session-mode upstream.
pub(crate) const IDENTITY_EXTENSION: &str = "baffao_identity";

/// The backend: cheap to clone, shared by every request.
#[derive(Clone)]
pub struct Backend {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend")
            .field("mode", &self.inner.config.mode)
            .field("oauth", &self.inner.oauth)
            .finish_non_exhaustive()
    }
}

impl Backend {
    /// Configuration.
    pub fn config(&self) -> &BackendConfig {
        &self.inner.config
    }

    /// OAuth client (for extension grants).
    pub fn oauth(&self) -> &OAuthClient {
        &self.inner.oauth
    }

    /// Shared key/value store.
    pub fn store(&self) -> &Arc<dyn KvStore> {
        &self.inner.kv
    }

    /// Session store.
    pub fn sessions(&self) -> &Arc<dyn SessionStore> {
        &self.inner.sessions
    }

    /// Builds the axum router.
    pub fn router(&self) -> axum::Router {
        crate::routes::router(self.clone())
    }

    /// The router answering a reverse proxy's authentication subrequests, when `forward_auth`
    /// is configured. Its responses carry access tokens: serve it on a separate listener that
    /// only the proxy can reach, with the peer address as connect info.
    pub fn forward_auth_router(&self) -> Option<axum::Router> {
        crate::routes::forward_auth_router(self.clone())
    }

    /// Emits a security event to every sink.
    pub async fn emit(&self, event: AuditEvent, context: &EventContext) {
        for sink in &self.inner.sinks {
            sink.record(&event, context).await;
        }
    }

    /// Event context for a request.
    pub fn event_context(&self, ip: ClientIp, session: Option<&Session>) -> EventContext {
        EventContext {
            client_ip: ip.0,
            session: session.map(Session::id_hash),
            subject: session.and_then(|s| s.subject.clone()),
        }
    }

    /// Loads the session of a request (or the one already loaded by middleware).
    pub async fn load_session(&self, headers: &HeaderMap) -> Result<Option<Session>> {
        self.inner.sessions.load(headers).await
    }

    /// CSRF token bound to a session (token mode).
    pub fn csrf_token(&self, session: &Session) -> String {
        session_token(&self.inner.csrf_key[..], &session.id)
    }

    /// CSRF check of a request with a session in double-submit mode.
    pub(crate) fn check_double_submit(
        &self,
        method: &Method,
        headers: &HeaderMap,
        session: &Session,
    ) -> std::result::Result<(), CsrfViolation> {
        let cookie = read_cookie(headers, &self.inner.config.csrf.cookie_name);
        self.inner.csrf.check_double_submit(method, headers, cookie.as_deref(), &self.inner.csrf_key[..], &session.id)
    }

    /// Double-submit cookie to set for a session: none in the other CSRF modes, or when the
    /// request already carries a valid one.
    pub(crate) fn csrf_cookie(&self, session: &Session, request_headers: &HeaderMap) -> Option<Cookie<'static>> {
        let cfg = &self.inner.config;
        if cfg.csrf.mode != CsrfMode::DoubleSubmit {
            return None;
        }
        let key = &self.inner.csrf_key[..];
        let settings = cfg.csrf_cookie();
        if read_cookie(request_headers, &settings.name).is_some_and(|t| verify_signed_token(key, &session.id, &t)) {
            return None;
        }
        Some(settings.build(signed_token(key, &session.id), Some(session.ttl().as_secs() as i64)))
    }

    /// Removal cookies of the session, and of the double-submit token in that CSRF mode.
    pub fn removal_cookies(&self) -> Vec<Cookie<'static>> {
        let mut cookies = self.inner.sessions.removal_cookies();
        cookies.extend(self.csrf_removal_cookie());
        cookies
    }

    fn csrf_removal_cookie(&self) -> Option<Cookie<'static>> {
        let cfg = &self.inner.config;
        (cfg.csrf.mode == CsrfMode::DoubleSubmit).then(|| cfg.csrf_cookie().removal())
    }

    /// Applies a rate limit for the client IP and (when present) the session.
    pub async fn rate_limit(
        &self,
        bucket: &str,
        limit: RateLimit,
        ip: ClientIp,
        session: Option<&Session>,
    ) -> Result<()> {
        let Some(limiter) = &self.inner.limiter else { return Ok(()) };
        let mut keys = Vec::with_capacity(2);
        if let Some(ip) = ip.0 {
            keys.push(format!("ip:{ip}"));
        }
        if let Some(s) = session {
            keys.push(format!("session:{}", s.id));
        }
        for key in keys {
            if !limiter.check(bucket, &key, limit).await? {
                self.emit(AuditEvent::RateLimited { bucket: bucket.into() }, &self.event_context(ip, session)).await;
                return Err(Error::RateLimited);
            }
        }
        Ok(())
    }

    /// Creates a session from a token response — used by the authorization code
    /// callback and by extension login methods. Validates the ID Token (when OIDC is
    /// used), fetches UserInfo if configured, applies lifetime rules, persists the session
    /// with a fresh identifier, and returns the cookies to set.
    ///
    /// Any session already referenced by `request_headers` is deleted (session rotation).
    pub async fn establish_session(
        &self,
        tokens: TokenResponse,
        check: IdTokenCheck<'_>,
        method: &str,
        ip: ClientIp,
        request_headers: &HeaderMap,
    ) -> Result<(Session, Vec<Cookie<'static>>)> {
        self.establish_session_inner(tokens, check, method, ip, request_headers, None).await
    }

    /// [`Backend::establish_session`], also checking the ID Token against the per-login
    /// parameters recorded in the login transaction (`max_age`, `acr_values`).
    pub(crate) async fn establish_session_inner(
        &self,
        tokens: TokenResponse,
        check: IdTokenCheck<'_>,
        method: &str,
        ip: ClientIp,
        request_headers: &HeaderMap,
        login_params: Option<&BTreeMap<String, String>>,
    ) -> Result<(Session, Vec<Cookie<'static>>)> {
        let cfg = &self.inner.config;
        let mut claims = Map::new();
        let mut subject = None;
        let mut sid = None;
        if self.inner.oauth.is_oidc() {
            let validator =
                self.inner.id_tokens.as_ref().ok_or_else(|| Error::Config("no ID Token validator".into()))?;
            let raw = tokens
                .id_token
                .as_ref()
                .ok_or_else(|| Error::InvalidIdToken("ID Token missing from token response".into()))?;
            let check = IdTokenCheck { access_token: Some(tokens.access_token.secret()), ..check };
            let validated = validator.validate(raw.expose_secret(), check).await?;
            if let Some(requested) = login_params {
                cfg.oauth.allowed_login_params.verify_id_token(
                    requested,
                    &validated.claims,
                    OffsetDateTime::now_utc().unix_timestamp(),
                    cfg.oauth.clock_leeway_secs,
                )?;
            }
            subject = Some(validated.sub.clone());
            sid = validated.sid.clone();
            claims = validated.claims;
            if cfg.oauth.fetch_userinfo {
                let info = self.inner.oauth.userinfo(&tokens.access_token).await?;
                if info.get("sub").and_then(Value::as_str) != Some(validated.sub.as_str()) {
                    return Err(Error::InvalidIdToken("UserInfo sub does not match the ID Token".into()));
                }
                for (k, v) in info {
                    claims.entry(k).or_insert(v);
                }
            }
        }
        let exposed: Map<String, Value> =
            cfg.oauth.session_claims.iter().filter_map(|c| claims.get(c).map(|v| (c.clone(), v.clone()))).collect();
        let identity: Option<Map<String, Value>> = cfg.identity().map(|(headers, jwt)| {
            headers
                .claims
                .iter()
                .chain(jwt.iter().flat_map(|j| j.claims.iter()))
                .filter_map(|c| claims.get(c).map(|v| (c.clone(), v.clone())))
                .collect()
        });

        let now = OffsetDateTime::now_utc();
        let max = now + time::Duration::seconds(cfg.session.max_lifetime_secs as i64);
        let mut refresh_token = tokens.refresh_token;
        let expires_at = match &mut refresh_token {
            Some(rt) => {
                let rt_exp = rt
                    .expires_at
                    .unwrap_or(now + time::Duration::seconds(cfg.oauth.refresh_token_max_lifetime_secs as i64));
                rt.expires_at = Some(rt_exp);
                max.min(rt_exp)
            }
            // Without a refresh token the session cannot outlive the access token.
            None => max.min(tokens.access_token.expires_at),
        };
        let mut session = Session::new(tokens.access_token, refresh_token, expires_at);
        session.subject = subject;
        session.sid = sid;
        session.claims = exposed;
        session.id_token = tokens.id_token;
        if let Some(identity) = identity {
            session.extensions.insert(IDENTITY_EXTENSION.into(), Value::Object(identity));
        }

        if let Some(old) = self.inner.sessions.load(request_headers).await? {
            self.inner.sessions.delete(&old).await?;
        }
        let mut cookies = self.inner.sessions.save(&session).await?;
        cookies.extend(self.csrf_cookie(&session, request_headers));
        if let Some(index) = &self.inner.index {
            let ttl = session.ttl();
            if let Some(sid) = &session.sid {
                index.add(IndexKind::Sid, sid, &session.id_hash(), ttl).await?;
            }
            if let Some(sub) = &session.subject {
                index.add(IndexKind::Sub, sub, &session.id_hash(), ttl).await?;
            }
        }
        self.emit(AuditEvent::LoginSucceeded { method: method.into() }, &self.event_context(ip, Some(&session))).await;
        Ok((session, cookies))
    }

    /// Identity of a session for the application behind Baffao (session mode) or behind the
    /// reverse proxy (forward authentication): `<prefix>sub` and the configured claim
    /// headers, and the signed identity JWT when enabled. Empty otherwise.
    pub fn identity_headers(&self, session: &Session) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        let Some((h, jwt)) = self.inner.config.identity() else {
            return Ok(headers);
        };
        let Some(sub) = session.subject.as_deref() else { return Ok(headers) };
        let empty = Map::new();
        let claims = session.extensions.get(IDENTITY_EXTENSION).and_then(Value::as_object).unwrap_or(&empty);
        let header = |name: String, value: String| -> Result<(HeaderName, HeaderValue)> {
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Config("identity header name".into()))?;
            let mut value = HeaderValue::from_str(&value).map_err(|_| Error::Config("identity header value".into()))?;
            value.set_sensitive(true);
            Ok((name, value))
        };
        if h.enabled {
            let (n, v) = header(claim_header_name(&h.prefix, "sub"), encode_claim_value(&Value::from(sub)))?;
            headers.insert(n, v);
            for c in &h.claims {
                if let Some(v) = claims.get(c).filter(|v| !v.is_null()) {
                    let (n, v) = header(claim_header_name(&h.prefix, c), encode_claim_value(v))?;
                    headers.insert(n, v);
                }
            }
        }
        if let (Some(j), Some(signer)) = (jwt, &self.inner.identity_signer) {
            let selected: Map<String, Value> =
                j.claims.iter().filter_map(|c| claims.get(c).map(|v| (c.clone(), v.clone()))).collect();
            let issuer = self.inner.config.public_origin();
            // Forward authentication has no upstream URL: validation requires an audience there.
            let audience = match &self.inner.config.upstream {
                Some(u) if self.inner.config.mode == Mode::Session => u.identity_jwt_audience(),
                _ => j.audience.clone().unwrap_or_default(),
            };
            let token = signer.sign(&issuer, &audience, sub, j.lifetime_secs, &selected)?;
            let (n, v) = header(j.header.to_ascii_lowercase(), token)?;
            headers.insert(n, v);
        }
        Ok(headers)
    }

    /// Terminates a session: revokes its tokens at the AS (when configured) and deletes it.
    pub async fn terminate_session(&self, session: &Session) -> Result<Vec<Cookie<'static>>> {
        if self.inner.config.oauth.revoke_on_logout {
            if let Some(rt) = &session.refresh_token {
                if let Err(e) = self.inner.oauth.revoke(&rt.value, "refresh_token").await {
                    tracing::warn!(error = %e, "refresh token revocation failed");
                }
            }
            for at in session.access_tokens.values().filter(|t| t.expires_at > OffsetDateTime::now_utc()) {
                if let Err(e) = self.inner.oauth.revoke(&at.value, "access_token").await {
                    tracing::warn!(error = %e, "access token revocation failed");
                }
            }
        }
        let mut cookies = self.inner.sessions.delete(session).await?;
        cookies.extend(self.csrf_removal_cookie());
        Ok(cookies)
    }

    /// Invalidates the sessions linked to an OP session id or subject (back-channel logout).
    pub(crate) async fn revoke_indexed(&self, kind: IndexKind, value: &str) -> Result<usize> {
        let Some(index) = &self.inner.index else { return Ok(0) };
        let hashes = index.take(kind, value).await?;
        let ttl = Duration::from_secs(self.inner.config.session.max_lifetime_secs);
        for h in &hashes {
            self.inner.sessions.revoke_by_hash(h, ttl).await?;
        }
        Ok(hashes.len())
    }
}
