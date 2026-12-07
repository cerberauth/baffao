//! Sessions and login transactions.
//!
//! * A **login transaction** holds the secrets of an in-flight authorization request
//!   (`state`, PKCE verifier, `nonce`, `return_to`). It is stored server-side, encrypted,
//!   referenced by a short-lived `SameSite=Lax` cookie, and consumed exactly once by the
//!   callback. Nothing secret travels in `state`.
//! * A **session** is created only after a successful callback, with a fresh random
//!   identifier (no session fixation). It holds the tokens and is either stored
//!   server-side ([`ServerSessionStore`], the default) or in an encrypted cookie
//!   ([`CookieSessionStore`], RFC 10017 §6.1.2.3).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use cookie::Cookie;
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::cookies::{read_cookie, CookieSettings};
use crate::crypto::{b64url_decode, b64url_encode, constant_time_eq, id_hash, random_token, KeyRing};
use crate::error::{Error, Result};
use crate::secret::{serde_secret, serde_secret_opt, SecretString};
use crate::store::KvStore;
use crate::token::{AccessToken, RefreshToken, ScopeSet};
use crate::MaybeSendSync;

/// Generates a session or transaction identifier (256 bits).
pub fn new_id() -> String {
    random_token(32)
}

fn looks_like_id(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn std_ttl(until: OffsetDateTime) -> Duration {
    Duration::try_from(until - OffsetDateTime::now_utc()).unwrap_or(Duration::ZERO)
}

/// In-flight authorization request.
#[derive(Clone, Serialize, Deserialize)]
pub struct LoginTransaction {
    /// Opaque `state` sent to the authorization server.
    pub state: String,
    /// PKCE verifier (never leaves the backend except to the token endpoint).
    #[serde(with = "serde_secret")]
    pub pkce_verifier: SecretString,
    /// OIDC nonce, when `openid` is requested.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Validated post-login relative path.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Requested scope.
    pub scope: ScopeSet,
    /// Resource indicator for the initial access token (RFC 8707).
    #[serde(default)]
    pub resource: Option<String>,
    /// Redirect URI used in the request (must be repeated at the token endpoint).
    pub redirect_uri: String,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Per-login authorization request parameters (`prompt`, `max_age`, …) that were sent,
    /// checked against the ID Token on the callback.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub authorization_params: BTreeMap<String, String>,
    /// Extension data (e.g. other login methods).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
}

impl std::fmt::Debug for LoginTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginTransaction")
            .field("return_to", &self.return_to)
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// An authenticated session.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    /// Session identifier (cookie value in server mode). Never logged; use [`Session::id_hash`].
    pub id: String,
    /// Subject (`sub` of the ID Token), when OIDC is used.
    #[serde(default)]
    pub subject: Option<String>,
    /// OP session identifier (`sid`), used by back-channel logout.
    #[serde(default)]
    pub sid: Option<String>,
    /// Claims exposed to the frontend (already filtered by configuration).
    #[serde(default)]
    pub claims: Map<String, Value>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Absolute expiry. Never extended: bounded by the refresh token lifetime.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Scope granted at login.
    pub granted_scope: ScopeSet,
    /// Cache key of the token obtained at login.
    pub default_token_key: String,
    /// Access tokens by exact (scope, resource) key.
    pub access_tokens: BTreeMap<String, AccessToken>,
    /// Refresh token.
    #[serde(default)]
    pub refresh_token: Option<RefreshToken>,
    /// Raw ID Token (for `id_token_hint` on logout).
    #[serde(default, with = "serde_secret_opt")]
    pub id_token: Option<SecretString>,
    /// Extension data (e.g. key material of sender-constrained tokens).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id_hash", &self.id_hash())
            .field("subject", &self.subject)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("granted_scope", &self.granted_scope)
            .field("access_tokens", &self.access_tokens.values().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Creates a session around the initial access token.
    pub fn new(access_token: AccessToken, refresh_token: Option<RefreshToken>, expires_at: OffsetDateTime) -> Self {
        let key = access_token.cache_key();
        let mut access_tokens = BTreeMap::new();
        let granted_scope = access_token.scope.clone();
        access_tokens.insert(key.clone(), access_token);
        Self {
            id: new_id(),
            subject: None,
            sid: None,
            claims: Map::new(),
            created_at: OffsetDateTime::now_utc(),
            expires_at,
            granted_scope,
            default_token_key: key,
            access_tokens,
            refresh_token,
            id_token: None,
            extensions: Map::new(),
        }
    }

    /// Hash of the identifier, safe for logs and storage keys.
    pub fn id_hash(&self) -> String {
        id_hash(&self.id)
    }

    /// Whether the session is past its absolute expiry.
    pub fn is_expired(&self) -> bool {
        self.expires_at <= OffsetDateTime::now_utc()
    }

    /// The access token obtained at login.
    pub fn default_access_token(&self) -> Option<&AccessToken> {
        self.access_tokens.get(&self.default_token_key)
    }

    /// Lowers the expiry to `at` if earlier. The expiry never increases.
    pub fn cap_expiry(&mut self, at: OffsetDateTime) {
        if at < self.expires_at {
            self.expires_at = at;
        }
    }

    /// Remaining lifetime.
    pub fn ttl(&self) -> Duration {
        std_ttl(self.expires_at)
    }

    /// Drops cached access tokens that are expired.
    pub fn prune_expired_tokens(&mut self) {
        let default = self.default_token_key.clone();
        let now = OffsetDateTime::now_utc();
        self.access_tokens.retain(|k, t| *k == default || t.expires_at > now);
    }
}

/// Session persistence.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SessionStore: MaybeSendSync {
    /// Loads the session referenced by the request cookies. Expired, revoked, tampered or
    /// unknown sessions yield `None`.
    async fn load(&self, headers: &HeaderMap) -> Result<Option<Session>>;
    /// Returns the most recent persisted version of `session` (after a concurrent
    /// refresh by another request), or `None` if there is nothing newer to load.
    async fn reload(&self, session: &Session) -> Result<Option<Session>>;
    /// Persists the session; returns the cookies to set.
    async fn save(&self, session: &Session) -> Result<Vec<Cookie<'static>>>;
    /// Deletes the session; returns removal cookies.
    async fn delete(&self, session: &Session) -> Result<Vec<Cookie<'static>>>;
    /// Invalidates a session by identifier hash (back-channel logout).
    async fn revoke_by_hash(&self, id_hash: &str, ttl: Duration) -> Result<()>;
    /// Whether the request carries a session cookie at all.
    fn has_cookie(&self, headers: &HeaderMap) -> bool;
    /// Removal cookies, for requests carrying a stale cookie.
    fn removal_cookies(&self) -> Vec<Cookie<'static>>;
}

fn session_key(hash: &str) -> String {
    format!("session:{hash}")
}

fn decode_session(keyring: &KeyRing, record: &[u8], aad: &[u8]) -> Option<Session> {
    match keyring.decrypt(record, aad) {
        Ok(plain) => match serde_json::from_slice::<Session>(&plain) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, "discarding undecodable session record");
                None
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "discarding session record that failed to decrypt");
            None
        }
    }
}

/// Server-side sessions in a [`KvStore`], encrypted with a [`KeyRing`]. The cookie only
/// carries the random session identifier.
pub struct ServerSessionStore {
    kv: Arc<dyn KvStore>,
    keyring: Arc<KeyRing>,
    cookie: CookieSettings,
}

impl std::fmt::Debug for ServerSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSessionStore").field("cookie", &self.cookie.name).finish_non_exhaustive()
    }
}

impl ServerSessionStore {
    /// Creates the store.
    pub fn new(kv: Arc<dyn KvStore>, keyring: Arc<KeyRing>, cookie: CookieSettings) -> Self {
        Self { kv, keyring, cookie }
    }

    async fn read(&self, id: &str) -> Result<Option<Session>> {
        let key = session_key(&id_hash(id));
        let Some(record) = self.kv.get(&key).await? else { return Ok(None) };
        let Some(session) = decode_session(&self.keyring, &record, key.as_bytes()) else {
            return Ok(None);
        };
        if !constant_time_eq(session.id.as_bytes(), id.as_bytes()) || session.is_expired() {
            return Ok(None);
        }
        Ok(Some(session))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SessionStore for ServerSessionStore {
    async fn load(&self, headers: &HeaderMap) -> Result<Option<Session>> {
        match read_cookie(headers, &self.cookie.name) {
            Some(id) if looks_like_id(&id) => self.read(&id).await,
            _ => Ok(None),
        }
    }

    async fn reload(&self, session: &Session) -> Result<Option<Session>> {
        self.read(&session.id).await
    }

    async fn save(&self, session: &Session) -> Result<Vec<Cookie<'static>>> {
        let ttl = session.ttl();
        if ttl.is_zero() {
            return Err(Error::SessionExpired("session lifetime elapsed".into()));
        }
        let key = session_key(&session.id_hash());
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(session)?);
        let record = self.keyring.encrypt(&plain, key.as_bytes())?;
        self.kv.set(&key, record, ttl).await?;
        Ok(vec![self.cookie.build(session.id.clone(), Some(ttl.as_secs() as i64))])
    }

    async fn delete(&self, session: &Session) -> Result<Vec<Cookie<'static>>> {
        self.kv.delete(&session_key(&session.id_hash())).await?;
        Ok(self.removal_cookies())
    }

    async fn revoke_by_hash(&self, id_hash: &str, _ttl: Duration) -> Result<()> {
        self.kv.delete(&session_key(id_hash)).await
    }

    fn has_cookie(&self, headers: &HeaderMap) -> bool {
        read_cookie(headers, &self.cookie.name).is_some()
    }

    fn removal_cookies(&self) -> Vec<Cookie<'static>> {
        vec![self.cookie.removal()]
    }
}

/// Maximum size of one cookie chunk (browsers accept ~4096 bytes per cookie).
pub const COOKIE_CHUNK_SIZE: usize = 3800;

/// Client-side sessions (RFC 10017 §6.1.2.3): the whole session, tokens included, is
/// encrypted and authenticated (XChaCha20-Poly1305) into the cookie, chunked over up to
/// `max_chunks` cookies.
///
/// A small amount of server-side state is still kept in the [`KvStore`]: revocation
/// markers (logout, back-channel logout) and a short-lived copy of the latest session
/// after a token refresh, so that concurrent requests carrying the previous cookie do
/// not reuse a rotated refresh token.
pub struct CookieSessionStore {
    kv: Arc<dyn KvStore>,
    keyring: Arc<KeyRing>,
    cookie: CookieSettings,
    max_chunks: usize,
}

impl std::fmt::Debug for CookieSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieSessionStore")
            .field("cookie", &self.cookie.name)
            .field("max_chunks", &self.max_chunks)
            .finish_non_exhaustive()
    }
}

const SHADOW_TTL: Duration = Duration::from_secs(120);

impl CookieSessionStore {
    /// Creates the store. `max_chunks` is clamped to 1..=8.
    pub fn new(kv: Arc<dyn KvStore>, keyring: Arc<KeyRing>, cookie: CookieSettings, max_chunks: usize) -> Self {
        Self { kv, keyring, cookie, max_chunks: max_chunks.clamp(1, 8) }
    }

    fn aad(&self) -> Vec<u8> {
        format!("baffao-cookie-session|{}", self.cookie.name).into_bytes()
    }

    fn chunk_name(&self, i: usize) -> String {
        if i == 0 {
            self.cookie.name.clone()
        } else {
            format!("{}.{i}", self.cookie.name)
        }
    }

    async fn is_revoked(&self, hash: &str) -> Result<bool> {
        Ok(self.kv.get(&format!("revoked:{hash}")).await?.is_some())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SessionStore for CookieSessionStore {
    async fn load(&self, headers: &HeaderMap) -> Result<Option<Session>> {
        let Some(first) = read_cookie(headers, &self.cookie.name) else { return Ok(None) };
        let Some((count, data)) = first.split_once('.') else { return Ok(None) };
        let Ok(count) = count.parse::<usize>() else { return Ok(None) };
        if count == 0 || count > self.max_chunks {
            return Ok(None);
        }
        let mut encoded = data.to_owned();
        for i in 1..count {
            match read_cookie(headers, &self.chunk_name(i)) {
                Some(part) => encoded.push_str(&part),
                None => return Ok(None),
            }
        }
        let Ok(record) = b64url_decode(&encoded) else { return Ok(None) };
        let Some(session) = decode_session(&self.keyring, &record, &self.aad()) else { return Ok(None) };
        if session.is_expired() || self.is_revoked(&session.id_hash()).await? {
            return Ok(None);
        }
        Ok(Some(session))
    }

    async fn reload(&self, session: &Session) -> Result<Option<Session>> {
        let key = format!("shadow:{}", session.id_hash());
        let Some(record) = self.kv.get(&key).await? else { return Ok(None) };
        Ok(decode_session(&self.keyring, &record, key.as_bytes())
            .filter(|s| constant_time_eq(s.id.as_bytes(), session.id.as_bytes()) && !s.is_expired()))
    }

    async fn save(&self, session: &Session) -> Result<Vec<Cookie<'static>>> {
        let ttl = session.ttl();
        if ttl.is_zero() {
            return Err(Error::SessionExpired("session lifetime elapsed".into()));
        }
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(session)?);
        let encoded = b64url_encode(&self.keyring.encrypt(&plain, &self.aad())?);
        let chunks: Vec<&str> = encoded
            .as_bytes()
            .chunks(COOKIE_CHUNK_SIZE)
            .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
            .collect();
        if chunks.len() > self.max_chunks {
            return Err(Error::Storage(format!(
                "session too large for cookie mode ({} bytes); use server-side sessions",
                encoded.len()
            )));
        }
        let max_age = Some(ttl.as_secs() as i64);
        let mut cookies = Vec::with_capacity(self.max_chunks);
        for (i, chunk) in chunks.iter().enumerate() {
            let value = if i == 0 { format!("{}.{chunk}", chunks.len()) } else { (*chunk).to_owned() };
            cookies.push(self.cookie.with_name(self.chunk_name(i)).build(value, max_age));
        }
        for i in chunks.len()..self.max_chunks {
            cookies.push(self.cookie.with_name(self.chunk_name(i)).removal());
        }
        let shadow_key = format!("shadow:{}", session.id_hash());
        let shadow = self.keyring.encrypt(&plain, shadow_key.as_bytes())?;
        self.kv.set(&shadow_key, shadow, SHADOW_TTL.min(ttl)).await?;
        Ok(cookies)
    }

    async fn delete(&self, session: &Session) -> Result<Vec<Cookie<'static>>> {
        self.revoke_by_hash(&session.id_hash(), session.ttl()).await?;
        Ok(self.removal_cookies())
    }

    async fn revoke_by_hash(&self, id_hash: &str, ttl: Duration) -> Result<()> {
        self.kv.delete(&format!("shadow:{id_hash}")).await?;
        if !ttl.is_zero() {
            self.kv.set(&format!("revoked:{id_hash}"), vec![1], ttl).await?;
        }
        Ok(())
    }

    fn has_cookie(&self, headers: &HeaderMap) -> bool {
        read_cookie(headers, &self.cookie.name).is_some()
    }

    fn removal_cookies(&self) -> Vec<Cookie<'static>> {
        (0..self.max_chunks).map(|i| self.cookie.with_name(self.chunk_name(i)).removal()).collect()
    }
}

/// Server-side store of login transactions.
pub struct TransactionStore {
    kv: Arc<dyn KvStore>,
    keyring: Arc<KeyRing>,
    cookie: CookieSettings,
    ttl: Duration,
}

impl std::fmt::Debug for TransactionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionStore")
            .field("cookie", &self.cookie.name)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl TransactionStore {
    /// Creates the store.
    pub fn new(kv: Arc<dyn KvStore>, keyring: Arc<KeyRing>, cookie: CookieSettings, ttl: Duration) -> Self {
        Self { kv, keyring, cookie, ttl }
    }

    /// Persists a transaction; returns the cookie referencing it.
    pub async fn save(&self, tx: &LoginTransaction) -> Result<Cookie<'static>> {
        let id = new_id();
        let key = format!("tx:{}", id_hash(&id));
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(tx)?);
        let record = self.keyring.encrypt(&plain, key.as_bytes())?;
        self.kv.set(&key, record, self.ttl).await?;
        Ok(self.cookie.build(id, Some(self.ttl.as_secs() as i64)))
    }

    /// Consumes (single use) the transaction referenced by the request cookie.
    pub async fn take(&self, headers: &HeaderMap) -> Result<Option<LoginTransaction>> {
        let Some(id) = read_cookie(headers, &self.cookie.name).filter(|v| looks_like_id(v)) else {
            return Ok(None);
        };
        let key = format!("tx:{}", id_hash(&id));
        let Some(record) = self.kv.take(&key).await? else { return Ok(None) };
        let plain = self.keyring.decrypt(&record, key.as_bytes())?;
        Ok(Some(serde_json::from_slice(&plain)?))
    }

    /// Whether the request carries a transaction cookie.
    pub fn has_cookie(&self, headers: &HeaderMap) -> bool {
        read_cookie(headers, &self.cookie.name).is_some()
    }

    /// Removal cookie.
    pub fn removal(&self) -> Cookie<'static> {
        self.cookie.removal()
    }
}

/// Index from OP session id / subject to local sessions, for back-channel logout.
pub struct SessionIndex {
    kv: Arc<dyn KvStore>,
    max_per_key: usize,
}

impl std::fmt::Debug for SessionIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionIndex").finish_non_exhaustive()
    }
}

/// Index dimension.
#[derive(Debug, Clone, Copy)]
pub enum IndexKind {
    /// OP session id (`sid`).
    Sid,
    /// Subject (`sub`).
    Sub,
}

impl SessionIndex {
    /// Creates the index.
    pub fn new(kv: Arc<dyn KvStore>) -> Self {
        Self { kv, max_per_key: 64 }
    }

    fn key(kind: IndexKind, value: &str) -> String {
        let k = match kind {
            IndexKind::Sid => "sid",
            IndexKind::Sub => "sub",
        };
        format!("bcl:{k}:{}", id_hash(value))
    }

    /// Records that session `session_hash` belongs to `value`.
    pub async fn add(&self, kind: IndexKind, value: &str, session_hash: &str, ttl: Duration) -> Result<()> {
        let key = Self::key(kind, value);
        let mut list: Vec<String> = match self.kv.get(&key).await? {
            Some(raw) => serde_json::from_slice(&raw).unwrap_or_default(),
            None => Vec::new(),
        };
        if !list.iter().any(|h| h == session_hash) {
            list.push(session_hash.to_owned());
        }
        if list.len() > self.max_per_key {
            let excess = list.len() - self.max_per_key;
            list.drain(..excess);
        }
        self.kv.set(&key, serde_json::to_vec(&list)?, ttl).await
    }

    /// Removes and returns the sessions recorded for `value`.
    pub async fn take(&self, kind: IndexKind, value: &str) -> Result<Vec<String>> {
        Ok(match self.kv.take(&Self::key(kind, value)).await? {
            Some(raw) => serde_json::from_slice(&raw).unwrap_or_default(),
            None => Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::ExposeSecret;
    use crate::store::MemoryStore;
    use http::header::COOKIE;

    fn token() -> AccessToken {
        AccessToken {
            value: SecretString::from("at"),
            token_type: "Bearer".into(),
            issued_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
            scope: ScopeSet::parse("openid"),
            resource: None,
        }
    }

    fn session() -> Session {
        Session::new(
            token(),
            Some(RefreshToken { value: SecretString::from("rt"), expires_at: None }),
            OffsetDateTime::now_utc() + time::Duration::hours(1),
        )
    }

    fn headers(cookies: &[Cookie<'static>]) -> HeaderMap {
        let mut h = HeaderMap::new();
        let v = cookies
            .iter()
            .filter(|c| !c.value().is_empty())
            .map(|c| format!("{}={}", c.name(), c.value()))
            .collect::<Vec<_>>()
            .join("; ");
        h.insert(COOKIE, v.parse().unwrap());
        h
    }

    fn stores() -> (Arc<MemoryStore>, Arc<KeyRing>) {
        (Arc::new(MemoryStore::new(100)), Arc::new(KeyRing::ephemeral()))
    }

    #[tokio::test]
    async fn server_store_roundtrip_and_encryption() {
        let (kv, ring) = stores();
        let store = ServerSessionStore::new(kv.clone(), ring, CookieSettings::session_default());
        let s = session();
        let cookies = store.save(&s).await.unwrap();
        let raw = kv.get(&session_key(&s.id_hash())).await.unwrap().unwrap();
        assert!(!raw.windows(2).any(|w| w == b"rt"), "tokens must be encrypted at rest");
        let loaded = store.load(&headers(&cookies)).await.unwrap().unwrap();
        assert_eq!(loaded.id, s.id);
        assert_eq!(loaded.refresh_token.unwrap().value.expose_secret(), "rt");
        store.delete(&s).await.unwrap();
        assert!(store.load(&headers(&cookies)).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn server_store_rejects_unknown_ids() {
        let (kv, ring) = stores();
        let store = ServerSessionStore::new(kv, ring, CookieSettings::session_default());
        let mut h = HeaderMap::new();
        h.insert(COOKIE, format!("__Host-Http-baffao-session={}", new_id()).parse().unwrap());
        assert!(store.load(&h).await.unwrap().is_none());
        h.insert(COOKIE, "__Host-Http-baffao-session=../../etc".parse().unwrap());
        assert!(store.load(&h).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cookie_store_roundtrip_chunking_and_revocation() {
        let (kv, ring) = stores();
        let store = CookieSessionStore::new(kv, ring, CookieSettings::session_default(), 4);
        let mut s = session();
        s.claims.insert("big".into(), Value::String("x".repeat(5000)));
        let cookies = store.save(&s).await.unwrap();
        assert_eq!(cookies.len(), 4);
        assert!(cookies[0].value().starts_with("2."));
        let loaded = store.load(&headers(&cookies)).await.unwrap().unwrap();
        assert_eq!(loaded.id, s.id);
        assert!(store.reload(&s).await.unwrap().is_some());
        store.delete(&s).await.unwrap();
        assert!(store.load(&headers(&cookies)).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cookie_store_rejects_oversized_sessions() {
        let (kv, ring) = stores();
        let store = CookieSessionStore::new(kv, ring, CookieSettings::session_default(), 1);
        let mut s = session();
        s.claims.insert("big".into(), Value::String("x".repeat(5000)));
        assert!(store.save(&s).await.is_err());
    }

    #[tokio::test]
    async fn transactions_are_single_use() {
        let (kv, ring) = stores();
        let store = TransactionStore::new(kv, ring, CookieSettings::transaction_default(), Duration::from_secs(60));
        let tx = LoginTransaction {
            state: "s".into(),
            pkce_verifier: SecretString::from("v"),
            nonce: None,
            return_to: None,
            scope: ScopeSet::new(),
            resource: None,
            redirect_uri: "https://app/cb".into(),
            created_at: OffsetDateTime::now_utc(),
            authorization_params: BTreeMap::new(),
            extensions: Map::new(),
        };
        let cookie = store.save(&tx).await.unwrap();
        let h = headers(&[cookie]);
        assert_eq!(store.take(&h).await.unwrap().unwrap().state, "s");
        assert!(store.take(&h).await.unwrap().is_none());
    }

    #[test]
    fn expiry_is_never_extended() {
        let mut s = session();
        let before = s.expires_at;
        s.cap_expiry(before + time::Duration::hours(10));
        assert_eq!(s.expires_at, before);
        s.cap_expiry(before - time::Duration::minutes(10));
        assert!(s.expires_at < before);
    }

    #[tokio::test]
    async fn index() {
        let (kv, _) = stores();
        let idx = SessionIndex::new(kv);
        idx.add(IndexKind::Sid, "op-sid", "h1", Duration::from_secs(60)).await.unwrap();
        idx.add(IndexKind::Sid, "op-sid", "h2", Duration::from_secs(60)).await.unwrap();
        assert_eq!(idx.take(IndexKind::Sid, "op-sid").await.unwrap(), vec!["h1", "h2"]);
        assert!(idx.take(IndexKind::Sid, "op-sid").await.unwrap().is_empty());
    }
}
