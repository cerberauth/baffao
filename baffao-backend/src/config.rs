//! Backend configuration (deserializable) and its validation.
//!
//! Secrets (client secret, encryption keys) are **not** part of this structure: they are
//! passed to [`crate::BackendBuilder`] separately so they can never be serialized or
//! logged with the configuration.

use std::collections::BTreeMap;

use baffao_core::auth_server::EndpointOverrides;
use baffao_core::client_auth::TokenEndpointAuthMethod;
use baffao_core::cookies::{CookieSettings, SameSitePolicy, DEFAULT_SESSION_COOKIE, DEFAULT_TRANSACTION_COOKIE};
use baffao_core::csrf::CsrfMode;
use baffao_core::proxy::{ProxyRouteConfig, RouteTable};
use baffao_core::rate_limit::RateLimit;
use baffao_core::token::ScopeSet;
use baffao_core::utils::is_safe_relative_path;
use ipnet::IpNet;
use serde::Deserialize;
use url::Url;

/// Backend pattern.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Backend For Frontend (RFC 10017 §6.1): tokens never reach the browser; API calls go
    /// through the proxy. Recommended.
    #[default]
    Bff,
    /// Token-Mediating Backend (RFC 10017 §6.2): the backend obtains tokens and hands
    /// access tokens to the frontend.
    #[serde(alias = "tmi")]
    Tmb,
}

/// Complete backend configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct BackendConfig {
    /// Pattern.
    #[serde(default)]
    pub mode: Mode,
    /// Development mode: allows `http` URLs and insecure cookie flags. Never in production.
    #[serde(default)]
    pub dev_mode: bool,
    /// Mount point of the backend endpoints (`""` for the root).
    #[serde(default = "default_base_path")]
    pub base_path: String,
    /// OAuth / OIDC client.
    pub oauth: OAuthSettings,
    /// Sessions and cookies.
    #[serde(default)]
    pub session: SessionSettings,
    /// CSRF defense.
    #[serde(default)]
    pub csrf: CsrfSettings,
    /// CORS.
    #[serde(default)]
    pub cors: CorsSettings,
    /// BFF proxy.
    #[serde(default)]
    pub proxy: ProxySettings,
    /// Token-mediating backend.
    #[serde(default)]
    pub tmb: TmbSettings,
    /// Rate limiting.
    #[serde(default)]
    pub rate_limit: RateLimitSettings,
    /// HTTP server hardening.
    #[serde(default)]
    pub http: HttpSettings,
    /// Static file serving (the SPA).
    #[serde(default)]
    pub static_files: Option<StaticFilesSettings>,
}

fn default_base_path() -> String {
    "/baffao".into()
}

macro_rules! default_fn {
    ($name:ident, $t:ty, $v:expr) => {
        fn $name() -> $t {
            $v
        }
    };
}

default_fn!(default_true, bool, true);
default_fn!(default_scopes, Vec<String>, vec!["openid".into()]);
default_fn!(default_session_claims, Vec<String>, vec!["sub".into()]);
default_fn!(default_at_lifetime, u64, 300);
default_fn!(default_rt_lifetime, u64, 86_400);
default_fn!(default_skew, u64, 30);
default_fn!(default_leeway, u64, 60);
default_fn!(default_root, String, "/".into());
default_fn!(default_root_list, Vec<String>, vec!["/".into()]);
default_fn!(default_token_types, Vec<String>, vec!["Bearer".into()]);
default_fn!(default_timeout, u64, 10);

/// OAuth / OIDC client settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthSettings {
    /// Issuer identifier; endpoints are discovered from it.
    pub issuer: String,
    /// Client identifier.
    pub client_id: String,
    /// Client authentication method.
    #[serde(default)]
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    /// Redirect URI registered at the AS; its path must be `{base_path}/auth/callback`.
    pub redirect_uri: Url,
    /// Scopes requested at login (keep them minimal, RFC 10017 §9.1).
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// RFC 8707 resource indicators sent in the authorization request.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Resource indicator for the initial access token.
    #[serde(default)]
    pub default_resource: Option<String>,
    /// Extra authorization request parameters.
    #[serde(default)]
    pub extra_authorization_params: BTreeMap<String, String>,
    /// Use discovery (RFC 8414 / OIDC Discovery).
    #[serde(default = "default_true")]
    pub discovery: bool,
    /// Endpoint overrides (or complete endpoints when discovery is off).
    #[serde(default)]
    pub endpoints: EndpointOverrides,
    /// Allowed ID Token signing algorithms (asymmetric only; empty = all asymmetric),
    /// intersected with the AS metadata.
    #[serde(default)]
    pub id_token_signing_algs: Vec<String>,
    /// Fetch claims from the UserInfo endpoint after login.
    #[serde(default)]
    pub fetch_userinfo: bool,
    /// Claims exposed to the frontend by the session endpoint.
    #[serde(default = "default_session_claims")]
    pub session_claims: Vec<String>,
    /// Access token lifetime assumed when the AS omits `expires_in`.
    #[serde(default = "default_at_lifetime")]
    pub default_access_token_lifetime_secs: u64,
    /// Refresh token lifetime assumed when the AS does not send `refresh_expires_in`.
    #[serde(default = "default_rt_lifetime")]
    pub refresh_token_max_lifetime_secs: u64,
    /// Refresh access tokens this many seconds before expiry.
    #[serde(default = "default_skew")]
    pub refresh_skew_secs: u64,
    /// Clock skew tolerance for ID Token validation.
    #[serde(default = "default_leeway")]
    pub clock_leeway_secs: u64,
    /// Token types accepted from the AS.
    #[serde(default = "default_token_types")]
    pub accepted_token_types: Vec<String>,
    /// Where to go after login when no `return_to` is given (relative path).
    #[serde(default = "default_root")]
    pub post_login_redirect: String,
    /// Where to go after logout (relative path) when RP-initiated logout is not used.
    #[serde(default = "default_root")]
    pub post_logout_redirect: String,
    /// Allowed `return_to` path prefixes.
    #[serde(default = "default_root_list")]
    pub return_to_allowed_paths: Vec<String>,
    /// Redirect to the AS `end_session_endpoint` on logout (OIDC RP-initiated logout).
    #[serde(default)]
    pub rp_initiated_logout: bool,
    /// Absolute `post_logout_redirect_uri` registered at the AS.
    #[serde(default)]
    pub post_logout_redirect_uri: Option<Url>,
    /// Enable the OIDC back-channel logout receiver.
    #[serde(default)]
    pub backchannel_logout: bool,
    /// Revoke tokens at the AS (RFC 7009) on logout.
    #[serde(default = "default_true")]
    pub revoke_on_logout: bool,
    /// Timeout for calls to the AS, in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

/// Session storage mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionMode {
    /// Server-side session, cookie holds a random identifier (default).
    #[default]
    Server,
    /// Encrypted client-side session cookie (RFC 10017 §6.1.2.3).
    Cookie,
}

default_fn!(default_session_cookie, String, DEFAULT_SESSION_COOKIE.into());
default_fn!(default_tx_cookie, String, DEFAULT_TRANSACTION_COOKIE.into());
default_fn!(default_session_lifetime, u64, 86_400);
default_fn!(default_tx_ttl, u64, 600);
default_fn!(default_max_chunks, usize, 4);

/// Session settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSettings {
    /// Storage mode.
    #[serde(default)]
    pub mode: SessionMode,
    /// Session cookie name.
    #[serde(default = "default_session_cookie")]
    pub cookie_name: String,
    /// `SameSite` of the session cookie.
    #[serde(default)]
    pub same_site: SameSitePolicy,
    /// `Secure`.
    #[serde(default = "default_true")]
    pub secure: bool,
    /// `HttpOnly`.
    #[serde(default = "default_true")]
    pub http_only: bool,
    /// `Path`.
    #[serde(default = "default_root")]
    pub path: String,
    /// `Domain` (discouraged).
    #[serde(default)]
    pub domain: Option<String>,
    /// Absolute maximum session lifetime (further capped by the refresh token lifetime).
    #[serde(default = "default_session_lifetime")]
    pub max_lifetime_secs: u64,
    /// Login transaction cookie name.
    #[serde(default = "default_tx_cookie")]
    pub transaction_cookie_name: String,
    /// Login transaction lifetime.
    #[serde(default = "default_tx_ttl")]
    pub transaction_ttl_secs: u64,
    /// Maximum number of cookies for cookie-mode sessions.
    #[serde(default = "default_max_chunks")]
    pub cookie_max_chunks: usize,
}

impl Default for SessionSettings {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

impl SessionSettings {
    /// Session cookie attributes.
    pub fn session_cookie(&self) -> CookieSettings {
        CookieSettings {
            name: self.cookie_name.clone(),
            same_site: self.same_site,
            secure: self.secure,
            http_only: self.http_only,
            path: self.path.clone(),
            domain: self.domain.clone(),
        }
    }

    /// Transaction cookie attributes (always `SameSite=Lax`).
    pub fn transaction_cookie(&self) -> CookieSettings {
        CookieSettings {
            name: self.transaction_cookie_name.clone(),
            same_site: SameSitePolicy::Lax,
            ..self.session_cookie()
        }
    }
}

default_fn!(default_csrf_header, String, "x-baffao-csrf".into());
default_fn!(default_csrf_value, String, "1".into());

/// CSRF settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrfSettings {
    /// Custom header name.
    #[serde(default = "default_csrf_header")]
    pub header_name: String,
    /// Static header value (header mode).
    #[serde(default = "default_csrf_value")]
    pub header_value: String,
    /// Mechanism.
    #[serde(default)]
    pub mode: CsrfMode,
    /// Reject `Sec-Fetch-Site: cross-site`.
    #[serde(default = "default_true")]
    pub reject_cross_site: bool,
    /// Reject state-changing requests with a foreign `Origin`.
    #[serde(default = "default_true")]
    pub check_origin: bool,
}

impl Default for CsrfSettings {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

default_fn!(default_cors_max_age, u64, 600);

/// CORS settings. Only needed when the SPA is served from another origin.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorsSettings {
    /// Exact allowed origins (`https://app.example.com`). No wildcards.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Preflight cache duration.
    #[serde(default = "default_cors_max_age")]
    pub max_age_secs: u64,
}

impl Default for CorsSettings {
    fn default() -> Self {
        Self { allowed_origins: Vec::new(), max_age_secs: default_cors_max_age() }
    }
}

/// `Forwarded` header policy towards resource servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedPolicy {
    /// Send nothing.
    #[default]
    None,
    /// `X-Forwarded-For: <client ip>`.
    XForwardedFor,
    /// `Forwarded: for=<client ip>` (RFC 7239).
    Forwarded,
}

/// Request headers never forwarded to upstreams, whatever `proxy.forward_request_headers`
/// says: browser credentials, hop-by-hop headers and the forwarding headers that Baffao
/// sets itself.
pub const NEVER_FORWARDED_REQUEST_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
];

/// Response headers never returned to the browser, whatever
/// `proxy.forward_response_headers` says.
pub const NEVER_RETURNED_RESPONSE_HEADERS: &[&str] = &[
    "set-cookie",
    "set-cookie2",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

default_fn!(default_proxy_path, String, "/api".into());
default_fn!(default_req_limit, usize, 1024 * 1024);
default_fn!(default_resp_limit, usize, 10 * 1024 * 1024);
default_fn!(default_proxy_timeout, u64, 30);

/// BFF proxy settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySettings {
    /// Mount point of the proxy under `base_path`.
    #[serde(default = "default_proxy_path")]
    pub path: String,
    /// Allow-listed routes.
    #[serde(default)]
    pub routes: Vec<ProxyRouteConfig>,
    /// Client IP forwarding.
    #[serde(default)]
    pub forwarded: ForwardedPolicy,
    /// Maximum request body size.
    #[serde(default = "default_req_limit")]
    pub max_request_body_bytes: usize,
    /// Maximum response body size.
    #[serde(default = "default_resp_limit")]
    pub max_response_body_bytes: usize,
    /// Upstream timeout.
    #[serde(default = "default_proxy_timeout")]
    pub timeout_secs: u64,
    /// Refresh the token and retry once when the upstream answers `401 invalid_token`.
    #[serde(default = "default_true")]
    pub retry_on_invalid_token: bool,
    /// Request headers forwarded to upstreams (allow-list, case-insensitive).
    #[serde(default = "default_forward_headers")]
    pub forward_request_headers: Vec<String>,
    /// Response headers returned from upstreams (allow-list, case-insensitive).
    #[serde(default = "default_return_headers")]
    pub forward_response_headers: Vec<String>,
}

fn default_forward_headers() -> Vec<String> {
    [
        "accept",
        "accept-encoding",
        "accept-language",
        "content-type",
        "content-encoding",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "range",
        "x-request-id",
    ]
    .map(String::from)
    .to_vec()
}

fn default_return_headers() -> Vec<String> {
    [
        "content-type",
        "content-encoding",
        "content-language",
        "content-range",
        "accept-ranges",
        "etag",
        "last-modified",
        "cache-control",
        "expires",
        "vary",
        "location",
        "retry-after",
        "www-authenticate",
        "x-request-id",
        "ratelimit",
        "ratelimit-policy",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
    ]
    .map(String::from)
    .to_vec()
}

impl Default for ProxySettings {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

/// Token-mediating backend settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TmbSettings {
    /// Scopes the frontend may request explicitly.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    /// Resource indicators the frontend may request.
    #[serde(default)]
    pub allowed_resources: Vec<String>,
}

default_fn!(rl_login, RateLimit, RateLimit::new(30, 60));
default_fn!(rl_callback, RateLimit, RateLimit::new(30, 60));
default_fn!(rl_check, RateLimit, RateLimit::new(300, 60));
default_fn!(rl_token, RateLimit, RateLimit::new(120, 60));
default_fn!(rl_proxy, RateLimit, RateLimit::new(1200, 60));
default_fn!(rl_logout, RateLimit, RateLimit::new(30, 60));

/// Rate limits, applied per client IP and per session.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSettings {
    /// Enable rate limiting.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `/auth/login`.
    #[serde(default = "rl_login")]
    pub login: RateLimit,
    /// `/auth/callback`.
    #[serde(default = "rl_callback")]
    pub callback: RateLimit,
    /// `/auth/check`.
    #[serde(default = "rl_check")]
    pub check: RateLimit,
    /// `/auth/token`.
    #[serde(default = "rl_token")]
    pub token: RateLimit,
    /// `/auth/logout` and back-channel logout.
    #[serde(default = "rl_logout")]
    pub logout: RateLimit,
    /// Proxy.
    #[serde(default = "rl_proxy")]
    pub proxy: RateLimit,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

default_fn!(default_body_limit, usize, 1024 * 1024);
default_fn!(default_request_timeout, u64, 60);

/// HTTP hardening.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSettings {
    /// Global request body limit.
    #[serde(default = "default_body_limit")]
    pub request_body_limit_bytes: usize,
    /// Global request timeout.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    /// Reverse proxies whose `X-Forwarded-For` is trusted to determine the client IP.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
}

impl Default for HttpSettings {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

default_fn!(
    default_csp,
    Option<String>,
    Some("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'".into())
);

/// Static file serving.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticFilesSettings {
    /// Directory.
    pub path: String,
    /// Serve `index.html` for unknown paths (single-page applications).
    #[serde(default = "default_true")]
    pub spa_fallback: bool,
    /// `Content-Security-Policy` (RFC 10017 §6.1.4.1). `null` disables it.
    #[serde(default = "default_csp")]
    pub content_security_policy: Option<String>,
    /// Additional response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Configuration error.
#[derive(Debug, thiserror::Error)]
#[error("invalid configuration: {0}")]
pub struct ConfigError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

fn check_origin(o: &str, dev_mode: bool) -> Result<(), ConfigError> {
    let url = Url::parse(o).map_err(|_| ConfigError(format!("CORS origin {o:?} is not a URL")))?;
    if o.contains('*') || url.host_str().is_none() || url.path() != "/" || url.query().is_some() || o.ends_with('/') {
        return err(format!("CORS origin {o:?} must be an exact origin like https://app.example.com"));
    }
    if url.scheme() != "https" && !(dev_mode && url.scheme() == "http") {
        return err(format!("CORS origin {o:?} must use https"));
    }
    Ok(())
}

impl BackendConfig {
    /// Origin of the backend itself (from the redirect URI).
    pub fn public_origin(&self) -> String {
        self.oauth.redirect_uri.origin().ascii_serialization()
    }

    /// Path of the callback endpoint.
    pub fn callback_path(&self) -> String {
        format!("{}/auth/callback", self.base_path)
    }

    /// Scope requested at login.
    pub fn scope(&self) -> ScopeSet {
        self.oauth.scopes.iter().cloned().collect()
    }

    /// Validates the configuration; returns warnings.
    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        let mut warnings = Vec::new();
        let dev = self.dev_mode;
        if dev {
            warnings.push("dev_mode is enabled: insecure settings are tolerated; never use it in production".into());
        }
        if !self.base_path.is_empty() && (!self.base_path.starts_with('/') || self.base_path.ends_with('/')) {
            return err("base_path must be empty or start with '/' without a trailing '/'");
        }

        // OAuth.
        let o = &self.oauth;
        if o.client_id.is_empty() {
            return err("oauth.client_id is required");
        }
        let issuer = Url::parse(&o.issuer).map_err(|_| ConfigError("oauth.issuer must be a URL".into()))?;
        if issuer.scheme() != "https" && !dev {
            return err("oauth.issuer must use https");
        }
        let ru = &o.redirect_uri;
        if ru.scheme() != "https" && !(dev && ru.scheme() == "http") {
            return err("oauth.redirect_uri must use https");
        }
        if ru.path() != self.callback_path() || ru.query().is_some() || ru.fragment().is_some() {
            return err(format!("oauth.redirect_uri path must be exactly {}", self.callback_path()));
        }
        let scope = self.scope();
        if !scope.is_well_formed() {
            return err("oauth.scopes contains invalid characters");
        }
        if scope.iter().count() > 3 || scope.contains("email") || scope.contains("address") || scope.contains("phone") {
            warnings.push("request only the scopes the application needs (RFC 10017 §9.1)".into());
        }
        if !scope.contains("openid") {
            warnings.push("`openid` is not requested: no ID Token, sessions have no subject".into());
            if o.fetch_userinfo || o.rp_initiated_logout || o.backchannel_logout {
                return err("fetch_userinfo, rp_initiated_logout and backchannel_logout require the `openid` scope");
            }
        }
        for r in o.resources.iter().chain(o.default_resource.iter()).chain(self.tmb.allowed_resources.iter()) {
            let u = Url::parse(r).map_err(|_| ConfigError(format!("resource {r:?} must be an absolute URI")))?;
            if u.fragment().is_some() {
                return err(format!("resource {r:?} must not contain a fragment"));
            }
        }
        if !o.discovery && (o.endpoints.authorization_endpoint.is_none() || o.endpoints.token_endpoint.is_none()) {
            return err(
                "with discovery disabled, oauth.endpoints.authorization_endpoint and token_endpoint are required",
            );
        }
        if o.default_access_token_lifetime_secs == 0 || o.refresh_token_max_lifetime_secs == 0 {
            return err("token lifetimes must be positive");
        }
        if o.refresh_skew_secs >= o.default_access_token_lifetime_secs {
            return err("oauth.refresh_skew_secs must be smaller than default_access_token_lifetime_secs");
        }
        for (name, p) in
            [("post_login_redirect", &o.post_login_redirect), ("post_logout_redirect", &o.post_logout_redirect)]
        {
            if !is_safe_relative_path(p) {
                return err(format!("oauth.{name} must be a same-origin relative path"));
            }
        }
        for p in &o.return_to_allowed_paths {
            if !is_safe_relative_path(p) {
                return err(format!("oauth.return_to_allowed_paths entry {p:?} must be a relative path"));
            }
        }
        if let Some(u) = &o.post_logout_redirect_uri {
            if u.scheme() != "https" && !dev {
                return err("oauth.post_logout_redirect_uri must use https");
            }
        }
        if o.session_claims.iter().any(|c| matches!(c.as_str(), "nonce" | "at_hash" | "c_hash")) {
            return err("oauth.session_claims must not expose protocol claims");
        }

        // Cookies.
        let s = &self.session;
        warnings.extend(s.session_cookie().validate(dev, true).map_err(|e| ConfigError(e.to_string()))?);
        warnings.extend(s.transaction_cookie().validate(dev, false).map_err(|e| ConfigError(e.to_string()))?);
        if s.cookie_name == s.transaction_cookie_name {
            return err("session and transaction cookie names must differ");
        }
        if s.max_lifetime_secs == 0 || s.transaction_ttl_secs == 0 || s.transaction_ttl_secs > 3600 {
            return err("session.max_lifetime_secs must be positive and transaction_ttl_secs within 1..=3600");
        }
        if s.mode == SessionMode::Cookie {
            warnings.push(
                "cookie session mode: sessions can only be revoked through the shared store markers; \
                 refresh token rotation requires the AS to tolerate brief reuse during concurrent refreshes"
                    .into(),
            );
        }

        // CSRF.
        let c = &self.csrf;
        let name = http::HeaderName::from_bytes(c.header_name.as_bytes())
            .map_err(|_| ConfigError("csrf.header_name is not a valid header name".into()))?;
        let safelisted = ["accept", "accept-language", "content-language", "content-type", "range"];
        if safelisted.contains(&name.as_str()) || name.as_str().starts_with("sec-") || name.as_str() == "cookie" {
            return err("csrf.header_name must be a custom (non CORS-safelisted, non forbidden) header");
        }
        if c.mode == CsrfMode::Header
            && (c.header_value.is_empty() || http::HeaderValue::from_str(&c.header_value).is_err())
        {
            return err("csrf.header_value must be a non-empty header value");
        }

        // CORS.
        for o in &self.cors.allowed_origins {
            check_origin(o, dev)?;
            if *o == self.public_origin() {
                warnings.push(format!(
                    "CORS origin {o} is the backend origin; CORS is not needed for same-origin requests"
                ));
            }
        }

        // Mode-specific.
        match self.mode {
            Mode::Bff => {
                if self.proxy.routes.is_empty() {
                    return err("BFF mode requires at least one proxy route");
                }
                let p = &self.proxy.path;
                if !p.starts_with('/') || p.ends_with('/') || p.starts_with("/auth") {
                    return err("proxy.path must start with '/', not end with '/' and not overlap /auth");
                }
                RouteTable::new(&self.proxy.routes, dev).map_err(|e| ConfigError(e.to_string()))?;
                for (key, list, denied) in [
                    ("forward_request_headers", &self.proxy.forward_request_headers, NEVER_FORWARDED_REQUEST_HEADERS),
                    ("forward_response_headers", &self.proxy.forward_response_headers, NEVER_RETURNED_RESPONSE_HEADERS),
                ] {
                    for h in list {
                        let name = http::HeaderName::from_bytes(h.as_bytes())
                            .map_err(|_| ConfigError(format!("proxy.{key}: invalid header name {h:?}")))?;
                        if denied.contains(&name.as_str()) {
                            return err(format!("proxy.{key} must not contain {name}"));
                        }
                    }
                }
                for r in &self.proxy.routes {
                    if !r.scopes.is_empty() || r.resource.is_some() {
                        let rs: ScopeSet = r.scopes.iter().cloned().collect();
                        if !rs.is_subset(&scope) {
                            return err(format!("proxy route {}: scopes must be a subset of oauth.scopes", r.prefix));
                        }
                    }
                }
                if !self.tmb.allowed_scopes.is_empty() || !self.tmb.allowed_resources.is_empty() {
                    warnings.push("tmb settings are ignored in BFF mode".into());
                }
            }
            Mode::Tmb => {
                warnings.push("token-mediating backend exposes access tokens to JavaScript; prefer the BFF pattern (RFC 10017 §6.2.4.4)".into());
                if !self.proxy.routes.is_empty() {
                    warnings.push("proxy routes are ignored in TMB mode".into());
                }
                let allowed: ScopeSet = self.tmb.allowed_scopes.iter().cloned().collect();
                if !allowed.is_subset(&scope) {
                    return err("tmb.allowed_scopes must be a subset of oauth.scopes");
                }
            }
        }

        if self.http.request_body_limit_bytes == 0 || self.http.request_timeout_secs == 0 {
            return err("http limits must be positive");
        }
        if let Some(sf) = &self.static_files {
            if sf.content_security_policy.is_none() {
                warnings.push("static files are served without a Content-Security-Policy (RFC 10017 §6.1.4.1)".into());
            }
            for (k, v) in &sf.headers {
                http::HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| ConfigError(format!("invalid header name {k:?}")))?;
                http::HeaderValue::from_str(v).map_err(|_| ConfigError(format!("invalid header value for {k:?}")))?;
            }
        }
        Ok(warnings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> serde_json::Value {
        serde_json::json!({
            "oauth": {
                "issuer": "https://as.example",
                "client_id": "cid",
                "redirect_uri": "https://app.example/baffao/auth/callback"
            },
            "proxy": {"routes": [{"prefix": "/orders", "upstream": "https://api.example/v1", "methods": ["GET"]}]}
        })
    }

    fn parse(v: serde_json::Value) -> BackendConfig {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn defaults_are_secure() {
        let c = parse(base());
        c.validate().unwrap();
        assert_eq!(c.session.cookie_name, "__Host-Http-baffao-session");
        assert_eq!(c.session.same_site, SameSitePolicy::Strict);
        assert_eq!(c.oauth.scopes, vec!["openid"]);
        assert_eq!(c.oauth.token_endpoint_auth_method, TokenEndpointAuthMethod::ClientSecretBasic);
        assert!(c.rate_limit.enabled);
    }

    #[test]
    fn rejects_insecure_settings() {
        let mut v = base();
        v["oauth"]["redirect_uri"] = "http://app.example/baffao/auth/callback".into();
        assert!(parse(v.clone()).validate().is_err());
        v["dev_mode"] = true.into();
        assert!(parse(v).validate().is_ok());

        let mut v = base();
        v["session"] = serde_json::json!({"secure": false});
        assert!(parse(v).validate().is_err());

        let mut v = base();
        v["cors"] = serde_json::json!({"allowed_origins": ["*"]});
        assert!(parse(v).validate().is_err());

        let mut v = base();
        v["oauth"]["redirect_uri"] = "https://app.example/other/callback".into();
        assert!(parse(v).validate().is_err());

        let mut v = base();
        v["proxy"]["routes"] = serde_json::json!([]);
        assert!(parse(v).validate().is_err());

        let mut v = base();
        v["csrf"] = serde_json::json!({"header_name": "content-type"});
        assert!(parse(v).validate().is_err());

        let mut v = base();
        v["oauth"]["post_login_redirect"] = "//evil.com".into();
        assert!(parse(v).validate().is_err());

        for (key, header) in [
            ("forward_request_headers", "Cookie"),
            ("forward_request_headers", "authorization"),
            ("forward_request_headers", "x-forwarded-for"),
            ("forward_response_headers", "set-cookie"),
        ] {
            let mut v = base();
            v["proxy"][key] = serde_json::json!(["accept", header]);
            assert!(parse(v).validate().is_err(), "{key}: {header}");
        }
    }

    #[test]
    fn client_secret_is_not_a_config_field() {
        let mut v = base();
        v["oauth"]["client_secret"] = "s".into();
        assert!(serde_json::from_value::<BackendConfig>(v).is_err());
    }
}
