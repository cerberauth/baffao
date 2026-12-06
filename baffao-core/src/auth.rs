//! OAuth 2.0 / OpenID Connect client for the authorization code flow with PKCE.
//!
//! The client is a confidential client (RFC 10017 §6.1.3.1 / §6.2.3.1). It never uses
//! the implicit or password grants (§7.2 / §7.3).

use std::collections::BTreeMap;
use std::sync::Arc;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::auth_server::AuthorizationServerMetadata;
use crate::client_auth::{ClientAuthenticator, TokenEndpointRequest, TokenRequestKind};
use crate::crypto::{constant_time_eq, random_token};
use crate::error::{Error, OAuthError, Result};
use crate::hooks::TokenRequestCustomizer;
use crate::http_client::HttpClient;
use crate::pkce::{Pkce, CODE_CHALLENGE_METHOD};
use crate::secret::{ExposeSecret, SecretString};
use crate::session::LoginTransaction;
use crate::token::{AccessToken, RefreshToken, ScopeSet};

/// Static configuration of the client.
#[derive(Debug, Clone)]
pub struct OAuthClientConfig {
    /// Redirect URI (exactly as registered).
    pub redirect_uri: Url,
    /// Scope requested at login.
    pub scope: ScopeSet,
    /// RFC 8707 resource indicators sent in the authorization request.
    pub resources: Vec<String>,
    /// Resource indicator for the initial access token (token request).
    pub default_resource: Option<String>,
    /// Extra authorization request parameters (e.g. `prompt`, `acr_values`).
    pub extra_authorization_params: Vec<(String, String)>,
    /// Access token lifetime assumed when the AS omits `expires_in`.
    pub default_access_token_lifetime: Duration,
    /// Token types accepted from the token endpoint (case-insensitive). Default `Bearer`.
    pub accepted_token_types: Vec<String>,
}

/// Authorization request ready to be sent.
#[derive(Debug)]
pub struct AuthorizationRequest {
    /// URL to redirect the browser to.
    pub url: Url,
    /// Transaction to persist server-side until the callback.
    pub transaction: LoginTransaction,
}

/// Parameters of the authorization response received on the redirect URI.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationResponse {
    /// `code`.
    pub code: Option<String>,
    /// `state`.
    pub state: Option<String>,
    /// `iss` (RFC 9207).
    pub iss: Option<String>,
    /// `error`.
    pub error: Option<String>,
    /// `error_description`.
    pub error_description: Option<String>,
    /// `error_uri`.
    pub error_uri: Option<String>,
}

impl AuthorizationResponse {
    /// Parses a query string. Repeated parameters are rejected (RFC 6749 §3.1).
    pub fn from_query(query: &str) -> Result<Self> {
        let mut r = Self::default();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let slot = match k.as_ref() {
                "code" => &mut r.code,
                "state" => &mut r.state,
                "iss" => &mut r.iss,
                "error" => &mut r.error,
                "error_description" => &mut r.error_description,
                "error_uri" => &mut r.error_uri,
                _ => continue,
            };
            if slot.is_some() {
                return Err(Error::InvalidRequest(format!("repeated parameter {k}")));
            }
            *slot = Some(v.into_owned());
        }
        Ok(r)
    }
}

/// Parsed token endpoint response.
#[derive(Debug)]
pub struct TokenResponse {
    /// Access token.
    pub access_token: AccessToken,
    /// Refresh token, if issued.
    pub refresh_token: Option<RefreshToken>,
    /// Raw ID Token, if issued (not yet validated).
    pub id_token: Option<SecretString>,
    /// Whether the response explicitly contained `scope`.
    pub scope_in_response: bool,
    /// Other members of the response.
    pub extra: Map<String, Value>,
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<Value>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    refresh_expires_in: Option<Value>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

fn positive_secs(v: &Option<Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        // Some servers send numbers as strings.
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
    .filter(|n| *n > 0)
}

/// OAuth 2.0 client bound to one authorization server.
pub struct OAuthClient {
    config: OAuthClientConfig,
    metadata: Arc<AuthorizationServerMetadata>,
    http: Arc<dyn HttpClient>,
    authenticator: Arc<dyn ClientAuthenticator>,
    customizers: Vec<Arc<dyn TokenRequestCustomizer>>,
}

impl std::fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClient")
            .field("issuer", &self.metadata.issuer)
            .field("client_id", &self.authenticator.client_id())
            .field("auth_method", &self.authenticator.method())
            .finish_non_exhaustive()
    }
}

impl OAuthClient {
    /// Creates a client. `metadata` should have been validated.
    pub fn new(
        config: OAuthClientConfig,
        metadata: Arc<AuthorizationServerMetadata>,
        http: Arc<dyn HttpClient>,
        authenticator: Arc<dyn ClientAuthenticator>,
    ) -> Result<Self> {
        metadata.authorization_endpoint()?;
        metadata.token_endpoint()?;
        if !config.scope.is_well_formed() {
            return Err(Error::Config("scope contains invalid characters".into()));
        }
        Ok(Self { config, metadata, http, authenticator, customizers: Vec::new() })
    }

    /// Adds a token request customizer.
    pub fn with_customizer(mut self, customizer: Arc<dyn TokenRequestCustomizer>) -> Self {
        self.customizers.push(customizer);
        self
    }

    /// Authorization server metadata.
    pub fn metadata(&self) -> &AuthorizationServerMetadata {
        &self.metadata
    }

    /// Client configuration.
    pub fn config(&self) -> &OAuthClientConfig {
        &self.config
    }

    /// Client identifier.
    pub fn client_id(&self) -> &str {
        self.authenticator.client_id()
    }

    /// Whether `openid` is requested.
    pub fn is_oidc(&self) -> bool {
        self.config.scope.contains("openid")
    }

    /// Builds an authorization request: opaque random `state`, PKCE S256, `nonce` for
    /// OIDC, resource indicators. Secrets stay in the returned transaction.
    pub fn authorization_request(&self, return_to: Option<String>) -> Result<AuthorizationRequest> {
        self.authorization_request_with_params(return_to, BTreeMap::new())
    }

    /// Like [`OAuthClient::authorization_request`], with per-login parameters (e.g. `prompt`,
    /// `max_age`) that the caller has already validated (see
    /// [`crate::login_params::LoginParamsPolicy`]). They are recorded in the transaction so
    /// the callback can check the ID Token against them.
    pub fn authorization_request_with_params(
        &self,
        return_to: Option<String>,
        params: BTreeMap<String, String>,
    ) -> Result<AuthorizationRequest> {
        const PROTOCOL: &[&str] = &[
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "resource",
        ];
        if let Some(k) = params.keys().find(|k| PROTOCOL.contains(&k.as_str())) {
            return Err(Error::InvalidRequest(format!("parameter {k} cannot be set per login")));
        }
        let state = random_token(32);
        let pkce = Pkce::generate();
        let nonce = self.is_oidc().then(|| random_token(32));
        let mut url = self.metadata.authorization_endpoint()?.clone();
        {
            let mut q = url.query_pairs_mut();
            for (k, v) in &self.config.extra_authorization_params {
                q.append_pair(k, v);
            }
            for (k, v) in &params {
                q.append_pair(k, v);
            }
            q.append_pair("response_type", "code");
            q.append_pair("client_id", self.client_id());
            q.append_pair("redirect_uri", self.config.redirect_uri.as_str());
            if !self.config.scope.is_empty() {
                q.append_pair("scope", &self.config.scope.to_string());
            }
            q.append_pair("state", &state);
            q.append_pair("code_challenge", pkce.challenge());
            q.append_pair("code_challenge_method", CODE_CHALLENGE_METHOD);
            if let Some(n) = &nonce {
                q.append_pair("nonce", n);
            }
            for r in &self.config.resources {
                q.append_pair("resource", r);
            }
        }
        Ok(AuthorizationRequest {
            url,
            transaction: LoginTransaction {
                state,
                pkce_verifier: pkce.into_verifier(),
                nonce,
                return_to,
                scope: self.config.scope.clone(),
                resource: self.config.default_resource.clone(),
                redirect_uri: self.config.redirect_uri.to_string(),
                created_at: OffsetDateTime::now_utc(),
                authorization_params: params,
                extensions: Map::new(),
            },
        })
    }

    /// Validates an authorization response against the transaction and returns the
    /// authorization code.
    ///
    /// Order: `state` (constant time), then `iss` (RFC 9207, required when the AS
    /// advertises support), then `error`, then `code`.
    pub fn validate_authorization_response(
        &self,
        tx: &LoginTransaction,
        response: &AuthorizationResponse,
    ) -> Result<String> {
        let state = response.state.as_deref().unwrap_or("");
        if !constant_time_eq(state.as_bytes(), tx.state.as_bytes()) {
            return Err(Error::InvalidState);
        }
        match (&response.iss, self.metadata.authorization_response_iss_parameter_supported) {
            (Some(iss), _) if iss != &self.metadata.issuer => {
                return Err(Error::IssuerMismatch(format!("unexpected iss {iss:?}")))
            }
            (None, true) => return Err(Error::IssuerMismatch("missing iss parameter".into())),
            _ => {}
        }
        if let Some(error) = &response.error {
            return Err(Error::AuthorizationResponse(OAuthError {
                error: error.clone(),
                error_description: response.error_description.clone(),
                error_uri: response.error_uri.clone(),
            }));
        }
        response.code.clone().filter(|c| !c.is_empty()).ok_or_else(|| Error::InvalidRequest("missing code".into()))
    }

    /// Exchanges the authorization code (with the PKCE verifier) for tokens.
    pub async fn exchange_code(&self, code: &str, tx: &LoginTransaction) -> Result<TokenResponse> {
        let mut req =
            TokenEndpointRequest::new(TokenRequestKind::AuthorizationCode, self.metadata.token_endpoint()?.clone());
        req.param("grant_type", "authorization_code")
            .param("code", code)
            .param("redirect_uri", tx.redirect_uri.clone())
            .param("code_verifier", tx.pkce_verifier.expose_secret().to_owned());
        if let Some(r) = &tx.resource {
            req.param("resource", r.clone());
        }
        self.token_request(req, &tx.scope, tx.resource.as_deref()).await
    }

    /// Refreshes tokens. `scope` requests a down-scoped token (must be a subset of the
    /// original grant); `resource` requests an audience-restricted token (RFC 8707).
    pub async fn refresh(
        &self,
        refresh_token: &RefreshToken,
        scope: Option<&ScopeSet>,
        resource: Option<&str>,
        granted_scope: &ScopeSet,
    ) -> Result<TokenResponse> {
        let mut req =
            TokenEndpointRequest::new(TokenRequestKind::RefreshToken, self.metadata.token_endpoint()?.clone());
        req.param("grant_type", "refresh_token").param("refresh_token", refresh_token.value.expose_secret().to_owned());
        if let Some(s) = scope {
            req.param("scope", s.to_string());
        }
        if let Some(r) = resource {
            req.param("resource", r);
        }
        let mut response = self.token_request(req, scope.unwrap_or(granted_scope), resource).await?;
        // RFC 6749 §6: without a new refresh token, the previous one stays valid; keep
        // its known expiry.
        if let Some(rt) = &mut response.refresh_token {
            if rt.expires_at.is_none() {
                rt.expires_at = refresh_token.expires_at;
            }
        }
        Ok(response)
    }

    /// Sends a prepared token endpoint request (client authentication and customizers
    /// are applied here) and parses the response. Public so that extension grants (e.g.
    /// CIBA) reuse the same pipeline. `requested_scope` is recorded when the response
    /// omits `scope` (RFC 6749 §5.1).
    pub async fn token_request(
        &self,
        mut req: TokenEndpointRequest,
        requested_scope: &ScopeSet,
        resource: Option<&str>,
    ) -> Result<TokenResponse> {
        let body = self.send(&mut req).await?;
        let raw: RawTokenResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::InvalidTokenResponse(crate::error::redacted_json_error(&e)))?;
        if raw.access_token.is_empty() {
            return Err(Error::InvalidTokenResponse("empty access_token".into()));
        }
        if !self.config.accepted_token_types.iter().any(|t| t.eq_ignore_ascii_case(&raw.token_type)) {
            return Err(Error::InvalidTokenResponse(format!("unsupported token_type {:?}", raw.token_type)));
        }
        let now = OffsetDateTime::now_utc();
        let lifetime =
            positive_secs(&raw.expires_in).map(Duration::seconds).unwrap_or(self.config.default_access_token_lifetime);
        let scope_in_response = raw.scope.is_some();
        let scope = raw.scope.as_deref().map(ScopeSet::parse).unwrap_or_else(|| requested_scope.clone());
        let access_token = AccessToken {
            value: SecretString::from(raw.access_token),
            token_type: raw.token_type,
            issued_at: now,
            expires_at: now + lifetime,
            scope,
            resource: resource.map(str::to_owned),
        };
        let refresh_token = raw.refresh_token.filter(|t| !t.is_empty()).map(|t| RefreshToken {
            value: SecretString::from(t),
            expires_at: positive_secs(&raw.refresh_expires_in).map(|s| now + Duration::seconds(s)),
        });
        Ok(TokenResponse {
            access_token,
            refresh_token,
            id_token: raw.id_token.filter(|t| !t.is_empty()).map(SecretString::from),
            scope_in_response,
            extra: raw.extra,
        })
    }

    async fn send(&self, req: &mut TokenEndpointRequest) -> Result<Vec<u8>> {
        self.authenticator.authenticate(req).await?;
        for c in &self.customizers {
            c.customize(req).await?;
        }
        let mut builder = http::Request::post(req.url.as_str())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json");
        for (name, value) in &req.headers {
            builder = builder.header(name, value);
        }
        let request = builder.body(req.encode_form().into_bytes()).map_err(|e| Error::Http(e.to_string()))?;
        let response = self.http.execute(request).await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response.into_body());
        }
        if status.is_client_error() {
            if let Ok(err) = serde_json::from_slice::<OAuthError>(response.body()) {
                return Err(Error::OAuth(err));
            }
        }
        Err(Error::Http(format!("{:?} endpoint returned {status}", req.kind)))
    }

    /// Revokes a token (RFC 7009). Returns `Ok(false)` when no revocation endpoint is known.
    pub async fn revoke(&self, token: &SecretString, hint: &str) -> Result<bool> {
        let Some(endpoint) = &self.metadata.revocation_endpoint else { return Ok(false) };
        let mut req = TokenEndpointRequest::new(TokenRequestKind::Revocation, endpoint.clone());
        req.param("token", token.expose_secret().to_owned()).param("token_type_hint", hint);
        self.send(&mut req).await?;
        Ok(true)
    }

    /// Calls the UserInfo endpoint (OIDC Core §5.3). Only JSON responses are supported.
    pub async fn userinfo(&self, access_token: &AccessToken) -> Result<Map<String, Value>> {
        let endpoint = self
            .metadata
            .userinfo_endpoint
            .as_ref()
            .ok_or_else(|| Error::Metadata("userinfo_endpoint is missing".into()))?;
        let mut auth = http::HeaderValue::from_str(&format!("Bearer {}", access_token.secret()))
            .map_err(|_| Error::InvalidTokenResponse("access token is not a valid header".into()))?;
        auth.set_sensitive(true);
        let request = http::Request::get(endpoint.as_str())
            .header(AUTHORIZATION, auth)
            .header(ACCEPT, "application/json")
            .body(Vec::new())
            .map_err(|e| Error::Http(e.to_string()))?;
        let response = self.http.execute(request).await?;
        if !response.status().is_success() {
            return Err(Error::Http(format!("userinfo endpoint returned {}", response.status())));
        }
        serde_json::from_slice(response.body())
            .map_err(|e| Error::InvalidTokenResponse(format!("userinfo: {}", crate::error::redacted_json_error(&e))))
    }

    /// OIDC RP-initiated logout URL, when the AS supports it.
    pub fn end_session_url(
        &self,
        id_token_hint: Option<&SecretString>,
        post_logout_redirect_uri: Option<&Url>,
    ) -> Option<Url> {
        let mut url = self.metadata.end_session_endpoint.clone()?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", self.client_id());
            if let Some(h) = id_token_hint {
                q.append_pair("id_token_hint", h.expose_secret());
            }
            if let Some(u) = post_logout_redirect_uri {
                q.append_pair("post_logout_redirect_uri", u.as_str());
            }
        }
        Some(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_auth::ClientSecretBasic;
    use crate::http_client::{HttpRequest, HttpResponse};

    struct NoHttp;
    #[async_trait::async_trait]
    impl HttpClient for NoHttp {
        async fn execute(&self, _: HttpRequest) -> Result<HttpResponse> {
            Err(Error::Http("offline".into()))
        }
    }

    fn client(iss_supported: bool) -> OAuthClient {
        let metadata: AuthorizationServerMetadata = serde_json::from_value(serde_json::json!({
            "issuer": "https://as.example",
            "authorization_endpoint": "https://as.example/authorize",
            "token_endpoint": "https://as.example/token",
            "authorization_response_iss_parameter_supported": iss_supported
        }))
        .unwrap();
        OAuthClient::new(
            OAuthClientConfig {
                redirect_uri: Url::parse("https://app.example/baffao/auth/callback").unwrap(),
                scope: ScopeSet::parse("openid orders"),
                resources: vec!["https://api.example".into()],
                default_resource: None,
                extra_authorization_params: vec![],
                default_access_token_lifetime: Duration::seconds(300),
                accepted_token_types: vec!["Bearer".into()],
            },
            Arc::new(metadata),
            Arc::new(NoHttp),
            Arc::new(ClientSecretBasic::new("cid", SecretString::from("secret"))),
        )
        .unwrap()
    }

    #[test]
    fn authorization_request_carries_no_secrets() {
        let req = client(true).authorization_request(Some("/home".into())).unwrap();
        let params: std::collections::HashMap<_, _> = req.url.query_pairs().into_owned().collect();
        assert_eq!(params["state"], req.transaction.state);
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["nonce"], req.transaction.nonce.clone().unwrap());
        assert_eq!(params["resource"], "https://api.example");
        assert!(req.transaction.state.len() >= 43);
        let url = req.url.as_str();
        assert!(!url.contains(req.transaction.pkce_verifier.expose_secret()));
        assert!(!url.contains("/home"));
    }

    fn response(state: &str, iss: Option<&str>) -> AuthorizationResponse {
        AuthorizationResponse {
            code: Some("code".into()),
            state: Some(state.into()),
            iss: iss.map(Into::into),
            ..Default::default()
        }
    }

    #[test]
    fn state_and_iss_validation() {
        let c = client(true);
        let tx = c.authorization_request(None).unwrap().transaction;
        assert_eq!(
            c.validate_authorization_response(&tx, &response(&tx.state, Some("https://as.example"))).unwrap(),
            "code"
        );
        assert!(matches!(
            c.validate_authorization_response(&tx, &response("other", Some("https://as.example"))),
            Err(Error::InvalidState)
        ));
        assert!(matches!(
            c.validate_authorization_response(&tx, &response(&tx.state, None)),
            Err(Error::IssuerMismatch(_))
        ));
        assert!(matches!(
            c.validate_authorization_response(&tx, &response(&tx.state, Some("https://evil.example"))),
            Err(Error::IssuerMismatch(_))
        ));
        // Without advertised support, iss is optional but still checked when present.
        let c = client(false);
        let tx = c.authorization_request(None).unwrap().transaction;
        assert!(c.validate_authorization_response(&tx, &response(&tx.state, None)).is_ok());
        assert!(c.validate_authorization_response(&tx, &response(&tx.state, Some("https://evil.example"))).is_err());
    }

    #[test]
    fn error_responses_are_surfaced_after_state_check() {
        let c = client(false);
        let tx = c.authorization_request(None).unwrap().transaction;
        let r = AuthorizationResponse::from_query(&format!("error=access_denied&state={}", tx.state)).unwrap();
        assert!(
            matches!(c.validate_authorization_response(&tx, &r), Err(Error::AuthorizationResponse(e)) if e.error == "access_denied")
        );
        let r = AuthorizationResponse::from_query("error=access_denied&state=forged").unwrap();
        assert!(matches!(c.validate_authorization_response(&tx, &r), Err(Error::InvalidState)));
    }

    #[test]
    fn per_login_parameters_are_sent_and_recorded() {
        let params: BTreeMap<String, String> =
            [("prompt".into(), "login".into()), ("max_age".into(), "0".into())].into();
        let req = client(true).authorization_request_with_params(None, params.clone()).unwrap();
        let q: std::collections::HashMap<_, _> = req.url.query_pairs().into_owned().collect();
        assert_eq!(q["prompt"], "login");
        assert_eq!(q["max_age"], "0");
        assert_eq!(req.transaction.authorization_params, params);
        let forged: BTreeMap<String, String> = [("redirect_uri".into(), "https://evil.example".into())].into();
        assert!(client(true).authorization_request_with_params(None, forged).is_err());
    }

    #[test]
    fn repeated_parameters_rejected() {
        assert!(AuthorizationResponse::from_query("code=a&code=b").is_err());
    }
}
