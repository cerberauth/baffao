//! Backend construction.

use std::sync::Arc;
use std::time::Duration;

use baffao_core::auth::{OAuthClient, OAuthClientConfig};
use baffao_core::auth_server::{AuthorizationServerMetadata, DiscoveryKind, MetadataPolicy};
use baffao_core::client_auth::ClientAuthenticator;
use baffao_core::crypto::KeyRing;
use baffao_core::csrf::CsrfPolicy;
use baffao_core::events::{AuditSink, TracingAuditSink};
use baffao_core::hooks::{OutboundRequestSigner, TokenRequestCustomizer};
use baffao_core::http_client::{HttpClient, ReqwestHttpClient};
use baffao_core::identity::IdentitySigner;
use baffao_core::jwk::{allowed_algorithms, JwksCache};
use baffao_core::oidc::IdTokenValidator;
use baffao_core::policy::RequestPolicy;
use baffao_core::proxy::RouteTable;
use baffao_core::rate_limit::RateLimiter;
use baffao_core::secret::SecretString;
use baffao_core::session::{CookieSessionStore, ServerSessionStore, SessionIndex, SessionStore, TransactionStore};
use baffao_core::store::{KvStore, MemoryStore};

use crate::config::{BackendConfig, ConfigError, SessionMode};
use crate::login_method::LoginMethod;
use crate::state::{Backend, Inner};

/// Error building the backend.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// Invalid configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Authorization server discovery / validation failed, or another core error.
    #[error(transparent)]
    Core(#[from] baffao_core::Error),
}

/// Builder of a [`Backend`].
pub struct BackendBuilder {
    config: BackendConfig,
    client_secret: Option<SecretString>,
    authenticator: Option<Arc<dyn ClientAuthenticator>>,
    keyring: Option<KeyRing>,
    store: Option<Arc<dyn KvStore>>,
    rate_limit_store: Option<Arc<dyn KvStore>>,
    http: Option<Arc<dyn HttpClient>>,
    metadata: Option<AuthorizationServerMetadata>,
    customizers: Vec<Arc<dyn TokenRequestCustomizer>>,
    signers: Vec<Arc<dyn OutboundRequestSigner>>,
    sinks: Vec<Arc<dyn AuditSink>>,
    policies: Vec<Arc<dyn RequestPolicy>>,
    login_methods: Vec<Arc<dyn LoginMethod>>,
    identity_signer: Option<IdentitySigner>,
    default_sink: bool,
}

impl std::fmt::Debug for BackendBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendBuilder").field("config", &self.config).finish_non_exhaustive()
    }
}

impl BackendBuilder {
    /// Starts from a configuration.
    pub fn new(config: BackendConfig) -> Self {
        Self {
            config,
            client_secret: None,
            authenticator: None,
            keyring: None,
            store: None,
            rate_limit_store: None,
            http: None,
            metadata: None,
            customizers: Vec::new(),
            signers: Vec::new(),
            sinks: Vec::new(),
            policies: Vec::new(),
            login_methods: Vec::new(),
            identity_signer: None,
            default_sink: true,
        }
    }

    /// Client secret for `client_secret_basic` / `client_secret_post`.
    pub fn client_secret(mut self, secret: SecretString) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// Custom client authentication (replaces the configured secret-based method).
    pub fn client_authenticator(mut self, authenticator: Arc<dyn ClientAuthenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Encryption keys for sessions and login transactions. Without keys, an ephemeral
    /// key is generated: sessions do not survive restarts and cannot be shared.
    pub fn keyring(mut self, keyring: KeyRing) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Shared store (default: bounded in-memory store).
    pub fn store(mut self, store: Arc<dyn KvStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Separate store for rate-limit counters (default: the shared store).
    pub fn rate_limit_store(mut self, store: Arc<dyn KvStore>) -> Self {
        self.rate_limit_store = Some(store);
        self
    }

    /// HTTP client used to talk to the authorization server.
    pub fn http_client(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http = Some(http);
        self
    }

    /// Pre-fetched metadata (skips discovery; still validated).
    pub fn metadata(mut self, metadata: AuthorizationServerMetadata) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Adds a token request customizer.
    pub fn token_request_customizer(mut self, c: Arc<dyn TokenRequestCustomizer>) -> Self {
        self.customizers.push(c);
        self
    }

    /// Adds an outbound (proxy) request signer.
    pub fn outbound_request_signer(mut self, s: Arc<dyn OutboundRequestSigner>) -> Self {
        self.signers.push(s);
        self
    }

    /// Adds an audit sink.
    pub fn audit_sink(mut self, s: Arc<dyn AuditSink>) -> Self {
        self.sinks.push(s);
        self
    }

    /// Disables the default `tracing` audit sink.
    pub fn without_default_audit_sink(mut self) -> Self {
        self.default_sink = false;
        self
    }

    /// Adds a request policy (evaluated in order before any handler).
    pub fn request_policy(mut self, p: Arc<dyn RequestPolicy>) -> Self {
        self.policies.push(p);
        self
    }

    /// Adds a login method, mounted at `{base_path}/auth/login/{name}`.
    pub fn login_method(mut self, m: Arc<dyn LoginMethod>) -> Self {
        self.login_methods.push(m);
        self
    }

    /// Keys signing the identity JWT sent to a session-mode upstream. Without keys, an
    /// ephemeral key is generated: it changes on restart and differs between instances.
    pub fn identity_signer(mut self, signer: IdentitySigner) -> Self {
        self.identity_signer = Some(signer);
        self
    }

    /// Validates the configuration, discovers the authorization server and builds the
    /// backend. Returns the backend and configuration warnings.
    pub async fn build(self) -> Result<(Backend, Vec<String>), BuildError> {
        let config = self.config;
        let mut warnings = config.validate()?;
        let dev = config.dev_mode;
        let o = &config.oauth;

        let authenticator = match self.authenticator {
            Some(a) => a,
            None => {
                let secret = self.client_secret.ok_or_else(|| {
                    ConfigError("a client secret (or custom client authenticator) is required: the backend must be a confidential client".into())
                })?;
                o.token_endpoint_auth_method.authenticator(&o.client_id, secret)?
            }
        };
        if authenticator.client_id() != o.client_id {
            return Err(ConfigError("client authenticator client_id differs from oauth.client_id".into()).into());
        }
        let keyring = Arc::new(match self.keyring {
            Some(k) => k,
            None => {
                warnings.push(
                    "no encryption keys configured: using an ephemeral key (sessions are lost on restart)".into(),
                );
                KeyRing::ephemeral()
            }
        });
        let store: Arc<dyn KvStore> = match self.store {
            Some(s) => s,
            None => {
                warnings.push("using the in-memory store: state is not shared between instances".into());
                Arc::new(MemoryStore::default())
            }
        };
        let http: Arc<dyn HttpClient> = match self.http {
            Some(h) => h,
            None => Arc::new(ReqwestHttpClient::new(Duration::from_secs(o.timeout_secs), !dev)?),
        };

        // Authorization server metadata.
        let mut metadata = match self.metadata {
            Some(m) => m,
            None if o.discovery => {
                let kind =
                    if config.scope().contains("openid") { DiscoveryKind::OpenIdConnect } else { DiscoveryKind::OAuth };
                AuthorizationServerMetadata::discover(http.as_ref(), &o.issuer, kind).await?
            }
            None => AuthorizationServerMetadata::from_overrides(&o.issuer, &o.endpoints),
        };
        metadata.apply_overrides(&o.endpoints);
        warnings.extend(metadata.validate(&o.issuer, MetadataPolicy { allow_http: dev })?);
        if !metadata.supports_auth_method(authenticator.method()) {
            warnings.push(format!(
                "authorization server does not advertise token endpoint auth method {}",
                authenticator.method()
            ));
        }
        if o.rp_initiated_logout && metadata.end_session_endpoint.is_none() {
            warnings.push("rp_initiated_logout enabled but the AS has no end_session_endpoint".into());
        }
        if o.revoke_on_logout && metadata.revocation_endpoint.is_none() {
            warnings.push("revoke_on_logout enabled but the AS has no revocation_endpoint".into());
        }
        let metadata = Arc::new(metadata);

        let id_tokens = if config.scope().contains("openid") {
            let jwks_uri = metadata
                .jwks_uri
                .clone()
                .ok_or_else(|| ConfigError("the AS metadata has no jwks_uri (required for OpenID Connect)".into()))?;
            let algs = allowed_algorithms(
                &o.id_token_signing_algs,
                metadata.id_token_signing_alg_values_supported.as_deref(),
            )?;
            let jwks = Arc::new(JwksCache::new(http.clone(), jwks_uri));
            Some(IdTokenValidator::new(o.issuer.clone(), o.client_id.clone(), algs, jwks)?.leeway(o.clock_leeway_secs))
        } else {
            None
        };

        let mut resources = o.resources.clone();
        let upstream_resources = config
            .upstream
            .iter()
            .flat_map(|u| &u.access_token_routes)
            .chain(config.forward_auth.iter().flat_map(|f| &f.access_token_routes))
            .filter_map(|r| r.resource.as_ref());
        for res in config.proxy.routes.iter().filter_map(|r| r.resource.as_ref()).chain(upstream_resources) {
            if !resources.contains(res) {
                resources.push(res.clone());
            }
        }
        let mut oauth = OAuthClient::new(
            OAuthClientConfig {
                redirect_uri: o.redirect_uri.clone(),
                scope: config.scope(),
                resources,
                default_resource: o.default_resource.clone(),
                extra_authorization_params: o
                    .extra_authorization_params
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .chain(o.claims.iter().map(|c| ("claims".to_owned(), c.to_string())))
                    .collect(),
                default_access_token_lifetime: time::Duration::seconds(o.default_access_token_lifetime_secs as i64),
                accepted_token_types: o.accepted_token_types.clone(),
            },
            metadata,
            http,
            authenticator,
        )?;
        for c in self.customizers {
            oauth = oauth.with_customizer(c);
        }

        let s = &config.session;
        let sessions: Arc<dyn SessionStore> = match s.mode {
            SessionMode::Server => {
                Arc::new(ServerSessionStore::new(store.clone(), keyring.clone(), s.session_cookie()))
            }
            SessionMode::Cookie => Arc::new(CookieSessionStore::new(
                store.clone(),
                keyring.clone(),
                s.session_cookie(),
                s.cookie_max_chunks,
            )),
        };
        let transactions = TransactionStore::new(
            store.clone(),
            keyring.clone(),
            s.transaction_cookie(),
            Duration::from_secs(s.transaction_ttl_secs),
        );
        let index = o.backchannel_logout.then(|| SessionIndex::new(store.clone()));

        let mut allowed_origins = vec![config.public_origin()];
        allowed_origins.extend(config.cors.allowed_origins.iter().cloned());
        let csrf = CsrfPolicy {
            header_name: http::HeaderName::from_bytes(config.csrf.header_name.as_bytes())
                .map_err(|_| ConfigError("invalid csrf.header_name".into()))?,
            header_value: config.csrf.header_value.clone(),
            mode: config.csrf.mode,
            reject_cross_site: config.csrf.reject_cross_site,
            check_origin: config.csrf.check_origin,
            allowed_origins,
        };

        let routes = RouteTable::new(&config.proxy.routes, dev)?;
        let upstream = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!dev)
            .timeout(Duration::from_secs(config.proxy.timeout_secs))
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| baffao_core::Error::Http(e.to_string()))?;

        let limiter =
            config.rate_limit.enabled.then(|| RateLimiter::new(self.rate_limit_store.unwrap_or_else(|| store.clone())));

        let mut sinks = self.sinks;
        if self.default_sink {
            sinks.insert(0, Arc::new(TracingAuditSink));
        }
        let mut names = std::collections::HashSet::new();
        for m in &self.login_methods {
            let n = m.name();
            if n.is_empty()
                || !n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || !names.insert(n.to_owned())
            {
                return Err(ConfigError(format!("invalid or duplicate login method name {n:?}")).into());
            }
        }

        let jwt_enabled = config.identity_jwt().is_some();
        let identity_signer = match (jwt_enabled, self.identity_signer) {
            (false, _) => None,
            (true, Some(s)) => Some(s),
            (true, None) => {
                warnings.push(
                    "no identity signing keys configured: using an ephemeral key (it changes on restart and differs between instances)"
                        .into(),
                );
                Some(IdentitySigner::ephemeral())
            }
        };

        let csrf_key = keyring.derive_key("baffao-csrf-v1");
        let backend = Backend {
            inner: Arc::new(Inner {
                config,
                oauth,
                id_tokens,
                sessions,
                transactions,
                index,
                kv: store,
                csrf,
                csrf_key,
                routes,
                upstream,
                limiter,
                sinks,
                policies: self.policies,
                signers: self.signers,
                login_methods: self.login_methods,
                identity_signer,
            }),
        };
        Ok((backend, warnings))
    }
}
