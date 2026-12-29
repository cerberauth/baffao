//! Server configuration: a JSON file overridden by `BAFFAO__…` environment variables.
//! Secrets come only from the environment or from files.

use std::net::SocketAddr;
use std::path::Path;

use baffao_backend::baffao_core::crypto::KeyRing;
use baffao_backend::baffao_core::identity::IdentitySigner;
use baffao_backend::baffao_core::secret::SecretString;
use baffao_backend::BackendConfig;
use serde::Deserialize;

/// Configuration error.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

/// Complete server configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// Listener settings.
    #[serde(default)]
    pub server: ServerSettings,
    /// Storage backend.
    #[serde(default)]
    pub storage: StorageSettings,
    /// Logging, metrics and tracing.
    #[serde(default)]
    pub telemetry: TelemetrySettings,
    /// Backend configuration (top-level keys: mode, oauth, session, proxy, …).
    #[serde(flatten)]
    pub backend: BackendConfig,
}

fn default_forward_auth_listen() -> SocketAddr {
    "127.0.0.1:4180".parse().expect("static")
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:3000".parse().expect("static")
}

/// Listener settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    /// Listen address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Listen address of forward authentication, used when `forward_auth` is configured.
    /// Only the reverse proxy may reach it: its responses carry access tokens.
    #[serde(default = "default_forward_auth_listen")]
    pub forward_auth_listen: SocketAddr,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self { listen: default_listen(), forward_auth_listen: default_forward_auth_listen() }
    }
}

/// Storage kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageKind {
    /// In-process memory (single instance, lost on restart).
    #[default]
    Memory,
    /// Redis (shared between instances).
    Redis,
    /// PostgreSQL (shared between instances).
    Postgres,
}

fn default_prefix() -> String {
    "baffao:".into()
}

fn default_max_entries() -> usize {
    100_000
}

/// Storage settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    /// Kind.
    #[serde(default, rename = "type")]
    pub kind: StorageKind,
    /// Redis URL (`redis://` / `rediss://`). Prefer the `BAFFAO_REDIS_URL` variable when
    /// it contains a password.
    #[serde(default)]
    #[cfg_attr(not(feature = "redis"), allow(dead_code))]
    pub redis_url: Option<String>,
    /// Key prefix in Redis.
    #[serde(default = "default_prefix")]
    #[cfg_attr(not(feature = "redis"), allow(dead_code))]
    pub key_prefix: String,
    /// Entry limit of the in-memory store.
    #[serde(default = "default_max_entries")]
    pub memory_max_entries: usize,
    /// PostgreSQL connection URL. Prefer the `BAFFAO_POSTGRES_URL` variable when it
    /// contains a password.
    #[serde(default)]
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub postgres_url: Option<String>,
    /// PEM file with additional CA certificates trusted for the PostgreSQL connection.
    #[serde(default)]
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub postgres_ca_file: Option<std::path::PathBuf>,
    /// Size of the PostgreSQL connection pool.
    #[serde(default = "default_pg_connections")]
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub postgres_max_connections: usize,
}

fn default_pg_connections() -> usize {
    16
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            kind: StorageKind::Memory,
            redis_url: None,
            key_prefix: default_prefix(),
            memory_max_entries: default_max_entries(),
            postgres_url: None,
            postgres_ca_file: None,
            postgres_max_connections: default_pg_connections(),
        }
    }
}

/// Log format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human readable.
    #[default]
    Pretty,
    /// JSON lines.
    Json,
}

fn default_log_level() -> String {
    "info".into()
}

fn default_metrics_listen() -> SocketAddr {
    "127.0.0.1:9090".parse().expect("static")
}

/// Metrics settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSettings {
    /// Serve Prometheus metrics.
    #[serde(default)]
    pub enabled: bool,
    /// Listen address of the metrics endpoint (kept off the public listener).
    #[serde(default = "default_metrics_listen")]
    pub listen: SocketAddr,
}

impl Default for MetricsSettings {
    fn default() -> Self {
        Self { enabled: false, listen: default_metrics_listen() }
    }
}

fn default_service_name() -> String {
    "baffao".into()
}

/// OTLP trace export (feature `otel`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpSettings {
    /// OTLP/HTTP traces endpoint, e.g. `http://collector:4318/v1/traces`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// `service.name`.
    #[serde(default = "default_service_name")]
    #[cfg_attr(not(feature = "otel"), allow(dead_code))]
    pub service_name: String,
}

impl Default for OtlpSettings {
    fn default() -> Self {
        Self { endpoint: None, service_name: default_service_name() }
    }
}

/// Telemetry settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySettings {
    /// Log format.
    #[serde(default)]
    pub log_format: LogFormat,
    /// Default log filter (overridden by `RUST_LOG`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Prometheus metrics.
    #[serde(default)]
    pub metrics: MetricsSettings,
    /// OTLP traces.
    #[serde(default)]
    pub otlp: OtlpSettings,
}

impl Default for TelemetrySettings {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Pretty,
            log_level: default_log_level(),
            metrics: MetricsSettings::default(),
            otlp: OtlpSettings::default(),
        }
    }
}

/// Secrets, from the environment or files only.
pub struct Secrets {
    /// OAuth client secret.
    pub client_secret: Option<SecretString>,
    /// Encryption keys for sessions / transactions.
    pub keyring: Option<KeyRing>,
    /// Redis URL.
    pub redis_url: Option<SecretString>,
    /// PostgreSQL URL.
    pub postgres_url: Option<SecretString>,
    /// Identity JWT signing keys (session mode).
    pub identity_signer: Option<IdentitySigner>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("client_secret", &self.client_secret.as_ref().map(|_| "[REDACTED]"))
            .field("keyring", &self.keyring)
            .field("redis_url", &self.redis_url.as_ref().map(|_| "[REDACTED]"))
            .field("postgres_url", &self.postgres_url.as_ref().map(|_| "[REDACTED]"))
            .field("identity_signer", &self.identity_signer)
            .finish()
    }
}

/// Reads `NAME` or the file named by `NAME_FILE` (exactly one of them).
fn secret_from_env(name: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<String>, Error> {
    let direct = env(name).filter(|v| !v.is_empty());
    let file = env(&format!("{name}_FILE")).filter(|v| !v.is_empty());
    match (direct, file) {
        (Some(_), Some(_)) => Err(Error(format!("set either {name} or {name}_FILE, not both"))),
        (Some(v), None) => Ok(Some(v)),
        (None, Some(path)) => {
            let v =
                std::fs::read_to_string(&path).map_err(|e| Error(format!("cannot read {name}_FILE ({path}): {e}")))?;
            Ok(Some(v.trim_end_matches(['\n', '\r']).to_owned()))
        }
        (None, None) => Ok(None),
    }
}

impl Secrets {
    /// Loads secrets from the process environment.
    pub fn from_env() -> Result<Self, Error> {
        Self::load(&|k| std::env::var(k).ok())
    }

    pub(crate) fn load(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let client_secret = secret_from_env("BAFFAO_CLIENT_SECRET", env)?.map(SecretString::from);
        let keyring = secret_from_env("BAFFAO_ENCRYPTION_KEYS", env)?
            .map(|spec| KeyRing::parse(&spec).map_err(|e| Error(e.to_string())))
            .transpose()?;
        let redis_url = secret_from_env("BAFFAO_REDIS_URL", env)?.map(SecretString::from);
        let postgres_url = secret_from_env("BAFFAO_POSTGRES_URL", env)?.map(SecretString::from);
        let identity_signer = secret_from_env("BAFFAO_IDENTITY_SIGNING_KEYS", env)?
            .map(|pem| IdentitySigner::from_pem(&pem).map_err(|e| Error(e.to_string())))
            .transpose()?;
        Ok(Self { client_secret, keyring, redis_url, postgres_url, identity_signer })
    }
}

impl ServerConfig {
    /// Loads the configuration file and `BAFFAO__…` overrides.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let builder = config::Config::builder()
            .add_source(config::File::from(path).format(config::FileFormat::Json).required(true))
            .add_source(
                config::Environment::with_prefix("BAFFAO").prefix_separator("__").separator("__").try_parsing(true),
            );
        let raw: serde_json::Value = builder
            .build()
            .and_then(|c| c.try_deserialize())
            .map_err(|e| Error(format!("cannot load configuration {}: {e}", path.display())))?;
        Self::from_value(raw)
    }

    /// Parses a configuration value.
    pub fn from_value(raw: serde_json::Value) -> Result<Self, Error> {
        if raw.pointer("/oauth/client_secret").is_some() {
            return Err(Error(
                "oauth.client_secret must not be set in the configuration: use BAFFAO_CLIENT_SECRET or BAFFAO_CLIENT_SECRET_FILE".into(),
            ));
        }
        serde_json::from_value(raw).map_err(|e| Error(format!("invalid configuration: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn sample() -> serde_json::Value {
        serde_json::from_str(include_str!("../../config/default.json")).unwrap()
    }

    #[test]
    fn default_config_parses_and_validates() {
        let c = ServerConfig::from_value(sample()).unwrap();
        assert_eq!(c.server.listen.port(), 3000);
        c.backend.validate().unwrap();
    }

    /// Whether `key` (dotted path, e.g. `session.same_site`) is a configuration key: the
    /// value is replaced by one no field accepts, so an existing key fails with a type
    /// error, and an unknown one is either reported as unknown or ignored.
    fn config_key_exists(key: &str) -> bool {
        let mut v = sample();
        let (parents, last) = match key.rsplit_once('.') {
            Some((p, l)) => (p.split('.').collect::<Vec<_>>(), l),
            None => (Vec::new(), key),
        };
        let mut cur = &mut v;
        for p in parents {
            if !cur.get(p).is_some_and(serde_json::Value::is_object) {
                cur[p] = serde_json::json!({});
            }
            cur = cur.get_mut(p).unwrap();
        }
        cur[last] = serde_json::json!([[[null]]]);
        match ServerConfig::from_value(v) {
            Ok(_) => false,
            Err(e) => !e.0.contains(&format!("unknown field `{last}`")),
        }
    }

    #[test]
    fn config_key_probe() {
        for key in ["mode", "session.same_site", "proxy.routes", "static_files.content_security_policy", "storage.type"]
        {
            assert!(config_key_exists(key), "{key}");
        }
        for key in ["nope", "session.nope", "oauth.client_secret_typo", "telemetry.metrics.nope"] {
            assert!(!config_key_exists(key), "{key}");
        }
    }

    /// Keeps `docs/rfc10017-conformance.md` honest: every referenced configuration key and
    /// test exists, and every implemented or configurable row references a test.
    #[test]
    fn conformance_document_references_exist() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let doc = std::fs::read_to_string(root.join("docs/rfc10017-conformance.md")).unwrap();
        let code = |cell: &str| -> Vec<String> { cell.split('`').skip(1).step_by(2).map(str::to_owned).collect() };
        let mut columns: Option<Vec<String>> = None;
        let mut rows = 0;
        let mut errors = Vec::new();
        for line in doc.lines() {
            let Some(inner) = line.trim().strip_prefix('|').and_then(|l| l.strip_suffix('|')) else {
                columns = None;
                continue;
            };
            let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
            if cells.iter().all(|c| c.chars().all(|ch| ch == '-' || ch == ':')) {
                continue;
            }
            let Some(cols) = &columns else {
                columns = Some(cells.iter().map(|c| c.to_string()).collect());
                continue;
            };
            let get = |name: &str| cols.iter().position(|c| c == name).map(|i| cells.get(i).copied().unwrap_or(""));
            let (Some(id), Some(status), Some(config), Some(tests)) =
                (get("ID"), get("Status"), get("Config"), get("Test"))
            else {
                continue;
            };
            rows += 1;
            if !["Implemented", "Configurable", "Deployer responsibility", "Not implemented"].contains(&status) {
                errors.push(format!("{id}: unknown status {status:?}"));
            }
            for key in code(config) {
                let is_env = key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                if !is_env && !config_key_exists(&key) {
                    errors.push(format!("{id}: configuration key `{key}` does not exist"));
                }
            }
            let refs = code(tests);
            if refs.is_empty() && matches!(status, "Implemented" | "Configurable") {
                errors.push(format!("{id}: {status} rows must reference a test"));
            }
            for r in refs {
                let Some((file, name)) = r.split_once("::") else {
                    errors.push(format!("{id}: test reference `{r}` must be `file::function`"));
                    continue;
                };
                match std::fs::read_to_string(root.join(file)) {
                    Ok(src) if src.contains(&format!("fn {name}(")) => {}
                    Ok(_) => errors.push(format!("{id}: no test `{name}` in {file}")),
                    Err(_) => errors.push(format!("{id}: no file {file}")),
                }
            }
        }
        assert!(rows > 20, "conformance tables not found ({rows} rows)");
        assert!(errors.is_empty(), "docs/rfc10017-conformance.md is out of date:\n{}", errors.join("\n"));
    }

    #[test]
    fn client_secret_in_file_is_rejected() {
        let mut v = sample();
        v["oauth"]["client_secret"] = "oops".into();
        let e = ServerConfig::from_value(v).unwrap_err();
        assert!(e.0.contains("BAFFAO_CLIENT_SECRET"));
    }

    #[test]
    fn secrets_from_env_or_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        std::fs::write(&file, "from-file\n").unwrap();
        let env: HashMap<&str, String> = [("BAFFAO_CLIENT_SECRET_FILE", file.display().to_string())].into();
        let s = Secrets::load(&|k| env.get(k).cloned()).unwrap();
        use baffao_backend::baffao_core::secret::ExposeSecret;
        assert_eq!(s.client_secret.unwrap().expose_secret(), "from-file");
        assert!(!format!("{:?}", Secrets::load(&|k| env.get(k).cloned()).unwrap()).contains("from-file"));

        let both: HashMap<&str, String> =
            [("BAFFAO_CLIENT_SECRET", "a".into()), ("BAFFAO_CLIENT_SECRET_FILE", "b".into())].into();
        assert!(Secrets::load(&|k| both.get(k).cloned()).is_err());

        let pem = include_str!("../../baffao-core/tests/fixtures/ed25519.pem");
        let id: HashMap<&str, String> = [("BAFFAO_IDENTITY_SIGNING_KEYS", pem.into())].into();
        assert!(Secrets::load(&|k| id.get(k).cloned()).unwrap().identity_signer.is_some());
        let bad: HashMap<&str, String> = [("BAFFAO_IDENTITY_SIGNING_KEYS", "not a key".into())].into();
        assert!(Secrets::load(&|k| bad.get(k).cloned()).is_err());

        let pg: HashMap<&str, String> = [("BAFFAO_POSTGRES_URL", "postgres://u:pw@db/baffao".into())].into();
        let s = Secrets::load(&|k| pg.get(k).cloned()).unwrap();
        assert!(s.postgres_url.is_some());
        assert!(!format!("{s:?}").contains("pw@"));

        let key = baffao_backend::baffao_core::crypto::b64url_encode(&[7u8; 32]);
        let keys: HashMap<&str, String> = [("BAFFAO_ENCRYPTION_KEYS", format!("k1:{key}"))].into();
        assert_eq!(Secrets::load(&|k| keys.get(k).cloned()).unwrap().keyring.unwrap().primary_id(), "k1");
    }
}
