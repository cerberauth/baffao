//! Baffao server binary.

mod cli;
mod config;
mod failure;
mod telemetry;
#[cfg_attr(not(feature = "argvio"), path = "usage_off.rs")]
mod usage;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use baffao_backend::baffao_core::store::{KvStore, MemoryStore};
use baffao_backend::{Backend, BackendBuilder};
use clap::{CommandFactory, FromArgMatches};

use cli::{Cli, Command};
use config::{Secrets, ServerConfig, StorageKind};
use failure::{fail, Failure};
use telemetry::Metrics;
use usage::{ServeUsage, Usage};

fn main() -> ExitCode {
    let usage = Usage::new(Cli::command());
    let matches = usage.parse();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let preview = matches!(cli.command, Some(Command::Serve)).then(|| ServerConfig::load(&cli.config).ok()).flatten();
    let result = usage.run(&matches, preview.as_ref(), || {
        runtime.block_on(async {
            match cli.command.as_ref().unwrap_or(&Command::Serve) {
                Command::Healthcheck { url } => healthcheck(url).await,
                Command::CheckConfig => run(&cli.config, Mode::Check, &usage).await,
                Command::Serve => run(&cli.config, Mode::Serve, &usage).await,
                Command::Migrate => run(&cli.config, Mode::Migrate, &usage).await,
            }
        })
    });
    usage.finish();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

async fn healthcheck(url: &str) -> Result<(), Failure> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(3)).build().expect("client");
    match client.get(url).send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        _ => Err(Failure::new("unhealthy", "health check failed")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Serve,
    Check,
    Migrate,
}

async fn run(path: &std::path::Path, mode: Mode, usage: &Usage) -> Result<(), Failure> {
    let config = ServerConfig::load(path).map_err(|e| {
        eprintln!("{e}");
        Failure::new("config", e)
    })?;
    let _telemetry = telemetry::init(&config.telemetry);
    let result = match mode {
        Mode::Migrate => migrate(&config).await,
        _ => start(config, mode == Mode::Check, usage).await,
    };
    if let Err(e) = &result {
        tracing::error!("{}", e.message);
    }
    result
}

/// Store that needs periodic expiry purges.
enum Purgeable {
    #[cfg_attr(not(feature = "redis"), allow(dead_code))]
    None,
    Memory(Arc<MemoryStore>),
    #[cfg(feature = "postgres")]
    Postgres(baffao_backend::baffao_core::store::PostgresStore),
}

async fn build_store(config: &ServerConfig, secrets: &Secrets) -> Result<(Arc<dyn KvStore>, Purgeable), Failure> {
    match config.storage.kind {
        StorageKind::Memory => {
            let store = Arc::new(MemoryStore::new(config.storage.memory_max_entries));
            Ok((store.clone(), Purgeable::Memory(store)))
        }
        #[cfg(feature = "redis")]
        StorageKind::Redis => {
            let url = secrets
                .redis_url
                .as_ref()
                .map(|u| baffao_backend::baffao_core::secret::ExposeSecret::expose_secret(u).to_owned())
                .or_else(|| config.storage.redis_url.clone())
                .ok_or_else(|| {
                    Failure::new("config", "storage.type is redis but no BAFFAO_REDIS_URL / storage.redis_url is set")
                })?;
            if !url.starts_with("rediss://") && !config.backend.dev_mode {
                tracing::warn!("Redis connection is not using TLS (rediss://)");
            }
            let store =
                baffao_backend::baffao_core::store::RedisStore::connect(&url, config.storage.key_prefix.clone())
                    .await
                    .map_err(|e| Failure::new("storage", format!("cannot connect to Redis: {e}")))?;
            store.ping().await.map_err(|e| Failure::new("storage", format!("Redis ping failed: {e}")))?;
            Ok((Arc::new(store), Purgeable::None))
        }
        #[cfg(not(feature = "redis"))]
        StorageKind::Redis => {
            let _ = secrets;
            Err(Failure::new("config", "storage.type is redis but baffao-server was built without the `redis` feature"))
        }
        #[cfg(feature = "postgres")]
        StorageKind::Postgres => {
            let store = connect_postgres(config, secrets).await?;
            let pending = store.pending_migrations().await.map_err(fail("storage"))?;
            if !pending.is_empty() {
                return Err(Failure::new(
                    "schema",
                    format!(
                        "the PostgreSQL schema is not up to date (pending migrations {pending:?}): run `baffao-server migrate`"
                    ),
                ));
            }
            Ok((Arc::new(store.clone()), Purgeable::Postgres(store)))
        }
        #[cfg(not(feature = "postgres"))]
        StorageKind::Postgres => {
            let _ = secrets;
            Err(Failure::new(
                "config",
                "storage.type is postgres but baffao-server was built without the `postgres` feature",
            ))
        }
    }
}

#[cfg(feature = "postgres")]
async fn connect_postgres(
    config: &ServerConfig,
    secrets: &Secrets,
) -> Result<baffao_backend::baffao_core::store::PostgresStore, Failure> {
    use baffao_backend::baffao_core::store::{PostgresOptions, PostgresStore};

    let url = secrets
        .postgres_url
        .as_ref()
        .map(|u| baffao_backend::baffao_core::secret::ExposeSecret::expose_secret(u).to_owned())
        .or_else(|| config.storage.postgres_url.clone())
        .ok_or_else(|| {
            Failure::new("config", "storage.type is postgres but no BAFFAO_POSTGRES_URL / storage.postgres_url is set")
        })?;
    let ca_certificates_pem = match &config.storage.postgres_ca_file {
        Some(path) => Some(std::fs::read(path).map_err(|e| {
            Failure::new("config", format!("cannot read storage.postgres_ca_file {}: {e}", path.display()))
        })?),
        None => None,
    };
    let options = PostgresOptions {
        require_tls: !config.backend.dev_mode,
        ca_certificates_pem,
        max_connections: config.storage.postgres_max_connections,
    };
    PostgresStore::connect(&url, config.storage.key_prefix.clone(), options)
        .await
        .map_err(|e| Failure::new("storage", format!("cannot connect to PostgreSQL: {e}")))
}

async fn migrate(config: &ServerConfig) -> Result<(), Failure> {
    #[cfg(feature = "postgres")]
    if config.storage.kind == StorageKind::Postgres {
        let secrets = Secrets::from_env().map_err(fail("secrets"))?;
        let store = connect_postgres(config, &secrets).await?;
        let applied = store.migrate().await.map_err(|e| Failure::new("migrate", format!("migration failed: {e}")))?;
        tracing::info!(?applied, "PostgreSQL schema is up to date");
        return Ok(());
    }
    tracing::info!(storage = ?config.storage.kind, "no migration needed for this storage type");
    Ok(())
}

async fn start(config: ServerConfig, check_only: bool, usage: &Usage) -> Result<(), Failure> {
    let begun = std::time::Instant::now();
    let secrets = Secrets::from_env().map_err(fail("secrets"))?;
    let shared_state = config.storage.kind != StorageKind::Memory
        || config.backend.session.mode == baffao_backend::config::SessionMode::Cookie;
    if shared_state && secrets.keyring.is_none() && !config.backend.dev_mode {
        return Err(Failure::new(
            "config",
            "BAFFAO_ENCRYPTION_KEYS (or BAFFAO_ENCRYPTION_KEYS_FILE) is required with shared storage or cookie sessions",
        ));
    }
    let jwt = config.backend.identity_jwt().is_some();
    if jwt && shared_state && secrets.identity_signer.is_none() && !config.backend.dev_mode {
        return Err(Failure::new(
            "config",
            "BAFFAO_IDENTITY_SIGNING_KEYS (or BAFFAO_IDENTITY_SIGNING_KEYS_FILE) is required for the identity JWT with shared storage",
        ));
    }
    let (store, purgeable) = build_store(&config, &secrets).await?;
    let metrics = config.telemetry.metrics.enabled.then(|| Arc::new(Metrics::new()));

    let mut builder = BackendBuilder::new(config.backend.clone()).store(store);
    if let Some(secret) = secrets.client_secret {
        builder = builder.client_secret(secret);
    }
    if let Some(keyring) = secrets.keyring {
        builder = builder.keyring(keyring);
    }
    if let Some(signer) = secrets.identity_signer {
        builder = builder.identity_signer(signer);
    }
    if let Some(m) = &metrics {
        builder = builder.audit_sink(m.clone());
    }
    let usage = (!check_only).then(|| usage.serve(&config));
    if let Some(sink) = usage.as_ref().and_then(ServeUsage::sink) {
        builder = builder.audit_sink(sink);
    }
    let (backend, warnings) = builder.build().await.map_err(fail("config"))?;
    for w in &warnings {
        tracing::warn!("{w}");
    }
    tracing::info!(mode = ?config.backend.mode, issuer = %config.backend.oauth.issuer, "configuration is valid");
    if check_only {
        return Ok(());
    }
    let usage = usage.expect("set unless check_only");
    serve(config, backend, purgeable, metrics, usage, begun).await
}

async fn serve(
    config: ServerConfig,
    backend: Backend,
    purgeable: Purgeable,
    metrics: Option<Arc<Metrics>>,
    usage: ServeUsage,
    begun: std::time::Instant,
) -> Result<(), Failure> {
    if !matches!(purgeable, Purgeable::None) {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                match &purgeable {
                    Purgeable::None => {}
                    Purgeable::Memory(store) => store.purge_expired(),
                    #[cfg(feature = "postgres")]
                    Purgeable::Postgres(store) => {
                        if let Err(e) = store.purge_expired().await {
                            tracing::warn!(error = %e, "purge of expired PostgreSQL entries failed");
                        }
                    }
                }
            }
        });
    }
    let mut app = usage.layer(backend.router());
    let mut forward_auth = backend.forward_auth_router();
    if let Some(m) = &metrics {
        forward_auth = forward_auth.map(|router| {
            let mw = m.clone();
            router.layer(axum::middleware::from_fn(move |req, next| mw.clone().middleware(req, next)))
        });
        let mw = m.clone();
        app = app.layer(axum::middleware::from_fn(move |req, next| mw.clone().middleware(req, next)));
        let addr = config.telemetry.metrics.listen;
        let router = m.clone().router();
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| Failure::new("listen", format!("cannot bind metrics listener {addr}: {e}")))?;
        tracing::info!(%addr, "metrics endpoint listening");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                tracing::error!(error = %e, "metrics server failed");
            }
        });
    }
    let addr = config.server.listen;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Failure::new("listen", format!("cannot bind {addr}: {e}")))?;
    tracing::info!(%addr, "baffao listening");
    let forward_auth = match forward_auth {
        Some(router) => {
            let addr = config.server.forward_auth_listen;
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| Failure::new("listen", format!("cannot bind forward-auth listener {addr}: {e}")))?;
            tracing::info!(%addr, "forward authentication listening; only the reverse proxy must reach it");
            Some((listener, router))
        }
        None => None,
    };
    usage.started(begun.elapsed());
    let public = async {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown_signal())
            .await
    };
    let private = async {
        let Some((listener, router)) = forward_auth else { return Ok(()) };
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown_signal())
            .await
    };
    let served = tokio::try_join!(public, private).map(|_| ()).map_err(fail("serve"));
    usage.stopped();
    served
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down");
}
