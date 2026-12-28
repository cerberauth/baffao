//! Anonymous usage analytics, sent to Argvio by official release builds only.

use std::ffi::OsString;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use argvio::{
    chain_providers, Client, CounterHandle, DurationHandle, EnvConsentProvider, ErrorCategory, MetricOptions,
    OperationKind, Outcome, ServiceOptions, StaticProvider, Tier, Unit, ValueHandle,
};
use argvio_clap::{Classification, Telemetry};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use baffao_backend::baffao_core::events::{AuditEvent, AuditSink, EventContext};
use baffao_backend::config::SessionMode;
use baffao_backend::Mode;
use clap::{ArgMatches, Command};

use crate::config::{ServerConfig, StorageKind};
use crate::failure::Failure;

const API_KEY: &str = match option_env!("ARGVIO_API_KEY") {
    Some(key) => key,
    None => "",
};
const ENDPOINT: &str = "https://telemetry.cerberauth.com";
const TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_BASE_PATH: &str = "/baffao";

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

pub struct Usage {
    client: Client,
    telemetry: Telemetry,
}

impl Usage {
    pub fn new(root: Command) -> Self {
        argvio::mark_process_start();
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let mut builder = argvio_clap::client_builder(&root, API_KEY)
            .endpoint(ENDPOINT)
            .http_transport()
            .disable_otel_env_fallback()
            .export_timeout(TIMEOUT)
            .shutdown_timeout(TIMEOUT)
            .consent_provider(chain_providers(vec![
                Box::new(EnvConsentProvider),
                Box::new(StaticProvider(Tier::Basic)),
            ]));
        if !enabled(API_KEY, &args) {
            builder = builder.disabled();
        }
        let client = builder.build();
        let telemetry = Telemetry::new(root, &client).service("serve");
        Self { client, telemetry }
    }

    pub fn parse(&self) -> ArgMatches {
        let args: Vec<OsString> = std::env::args_os().collect();
        let matches = self.telemetry.get_matches_from(args.clone());
        if matches.subcommand().is_some() {
            return matches;
        }
        self.telemetry.get_matches_from(args.into_iter().chain([OsString::from("serve")]))
    }

    pub fn run(
        &self,
        matches: &ArgMatches,
        config: Option<&ServerConfig>,
        handler: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.telemetry.clone().service_options(service_options(config)).run_classified(matches, |_| handler(), classify)
    }

    pub fn serve(&self, config: &ServerConfig) -> ServeUsage {
        ServeUsage::new(&self.client, config)
    }

    pub fn finish(self) {
        let _ = self.client.shutdown();
    }
}

fn enabled(api_key: &str, args: &[OsString]) -> bool {
    !api_key.is_empty() && !args.iter().any(|a| a == "--sqa-opt-out" || a == "healthcheck")
}

fn classify(failure: &Failure) -> Classification {
    let category = match failure.reason {
        "config" | "secrets" => ErrorCategory::Validation,
        "schema" => ErrorCategory::User,
        "storage" | "listen" | "serve" | "unhealthy" => ErrorCategory::Network,
        "migrate" => ErrorCategory::Internal,
        _ => ErrorCategory::Unknown,
    };
    Classification { category, reason: Some(failure.reason) }
}

static IN_FLIGHT: AtomicI64 = AtomicI64::new(0);

struct Traits {
    storage: &'static str,
    mode: &'static str,
    session: &'static str,
    features: [(&'static str, bool); 8],
}

impl Traits {
    fn of(config: &ServerConfig) -> Self {
        let backend = &config.backend;
        Self {
            storage: match config.storage.kind {
                StorageKind::Memory => "memory",
                StorageKind::Redis => "redis",
                StorageKind::Postgres => "postgres",
            },
            mode: match backend.mode {
                Mode::Bff => "bff",
                Mode::Tmb => "tmb",
                Mode::Session => "session",
            },
            session: match backend.session.mode {
                SessionMode::Server => "server",
                SessionMode::Cookie => "cookie",
            },
            features: [
                ("serve.dev-mode", backend.dev_mode),
                ("serve.custom-base-path", backend.base_path != DEFAULT_BASE_PATH),
                ("serve.static-files", backend.static_files.is_some()),
                ("serve.cors", !backend.cors.allowed_origins.is_empty()),
                ("serve.backchannel-logout", backend.oauth.backchannel_logout),
                ("serve.identity-jwt", backend.upstream.as_ref().is_some_and(|u| u.identity_jwt.is_some())),
                ("serve.prometheus-metrics", config.telemetry.metrics.enabled),
                ("serve.otlp-export", config.telemetry.otlp.endpoint.is_some()),
            ],
        }
    }

    fn settings(&self) -> Vec<(&'static str, &'static str)> {
        let mut settings = vec![("storage", self.storage), ("mode", self.mode), ("session", self.session)];
        settings.extend(
            self.features.iter().map(|(name, on)| (name.trim_start_matches("serve."), if *on { "on" } else { "off" })),
        );
        settings
    }
}

fn service_options(config: Option<&ServerConfig>) -> ServiceOptions {
    let options = ServiceOptions::default()
        .gauge("baffao.requests-in-flight", Unit::Count, || IN_FLIGHT.load(Ordering::Relaxed).max(0) as f64);
    match config {
        Some(config) => Traits::of(config).settings().into_iter().fold(options, |o, (k, v)| o.setting(k, v)),
        None => options,
    }
}

struct Inflight<'a> {
    client: &'a Client,
    name: String,
    start: Instant,
    finished: bool,
}

impl<'a> Inflight<'a> {
    fn enter(client: &'a Client, name: String) -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
        Self { client, name, start: Instant::now(), finished: false }
    }

    fn finish(mut self, status: u16) {
        self.finished = true;
        self.client.record_operation(
            &self.name,
            OperationKind::Http,
            Outcome::for_http_status(status),
            self.start.elapsed(),
        );
    }
}

impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
        if !self.finished {
            self.client.record_operation(&self.name, OperationKind::Http, Outcome::Canceled, self.start.elapsed());
        }
    }
}

fn operation_name(method: &str, endpoint: &str) -> String {
    let route = match endpoint {
        "login" => "/auth/login",
        "callback" => "/auth/callback",
        "check" => "/auth/check",
        "logout" => "/auth/logout",
        "token" => "/auth/token",
        "backchannel-logout" => "/auth/backchannel-logout",
        "login-method" => "/auth/login/{method}",
        "proxy" => "/proxy/*",
        "client" => "/.well-known/baffao.js",
        "jwks" => "/jwks.json",
        "upstream" => "/upstream/*",
        "static" => "/static/*",
        "healthz" => "/healthz",
        _ => return "unmatched".to_owned(),
    };
    format!("{} {route}", method.to_ascii_uppercase())
}

struct Layout {
    mode: Mode,
    base_path: String,
    proxy_path: String,
    static_files: bool,
}

struct Shared {
    client: Client,
    layout: Layout,
    storage: &'static str,
    mode: &'static str,
    session: &'static str,
    started_at: Instant,
    requests_seen: AtomicU64,
    started: CounterHandle,
    startup: DurationHandle,
    uptime: DurationHandle,
    requests_per_run: ValueHandle,
    requests: CounterHandle,
    request: DurationHandle,
    errors: CounterHandle,
    events: CounterHandle,
    features: Vec<&'static str>,
}

#[derive(Clone)]
pub struct ServeUsage {
    shared: Arc<Shared>,
}

impl ServeUsage {
    fn new(client: &Client, config: &ServerConfig) -> Self {
        let traits = Traits::of(config);
        let backend = &config.backend;
        let (storage, mode, session) = (traits.storage, traits.mode, traits.session);
        let features = traits.features.into_iter().filter_map(|(name, on)| on.then_some(name)).collect();
        let dims = |keys: &[&str]| MetricOptions::new().dims(keys.iter().copied());

        Self {
            shared: Arc::new(Shared {
                client: client.clone(),
                layout: Layout {
                    mode: backend.mode,
                    base_path: backend.base_path.clone(),
                    proxy_path: backend.proxy.path.clone(),
                    static_files: backend.static_files.is_some(),
                },
                storage,
                mode,
                session,
                started_at: Instant::now(),
                requests_seen: AtomicU64::new(0),
                started: client.counter("serve.started", dims(&["mode", "storage", "session"])),
                startup: client.duration("serve.startup", dims(&["storage"])),
                uptime: client.duration("serve.uptime", dims(&["storage"])),
                requests_per_run: client.value("serve.requests_per_run", MetricOptions::new()),
                requests: client.counter("baffao.requests", dims(&["endpoint", "method", "status"])),
                request: client.duration("baffao.request", dims(&["endpoint", "method"])),
                errors: client.counter("baffao.errors", dims(&["endpoint", "code"])),
                events: client.counter("baffao.events", dims(&["event"])),
                features,
            }),
        }
    }

    pub fn sink(&self) -> Option<Arc<dyn AuditSink>> {
        Some(Arc::new(self.clone()))
    }

    pub fn layer(&self, app: Router) -> Router {
        let usage = self.clone();
        app.layer(axum::middleware::from_fn(move |req: Request, next: Next| {
            let usage = usage.clone();
            async move { usage.track(req, next).await }
        }))
    }

    pub fn started(&self, startup: Duration) {
        let s = &self.shared;
        s.started.add(1, &[s.mode, s.storage, s.session]);
        s.startup.record(startup, &[s.storage]);
        for feature in &s.features {
            s.client.record_feature_activated(feature);
        }
    }

    pub fn stopped(&self) {
        let s = &self.shared;
        s.requests_per_run.record(s.requests_seen.load(Ordering::Relaxed) as f64, &[]);
        s.uptime.record(s.started_at.elapsed(), &[s.storage]);
    }

    async fn track(&self, req: Request, next: Next) -> Response {
        let s = &self.shared;
        let endpoint = endpoint_of(req.uri().path(), &s.layout);
        let method = method_label(req.method().as_str());
        let start = Instant::now();
        let operation = Inflight::enter(&s.client, operation_name(method, endpoint));
        let response = next.run(req).await;
        let status = response.status().as_u16();
        operation.finish(status);

        s.requests_seen.fetch_add(1, Ordering::Relaxed);
        s.requests.add(1, &[endpoint, method, status_class(status)]);
        s.request.record(start.elapsed(), &[endpoint, method]);
        if status >= 400 {
            s.errors.add(1, &[endpoint, error_code(status)]);
        }
        response
    }
}

#[async_trait::async_trait]
impl AuditSink for ServeUsage {
    async fn record(&self, event: &AuditEvent, _: &EventContext) {
        self.shared.events.add(1, &[event.kind()]);
    }
}

fn endpoint_of(path: &str, layout: &Layout) -> &'static str {
    if path == "/healthz" {
        return "healthz";
    }
    let rest = match path.strip_prefix(layout.base_path.as_str()) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
        _ => return fallback_endpoint(layout),
    };
    if let Some(auth) = rest.strip_prefix("/auth/") {
        return match auth {
            "login" => "login",
            "callback" => "callback",
            "check" => "check",
            "logout" => "logout",
            "token" => "token",
            "backchannel-logout" => "backchannel-logout",
            _ if auth.starts_with("login/") => "login-method",
            _ => "other",
        };
    }
    if rest == "/.well-known/baffao.js" {
        return "client";
    }
    match layout.mode {
        Mode::Bff if is_under(rest, &layout.proxy_path) => "proxy",
        Mode::Session if rest == "/jwks.json" => "jwks",
        _ => fallback_endpoint(layout),
    }
}

fn is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn fallback_endpoint(layout: &Layout) -> &'static str {
    match (layout.mode, layout.static_files) {
        (Mode::Session, _) => "upstream",
        (_, true) => "static",
        _ => "other",
    }
}

fn method_label(method: &str) -> &'static str {
    let lower = method.to_ascii_lowercase();
    METHODS.into_iter().find(|m| *m == lower).unwrap_or("other")
}

fn status_class(status: u16) -> &'static str {
    match status {
        500.. => "5xx",
        400.. => "4xx",
        300.. => "3xx",
        _ => "2xx",
    }
}

fn error_code(status: u16) -> &'static str {
    match status {
        400 => "400",
        401 => "401",
        403 => "403",
        404 => "404",
        405 => "405",
        409 => "409",
        413 => "413",
        415 => "415",
        429 => "429",
        500 => "500",
        502 => "502",
        503 => "503",
        504 => "504",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(mode: Mode, static_files: bool) -> Layout {
        Layout { mode, base_path: "/baffao".into(), proxy_path: "/api".into(), static_files }
    }

    #[test]
    fn disabled_without_key_or_when_opted_out() {
        let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(!enabled("", &args(&["serve"])));
        assert!(enabled("key", &args(&["serve"])));
        assert!(enabled("key", &[]));
        assert!(!enabled("key", &args(&["serve", "--sqa-opt-out"])));
        assert!(!enabled("key", &args(&["healthcheck"])));
    }

    #[test]
    fn auth_endpoints_are_named_and_login_methods_are_not() {
        let l = layout(Mode::Bff, false);
        assert_eq!(endpoint_of("/baffao/auth/login", &l), "login");
        assert_eq!(endpoint_of("/baffao/auth/callback", &l), "callback");
        assert_eq!(endpoint_of("/baffao/auth/login/acme-sso", &l), "login-method");
        assert_eq!(endpoint_of("/baffao/auth/unknown", &l), "other");
        assert_eq!(endpoint_of("/baffao/.well-known/baffao.js", &l), "client");
        assert_eq!(endpoint_of("/healthz", &l), "healthz");
    }

    #[test]
    fn proxy_paths_never_leak_into_the_endpoint() {
        let l = layout(Mode::Bff, true);
        assert_eq!(endpoint_of("/baffao/api", &l), "proxy");
        assert_eq!(endpoint_of("/baffao/api/orders/42", &l), "proxy");
        assert_eq!(endpoint_of("/baffao/apix", &l), "static");
        assert_eq!(endpoint_of("/index.html", &l), "static");
        assert_eq!(endpoint_of("/other", &layout(Mode::Tmb, false)), "other");
    }

    #[test]
    fn session_mode_forwards_everything_else_to_the_upstream() {
        let l = layout(Mode::Session, false);
        assert_eq!(endpoint_of("/baffao/jwks.json", &l), "jwks");
        assert_eq!(endpoint_of("/dashboard/secret-id", &l), "upstream");
    }

    #[test]
    fn labels_come_from_fixed_lists() {
        assert_eq!(method_label("GET"), "get");
        assert_eq!(method_label("PROPFIND"), "other");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(302), "3xx");
        assert_eq!(status_class(404), "4xx");
        assert_eq!(status_class(503), "5xx");
        assert_eq!(error_code(429), "429");
        assert_eq!(error_code(418), "other");
        for code in [400, 401, 403, 404, 405, 409, 413, 415, 429, 500, 502, 503, 504] {
            assert_eq!(error_code(code), code.to_string());
        }
    }

    #[test]
    fn operation_names_are_route_templates_the_server_accepts() {
        for endpoint in [
            "login",
            "callback",
            "check",
            "logout",
            "token",
            "backchannel-logout",
            "login-method",
            "proxy",
            "jwks",
            "upstream",
            "static",
            "healthz",
            "other",
        ] {
            for method in ["get", "post", "other"] {
                let name = operation_name(method, endpoint);
                assert!(argvio::is_valid_operation_name(&name), "{name}");
            }
        }
        assert_eq!(operation_name("get", "login-method"), "GET /auth/login/{method}");
        assert_eq!(operation_name("other", "proxy"), "OTHER /proxy/*");
        assert_eq!(operation_name("get", "other"), "unmatched");
    }

    #[test]
    fn settings_are_fixed_identifiers() {
        let raw = serde_json::from_str(include_str!("../../config/default.json")).unwrap();
        let config = ServerConfig::from_value(raw).unwrap();
        let settings = Traits::of(&config).settings();
        assert!(settings.contains(&("storage", "memory")));
        assert!(settings.contains(&("dev-mode", "off")));
        for (key, value) in settings {
            for part in [key, value] {
                assert!(
                    part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c)),
                    "{part}"
                );
            }
        }
    }

    #[test]
    fn in_flight_requests_are_counted_while_a_request_runs() {
        let client = argvio::ClientBuilder::new("key", "baffao-server", "test").disabled().build();
        let before = IN_FLIGHT.load(Ordering::Relaxed);
        let first = Inflight::enter(&client, "GET /healthz".into());
        let second = Inflight::enter(&client, "unmatched".into());
        assert_eq!(IN_FLIGHT.load(Ordering::Relaxed), before + 2);
        first.finish(200);
        drop(second);
        assert_eq!(IN_FLIGHT.load(Ordering::Relaxed), before);
    }

    #[test]
    fn failures_carry_a_fixed_reason() {
        let c = classify(&Failure::new("storage", "connection refused to db.internal"));
        assert_eq!(c.reason, Some("storage"));
        assert_eq!(c.category, ErrorCategory::Network);
        assert_eq!(classify(&Failure::new("backend", "x")).category, ErrorCategory::Unknown);
    }
}
