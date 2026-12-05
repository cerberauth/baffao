//! Logging, Prometheus metrics and (feature `otel`) OTLP trace export.
//!
//! Redaction: request spans only carry the method and path (never query strings, which
//! contain `code` / `state` on the callback), headers are never logged, and security
//! events only carry hashed session identifiers.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use baffao_backend::baffao_core::events::{AuditEvent, AuditSink, EventContext};
use prometheus::{Encoder, HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry, TextEncoder};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::config::{LogFormat, TelemetrySettings};

/// Keeps telemetry pipelines alive; flushes on drop.
pub struct TelemetryGuard {
    #[cfg(feature = "otel")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        #[cfg(feature = "otel")]
        if let Some(p) = self.provider.take() {
            let _ = p.shutdown();
        }
    }
}

/// Installs the global `tracing` subscriber.
pub fn init(settings: &TelemetrySettings) -> TelemetryGuard {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&settings.log_level));
    let fmt = match settings.log_format {
        LogFormat::Json => tracing_subscriber::fmt::layer().json().with_current_span(true).boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer().boxed(),
    };
    let registry = tracing_subscriber::registry().with(filter).with(fmt);

    #[cfg(feature = "otel")]
    {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_otlp::WithExportConfig;
        if let Some(endpoint) = &settings.otlp.endpoint {
            let exporter = opentelemetry_otlp::SpanExporter::builder().with_http().with_endpoint(endpoint).build();
            match exporter {
                Ok(exporter) => {
                    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
                        .with_batch_exporter(exporter)
                        .with_resource(
                            opentelemetry_sdk::Resource::builder()
                                .with_service_name(settings.otlp.service_name.clone())
                                .build(),
                        )
                        .build();
                    let tracer = provider.tracer("baffao");
                    registry.with(tracing_opentelemetry::layer().with_tracer(tracer)).init();
                    return TelemetryGuard { provider: Some(provider) };
                }
                Err(e) => eprintln!("OTLP exporter disabled: {e}"),
            }
        }
        registry.init();
        TelemetryGuard { provider: None }
    }
    #[cfg(not(feature = "otel"))]
    {
        if settings.otlp.endpoint.is_some() {
            eprintln!("telemetry.otlp.endpoint is set but baffao-server was built without the `otel` feature");
        }
        registry.init();
        TelemetryGuard {}
    }
}

/// Prometheus metrics.
#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    requests: IntCounterVec,
    duration: HistogramVec,
    events: IntCounterVec,
}

impl Metrics {
    /// Registers the metrics.
    pub fn new() -> Self {
        let registry = Registry::new_custom(Some("baffao".into()), None).expect("registry");
        let requests = IntCounterVec::new(Opts::new("http_requests_total", "HTTP requests"), &["method", "status"])
            .expect("metric");
        let duration =
            HistogramVec::new(HistogramOpts::new("http_request_duration_seconds", "HTTP request latency"), &["method"])
                .expect("metric");
        let events = IntCounterVec::new(Opts::new("events_total", "Security events"), &["event"]).expect("metric");
        registry.register(Box::new(requests.clone())).expect("register");
        registry.register(Box::new(duration.clone())).expect("register");
        registry.register(Box::new(events.clone())).expect("register");
        Self { registry, requests, duration, events }
    }

    /// Text exposition.
    pub fn render(&self) -> String {
        let mut buf = Vec::new();
        TextEncoder::new().encode(&self.registry.gather(), &mut buf).expect("encode");
        String::from_utf8(buf).unwrap_or_default()
    }

    /// Router serving `/metrics`.
    pub fn router(self: Arc<Self>) -> axum::Router {
        axum::Router::new().route(
            "/metrics",
            axum::routing::get(move || {
                let m = self.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")], m.render()) }
            }),
        )
    }

    /// HTTP middleware recording request count and latency (method and status only, to
    /// bound cardinality).
    pub async fn middleware(self: Arc<Self>, req: Request, next: Next) -> Response {
        let method = req.method().as_str().to_owned();
        let start = Instant::now();
        let resp = next.run(req).await;
        self.requests.with_label_values(&[method.as_str(), resp.status().as_str()]).inc();
        self.duration.with_label_values(&[method.as_str()]).observe(start.elapsed().as_secs_f64());
        resp
    }
}

#[async_trait::async_trait]
impl AuditSink for Metrics {
    async fn record(&self, event: &AuditEvent, _: &EventContext) {
        self.events.with_label_values(&[event.kind()]).inc();
    }
}
