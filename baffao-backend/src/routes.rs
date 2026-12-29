//! Router assembly and HTTP hardening layers.

use std::time::Duration;

use axum::extract::Request;
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn, from_fn_with_state, Next};
use axum::routing::{any, get, post};
use axum::Router;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::client_ip::client_ip_middleware;
use crate::config::Mode;
use crate::forward_auth;
use crate::handlers::{self, auth, client, tmb};
use crate::middleware::csrf::{csrf_bootstrap, csrf_strict};
use crate::middleware::policy::policy_middleware;
use crate::proxy::proxy;
use crate::session_proxy;
use crate::state::Backend;

fn hv(s: &'static str) -> HeaderValue {
    HeaderValue::from_static(s)
}

/// Router of the forward-authentication listener, which only the reverse proxy may reach:
/// its responses carry access tokens.
pub(crate) fn forward_auth_router(b: Backend) -> Option<Router> {
    b.config().forward_auth.as_ref()?;
    let timeout = Duration::from_secs(b.config().http.request_timeout_secs);
    Some(
        Router::new()
            .route("/forward-auth", any(forward_auth::forward_auth))
            .route("/auth-request", any(forward_auth::auth_request))
            .route("/healthz", get(handlers::health))
            .with_state(b.clone())
            .layer(from_fn_with_state(b.clone(), policy_middleware))
            .layer(from_fn_with_state(b, client_ip_middleware))
            .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, hv("no-store")))
            .layer(SetResponseHeaderLayer::if_not_present(header::X_CONTENT_TYPE_OPTIONS, hv("nosniff")))
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, timeout))
            .layer(TraceLayer::new_for_http().make_span_with(
                |req: &Request| tracing::info_span!("forward_auth", method = %req.method(), path = %req.uri().path()),
            )),
    )
}

pub(crate) fn router(b: Backend) -> Router {
    let cfg = b.config().clone();
    let base = cfg.base_path.clone();

    // Auth endpoints: never cacheable, no referrer (the callback URL carries the code).
    let mut auth_routes = Router::new()
        .route("/login", get(auth::login))
        .route("/callback", get(auth::callback))
        .merge(
            Router::new().route("/check", get(auth::check)).route_layer(from_fn_with_state(b.clone(), csrf_bootstrap)),
        )
        .merge(
            Router::new().route("/logout", post(auth::logout)).route_layer(from_fn_with_state(b.clone(), csrf_strict)),
        );
    if cfg.mode == Mode::Tmb {
        auth_routes = auth_routes.merge(
            Router::new().route("/token", post(tmb::token)).route_layer(from_fn_with_state(b.clone(), csrf_strict)),
        );
    }
    if cfg.oauth.backchannel_logout {
        // Server-to-server from the OP: authenticated by the signed logout token, no CSRF.
        auth_routes = auth_routes.route("/backchannel-logout", post(auth::backchannel_logout));
    }
    for method in &b.inner.login_methods {
        let path = format!("/login/{}", method.name());
        let r = method.router(b.clone()).route_layer(from_fn_with_state(b.clone(), csrf_strict));
        auth_routes = auth_routes.nest_service(&path, r);
    }
    let auth_routes = auth_routes
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, hv("no-store")))
        .layer(SetResponseHeaderLayer::overriding(header::PRAGMA, hv("no-cache")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, hv("no-referrer")))
        .layer(RequestBodyLimitLayer::new(cfg.http.request_body_limit_bytes));

    let mut app = Router::new().nest(&format!("{base}/auth"), auth_routes);

    if cfg.mode == Mode::Bff {
        let api = Router::new()
            .route("/", any(proxy))
            .route("/{*path}", any(proxy))
            .route_layer(from_fn_with_state(b.clone(), csrf_strict))
            .layer(RequestBodyLimitLayer::new(cfg.proxy.max_request_body_bytes));
        app = app.nest(&format!("{base}{}", cfg.proxy.path), api);
    }

    app = app
        .route("/healthz", get(handlers::health))
        .route(&format!("{base}/.well-known/baffao.js"), get(client::client_js));

    if cfg.identity_jwt().is_some() {
        app = app.route(&format!("{base}/jwks.json"), get(session_proxy::jwks));
    }

    if cfg.mode == Mode::Session {
        // Everything else goes to the upstream application.
        app = app
            .fallback(session_proxy::upstream_proxy)
            .layer(RequestBodyLimitLayer::new(cfg.proxy.max_request_body_bytes));
    }

    if let Some(sf) = &cfg.static_files {
        let dir = ServeDir::new(&sf.path);
        let mut headers: Vec<(HeaderName, HeaderValue)> = vec![
            (header::X_FRAME_OPTIONS, hv("DENY")),
            (header::REFERRER_POLICY, hv("strict-origin-when-cross-origin")),
        ];
        if let Some(csp) = &sf.content_security_policy {
            headers.push((header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(csp).expect("validated")));
        }
        for (k, v) in &sf.headers {
            headers.push((
                HeaderName::from_bytes(k.as_bytes()).expect("validated"),
                HeaderValue::from_str(v).expect("validated"),
            ));
        }
        let static_router: Router = if sf.spa_fallback {
            let index = std::path::Path::new(&sf.path).join("index.html");
            Router::new().fallback_service(dir.fallback(ServeFile::new(index)))
        } else {
            Router::new().fallback_service(dir)
        };
        let static_router = static_router.layer(from_fn(move |req: Request, next: Next| {
            let headers = headers.clone();
            async move {
                let mut resp = next.run(req).await;
                for (k, v) in headers {
                    resp.headers_mut().insert(k, v);
                }
                resp
            }
        }));
        app = app.fallback_service(static_router);
    }

    // Outermost first: trace → timeout → nosniff → client IP → policies → CORS → routes.
    let mut app = app.with_state(b.clone());
    if !cfg.cors.allowed_origins.is_empty() {
        let origins: Vec<HeaderValue> =
            cfg.cors.allowed_origins.iter().map(|o| HeaderValue::from_str(o).expect("validated")).collect();
        let csrf_header = HeaderName::from_bytes(cfg.csrf.header_name.as_bytes()).expect("validated");
        app = app.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_credentials(true)
                .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT, header::ACCEPT_LANGUAGE, csrf_header])
                .max_age(Duration::from_secs(cfg.cors.max_age_secs)),
        );
    }
    app.layer(from_fn_with_state(b.clone(), policy_middleware))
        .layer(from_fn_with_state(b.clone(), client_ip_middleware))
        .layer(SetResponseHeaderLayer::if_not_present(header::X_CONTENT_TYPE_OPTIONS, hv("nosniff")))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            Duration::from_secs(cfg.http.request_timeout_secs),
        ))
        .layer(
            // Log the path only: query strings (e.g. `code` and `state` on the callback)
            // and headers (cookies, tokens) are never logged.
            TraceLayer::new_for_http().make_span_with(
                |req: &Request| tracing::info_span!("http", method = %req.method(), path = %req.uri().path()),
            ),
        )
}
