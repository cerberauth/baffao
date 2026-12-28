//! Forward authentication (Nginx `auth_request`, Traefik `forwardAuth`).

mod common;

use axum::http::{header, Method, StatusCode};
use common::{base_config, build, try_build, Client, MockAs, MockRs, Resp, CSRF, ORIGIN};
use serde_json::{json, Value};

const NAVIGATION: (&str, &str) = ("sec-fetch-mode", "navigate");

fn config(mock: &MockAs, rs: &MockRs) -> Value {
    let mut config = base_config(mock, rs);
    config["proxy"] = json!({});
    config["oauth"]["return_to_allowed_paths"] = json!(["/"]);
    config["forward_auth"] = json!({
        "identity_headers": {"claims": ["name"]},
        "access_token_routes": [{"prefix": "/api", "scopes": ["orders"], "resource": "https://orders.example"}]
    });
    config
}

/// The browser's session on the public router, and the proxy asking the private one.
struct Proxy {
    browser: Client,
    proxy: Client,
}

impl Proxy {
    async fn start(config: Value) -> Self {
        let backend = build(config).await;
        let mut proxy = Client::new(&backend);
        proxy.app = backend.forward_auth_router().expect("forward_auth is configured");
        Self { browser: Client::new(&backend), proxy }
    }

    async fn login(&mut self, mock: &MockAs) {
        self.browser.login(mock).await;
        self.proxy.jar = self.browser.jar.clone();
    }

    async fn ask(&mut self, endpoint: &str, method: &str, uri: &str, headers: &[(&str, &str)]) -> Resp {
        let mut all = vec![("x-forwarded-method", method), ("x-forwarded-uri", uri)];
        all.extend_from_slice(headers);
        self.proxy.send(Method::GET, endpoint, &all, None).await
    }
}

fn header_of<'a>(r: &'a Resp, name: &str) -> Option<&'a str> {
    r.headers.get(name).map(|v| v.to_str().unwrap())
}

#[tokio::test]
async fn anonymous_requests_are_challenged() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut p = Proxy::start(config(&mock, &rs)).await;
    let login = format!("{ORIGIN}/baffao/auth/login?return_to=%2Fpage%3Fa%3D1");

    // Traefik relays the redirect; it must be absolute, or it resolves against this listener.
    let r = p.ask("/forward-auth", "GET", "/page?a=1", &[NAVIGATION]).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    assert_eq!(header_of(&r, "location"), Some(login.as_str()));

    // Nginx only understands 401: it redirects to the `Location` itself.
    let r = p.ask("/auth-request", "GET", "/page?a=1", &[NAVIGATION]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert_eq!(header_of(&r, "location"), Some(login.as_str()));

    for endpoint in ["/forward-auth", "/auth-request"] {
        let r = p.ask(endpoint, "GET", "/api/x", &[]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
        assert_eq!(header_of(&r, "location"), None);
        assert_eq!(header_of(&r, "authorization"), None);
        assert_eq!(header_of(&r, "cache-control"), Some("no-store"));
    }
}

#[tokio::test]
async fn session_gets_identity_and_token_on_listed_paths() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut p = Proxy::start(config(&mock, &rs)).await;
    p.login(&mock).await;
    let spoofed: &[(&str, &str)] = &[("authorization", "Bearer forged"), ("x-baffao-sub", "mallory")];

    let r = p.ask("/auth-request", "GET", "/page", spoofed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let sub = header_of(&r, "x-baffao-sub").expect("subject").to_owned();
    assert_ne!(sub, "mallory");
    assert!(header_of(&r, "x-baffao-name").is_some());
    assert_eq!(header_of(&r, "authorization"), None, "no token outside access_token_routes");
    assert_eq!(header_of(&r, "cookie"), None, "forward_cookies is off");

    let r = p.ask("/forward-auth", "GET", "/api/orders?page=2", spoofed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let token = header_of(&r, "authorization").and_then(|a| a.strip_prefix("Bearer ")).expect("token");
    let issued = mock.introspect(token).expect("token of the authorization server");
    assert_eq!(issued.scope, "orders");
    assert_eq!(issued.resource.as_deref(), Some("https://orders.example"));
}

#[tokio::test]
async fn baffao_cookies_are_never_forwarded() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut config = config(&mock, &rs);
    config["forward_auth"]["forward_cookies"] = json!(true);
    let mut p = Proxy::start(config).await;
    p.login(&mock).await;
    p.proxy.jar.0.insert("theme".into(), "dark".into());

    let r = p.ask("/forward-auth", "GET", "/page", &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(header_of(&r, "cookie"), Some("theme=dark"));
}

#[tokio::test]
async fn unsafe_and_malformed_requests_are_refused() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut p = Proxy::start(config(&mock, &rs)).await;
    p.login(&mock).await;

    let r = p.ask("/forward-auth", "POST", "/api/x", &[("origin", "https://evil.example")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let r = p.ask("/auth-request", "DELETE", "/api/x", &[("sec-fetch-site", "cross-site")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let r = p.ask("/forward-auth", "POST", "/api/x", &[("origin", ORIGIN)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // The original request must be described exactly once.
    let r = p.proxy.send(Method::GET, "/forward-auth", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = p.ask("/forward-auth", "POST", "/api/x", &[("x-forwarded-method", "GET")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    for uri in ["/public/../api/x", "/public/%2e%2e/api/x", "http://evil.example/api"] {
        let r = p.ask("/forward-auth", "GET", uri, &[]).await;
        assert!(r.status.is_client_error(), "{uri}: {}", r.status);
        assert_eq!(header_of(&r, "authorization"), None, "{uri}");
    }
}

#[tokio::test]
async fn public_router_does_not_answer() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut p = Proxy::start(config(&mock, &rs)).await;
    p.login(&mock).await;
    for uri in ["/forward-auth", "/auth-request", "/baffao/forward-auth", "/baffao/auth-request"] {
        let headers = [("x-forwarded-method", "GET"), ("x-forwarded-uri", "/api/x")];
        let r = p.browser.send(Method::GET, uri, &headers, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(r.headers.get(header::AUTHORIZATION).is_none());
    }
}

#[tokio::test]
async fn identity_jwt_and_its_keys() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let mut config = config(&mock, &rs);
    config["forward_auth"]["identity_jwt"] = json!({"audience": "https://app.example.com"});
    let mut p = Proxy::start(config).await;
    p.login(&mock).await;

    let r = p.ask("/forward-auth", "GET", "/page", &[]).await;
    assert_eq!(header_of(&r, "x-baffao-identity").expect("identity JWT").split('.').count(), 3);
    let r = p.browser.get("/baffao/jwks.json").await;
    assert_eq!(r.body["keys"].as_array().map(Vec::len), Some(1), "{}", r.text);
}

#[tokio::test]
async fn invalid_settings_are_rejected() {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    for (pointer, value, expected) in [
        ("/mode", json!("session"), "session mode"),
        ("/session", json!({"mode": "cookie"}), "session.mode"),
        ("/forward_auth/identity_jwt", json!({}), "audience"),
        ("/forward_auth/access_token_routes", json!([{"prefix": "/api", "scopes": ["admin"]}]), "subset"),
        ("/forward_auth/access_token_routes", json!([{"prefix": "api"}]), "absolute path"),
    ] {
        let mut config = config(&mock, &rs);
        config["upstream"] = json!({"url": "http://127.0.0.1:1"});
        match pointer.rsplit_once('/').unwrap() {
            ("", key) => config[key] = value,
            (parent, key) => config.pointer_mut(parent).unwrap()[key] = value,
        }
        let Err(error) = try_build(config, |b| b).await else { panic!("{pointer} was accepted") };
        assert!(error.to_string().contains(expected), "{pointer}: {error}");
    }

    // Without forward_auth there is no private router.
    assert!(build(base_config(&mock, &rs)).await.forward_auth_router().is_none());
}
