#![allow(dead_code)]

#[path = "../../../baffao-core/tests/common/mock_as.rs"]
pub mod mock_as;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use baffao_backend::baffao_core::secret::SecretString;
use baffao_backend::{Backend, BackendBuilder, BackendConfig};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

pub use mock_as::{MockAs, CLIENT_ID, CLIENT_SECRET};

pub const ORIGIN: &str = "http://app.test";
pub const CSRF: (&str, &str) = ("x-baffao-csrf", "1");

/// Mock resource server: validates bearer tokens against the mock AS and echoes the
/// request.
#[derive(Clone)]
pub struct MockRs {
    pub addr: SocketAddr,
    pub calls: Arc<Mutex<Vec<Value>>>,
}

impl MockRs {
    pub async fn start(mock_as: MockAs) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().fallback(any(rs_handler)).with_state((mock_as, calls.clone()));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { addr, calls }
    }

    pub fn last(&self) -> Value {
        self.calls.lock().unwrap().last().cloned().unwrap_or(Value::Null)
    }

    pub fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

async fn rs_handler(State((mock, calls)): State<(MockAs, Arc<Mutex<Vec<Value>>>)>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let headers: HashMap<String, String> =
        parts.headers.iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned())).collect();
    let token = headers.get("authorization").and_then(|a| a.strip_prefix("Bearer ")).map(str::to_owned);
    let issued = token.as_deref().and_then(|t| mock.introspect(t));
    let record = json!({
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query(),
        "headers": headers,
        "token": token,
        "scope": issued.as_ref().map(|i| i.scope.clone()),
        "resource": issued.as_ref().and_then(|i| i.resource.clone()),
        "body_len": body.len(),
    });
    calls.lock().unwrap().push(record.clone());
    if issued.is_none() {
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", "Bearer error=\"invalid_token\"")]).into_response();
    }
    if parts.uri.path().ends_with("/redirect") {
        return (StatusCode::FOUND, [("location", "http://169.254.169.254/latest")]).into_response();
    }
    if parts.uri.path().ends_with("/cookie") {
        return (StatusCode::OK, [("set-cookie", "evil=1; Path=/"), ("x-internal", "secret")], "ok").into_response();
    }
    if parts.uri.path().ends_with("/big") {
        return (StatusCode::OK, "x".repeat(2048)).into_response();
    }
    Json(record).into_response()
}

/// Mock upstream application for the session mode: echoes the request, sets cookies on
/// `/set-cookie`.
#[derive(Clone)]
pub struct MockApp {
    pub addr: SocketAddr,
    pub calls: Arc<Mutex<Vec<Value>>>,
}

impl MockApp {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().fallback(any(app_handler)).with_state(calls.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { addr, calls }
    }

    pub fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

async fn app_handler(State(calls): State<Arc<Mutex<Vec<Value>>>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let mut headers = serde_json::Map::new();
    for (k, v) in &parts.headers {
        let v = v.to_str().unwrap_or("").to_owned();
        match headers.get_mut(k.as_str()) {
            Some(Value::String(prev)) => *prev = format!("{prev}|{v}"),
            _ => {
                headers.insert(k.to_string(), Value::String(v));
            }
        }
    }
    let record = json!({
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query(),
        "headers": headers,
        "body_len": body.len(),
    });
    calls.lock().unwrap().push(record.clone());
    if parts.uri.path() == "/set-cookie" {
        let mut r = Json(record).into_response();
        for c in ["app_pref=dark; Path=/", "__Host-Http-baffao-session=forged; Path=/; Secure"] {
            r.headers_mut().append("set-cookie", c.parse().unwrap());
        }
        return r;
    }
    Json(record).into_response()
}

pub fn base_config(mock: &MockAs, rs: &MockRs) -> Value {
    json!({
        "mode": "bff",
        "dev_mode": true,
        "oauth": {
            "issuer": mock.issuer(),
            "client_id": CLIENT_ID,
            "redirect_uri": format!("{ORIGIN}/baffao/auth/callback"),
            "scopes": ["openid", "orders", "profile"],
            "session_claims": ["sub", "name"],
            "refresh_skew_secs": 5,
            "return_to_allowed_paths": ["/app"],
            "rp_initiated_logout": true,
            "post_logout_redirect_uri": format!("{ORIGIN}/"),
            "backchannel_logout": true
        },
        "proxy": {
            "routes": [
                {"prefix": "/orders", "upstream": format!("http://{}/v1", rs.addr), "methods": ["GET", "POST"],
                 "scopes": ["orders"], "resource": "https://orders.example"},
                {"prefix": "/profile", "upstream": format!("http://{}/profile", rs.addr), "methods": ["GET"]}
            ],
            "max_response_body_bytes": 1024
        },
        "tmb": {"allowed_scopes": ["orders"], "allowed_resources": ["https://orders.example"]},
        "rate_limit": {"enabled": false}
    })
}

pub async fn build(config: Value) -> Backend {
    try_build(config, |b| b).await.unwrap()
}

pub async fn try_build(
    config: Value,
    customize: impl FnOnce(BackendBuilder) -> BackendBuilder,
) -> Result<Backend, baffao_backend::BuildError> {
    let config: BackendConfig = serde_json::from_value(config).unwrap();
    let builder = BackendBuilder::new(config).client_secret(SecretString::from(CLIENT_SECRET));
    customize(builder).build().await.map(|(b, _)| b)
}

/// Minimal cookie jar.
#[derive(Default, Clone, Debug)]
pub struct Jar(pub HashMap<String, String>);

impl Jar {
    pub fn update(&mut self, headers: &HeaderMap) {
        for v in headers.get_all("set-cookie") {
            let s = v.to_str().unwrap();
            let (pair, attrs) = s.split_once(';').unwrap_or((s, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") || value.is_empty() {
                self.0.remove(name);
            } else {
                self.0.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    pub fn header(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }

    pub fn session(&self) -> Option<&String> {
        self.0.get("__Host-Http-baffao-session")
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub text: String,
}

pub struct Client {
    pub app: Router,
    pub jar: Jar,
}

impl Client {
    pub fn new(backend: &Backend) -> Self {
        Self { app: backend.router(), jar: Jar::default() }
    }

    pub async fn send(&mut self, method: Method, uri: &str, headers: &[(&str, &str)], body: Option<Value>) -> Resp {
        let mut req = Request::builder().method(method).uri(uri);
        if !self.jar.0.is_empty() {
            req = req.header("cookie", self.jar.header());
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let body = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let mut req = req.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        self.jar.update(&headers);
        let bytes = resp.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp { status, headers, body, text }
    }

    pub async fn get(&mut self, uri: &str) -> Resp {
        self.send(Method::GET, uri, &[CSRF], None).await
    }

    /// Starts a login and returns the authorization URL.
    pub async fn start_login(&mut self, return_to: Option<&str>) -> String {
        let uri = match return_to {
            Some(r) => format!(
                "/baffao/auth/login?return_to={}",
                url::form_urlencoded::byte_serialize(r.as_bytes()).collect::<String>()
            ),
            None => "/baffao/auth/login".into(),
        };
        let r = self.send(Method::GET, &uri, &[], None).await;
        assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
        r.headers.get("location").unwrap().to_str().unwrap().to_owned()
    }

    pub async fn callback(&mut self, query: &str) -> Resp {
        self.send(Method::GET, &format!("/baffao/auth/callback?{query}"), &[], None).await
    }

    /// Full login; returns the callback response.
    pub async fn login(&mut self, mock: &MockAs) -> Resp {
        let url = self.start_login(None).await;
        let query = mock.approve(&url);
        let r = self.callback(&query).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        r
    }
}
