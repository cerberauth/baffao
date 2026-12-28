//! Interoperability test with StubIdP (`examples/stubidp`), an OpenID Connect provider for testing.
//!
//! Runs only when `BAFFAO_STUBIDP_URL` is set:
//!
//! ```sh
//! docker compose -f examples/stubidp/docker-compose.yml up -d --wait
//! BAFFAO_STUBIDP_URL=http://127.0.0.1:8484 cargo test -p baffao-backend --test stubidp_interop
//! ```
//!
//! StubIdP approves every authorization request itself (`STUBIDP_SKIP_PROMPT`), so no UI is needed.

mod common;

use std::collections::HashMap;

use axum::http::{Method, StatusCode};
use common::{Client, MockAs, MockRs, CSRF};
use serde_json::{json, Value};

struct Browser {
    http: reqwest::Client,
    cookies: HashMap<String, String>,
}

impl Browser {
    /// GET without following redirects; returns the `Location` header.
    async fn follow(&mut self, url: &str) -> String {
        let cookie = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        let resp = self.http.get(url).header("cookie", cookie).send().await.unwrap();
        for v in resp.headers().get_all("set-cookie") {
            let pair = v.to_str().unwrap().split(';').next().unwrap();
            if let Some((k, v)) = pair.split_once('=') {
                self.cookies.insert(k.to_owned(), v.to_owned());
            }
        }
        assert!(resp.status().is_redirection(), "{url} returned {}", resp.status());
        resp.headers()["location"].to_str().unwrap().to_owned()
    }
}

// The static client and redirect URI of `examples/stubidp/docker-compose.yml`.
const CLIENT_ID: &str = "baffao";
const CLIENT_SECRET: &str = "baffao-local-secret";
const REDIRECT_URI: &str = "http://127.0.0.1:3000/baffao/auth/callback";

#[tokio::test]
async fn stubidp_authorization_code_flow() {
    let Ok(idp) = std::env::var("BAFFAO_STUBIDP_URL") else {
        eprintln!("BAFFAO_STUBIDP_URL not set, skipping");
        return;
    };
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let discovery: Value =
        http.get(format!("{idp}/.well-known/openid-configuration")).send().await.unwrap().json().await.unwrap();
    let issuer = discovery["issuer"].as_str().unwrap().to_owned();
    let introspection_endpoint = discovery["introspection_endpoint"].as_str().unwrap().to_owned();

    // Resource server echoing requests (token validity is checked via introspection).
    let mock_as = MockAs::start().await;
    let rs = MockRs::start(mock_as).await;
    let config = json!({
        "mode": "bff",
        "dev_mode": true,
        "oauth": {
            "issuer": issuer,
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scopes": ["openid", "offline_access"],
            // Without it, the provider ignores `offline_access` and issues no refresh token.
            "extra_authorization_params": {"prompt": "consent"},
        },
        "proxy": {"routes": [{"prefix": "/echo", "upstream": format!("http://{}/v1", rs.addr), "methods": ["GET"]}]},
        "rate_limit": {"enabled": false}
    });
    let config: baffao_backend::BackendConfig = serde_json::from_value(config).unwrap();
    let (backend, warnings) = baffao_backend::BackendBuilder::new(config)
        .client_secret(baffao_backend::baffao_core::secret::SecretString::from(CLIENT_SECRET))
        .build()
        .await
        .unwrap();
    eprintln!("warnings: {warnings:#?}");
    let mut c = Client::new(&backend);

    // Login through StubIdP: follow its redirects (login, then consent) back to Baffao.
    let mut callback_url = c.start_login(None).await;
    let mut browser = Browser { http: http.clone(), cookies: HashMap::new() };
    for _ in 0..10 {
        callback_url = browser.follow(&callback_url).await;
        if callback_url.starts_with(REDIRECT_URI) {
            break;
        }
        callback_url = url::Url::parse(&idp).unwrap().join(&callback_url).unwrap().into();
    }
    assert!(callback_url.starts_with(REDIRECT_URI), "{callback_url}");
    let query = url::Url::parse(&callback_url).unwrap().query().unwrap().to_owned();
    let r = c.callback(&query).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);

    let r = c.get("/baffao/auth/check").await;
    assert_eq!(r.body["authenticated"], true, "{}", r.text);
    assert_eq!(r.body["claims"]["sub"], "alice");

    // Proxy: the upstream receives a StubIdP access token that introspects as active.
    // The echo RS only knows the mock AS, so it answers 401 invalid_token: this also
    // exercises the refresh-and-retry path against StubIdP.
    let _ = c.get("/baffao/api/echo/x").await;
    assert_eq!(rs.count(), 2, "retried with a refreshed token");
    let calls = rs.calls.lock().unwrap().clone();
    assert_ne!(calls[0]["token"], calls[1]["token"], "the token was refreshed");
    let token = rs.last()["token"].as_str().unwrap().to_owned();
    let introspect = |token: String| {
        let http = http.clone();
        let endpoint = introspection_endpoint.clone();
        async move {
            let v: Value = http
                .post(endpoint)
                .basic_auth(CLIENT_ID, Some(CLIENT_SECRET))
                .form(&[("token", token)])
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v["active"].as_bool().unwrap_or(false)
        }
    };
    assert!(introspect(token.clone()).await, "StubIdP token is active");

    // Logout revokes the tokens at StubIdP (RFC 7009).
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!introspect(token).await, "token revoked on logout");
    assert_eq!(c.get("/baffao/auth/check").await.body["authenticated"], false);
}
