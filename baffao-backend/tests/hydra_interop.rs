//! Interoperability test with Ory Hydra (`examples/hydra-example`).
//!
//! Runs only when `BAFFAO_HYDRA_PUBLIC_URL` and `BAFFAO_HYDRA_ADMIN_URL` are set:
//!
//! ```sh
//! docker compose -f examples/hydra-example/docker-compose.yml up -d --wait
//! BAFFAO_HYDRA_PUBLIC_URL=http://127.0.0.1:4444 BAFFAO_HYDRA_ADMIN_URL=http://127.0.0.1:4445 \
//!   cargo test -p baffao-backend --test hydra_interop
//! ```
//!
//! Login and consent are accepted through Hydra's admin API, so no UI is needed.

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

fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url).unwrap().query_pairs().find(|(k, _)| k == name).unwrap().1.into_owned()
}

#[tokio::test]
async fn hydra_authorization_code_flow() {
    let (Ok(public), Ok(admin)) = (std::env::var("BAFFAO_HYDRA_PUBLIC_URL"), std::env::var("BAFFAO_HYDRA_ADMIN_URL"))
    else {
        eprintln!("BAFFAO_HYDRA_PUBLIC_URL / BAFFAO_HYDRA_ADMIN_URL not set, skipping");
        return;
    };
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let redirect_uri = "http://127.0.0.1:3000/baffao/auth/callback";

    // Register a confidential client.
    let client: Value = http
        .post(format!("{admin}/admin/clients"))
        .json(&json!({
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid offline_access",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "client_secret_basic"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = client["client_id"].as_str().unwrap().to_owned();
    let client_secret = client["client_secret"].as_str().unwrap().to_owned();
    let discovery: Value =
        http.get(format!("{public}/.well-known/openid-configuration")).send().await.unwrap().json().await.unwrap();
    let issuer = discovery["issuer"].as_str().unwrap().to_owned();

    // Resource server echoing requests (token validity is checked via introspection).
    let mock_as = MockAs::start().await;
    let rs = MockRs::start(mock_as).await;
    let config = json!({
        "mode": "bff",
        "dev_mode": true,
        "oauth": {
            "issuer": issuer,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scopes": ["openid", "offline_access"],
        },
        "proxy": {"routes": [{"prefix": "/echo", "upstream": format!("http://{}/v1", rs.addr), "methods": ["GET"]}]},
        "rate_limit": {"enabled": false}
    });
    let config: baffao_backend::BackendConfig = serde_json::from_value(config).unwrap();
    let (backend, warnings) = baffao_backend::BackendBuilder::new(config)
        .client_secret(baffao_backend::baffao_core::secret::SecretString::from(client_secret))
        .build()
        .await
        .unwrap();
    eprintln!("warnings: {warnings:#?}");
    let mut c = Client::new(&backend);

    // Login through Hydra, accepting login and consent with the admin API.
    let auth_url = c.start_login(None).await;
    let mut browser = Browser { http: http.clone(), cookies: HashMap::new() };
    let login_url = browser.follow(&auth_url).await;
    let login_challenge = query_param(&login_url, "login_challenge");
    let accepted: Value = http
        .put(format!("{admin}/admin/oauth2/auth/requests/login/accept?login_challenge={login_challenge}"))
        .json(&json!({"subject": "alice", "remember": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let consent_url = browser.follow(accepted["redirect_to"].as_str().unwrap()).await;
    let consent_challenge = query_param(&consent_url, "consent_challenge");
    let consent: Value = http
        .get(format!("{admin}/admin/oauth2/auth/requests/consent?consent_challenge={consent_challenge}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let accepted: Value = http
        .put(format!("{admin}/admin/oauth2/auth/requests/consent/accept?consent_challenge={consent_challenge}"))
        .json(&json!({
            "grant_scope": consent["requested_scope"],
            "grant_access_token_audience": consent["requested_access_token_audience"],
            "session": {"id_token": {"name": "Alice"}}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let callback_url = browser.follow(accepted["redirect_to"].as_str().unwrap()).await;
    assert!(callback_url.starts_with(redirect_uri), "{callback_url}");
    let query = url::Url::parse(&callback_url).unwrap().query().unwrap().to_owned();
    let r = c.callback(&query).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);

    let r = c.get("/baffao/auth/check").await;
    assert_eq!(r.body["authenticated"], true, "{}", r.text);
    assert_eq!(r.body["claims"]["sub"], "alice");

    // Proxy: the upstream receives a Hydra access token that introspects as active.
    // The echo RS only knows the mock AS, so it answers 401 invalid_token: this also
    // exercises the refresh-and-retry path against Hydra (with refresh token rotation).
    let _ = c.get("/baffao/api/echo/x").await;
    let token = rs.last()["token"].as_str().unwrap().to_owned();
    let introspect = |token: String| {
        let http = http.clone();
        let admin = admin.clone();
        async move {
            let v: Value = http
                .post(format!("{admin}/admin/oauth2/introspect"))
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
    assert!(introspect(token.clone()).await, "Hydra token is active");

    // Logout revokes the tokens at Hydra (RFC 7009).
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!introspect(token).await, "token revoked on logout");
    assert_eq!(c.get("/baffao/auth/check").await.body["authenticated"], false);
}
