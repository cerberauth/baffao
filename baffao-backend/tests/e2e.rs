//! End-to-end tests of both patterns against a mock authorization server and a mock
//! resource server: login → callback → check → proxy/token → refresh → logout, plus
//! negative cases.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use baffao_backend::baffao_core::events::{AuditEvent, AuditSink, EventContext};
use baffao_backend::baffao_core::hooks::{OutboundRequest, OutboundRequestSigner};
use baffao_backend::baffao_core::oidc::BACKCHANNEL_LOGOUT_EVENT;
use baffao_backend::baffao_core::policy::{PolicyDecision, RequestInfo, RequestPolicy};
use baffao_backend::{Backend, LoginMethod};
use common::Resp;
use common::*;
use serde_json::{json, Value};

async fn setup() -> (MockAs, MockRs, Value) {
    let mock = MockAs::start().await;
    let rs = MockRs::start(mock.clone()).await;
    let config = base_config(&mock, &rs);
    (mock, rs, config)
}

#[tokio::test]
async fn bff_full_flow() {
    let (mock, rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);

    // Login.
    let url = c.start_login(Some("/app/orders")).await;
    assert!(c.jar.0.contains_key("__Host-Http-baffao-tx"));
    assert!(c.jar.session().is_none(), "no session before the callback");
    assert!(!url.contains("/app/orders"), "return_to stays server-side");
    let r = c.callback(&mock.approve(&url)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/app/orders");
    assert_eq!(r.headers["referrer-policy"], "no-referrer");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!c.jar.0.contains_key("__Host-Http-baffao-tx"), "transaction cookie removed");
    let set_cookie =
        r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).collect::<Vec<_>>().join("\n");
    assert!(set_cookie.contains("__Host-Http-baffao-session="));
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("Secure") && set_cookie.contains("SameSite=Strict"));

    // Session check: minimal claims, never tokens.
    let r = c.get("/baffao/auth/check").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["authenticated"], true);
    assert_eq!(r.body["claims"], json!({"sub": "user-123", "name": "Test User"}));
    assert!(!r.text.contains("at-") && !r.text.contains("rt-"), "no token leaks: {}", r.text);
    assert_eq!(r.headers["cache-control"], "no-store");

    // Proxy with a down-scoped, audience-restricted token.
    let r = c.get("/baffao/api/orders/42?x=1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["path"], "/v1/42");
    assert_eq!(r.body["query"], "x=1");
    assert_eq!(r.body["scope"], "orders");
    assert_eq!(r.body["resource"], "https://orders.example");
    let headers = &r.body["headers"];
    assert!(headers.get("cookie").is_none(), "browser cookies never reach upstreams");
    assert!(headers.get("x-baffao-csrf").is_none());
    assert!(headers.get("x-forwarded-for").is_none());

    // Default-token route.
    let r = c.get("/baffao/api/profile").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["scope"], "openid orders profile");
    assert_eq!(rs.count(), 2);

    // Logout: POST only, revokes at the AS, RP-initiated logout URL.
    let r = c.send(Method::GET, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let logout_url = r.body["logout_url"].as_str().unwrap();
    assert!(logout_url.starts_with(&format!("{}/logout?", mock.issuer())));
    assert!(logout_url.contains("id_token_hint="));
    assert!(c.jar.session().is_none());
    assert!(mock.with(|s| s.revoked.iter().any(|t| t.starts_with("rt-"))));
    let r = c.get("/baffao/auth/check").await;
    assert_eq!(r.body["authenticated"], false);
}

/// The module ends with the options of the server; its behaviour is tested in `js/`.
#[tokio::test]
async fn javascript_client() {
    let (_mock, _rs, config) = setup().await;
    let options = |text: &str| -> Value {
        let (_, json) = text.rsplit_once("...").unwrap();
        serde_json::from_str(json.trim_end().strip_suffix(" });").unwrap()).unwrap()
    };

    // No CSRF header: the browser loads it as a module.
    let mut c = Client::new(&build(config.clone()).await);
    let r = c.send(Method::GET, "/baffao/.well-known/baffao.js", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(r.headers["cache-control"], "no-cache");
    assert!(r.text.contains("baseUrl: new URL('..', import.meta.url).href"), "`base_path` is the parent directory");
    assert_eq!(
        options(&r.text),
        json!({
            "apiPath": "/api",
            "csrf": {
                "mode": "header",
                "headerName": "x-baffao-csrf",
                "headerValue": "1",
                "cookieName": "__Host-baffao-csrf"
            }
        })
    );
    let etag = r.headers["etag"].to_str().unwrap().to_owned();
    let r = c.send(Method::GET, "/baffao/.well-known/baffao.js", &[("if-none-match", &etag)], None).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(r.text.is_empty());

    // Follows the configuration.
    let mut config = config;
    config["mode"] = "tmb".into();
    config["csrf"] = json!({"mode": "token", "header_name": "x-app-csrf", "header_value": "\"</script>"});
    let mut c = Client::new(&build(config).await);
    let r = c.send(Method::GET, "/baffao/.well-known/baffao.js", &[("if-none-match", &etag)], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let o = options(&r.text);
    assert_eq!(o["apiPath"], Value::Null);
    assert_eq!(o["csrf"]["mode"], "token");
    assert_eq!(o["csrf"]["headerName"], "x-app-csrf");
    assert_eq!(o["csrf"]["headerValue"], "\"</script>");
}

#[tokio::test]
async fn csrf_defense() {
    let (mock, _rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;

    for (method, uri) in [
        (Method::GET, "/baffao/auth/check"),
        (Method::GET, "/baffao/api/orders/1"),
        (Method::POST, "/baffao/auth/logout"),
    ] {
        let r = c.send(method.clone(), uri, &[], None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {uri} without header");
        assert_eq!(r.body["error"], "csrf_violation");
    }
    let r = c.send(Method::GET, "/baffao/auth/check", &[("x-baffao-csrf", "nope")], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c.send(Method::GET, "/baffao/api/orders/1", &[CSRF, ("sec-fetch-site", "cross-site")], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF, ("origin", "https://evil.test")], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Same-origin request passes.
    let r = c.send(Method::POST, "/baffao/api/orders/1", &[CSRF, ("origin", ORIGIN)], Some(json!({"a": 1}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["body_len"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn csrf_token_mode() {
    let (mock, _rs, mut config) = setup().await;
    config["csrf"] = json!({"mode": "token"});
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    let r = c.get("/baffao/auth/check").await;
    let token = r.body["csrf_token"].as_str().unwrap().to_owned();
    let r = c.get("/baffao/api/orders/1").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "static value is not enough in token mode");
    for _ in 0..2 {
        let r = c.send(Method::GET, "/baffao/api/orders/1", &[("x-baffao-csrf", &token)], None).await;
        assert_eq!(r.status, StatusCode::OK, "token is reusable");
    }
}

#[tokio::test]
async fn csrf_double_submit_mode() {
    const COOKIE: &str = "__Host-baffao-csrf";
    for session_mode in ["server", "cookie"] {
        let (mock, _rs, mut config) = setup().await;
        config["csrf"] = json!({"mode": "double_submit"});
        config["session"] = json!({"mode": session_mode});
        let backend = build(config).await;
        let mut c = Client::new(&backend);

        // The cookie is issued at login, readable by JavaScript.
        let r = c.login(&mock).await;
        let set = r
            .headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| v.starts_with(COOKIE))
            .unwrap()
            .to_owned();
        assert!(!set.contains("HttpOnly"), "{set}");
        assert!(set.contains("Secure") && set.contains("SameSite=Strict") && set.contains("Path=/"), "{set}");
        let token = c.jar.0[COOKIE].clone();

        // The header must repeat the cookie, on every method; the token is reusable.
        let uri = "/baffao/api/orders/1";
        for _ in 0..2 {
            let r = c.send(Method::GET, uri, &[("x-baffao-csrf", &token)], None).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        }
        for headers in [&[][..], &[CSRF][..]] {
            let r = c.send(Method::GET, uri, headers, None).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN);
            assert_eq!(r.body["error"], "csrf_violation");
        }

        // An injected cookie matching the header is refused, even signed for another session.
        let mut other = Client::new(&backend);
        other.login(&mock).await;
        for forged in ["forged".to_owned(), other.jar.0[COOKIE].clone()] {
            c.jar.0.insert(COOKIE.into(), forged.clone());
            let r = c.send(Method::GET, uri, &[("x-baffao-csrf", &forged)], None).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{forged}");
        }

        // The check endpoint replaces an invalid cookie, and keeps a valid one.
        let r = c.get("/baffao/auth/check").await;
        assert_eq!(r.body["authenticated"], true);
        assert!(r.body.get("csrf_token").is_none());
        let token = c.jar.0[COOKIE].clone();
        assert!(c.get("/baffao/auth/check").await.headers.get("set-cookie").is_none());
        let r = c.send(Method::GET, uri, &[("x-baffao-csrf", &token)], None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);

        // Logout requires the token and removes the cookie.
        let logout = "/baffao/auth/logout";
        assert_eq!(c.send(Method::POST, logout, &[CSRF], None).await.status, StatusCode::FORBIDDEN);
        assert_eq!(c.send(Method::POST, logout, &[("x-baffao-csrf", &token)], None).await.status, StatusCode::OK);
        assert!(!c.jar.0.contains_key(COOKIE) && c.jar.session().is_none());
    }
}

#[tokio::test]
async fn cors_preflight() {
    let (_mock, _rs, mut config) = setup().await;
    config["cors"] = json!({"allowed_origins": ["https://spa.test"]});
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    let preflight = |origin: &'static str| {
        [
            ("origin", origin),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "x-baffao-csrf"),
        ]
    };
    let r = c.send(Method::OPTIONS, "/baffao/api/orders/1", &preflight("https://evil.test"), None).await;
    assert!(r.headers.get("access-control-allow-origin").is_none(), "foreign preflight denied");
    let r = c.send(Method::OPTIONS, "/baffao/api/orders/1", &preflight("https://spa.test"), None).await;
    assert_eq!(r.headers["access-control-allow-origin"], "https://spa.test");
    assert_eq!(r.headers["access-control-allow-credentials"], "true");
    let allowed = r.headers["access-control-allow-headers"].to_str().unwrap().to_ascii_lowercase();
    assert!(allowed.contains("x-baffao-csrf") && !allowed.contains("cookie") && !allowed.contains("authorization"));
    assert!(r.headers.get_all("vary").iter().any(|v| v.to_str().unwrap().to_ascii_lowercase().contains("origin")));
}

#[tokio::test]
async fn callback_negative_cases() {
    let (mock, _rs, config) = setup().await;
    let backend = build(config).await;

    // Missing transaction cookie.
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let query = mock.approve(&url);
    let mut stranger = Client::new(&backend);
    let r = stranger.callback(&query).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_transaction");

    // State mismatch (login CSRF / injection).
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let query = mock.approve(&url);
    let tampered = query.replace("state=", "state=x");
    let r = c.callback(&tampered).await;
    assert_eq!(r.body["error"], "invalid_state");
    // The transaction is single use: even the right state now fails.
    let r = c.callback(&query).await;
    assert_eq!(r.body["error"], "invalid_transaction");

    // Replay of a successful callback.
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let query = mock.approve(&url);
    let saved = c.jar.clone();
    assert_eq!(c.callback(&query).await.status, StatusCode::SEE_OTHER);
    c.jar = saved;
    assert_eq!(c.callback(&query).await.body["error"], "invalid_transaction");

    // Error response from the AS.
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let state = url::Url::parse(&url).unwrap().query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
    let r =
        c.callback(&format!("error=access_denied&error_description=nope&state={state}&iss={}", mock.issuer())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "authorization_denied");
    assert!(!r.text.contains("nope"), "AS error details are not reflected");

    // Mix-up: wrong issuer.
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let query = mock.approve(&url).replace(
        &url::form_urlencoded::byte_serialize(mock.issuer().as_bytes()).collect::<String>(),
        "https%3A%2F%2Fevil.test",
    );
    let r = c.callback(&query).await;
    assert_eq!(r.body["error"], "issuer_mismatch");

    // ID Token nonce mismatch.
    mock.with(|s| s.nonce_override = Some("forged".into()));
    let mut c = Client::new(&backend);
    let url = c.start_login(None).await;
    let r = c.callback(&mock.approve(&url)).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.body["error"], "authorization_server_error");
    assert!(c.jar.session().is_none());
}

#[tokio::test]
async fn return_to_validation() {
    let (mock, _rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    for bad in ["//evil.test", "/\\evil.test", "https://evil.test", "/other"] {
        let uri = format!(
            "/baffao/auth/login?return_to={}",
            url::form_urlencoded::byte_serialize(bad.as_bytes()).collect::<String>()
        );
        let r = c.send(Method::GET, &uri, &[], None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = c.login(&mock).await;
    assert_eq!(r.headers["location"], "/");
}

#[tokio::test]
async fn per_login_authorization_params() {
    let (mock, _rs, mut config) = setup().await;
    config["oauth"]["allowed_login_params"] = json!({
        "prompt": {"values": ["login", "select_account"]},
        "max_age": {"max": 3600, "enforce": true},
        "acr_values": {"values": ["mfa"], "enforce": true}
    });
    config["oauth"]["claims"] = json!({"id_token": {"acr": {"essential": true}}});
    let backend = build(config).await;
    let now = || time::OffsetDateTime::now_utc().unix_timestamp();

    // Allow-listed parameters reach the authorization request.
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/baffao/auth/login?prompt=login&max_age=300&acr_values=mfa", &[], None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    let url = r.headers["location"].to_str().unwrap().to_owned();
    let query = mock.approve(&url);
    let sent = mock.with(|s| s.last_authorization.clone());
    assert_eq!(sent["prompt"], "login");
    assert_eq!(sent["max_age"], "300");
    assert_eq!(sent["acr_values"], "mfa");
    assert_eq!(
        serde_json::from_str::<Value>(&sent["claims"]).unwrap(),
        json!({"id_token": {"acr": {"essential": true}}})
    );
    mock.with(|s| {
        s.auth_time = Some(now() - 10);
        s.acr = Some("mfa".into());
    });
    let r = c.callback(&query).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);

    // A stale auth_time is rejected.
    mock.with(|s| s.auth_time = Some(now() - 3600));
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/baffao/auth/login?prompt=login&max_age=300", &[], None).await;
    let r = c.callback(&mock.approve(r.headers["location"].to_str().unwrap())).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(c.jar.session().is_none());

    // So is a missing auth_time, and an acr other than the requested one.
    mock.with(|s| s.auth_time = None);
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/baffao/auth/login?max_age=300", &[], None).await;
    assert_eq!(
        c.callback(&mock.approve(r.headers["location"].to_str().unwrap())).await.status,
        StatusCode::BAD_GATEWAY
    );
    mock.with(|s| s.acr = Some("pwd".into()));
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/baffao/auth/login?acr_values=mfa", &[], None).await;
    assert_eq!(
        c.callback(&mock.approve(r.headers["location"].to_str().unwrap())).await.status,
        StatusCode::BAD_GATEWAY
    );

    // Parameters that are not allowed, or invalid values, are refused.
    let mut c = Client::new(&backend);
    for q in ["prompt=consent", "max_age=99999", "login_hint=alice", "prompt=login&prompt=login", "acr_values=gold"] {
        let r = c.send(Method::GET, &format!("/baffao/auth/login?{q}"), &[], None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{q}");
        assert!(!c.jar.0.contains_key("__Host-Http-baffao-tx"), "no transaction for {q}");
    }
    // Parameters on the callback are never trusted.
    mock.with(|s| s.auth_time = Some(now() - 3600));
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/baffao/auth/login?max_age=300", &[], None).await;
    let query = mock.approve(r.headers["location"].to_str().unwrap());
    assert_eq!(c.callback(&format!("{query}&max_age=99999")).await.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn session_rotation_on_login() {
    let (mock, _rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    let first = c.jar.session().cloned().unwrap();
    let mut old = c.jar.clone();
    c.login(&mock).await;
    let second = c.jar.session().cloned().unwrap();
    assert_ne!(first, second, "a fresh session id is issued on every login");
    // The previous session was deleted.
    let mut probe = Client::new(&backend);
    probe.jar = std::mem::take(&mut old);
    assert_eq!(probe.get("/baffao/auth/check").await.body["authenticated"], false);
}

#[tokio::test]
async fn proxy_allow_list() {
    let (mock, rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    // No session.
    let r = c.get("/baffao/api/orders/1").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    c.login(&mock).await;
    let before = rs.count();
    for (method, path, status) in [
        (Method::GET, "/baffao/api/orders/../profile", StatusCode::BAD_REQUEST),
        (Method::GET, "/baffao/api/orders/%2e%2e/admin", StatusCode::BAD_REQUEST),
        (Method::GET, "/baffao/api/orders/..%2fadmin", StatusCode::BAD_REQUEST),
        (Method::GET, "/baffao/api/orders%2F..%2F", StatusCode::BAD_REQUEST),
        (Method::GET, "/baffao/api/orders//x", StatusCode::BAD_REQUEST),
        (Method::GET, "/baffao/api/unknown/x", StatusCode::NOT_FOUND),
        (Method::GET, "/baffao/api/ordersx", StatusCode::NOT_FOUND),
        (Method::DELETE, "/baffao/api/orders/1", StatusCode::METHOD_NOT_ALLOWED),
        (Method::POST, "/baffao/api/profile", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let r = c.send(method.clone(), path, &[CSRF], None).await;
        assert_eq!(r.status, status, "{method} {path}: {}", r.text);
    }
    assert_eq!(rs.count(), before, "rejected requests never reach upstreams");

    // Redirects are not followed; upstream cookies and unknown headers are dropped.
    let r = c.get("/baffao/api/orders/redirect").await;
    assert_eq!(r.status, StatusCode::FOUND);
    let r = c.get("/baffao/api/orders/cookie").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("set-cookie").is_none());
    assert!(r.headers.get("x-internal").is_none());
    assert_eq!(r.headers["cache-control"], "no-store");
    // Response size limit.
    let r = c.get("/baffao/api/orders/big").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn refresh_and_retry_on_invalid_token() {
    let (mock, rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    let r = c.get("/baffao/api/profile").await;
    let token = r.body["token"].as_str().unwrap().to_owned();
    // The RS starts rejecting the token (e.g. revoked): refresh once and retry.
    mock.with(|s| s.revoked.push(token.clone()));
    let refreshes = mock.with(|s| s.refresh_calls);
    let r = c.get("/baffao/api/profile").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_ne!(r.body["token"].as_str().unwrap(), token);
    assert_eq!(mock.with(|s| s.refresh_calls), refreshes + 1);
    assert_eq!(rs.calls.lock().unwrap().iter().filter(|c| c["token"] == token).count(), 2);
}

#[tokio::test]
async fn expired_tokens_are_refreshed_and_rotated() {
    let (mock, _rs, config) = setup().await;
    mock.with(|s| s.access_ttl = 1);
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let a = c.get("/baffao/api/profile").await.body["token"].clone();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let b = c.get("/baffao/api/profile").await.body["token"].clone();
    assert_ne!(a, b);
    // Rotation: original refresh token was consumed and the session kept working.
    assert!(mock.with(|s| s.refresh_calls) >= 2);
}

#[tokio::test]
async fn invalid_grant_invalidates_session() {
    let (mock, _rs, config) = setup().await;
    mock.with(|s| s.access_ttl = 1);
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    mock.with(|s| s.refresh_invalid_grant = true);
    let r = c.get("/baffao/api/profile").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error"], "session_expired");
    assert!(c.jar.session().is_none(), "session cookie removed");
    let r = c.get("/baffao/auth/check").await;
    assert_eq!(r.body["authenticated"], false);
}

#[tokio::test]
async fn concurrent_refresh_is_single_flight() {
    let (mock, _rs, config) = setup().await;
    // Tokens issued at login are already expired: the concurrent requests all need a
    // refresh, which the AS answers slowly.
    mock.with(|s| s.access_ttl = 1);
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    mock.with(|s| {
        s.access_ttl = 300;
        s.refresh_delay_ms = 300;
    });
    let before = mock.with(|s| s.refresh_calls);
    let mut handles = Vec::new();
    for _ in 0..6 {
        let mut client = Client { app: c.app.clone(), jar: c.jar.clone() };
        handles.push(tokio::spawn(async move { client.get("/baffao/api/profile").await.status }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }
    assert_eq!(mock.with(|s| s.refresh_calls) - before, 1, "exactly one refresh for concurrent requests");
}

#[tokio::test]
async fn session_lifetime_capped_by_refresh_token() {
    let (mock, _rs, config) = setup().await;
    mock.with(|s| s.refresh_expires_in = Some(120));
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    let exp = c.get("/baffao/auth/check").await.body["expires_at"].as_i64().unwrap();
    let delta = exp - time::OffsetDateTime::now_utc().unix_timestamp();
    assert!((100..=120).contains(&delta), "session expiry {delta}");
}

#[tokio::test]
async fn tmb_token_endpoint() {
    let (mock, _rs, mut config) = setup().await;
    config["mode"] = "tmb".into();
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    // The proxy is not mounted in TMB mode.
    c.login(&mock).await;
    assert_eq!(c.get("/baffao/api/orders/1").await.status, StatusCode::NOT_FOUND);

    // CSRF header is required.
    let r = c.send(Method::POST, "/baffao/auth/token", &[], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Default token.
    let r = token(&mut c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.body["scope"], "openid orders profile");
    // Exactly-scoped token: obtained by down-scoping refresh, then cached.
    let refreshes = mock.with(|s| s.refresh_calls);
    let r = token(&mut c, Some(json!({"scope": "orders", "resource": "https://orders.example"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["scope"], "orders");
    let at = r.body["access_token"].as_str().unwrap().to_owned();
    let issued = mock.introspect(&at).unwrap();
    assert_eq!(issued.scope, "orders");
    assert_eq!(issued.resource.as_deref(), Some("https://orders.example"));
    let r = token(&mut c, Some(json!({"scope": "orders", "resource": "https://orders.example"}))).await;
    assert_eq!(r.body["access_token"], at.as_str(), "cached for the exact same request");
    assert_eq!(mock.with(|s| s.refresh_calls), refreshes + 1);
    // Not allowed.
    let r = token(&mut c, Some(json!({"scope": "profile"}))).await;
    assert_eq!(r.body["error"], "invalid_scope");
    let r = token(&mut c, Some(json!({"resource": "https://evil.example"}))).await;
    assert_eq!(r.body["error"], "invalid_target");
    // Scope elevation by the AS is refused.
    mock.with(|s| s.ignore_refresh_scope = true);
    let r = token(&mut c, Some(json!({"scope": "orders"}))).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    // The session endpoint never returns tokens.
    let r = c.get("/baffao/auth/check").await;
    assert!(r.body.get("access_token").is_none());
}

async fn token(c: &mut Client, body: Option<Value>) -> Resp {
    c.send(Method::POST, "/baffao/auth/token", &[CSRF], body).await
}

async fn post_form(app: &axum::Router, uri: &str, form: String) -> StatusCode {
    use tower::ServiceExt;
    let req = axum::http::Request::post(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(form))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

fn logout_token(mock: &MockAs, jti: &str) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    mock.id_token(json!({
        "iss": mock.issuer(), "aud": CLIENT_ID, "iat": now, "exp": now + 120, "jti": jti,
        "sid": "op-session-1", "events": {BACKCHANNEL_LOGOUT_EVENT: {}}
    }))
}

#[tokio::test]
async fn backchannel_logout() {
    for mode in ["server", "cookie"] {
        let (mock, _rs, mut config) = setup().await;
        config["session"] = json!({"mode": mode});
        let backend = build(config).await;
        let mut c = Client::new(&backend);
        c.login(&mock).await;
        assert_eq!(c.get("/baffao/auth/check").await.body["authenticated"], true);
        let jti = format!("jti-{mode}");
        let form = format!("logout_token={}", logout_token(&mock, &jti));
        let uri = "/baffao/auth/backchannel-logout";
        assert_eq!(post_form(&c.app, uri, form.clone()).await, StatusCode::OK);
        assert_eq!(c.get("/baffao/auth/check").await.body["authenticated"], false, "{mode}");
        assert_eq!(post_form(&c.app, uri, form).await, StatusCode::BAD_REQUEST, "replay rejected");
        assert_eq!(post_form(&c.app, uri, "logout_token=garbage".into()).await, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn cookie_session_mode_flow() {
    let (mock, _rs, mut config) = setup().await;
    config["session"] = json!({"mode": "cookie"});
    mock.with(|s| s.access_ttl = 1);
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let cookie = c.jar.session().cloned().unwrap();
    assert!(!cookie.contains("at-"), "tokens are encrypted in the cookie");
    assert_eq!(c.get("/baffao/api/profile").await.status, StatusCode::OK);
    assert_ne!(c.jar.session().unwrap(), &cookie, "refresh re-issues the cookie");
    assert_eq!(c.get("/baffao/api/profile").await.status, StatusCode::OK);
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK);
    // Even a copy of the old cookie is rejected after logout.
    let mut replay = Client::new(&backend);
    replay.jar.0.insert("__Host-Http-baffao-session".into(), cookie);
    assert_eq!(replay.get("/baffao/auth/check").await.body["authenticated"], false);
}

#[tokio::test]
async fn rate_limiting() {
    let (_mock, _rs, mut config) = setup().await;
    config["rate_limit"] = json!({"login": {"limit": 2, "window_secs": 60}});
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    assert_eq!(c.send(Method::GET, "/baffao/auth/login", &[], None).await.status, StatusCode::FOUND);
    assert_eq!(c.send(Method::GET, "/baffao/auth/login", &[], None).await.status, StatusCode::FOUND);
    let r = c.send(Method::GET, "/baffao/auth/login", &[], None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn startup_refuses_missing_credentials_and_bad_metadata() {
    let (mock, rs, config) = setup().await;
    let cfg: baffao_backend::BackendConfig = serde_json::from_value(config.clone()).unwrap();
    assert!(baffao_backend::BackendBuilder::new(cfg).build().await.is_err(), "no client secret");
    let mut c = config.clone();
    c["oauth"]["issuer"] = format!("{}/", mock.issuer()).into();
    assert!(try_build(c, |b| b).await.is_err(), "issuer must match exactly");
    let mut c = base_config(&mock, &rs);
    c["dev_mode"] = false.into();
    assert!(try_build(c, |b| b).await.is_err(), "http is refused outside dev_mode");
}

// ---- Extension points -------------------------------------------------------------

struct HeaderSigner;
#[async_trait::async_trait]
impl OutboundRequestSigner for HeaderSigner {
    async fn sign(&self, req: OutboundRequest<'_>) -> baffao_backend::baffao_core::Result<()> {
        req.headers.insert("x-signed", format!("{} {}", req.method, req.url.path()).parse().unwrap());
        Ok(())
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);
#[async_trait::async_trait]
impl AuditSink for Recorder {
    async fn record(&self, event: &AuditEvent, _: &EventContext) {
        self.0.lock().unwrap().push(event.kind().to_owned());
    }
}

struct DenyAdmin;
#[async_trait::async_trait]
impl RequestPolicy for DenyAdmin {
    async fn evaluate(&self, req: &RequestInfo<'_>) -> PolicyDecision {
        if req.path.contains("/admin") {
            PolicyDecision::Deny { status: 403, code: "ip_denied".into() }
        } else {
            PolicyDecision::Allow
        }
    }
}

struct PingLogin;
impl LoginMethod for PingLogin {
    fn name(&self) -> &str {
        "ping"
    }
    fn router(&self, backend: Backend) -> axum::Router {
        axum::Router::new().route(
            "/start",
            axum::routing::post(move || {
                let b = backend.clone();
                async move { b.config().oauth.client_id.clone() }
            }),
        )
    }
}

#[tokio::test]
async fn extension_points() {
    let (mock, rs, config) = setup().await;
    let recorder = Arc::new(Recorder::default());
    let sink = recorder.clone();
    let backend = try_build(config, move |b| {
        b.outbound_request_signer(Arc::new(HeaderSigner))
            .audit_sink(sink)
            .request_policy(Arc::new(DenyAdmin))
            .login_method(Arc::new(PingLogin))
    })
    .await
    .unwrap();
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    let r = c.get("/baffao/api/orders/7").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(rs.last()["headers"]["x-signed"], "GET /v1/7");
    let r = c.get("/baffao/api/orders/admin").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["error"], "ip_denied");
    // Login method mounted under /auth/login/{name}, behind CSRF and no-store.
    let r = c.send(Method::POST, "/baffao/auth/login/ping/start", &[], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c.send(Method::POST, "/baffao/auth/login/ping/start", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text, CLIENT_ID);
    assert_eq!(r.headers["cache-control"], "no-store");
    let events = recorder.0.lock().unwrap().clone();
    for e in ["login_started", "login_succeeded", "proxy_request", "policy_denied", "csrf_rejected"] {
        assert!(events.iter().any(|x| x == e), "missing event {e}: {events:?}");
    }
}

#[tokio::test]
async fn health_and_security_headers() {
    let (_mock, _rs, config) = setup().await;
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    let r = c.send(Method::GET, "/healthz", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert!(r.headers.get("x-xss-protection").is_none());
}

// ---- Session-only mode (RFC 10017 §7.1) -------------------------------------------------

#[tokio::test]
async fn session_mode_keeps_the_double_submit_cookie() {
    let mock = MockAs::start().await;
    let app = MockApp::start().await;
    let mut config = session_config(&mock, &app);
    config["csrf"] = json!({"mode": "double_submit"});
    let backend = build(config).await;
    let mut c = Client::new(&backend);
    c.login(&mock).await;
    assert!(c.jar.0.contains_key("__Host-baffao-csrf"));
    c.jar.0.insert("app_session".into(), "42".into());
    let r = c.send(Method::GET, "/dashboard", &[], None).await;
    assert_eq!(r.body["headers"]["cookie"], "app_session=42", "the CSRF cookie is not forwarded");
}

fn session_config(mock: &MockAs, app: &MockApp) -> Value {
    json!({
        "mode": "session",
        "dev_mode": true,
        "oauth": {
            "issuer": mock.issuer(),
            "client_id": CLIENT_ID,
            "redirect_uri": format!("{ORIGIN}/baffao/auth/callback"),
            "scopes": ["openid", "orders", "profile"],
            "return_to_allowed_paths": ["/"]
        },
        "session": {"same_site": "lax"},
        "upstream": {
            "url": format!("http://{}/", app.addr),
            "public_paths": ["/public"],
            "identity_headers": {"claims": ["name", "email"]},
            "identity_jwt": {"claims": ["email"], "lifetime_secs": 30},
            "access_token_routes": [{"prefix": "/api/orders", "scopes": ["orders"], "resource": "https://orders.example"}],
            "forward_cookies": true
        },
        "rate_limit": {"enabled": false}
    })
}

#[tokio::test]
async fn session_mode_identity_to_upstream() {
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};

    let mock = MockAs::start().await;
    let app = MockApp::start().await;
    let backend = build(session_config(&mock, &app)).await;
    let mut c = Client::new(&backend);
    let spoofed: &[(&str, &str)] = &[
        ("x-baffao-sub", "admin"),
        ("X-Baffao-Email", "evil@example.com"),
        ("x-baffao-identity", "forged.jwt.value"),
        ("authorization", "Bearer stolen"),
    ];

    // Anonymous: navigations are redirected to the login, other requests get 401; neither
    // reaches the upstream.
    let r =
        c.send(Method::GET, "/dashboard?tab=1", &[("accept", "text/html"), ("sec-fetch-mode", "navigate")], None).await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(r.headers["location"], "/baffao/auth/login?return_to=%2Fdashboard%3Ftab%3D1");
    let r = c.send(Method::GET, "/dashboard", &[("accept", "application/json")], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error"], "unauthenticated");
    assert_eq!(app.count(), 0);

    // Public paths are forwarded anonymously, without spoofed identity headers.
    let r = c.send(Method::GET, "/public/home", spoofed, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let h = &r.body["headers"];
    for name in ["x-baffao-sub", "x-baffao-email", "x-baffao-identity", "authorization"] {
        assert!(h.get(name).is_none(), "{name} must be dropped: {h}");
    }

    // Login through the redirect, back to the page.
    let r = c.send(Method::GET, "/dashboard", &[("accept", "text/html")], None).await;
    let login = r.headers["location"].to_str().unwrap().to_owned();
    let r = c.send(Method::GET, &login, &[], None).await;
    let r = c.callback(&mock.approve(r.headers["location"].to_str().unwrap())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/dashboard");

    // Authenticated: mapped identity headers, spoofed ones dropped, no token by default.
    c.jar.0.insert("app_session".into(), "42".into());
    let r = c.send(Method::GET, "/dashboard", spoofed, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let h = r.body["headers"].clone();
    assert_eq!(h["x-baffao-sub"], "user-123");
    assert_eq!(h["x-baffao-name"], "Test%20User");
    assert_eq!(h["x-baffao-email"], "user@example.com");
    assert!(h.get("authorization").is_none(), "no access token outside access_token_routes");
    assert_eq!(h["cookie"], "app_session=42", "only the application's cookies are forwarded");
    assert_eq!(r.headers["cache-control"], "no-store");

    // The identity JWT verifies against the published JWK Set.
    let jwt = h["x-baffao-identity"].as_str().unwrap();
    let r = c.send(Method::GET, "/baffao/jwks.json", &[], None).await;
    let jwks: JwkSet = serde_json::from_value(r.body).unwrap();
    let kid = decode_header(jwt).unwrap().kid.unwrap();
    let key = DecodingKey::from_jwk(jwks.find(&kid).unwrap()).unwrap();
    let mut v = Validation::new(Algorithm::EdDSA);
    v.set_audience(&[format!("http://{}", app.addr)]);
    v.set_issuer(&[ORIGIN]);
    let claims = decode::<Value>(jwt, &key, &v).unwrap().claims;
    assert_eq!(claims["sub"], "user-123");
    assert_eq!(claims["email"], "user@example.com");
    assert!(claims.get("name").is_none(), "only the configured claims");
    assert!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() <= 60);

    // Access token injection on configured routes only, exactly scoped.
    let r = c.send(Method::GET, "/api/orders/7", &[], None).await;
    let auth = r.body["headers"]["authorization"].as_str().unwrap();
    let issued = mock.introspect(auth.strip_prefix("Bearer ").unwrap()).unwrap();
    assert_eq!(issued.scope, "orders");
    assert_eq!(issued.resource.as_deref(), Some("https://orders.example"));

    // Upstream cookies are returned, except Baffao's names.
    let r = c.send(Method::GET, "/set-cookie", &[], None).await;
    let set: Vec<_> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).collect();
    assert!(set.iter().any(|c| c.starts_with("app_pref=")));
    assert!(!set.iter().any(|c| c.starts_with("__Host-Http-baffao-session=forged")), "{set:?}");

    // Cross-site state-changing requests are refused before the upstream.
    let before = app.count();
    let r = c.send(Method::POST, "/form", &[("origin", "https://evil.test")], Some(json!({"a": 1}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c.send(Method::POST, "/form", &[("sec-fetch-site", "same-site")], Some(json!({"a": 1}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(app.count(), before);
    let r = c
        .send(Method::POST, "/form", &[("origin", ORIGIN), ("sec-fetch-site", "same-origin")], Some(json!({"a": 1})))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    // Path traversal is rejected.
    assert_eq!(c.send(Method::GET, "/a/%2e%2e/b", &[], None).await.status, StatusCode::BAD_REQUEST);

    // Same session, CSRF and logout behaviour as the BFF.
    assert_eq!(c.get("/baffao/auth/check").await.body["claims"]["sub"], "user-123");
    let r = c.send(Method::POST, "/baffao/auth/logout", &[CSRF], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = c.send(Method::GET, "/dashboard", &[("accept", "application/json")], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}
