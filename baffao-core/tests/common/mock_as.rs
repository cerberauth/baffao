//! In-process mock OAuth 2.0 / OIDC authorization server for tests.
//!
//! Shared by `baffao-core` and `baffao-backend` integration tests via `#[path]`.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use baffao_core::crypto::{b64url_encode, sha256};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

pub const CLIENT_ID: &str = "baffao-client";
pub const CLIENT_SECRET: &str = "baffao-secret";
pub const KID: &str = "test-key";

pub fn signing_key() -> EncodingKey {
    EncodingKey::from_ed_pem(include_bytes!("../fixtures/ed25519.pem")).unwrap()
}

pub fn other_signing_key() -> EncodingKey {
    EncodingKey::from_ed_pem(include_bytes!("../fixtures/ed25519-other.pem")).unwrap()
}

pub fn public_x() -> String {
    include_str!("../fixtures/ed25519.x").trim().to_owned()
}

#[derive(Clone, Debug)]
pub struct CodeGrant {
    pub challenge: String,
    pub redirect_uri: String,
    pub nonce: Option<String>,
    pub scope: String,
}

#[derive(Clone, Debug)]
pub struct RtGrant {
    pub scope: String,
    pub sub: String,
}

#[derive(Clone, Debug)]
pub struct IssuedAt {
    pub scope: String,
    pub resource: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct MockState {
    pub issuer: String,
    pub subject: String,
    pub codes: HashMap<String, CodeGrant>,
    pub refresh_tokens: HashMap<String, RtGrant>,
    pub access_tokens: HashMap<String, IssuedAt>,
    pub revoked: Vec<String>,
    pub counter: u64,
    pub token_calls: usize,
    pub refresh_calls: usize,
    // Behaviour switches.
    pub iss_supported: bool,
    pub rotate_refresh: bool,
    pub refresh_expires_in: Option<i64>,
    pub access_ttl: i64,
    pub omit_scope: bool,
    pub ignore_refresh_scope: bool,
    pub refresh_invalid_grant: bool,
    pub nonce_override: Option<String>,
    pub refresh_delay_ms: u64,
    pub userinfo: Value,
    pub token_auth_seen: Vec<String>,
    /// Query of the last authorization request.
    pub last_authorization: HashMap<String, String>,
    /// `auth_time` / `acr` claims added to ID Tokens.
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
}

#[derive(Clone)]
pub struct MockAs {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockState>>,
}

impl MockAs {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let state = Arc::new(Mutex::new(MockState {
            issuer: issuer.clone(),
            subject: "user-123".into(),
            codes: HashMap::new(),
            refresh_tokens: HashMap::new(),
            access_tokens: HashMap::new(),
            revoked: Vec::new(),
            counter: 0,
            token_calls: 0,
            refresh_calls: 0,
            iss_supported: true,
            rotate_refresh: true,
            refresh_expires_in: None,
            access_ttl: 300,
            omit_scope: false,
            ignore_refresh_scope: false,
            refresh_invalid_grant: false,
            nonce_override: None,
            refresh_delay_ms: 0,
            userinfo: json!({"sub": "user-123", "name": "Test User", "email": "user@example.com"}),
            token_auth_seen: Vec::new(),
            last_authorization: HashMap::new(),
            auth_time: None,
            acr: None,
        }));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/token", post(token))
            .route("/jwks", get(jwks))
            .route("/revoke", post(revoke))
            .route("/userinfo", get(userinfo))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { addr, state }
    }

    pub fn issuer(&self) -> String {
        self.state.lock().unwrap().issuer.clone()
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// Simulates user approval at the authorization endpoint. Returns the redirect URI
    /// query string (code, state, iss).
    pub fn approve(&self, authorization_url: &str) -> String {
        let url = url::Url::parse(authorization_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["code_challenge_method"], "S256");
        let mut s = self.state.lock().unwrap();
        s.last_authorization = q.clone();
        s.counter += 1;
        let code = format!("code-{}", s.counter);
        s.codes.insert(
            code.clone(),
            CodeGrant {
                challenge: q["code_challenge"].clone(),
                redirect_uri: q["redirect_uri"].clone(),
                nonce: q.get("nonce").cloned(),
                scope: q.get("scope").cloned().unwrap_or_default(),
            },
        );
        let mut out = url::form_urlencoded::Serializer::new(String::new());
        out.append_pair("code", &code).append_pair("state", &q["state"]);
        if s.iss_supported {
            out.append_pair("iss", &s.issuer);
        }
        out.finish()
    }

    /// Whether an access token is currently valid; returns its scope and resource.
    pub fn introspect(&self, token: &str) -> Option<IssuedAt> {
        let s = self.state.lock().unwrap();
        let t = s.access_tokens.get(token)?;
        (t.expires_at > time::OffsetDateTime::now_utc().unix_timestamp() && !s.revoked.iter().any(|r| r == token))
            .then(|| t.clone())
    }

    pub fn id_token(&self, claims: Value) -> String {
        sign(claims, &signing_key(), Some(KID))
    }
}

pub fn sign(claims: Value, key: &EncodingKey, kid: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = kid.map(str::to_owned);
    encode(&header, &claims, key).unwrap()
}

async fn discovery(State(s): State<Arc<Mutex<MockState>>>) -> Json<Value> {
    let s = s.lock().unwrap();
    let i = &s.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "userinfo_endpoint": format!("{i}/userinfo"),
        "revocation_endpoint": format!("{i}/revoke"),
        "end_session_endpoint": format!("{i}/logout"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "id_token_signing_alg_values_supported": ["EdDSA", "RS256"],
        "authorization_response_iss_parameter_supported": s.iss_supported,
        "backchannel_logout_supported": true
    }))
}

async fn jwks() -> Json<Value> {
    Json(json!({"keys": [
        {"kty": "OKP", "crv": "Ed25519", "x": public_x(), "kid": KID, "use": "sig", "alg": "EdDSA"},
        {"kty": "RSA", "kid": "enc-key", "use": "enc", "n": "AQAB", "e": "AQAB"},
        {"kty": "unknown-kty", "kid": "weird"}
    ]}))
}

fn oauth_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({"error": error, "error_description": "mock"}))).into_response()
}

fn client_authenticated(s: &mut MockState, headers: &HeaderMap, form: &HashMap<String, String>) -> bool {
    use base64::Engine;
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let Some(b64) = auth.strip_prefix("Basic ") else { return false };
        let decoded = base64::engine::general_purpose::STANDARD.decode(b64).unwrap_or_default();
        s.token_auth_seen.push("client_secret_basic".into());
        return String::from_utf8_lossy(&decoded) == format!("{CLIENT_ID}:{CLIENT_SECRET}");
    }
    s.token_auth_seen.push("client_secret_post".into());
    form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
        && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
}

fn issue(
    s: &mut MockState,
    scope: &str,
    resource: Option<String>,
    sub: &str,
    nonce: Option<String>,
    with_id_token: bool,
) -> Value {
    s.counter += 1;
    let at = format!("at-{}", s.counter);
    let rt = format!("rt-{}", s.counter);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    s.access_tokens.insert(at.clone(), IssuedAt { scope: scope.into(), resource, expires_at: now + s.access_ttl });
    s.refresh_tokens.insert(rt.clone(), RtGrant { scope: scope.into(), sub: sub.into() });
    let mut body = json!({
        "access_token": at,
        "token_type": "Bearer",
        "expires_in": s.access_ttl,
        "refresh_token": rt,
    });
    if !s.omit_scope {
        body["scope"] = scope.into();
    }
    if let Some(r) = s.refresh_expires_in {
        body["refresh_expires_in"] = r.into();
    }
    if with_id_token {
        let at_hash = {
            let d = sha2_half(at.as_bytes());
            b64url_encode(&d)
        };
        let mut claims = json!({
            "iss": s.issuer, "aud": CLIENT_ID, "sub": sub, "iat": now, "exp": now + 300,
            "at_hash": at_hash, "sid": "op-session-1", "name": "Test User", "email": "user@example.com"
        });
        if let Some(n) = s.nonce_override.clone().or(nonce) {
            claims["nonce"] = n.into();
        }
        if let Some(t) = s.auth_time {
            claims["auth_time"] = t.into();
        }
        if let Some(acr) = &s.acr {
            claims["acr"] = acr.clone().into();
        }
        body["id_token"] = sign(claims, &signing_key(), Some(KID)).into();
    }
    body
}

fn sha2_half(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    // EdDSA (Ed25519) uses SHA-512 for at_hash.
    sha2::Sha512::digest(data)[..32].to_vec()
}

async fn token(
    State(st): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let (response, delay) = token_sync(&st, &headers, &form);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    response
}

fn token_sync(st: &Arc<Mutex<MockState>>, headers: &HeaderMap, form: &HashMap<String, String>) -> (Response, u64) {
    let mut s = st.lock().unwrap();
    let delay = s.refresh_delay_ms;
    (token_inner(&mut s, headers, form), delay)
}

fn token_inner(s: &mut MockState, headers: &HeaderMap, form: &HashMap<String, String>) -> Response {
    s.token_calls += 1;
    if !client_authenticated(s, headers, form) {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(grant) = form.get("code").and_then(|c| s.codes.remove(c)) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            if form.get("redirect_uri") != Some(&grant.redirect_uri) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            if b64url_encode(&sha256(verifier.as_bytes())) != grant.challenge {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let sub = s.subject.clone();
            let oidc = grant.scope.split(' ').any(|x| x == "openid");
            Json(issue(s, &grant.scope, form.get("resource").cloned(), &sub, grant.nonce, oidc)).into_response()
        }
        Some("refresh_token") => {
            s.refresh_calls += 1;
            let rt = form.get("refresh_token").cloned().unwrap_or_default();
            if s.refresh_invalid_grant {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let grant =
                if s.rotate_refresh { s.refresh_tokens.remove(&rt) } else { s.refresh_tokens.get(&rt).cloned() };
            let Some(grant) = grant else { return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant") };
            let granted: HashSet<&str> = grant.scope.split(' ').collect();
            let scope = match form.get("scope") {
                Some(req) if !s.ignore_refresh_scope => {
                    if !req.split(' ').all(|x| granted.contains(x)) {
                        return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
                    }
                    req.clone()
                }
                _ => grant.scope.clone(),
            };
            let mut body = issue(s, &scope, form.get("resource").cloned(), &grant.sub, None, false);
            // Keep the original grant scope on the new refresh token.
            if let Some(new_rt) = body["refresh_token"].as_str() {
                s.refresh_tokens.insert(new_rt.to_owned(), grant.clone());
            }
            if !s.rotate_refresh {
                body.as_object_mut().unwrap().remove("refresh_token");
            }
            Json(body).into_response()
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
}

async fn revoke(
    State(st): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut s = st.lock().unwrap();
    if !client_authenticated(&mut s, &headers, &form) {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    if let Some(t) = form.get("token") {
        s.revoked.push(t.clone());
        s.refresh_tokens.remove(t);
    }
    StatusCode::OK.into_response()
}

async fn userinfo(State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap) -> Response {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let s = st.lock().unwrap();
    match token.and_then(|t| s.access_tokens.get(t)) {
        Some(_) => Json(s.userinfo.clone()).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}
