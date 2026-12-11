# Baffao

Baffao is a Rust implementation of the backend patterns of
[RFC 10017 / BCP 212 "OAuth 2.0 for Browser-Based Applications"](https://www.rfc-editor.org/rfc/rfc10017.html):

- **Backend For Frontend (BFF)** (§6.1), recommended: Baffao is the OAuth client, keeps every token server-side and
  proxies API calls to an explicit allow-list of resource servers. JavaScript never sees a token.
- **Token-Mediating Backend (TMB)** (§6.2): Baffao is the OAuth client and hands short-lived, exactly-scoped access
  tokens to the frontend.
- **Session-only** (§7.1): OpenID Connect login and a cookie session in front of one upstream application, which
  receives identity headers or a short-lived signed identity JWT instead of OAuth tokens.

It is distributed as a library (`baffao-core`, `baffao-backend`) and as a ready-to-deploy server (`baffao-server`).

## What it does

| Area | Behaviour |
|---|---|
| Client | Confidential client only (`client_secret_basic` / `client_secret_post`); refuses to start without credentials. Secrets come from the environment or files, never from the config file, and are redacted in logs. |
| Authorization request | Authorization code + PKCE (S256 only), opaque 256-bit `state`, OIDC `nonce`, RFC 8707 `resource`. Secrets of the flow are kept in a server-side, encrypted, single-use **login transaction** referenced by a `__Host-Http-baffao-tx` cookie (`SameSite=Lax`, 10 min). |
| Callback | Constant-time `state` check, RFC 9207 `iss` check (mix-up defense), AS error handling, code exchange, ID Token validation (JWKS, asymmetric algorithms only, `iss`/`aud`/`azp`/`exp`/`iat`/`nonce`/`at_hash`/`c_hash`), optional UserInfo. A new session ID is issued on every login. |
| Authorization server | Configured by `issuer`; endpoints are discovered (RFC 8414 / OIDC Discovery) and validated (exact issuer, HTTPS, PKCE S256). |
| Session | `__Host-Http-baffao-session` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`). Server-side storage (memory, Redis or PostgreSQL) encrypted with XChaCha20-Poly1305 and key rotation, or an encrypted client-side cookie mode. Session lifetime is capped by the refresh token lifetime and never extended. |
| Tokens | Exact-scope caching (a broader cached token is never reused), down-scoping via refresh, refresh slightly before expiry, single-flight refresh across instances, refresh token rotation, session invalidated on `invalid_grant`. |
| CSRF | A static custom header (`X-Baffao-CSRF: 1`) is required on **every** request to the session, token, logout and proxy endpoints, plus strict CORS, `Sec-Fetch-Site` and `Origin` checks. A session-bound token mode is available as an alternative. |
| Proxy (BFF) | Explicit routes (`prefix` → `upstream`, methods, scopes, resource); HTTPS upstreams; path traversal and encoded-separator rejection; no redirect following; header allow-lists (cookies are never forwarded); streamed, size-limited bodies; one refresh-and-retry on `401 invalid_token`. |
| Session mode | Reverse proxy to one upstream application: `sub` and allow-listed claims as headers (inbound look-alikes are stripped), optional Ed25519 identity JWT (`exp` ≤ 60 s) with a JWKS endpoint, optional access token per route, login redirect for anonymous navigations. |
| Logout | `POST` + CSRF; RFC 7009 revocation of the refresh and access tokens; optional OIDC RP-initiated logout and back-channel logout receiver. |
| Hardening | Rate limiting per IP and session (trusted-proxy aware), body limits and timeouts, `Cache-Control: no-store` and `Referrer-Policy: no-referrer` on auth endpoints, CSP for served static files, stable error codes (no internal details), redacted request logging. |
| Operations | JSON logs, Prometheus metrics on a separate listener, optional OTLP trace export, health check, graceful shutdown. |

Security events (`login_succeeded`, `session_invalidated`, `csrf_rejected`, …) are emitted to pluggable sinks;
the open-source distribution logs them at debug level and counts them in metrics.

## Quick start

```bash
cargo build --release -p baffao-server

export BAFFAO_CLIENT_SECRET='…'                                # or BAFFAO_CLIENT_SECRET_FILE
export BAFFAO_ENCRYPTION_KEYS="k1:$(openssl rand -base64 32)"   # or BAFFAO_ENCRYPTION_KEYS_FILE

./target/release/baffao-server --config config/default.json check-config
./target/release/baffao-server --config config/default.json serve
```

See [docs/configuration.md](docs/configuration.md) for every option, [examples/hydra-example](examples/hydra-example)
for a local setup with Ory Hydra, and [docs/authorization-server-checklist.md](docs/authorization-server-checklist.md)
for the authorization server side.

### Frontend usage (BFF)

```js
const csrf = { 'X-Baffao-CSRF': '1' };

// Session state (claims are limited to oauth.session_claims).
const session = await fetch('/baffao/auth/check', { headers: csrf }).then(r => r.json());
if (!session.authenticated) location.href = '/baffao/auth/login?return_to=' + encodeURIComponent(location.pathname);

// API calls go through the proxy; the browser never sees a token.
const orders = await fetch('/baffao/api/orders/42', { headers: csrf }).then(r => r.json());

// Logout.
const { logout_url } = await fetch('/baffao/auth/logout', { method: 'POST', headers: csrf }).then(r => r.json());
location.href = logout_url;
```

Serve the frontend from the same origin as Baffao (`static_files` or a reverse proxy). If it runs on another
origin, list it in `cors.allowed_origins` and use `credentials: 'include'`.

## Using the libraries

```rust
use baffao_backend::{BackendBuilder, BackendConfig};
use baffao_backend::baffao_core::secret::SecretString;

let config: BackendConfig = serde_json::from_str(&json)?;
let (backend, warnings) = BackendBuilder::new(config)
    .client_secret(SecretString::from(secret))
    .build()          // validates the config and discovers the authorization server
    .await?;
let app: axum::Router = backend.router();
```

`BackendBuilder` also accepts:

| Extension point | Trait |
|---|---|
| Client authentication | `baffao_core::client_auth::ClientAuthenticator` |
| Token endpoint request customization | `baffao_core::hooks::TokenRequestCustomizer` |
| Signing of proxied requests | `baffao_core::hooks::OutboundRequestSigner` |
| Security event sinks | `baffao_core::events::AuditSink` |
| Request policies (allow/deny before routing) | `baffao_core::policy::RequestPolicy` |
| Storage | `baffao_core::store::KvStore` |
| Additional login methods | `baffao_backend::LoginMethod` |

`baffao-core` contains no web framework and no runtime-specific code, so it also compiles to `wasm32-unknown-unknown`.

## Project structure

- **baffao-core**: platform-agnostic OAuth/OIDC client, metadata discovery, ID Token validation, sessions and
  login transactions, encryption, CSRF, proxy route validation, rate limiting, extension traits.
- **baffao-backend**: axum implementation of both patterns.
- **baffao-server**: configuration loading, storage selection (and `migrate` for PostgreSQL), telemetry, binary.

## Telemetry

The `baffao-server` binaries published by CerberAuth (the Docker image) collect anonymous usage data to help improve the tool. Nothing from your traffic or configuration is ever collected: no paths, user or session identifiers, tokens, hostnames, issuers, client IDs or request content.

- **Every command**: which command ran, the names (never the values) of the flags used, how it exited and how long it took, the version, OS and architecture, basic resource usage, how often a command was mistyped (never what you typed) and whether it crashed (never the crash message). Interactive runs also include a random install and session identifier; runs in CI are fully anonymous.
- **`serve`, at start**: the pattern (`bff`, `tmb`, `session`), the storage backend, the session mode, how long the server took to start, and which optional features are enabled (static files, CORS, back-channel logout, identity JWT, Prometheus metrics, OTLP export, custom base path, dev mode). If it fails to start, a fixed reason (`config`, `secrets`, `storage`, `schema`, `listen`, …), never the error message.
- **`serve`, while running**: requests counted by endpoint (`login`, `callback`, `check`, `logout`, `token`, `proxy`, …; anything else is `other`), HTTP method and status class, with their duration; failures by exact status code; and security events by kind (`login_succeeded`, `rate_limited`, …).
- **`serve`, as a long-running process**: it is reported as one, not as a command: a start, a heartbeat every 15 minutes with its uptime and memory and CPU use, and a stop with why it stopped (shutdown, error or crash). The settings it runs with (storage backend, pattern, session mode and the optional features above, each as a fixed value such as `postgres` or `on`), the number of requests in flight at each heartbeat, and the requests it serves by endpoint (`POST /auth/token`, never the path) with their duration.
- **`serve`, at shutdown**: how long it ran and how many requests it served in total.

Builds from source and the `baffao-*` crates send nothing, as does `healthcheck`. You can opt out by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## Security documentation

- [Threat model and deployment guidance](docs/threat-model.md)
- [RFC 10017 conformance checklist](docs/rfc10017-conformance.md)
- [Authorization server configuration checklist](docs/authorization-server-checklist.md)
- [Security policy and vulnerability reporting](SECURITY.md)
- [Comparison with other session, BFF and proxy approaches](docs/comparison.md)

## Baffao Enterprise

Sender-constrained tokens (DPoP), CIBA, `private_key_jwt` / mTLS / PAR / JAR, security policies (IP access rules,
audit logging, anomaly detection) and WebAssembly bindings are available in Baffao Enterprise, built on the
extension points above.

## License

Licensed under either of Apache License, Version 2.0 or MIT license, at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you
shall be dual licensed as above, without any additional terms or conditions.
