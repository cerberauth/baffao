# Baffao

Keep OAuth tokens out of the browser. Baffao is a Rust server that signs your users in with OAuth 2.0 / OpenID Connect,
keeps their tokens on the server and gives your frontend an `HttpOnly` cookie. It implements the backend patterns of
[RFC 10017 / BCP 212 "OAuth 2.0 for Browser-Based Applications"](https://www.rfc-editor.org/rfc/rfc10017.html):

- **Backend For Frontend (BFF)** (§6.1), recommended: Baffao is the OAuth client, keeps every token server-side and
  proxies API calls to an explicit allow-list of resource servers. JavaScript never sees a token.
- **Token-Mediating Backend (TMB)** (§6.2): Baffao is the OAuth client and hands short-lived, exactly-scoped access
  tokens to the frontend.
- **Session-only** (§7.1): OpenID Connect login and a cookie session in front of one upstream application, which
  receives identity headers or a short-lived signed identity JWT instead of OAuth tokens.

It is distributed as a ready-to-deploy server (`baffao-server`).

## How it works

![Without Baffao, JavaScript in the browser holds the access and refresh tokens, so any script on the page can steal them. With Baffao, the browser only holds an HttpOnly cookie, and Baffao holds the tokens, talks to the authorization server and calls your APIs.](docs/images/architecture.svg)

The browser holds a session cookie it cannot read, and calls your APIs through Baffao. Baffao runs the authorization
code flow with PKCE, validates the ID Token, refreshes and revokes tokens, enforces CSRF and CORS rules, and forwards
requests to the APIs you allow-listed. See [How it works](https://www.cerberauth.com/docs/baffao/how-it-works/) for
every flow, and [Choose a pattern](https://www.cerberauth.com/docs/baffao/choose-a-pattern/) to pick a mode.

## Quick start

```bash
cargo build --release -p baffao-server

export BAFFAO_CLIENT_SECRET='…'                                # or BAFFAO_CLIENT_SECRET_FILE
export BAFFAO_ENCRYPTION_KEYS="k1:$(openssl rand -base64 32)"   # or BAFFAO_ENCRYPTION_KEYS_FILE

./target/release/baffao-server --config config/default.json check-config
./target/release/baffao-server --config config/default.json serve
```

Register Baffao at your authorization server as a confidential client with the exact redirect URI
`https://<your-origin>/baffao/auth/callback`. Then call it from your frontend, which must be served from the same origin:

```js
// Served by Baffao and configured like the server, from a <script type="module">.
import { baffao } from '/baffao/.well-known/baffao.js';

// Session state (claims are limited to oauth.session_claims).
const session = await baffao.checkSession();
if (!session.authenticated) baffao.login(location.pathname);

// API calls go through the proxy; the browser never sees a token.
const order = await baffao.fetch('/orders/42').then(r => r.json());

// Logout.
await baffao.logout();
```

The client sends the CSRF header of the configured `csrf.mode` with every request. The same client is published on npm
as [`@cerberauth/baffao`](baffao-backend/js), with TypeScript types, for frontends built with a bundler.

Without the client, send the `X-Baffao-CSRF: 1` header yourself. This static header is the recommended CSRF defense.
With `csrf.mode: "double_submit"`, send the value of the `__Host-baffao-csrf` cookie in that header instead. The cookie
is signed for the session, set at login and renewed by `/baffao/auth/check`, which accepts any non-empty header value.

The [getting started guide](https://www.cerberauth.com/docs/baffao/getting-started/) walks through every step.
[examples/stubidp](examples/stubidp) runs a local setup with [StubIdP](https://www.cerberauth.com/docs/stubidp/), a
mock OpenID Connect provider.

## Behind a reverse proxy

Baffao runs behind the reverse proxy you already have, in one of two ways. See the
[deployment guide](https://www.cerberauth.com/docs/baffao/deployment/).

- [Proxy `/baffao/` to it](examples/reverse-proxy) with Nginx, Apache or Traefik.
- [Forward authentication](examples/forward-auth) with Nginx `auth_request` or Traefik `forwardAuth`: the proxy keeps
  forwarding requests to your application, and adds the identity and access token Baffao returns. Configure it with
  `forward_auth`; it listens on `server.forward_auth_listen` (default `127.0.0.1:4180`), which must stay private.

## Documentation

The documentation is published at [cerberauth.com/docs/baffao](https://www.cerberauth.com/docs/baffao/) and lives in
[cerberauth/docs](https://github.com/cerberauth/docs).

- [Getting started](https://www.cerberauth.com/docs/baffao/getting-started/)
- [How it works](https://www.cerberauth.com/docs/baffao/how-it-works/)
- [Choose a pattern](https://www.cerberauth.com/docs/baffao/choose-a-pattern/)
- [Configuration reference](https://www.cerberauth.com/docs/baffao/configuration/)

### Security documentation

- [Threat model and deployment guidance](https://www.cerberauth.com/docs/baffao/threat-model/)
- [RFC 10017 conformance](docs/rfc10017-conformance.md) (kept in this repository: tests check it against the code)
- [Authorization server configuration checklist](https://www.cerberauth.com/docs/baffao/authorization-server-checklist/)
- [Comparison with other session, BFF and proxy approaches](https://www.cerberauth.com/docs/baffao/comparison/)
- [Security policy and vulnerability reporting](SECURITY.md)

## Project structure

- **baffao-core**: platform-agnostic OAuth/OIDC client, metadata discovery, ID Token validation, sessions and
  login transactions, encryption, CSRF, proxy route validation, rate limiting, extension traits. It contains no web
  framework and no runtime-specific code, so it also compiles to `wasm32-unknown-unknown`.
- **baffao-backend**: axum implementation of the three patterns, and the JavaScript client (`js/`).
- **baffao-server**: configuration loading, storage selection (and `migrate` for PostgreSQL), telemetry, binary.

## Telemetry

The `baffao-server` binaries published by CerberAuth (the Docker image) collect anonymous usage data to help improve the tool. Nothing from your traffic or configuration is ever collected: no paths, user or session identifiers, tokens, hostnames, issuers, client IDs or request content.

- **Every command**: which command ran, the names (never the values) of the flags used, how it exited and how long it took, the version, OS and architecture, basic resource usage, how often a command was mistyped (never what you typed) and whether it crashed (never the crash message). Interactive runs also include a random install and session identifier; runs in CI are fully anonymous.
- **`serve`, at start**: the pattern (`bff`, `tmb`, `session`), the storage backend, the session mode, how long the server took to start, and which optional features are enabled (static files, CORS, back-channel logout, identity JWT, Prometheus metrics, OTLP export, custom base path, dev mode). If it fails to start, a fixed reason (`config`, `secrets`, `storage`, `schema`, `listen`, …), never the error message.
- **`serve`, while running**: requests counted by endpoint (`login`, `callback`, `check`, `logout`, `token`, `proxy`, `client`, …; anything else is `other`), HTTP method and status class, with their duration; failures by exact status code; and security events by kind (`login_succeeded`, `rate_limited`, …).
- **`serve`, as a long-running process**: it is reported as one, not as a command: a start, a heartbeat every 15 minutes with its uptime and memory and CPU use, and a stop with why it stopped (shutdown, error or crash). The settings it runs with (storage backend, pattern, session mode and the optional features above, each as a fixed value such as `postgres` or `on`), the number of requests in flight at each heartbeat, and the requests it serves by endpoint (`POST /auth/token`, never the path) with their duration.
- **`serve`, at shutdown**: how long it ran and how many requests it served in total.

Builds from source and the `baffao-*` crates send nothing, as does `healthcheck`. You can opt out by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## Baffao Enterprise

Sender-constrained tokens (DPoP), CIBA, `private_key_jwt` / mTLS / PAR / JAR, security policies (IP access rules,
audit logging, anomaly detection) and WebAssembly bindings are available in Baffao Enterprise.

## License

Licensed under either of Apache License, Version 2.0 or MIT license, at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you
shall be dual licensed as above, without any additional terms or conditions.
