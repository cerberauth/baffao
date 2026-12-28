/*!
# Baffao Backend

[axum](https://docs.rs/axum) implementation of the two backend patterns of
[RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html):

* **Backend For Frontend** ([`Mode::Bff`], recommended): the backend is the OAuth client,
  keeps every token server-side and proxies API calls to an explicit allow-list of
  resource servers.
* **Token-Mediating Backend** ([`Mode::Tmb`]): the backend is the OAuth client and hands
  short-lived, exactly-scoped access tokens to the frontend.
* **Session-only** ([`Mode::Session`], RFC 10017 §7.1): OpenID Connect login and a cookie
  session in front of one upstream application, which receives identity headers or a
  signed identity JWT.

## Endpoints (under `base_path`, default `/baffao`)

| Endpoint | Description |
|---|---|
| `GET /auth/login?return_to=/path` | Starts the authorization code flow (PKCE, opaque state, login transaction cookie) |
| `GET /auth/callback` | Redirect URI: validates `state` / `iss`, exchanges the code, validates the ID Token, creates the session |
| `GET /auth/check` | Session status and configured claims (CSRF header required) |
| `POST /auth/token` | TMB only: access token for an allowed scope / resource (CSRF header required) |
| `POST /auth/logout` | Revokes tokens, deletes the session, returns the logout URL (CSRF header required) |
| `POST /auth/backchannel-logout` | OIDC back-channel logout receiver (optional) |
| `ANY /api/{route}/…` | BFF only: proxy to allow-listed upstreams (CSRF header required) |
| `GET /.well-known/baffao.js` | JavaScript client for the frontend, configured like the server |
| `GET /jwks.json` | With an identity JWT (session mode or forward authentication): its public keys |
| `ANY` outside `base_path` | Session mode: reverse proxy to the upstream application, with the user identity |
| `GET /healthz` | Liveness |

With `forward_auth`, a second router ([`Backend::forward_auth_router`]) answers the reverse proxy on
`/forward-auth` (Traefik, Caddy) and `/auth-request` (Nginx). Its responses carry access tokens: serve it on a
listener that browsers cannot reach.

## Extension points

[`BackendBuilder`] accepts a custom [`ClientAuthenticator`], token request customizers,
outbound request signers, audit sinks, request policies and additional
[`LoginMethod`]s, so features can be added without forking this crate.
*/

#![forbid(unsafe_code)]

mod builder;
mod client_ip;
pub mod config;
mod error;
mod forward_auth;
mod handlers;
mod login_method;
mod middleware;
mod proxy;
mod routes;
mod session_proxy;
mod state;
mod tokens;

pub use baffao_core;
pub use baffao_core::client_auth::ClientAuthenticator;
pub use builder::{BackendBuilder, BuildError};
pub use client_ip::{resolve as resolve_client_ip, ClientIp};
pub use config::{BackendConfig, ConfigError, Mode};
pub use error::ApiError;
pub use login_method::LoginMethod;
pub use state::Backend;

/// Version of the crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
