# Configuration reference

`baffao-server` reads a JSON file (`--config`, `BAFFAO_CONFIG`, default `config/default.json`). Any value can be
overridden with an environment variable `BAFFAO__<SECTION>__<KEY>`, for example
`BAFFAO__OAUTH__CLIENT_ID=my-client` or `BAFFAO__STORAGE__TYPE=redis`. Startup fails on invalid or insecure
settings, and non-fatal findings are logged as warnings. `baffao-server check-config` validates the configuration and
the authorization server metadata without serving.

## Secrets

Secrets are **never** read from the configuration file (`oauth.client_secret` is rejected). For each secret, set
the variable or `<VARIABLE>_FILE` (path to a file containing it), not both.

| Variable | Description |
|---|---|
| `BAFFAO_CLIENT_SECRET` | OAuth client secret (required). |
| `BAFFAO_ENCRYPTION_KEYS` | Comma-separated `id:base64` 256-bit keys. The first one encrypts and the others only decrypt (rotation). Required with Redis or PostgreSQL storage, or cookie sessions, outside `dev_mode`. Without it, an ephemeral key is generated. |
| `BAFFAO_REDIS_URL` | Redis URL (`rediss://` recommended), when it contains a password. |
| `BAFFAO_POSTGRES_URL` | PostgreSQL URL (`postgres://user:password@host/db?sslmode=require`), when it contains a password. |
| `BAFFAO_IDENTITY_SIGNING_KEYS` | Session mode: Ed25519 private keys (PKCS#8 PEM, `openssl genpkey -algorithm ed25519`) signing the identity JWT. The first key signs, all are published (rotation). Required with shared storage outside `dev_mode` when `upstream.identity_jwt` is set; otherwise an ephemeral key is generated. |

## Top level

| Key | Default | Description |
|---|---|---|
| `mode` | `"bff"` | `"bff"` (Backend For Frontend), `"tmb"` (Token-Mediating Backend) or `"session"` (session-only, see [`upstream`](#upstream-session-mode)). |
| `dev_mode` | `false` | Allows `http` URLs and insecure cookie flags. Never use in production. |
| `base_path` | `"/baffao"` | Mount point of the endpoints (`""` for the root). |

## `server`

| Key | Default | Description |
|---|---|---|
| `listen` | `"0.0.0.0:3000"` | Listen address. |

## `oauth`

| Key | Default | Description |
|---|---|---|
| `issuer` | required | Issuer identifier. It must match the discovered metadata exactly. |
| `client_id` | required | Client identifier. |
| `token_endpoint_auth_method` | `"client_secret_basic"` | Or `"client_secret_post"`. |
| `redirect_uri` | required | Must be `https://<origin><base_path>/auth/callback`. |
| `scopes` | `["openid"]` | Requested scopes. Keep them minimal. |
| `resources` | `[]` | RFC 8707 resource indicators in the authorization request. Proxy route resources are added automatically. |
| `default_resource` | `null` | Resource for the access token obtained at login. |
| `extra_authorization_params` | `{}` | Extra authorization request parameters sent on every login. Protocol parameters (`state`, `redirect_uri`, …) are refused. |
| `allowed_login_params` | `{}` | Per-login parameters accepted from the query string of `/auth/login`. See below. |
| `claims` | `null` | OIDC `claims` request parameter (JSON object with `userinfo` and/or `id_token` members), sent on every login. Requires `openid`. |
| `discovery` | `true` | Use RFC 8414 / OIDC discovery. |
| `endpoints` | `{}` | Overrides: `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `revocation_endpoint`, `end_session_endpoint`. |
| `id_token_signing_algs` | all asymmetric | Allowed ID Token algorithms, intersected with the AS metadata. `HS*` is refused. |
| `fetch_userinfo` | `false` | Fetch claims from the UserInfo endpoint after login. |
| `session_claims` | `["sub"]` | Claims returned by `/auth/check`. |
| `default_access_token_lifetime_secs` | `300` | Lifetime assumed when the AS omits `expires_in`. |
| `refresh_token_max_lifetime_secs` | `86400` | Refresh token (hence session) lifetime when the AS omits `refresh_expires_in`. |
| `refresh_skew_secs` | `30` | Refresh this long before expiry (capped at half the token lifetime). |
| `clock_leeway_secs` | `60` | Clock skew tolerance for ID Tokens. |
| `accepted_token_types` | `["Bearer"]` | Token types accepted from the token endpoint. |
| `post_login_redirect` | `"/"` | Relative path after login when no `return_to` is given. |
| `post_logout_redirect` | `"/"` | Relative path returned by logout (without RP-initiated logout). |
| `return_to_allowed_paths` | `["/"]` | Allowed `return_to` path prefixes. |
| `rp_initiated_logout` | `false` | Return the AS `end_session_endpoint` URL from logout. |
| `post_logout_redirect_uri` | `null` | Absolute URI registered at the AS for RP-initiated logout. |
| `backchannel_logout` | `false` | Enable `POST <base_path>/auth/backchannel-logout`. |
| `revoke_on_logout` | `true` | Revoke tokens at the AS (RFC 7009) on logout. |
| `timeout_secs` | `10` | Timeout of calls to the AS. |

### Per-login parameters

`GET <base_path>/auth/login` accepts `prompt`, `max_age`, `login_hint`, `acr_values` and `ui_locales` in its query
string, only when listed in `oauth.allowed_login_params`. A parameter that is not listed, repeated or invalid makes
the login fail with `400 invalid_request`. Accepted values are stored in the login transaction and sent in the
authorization request.

| Key | Description |
|---|---|
| `prompt.values` | Allowed `prompt` values among `none`, `login`, `consent`, `select_account`, `create`. `none` cannot be combined. |
| `max_age.max` | Largest accepted `max_age`, in seconds. |
| `max_age.enforce` | Reject the callback when the ID Token has no `auth_time` or one older than the requested `max_age` (plus `clock_leeway_secs`). Requires `openid`. |
| `acr_values.values` | Allowed authentication context class references. |
| `acr_values.enforce` | Reject the callback when the ID Token `acr` is not one of the requested values. Requires `openid`. |
| `login_hint.max_length` | Maximum length (default 256, at most 2048). |
| `ui_locales.max_length` | Maximum length (default 64). Each tag may only contain letters, digits and `-`. |

```json
"allowed_login_params": {
  "prompt": { "values": ["login", "select_account"] },
  "max_age": { "max": 3600, "enforce": true },
  "acr_values": { "values": ["urn:example:mfa"], "enforce": true },
  "login_hint": {}
}
```

A parameter cannot be both static (`extra_authorization_params`) and per-login.

## `session`

| Key | Default | Description |
|---|---|---|
| `mode` | `"server"` | `"server"` (store holds the session, cookie holds a random ID) or `"cookie"` (encrypted session in the cookie). |
| `cookie_name` | `"__Host-Http-baffao-session"` | Session cookie name. |
| `same_site` | `"strict"` | `strict`, `lax` or `none`. Anything other than `strict` produces a warning. |
| `secure`, `http_only` | `true` | Can only be disabled in `dev_mode`. |
| `path`, `domain` | `"/"`, `null` | `__Host-` cookies require `Path=/` and no `Domain`. |
| `max_lifetime_secs` | `86400` | Absolute session lifetime (also capped by the refresh token). |
| `transaction_cookie_name` | `"__Host-Http-baffao-tx"` | Login transaction cookie (always `SameSite=Lax`). |
| `transaction_ttl_secs` | `600` | Login transaction lifetime. |
| `cookie_max_chunks` | `4` | Maximum cookies per session in cookie mode. |

## `csrf`

| Key | Default | Description |
|---|---|---|
| `header_name` | `"x-baffao-csrf"` | Custom header required on protected endpoints (every method). |
| `header_value` | `"1"` | Expected static value. |
| `mode` | `"header"` | `"header"` (static value) or `"token"` (session-bound token from `/auth/check`). |
| `reject_cross_site` | `true` | Reject `Sec-Fetch-Site: cross-site`. |
| `check_origin` | `true` | Reject state-changing requests whose `Origin` is not allowed. |

## `cors`

| Key | Default | Description |
|---|---|---|
| `allowed_origins` | `[]` | Exact origins allowed to call Baffao with credentials. Leave empty for same-origin deployments. |
| `max_age_secs` | `600` | Preflight cache duration. |

## `proxy` (BFF)

| Key | Default | Description |
|---|---|---|
| `path` | `"/api"` | Mount point under `base_path`. |
| `routes` | required in BFF mode | `[{ "prefix", "upstream", "methods", "scopes", "resource" }]`. `scopes` empty means the token obtained at login is used. |
| `forwarded` | `"none"` | `"x_forwarded_for"` or `"forwarded"` to send the client IP upstream. |
| `max_request_body_bytes` | `1048576` | Request body limit. |
| `max_response_body_bytes` | `10485760` | Response body limit. |
| `timeout_secs` | `30` | Upstream timeout. |
| `retry_on_invalid_token` | `true` | Refresh and retry once on `401` with `invalid_token`. |
| `forward_request_headers` | safe list | Request headers forwarded upstream. `Cookie`, `Authorization`, `Host`, hop-by-hop and `Forwarded` / `X-Forwarded-*` headers are refused. |
| `forward_response_headers` | safe list | Response headers returned to the browser. `Set-Cookie` and hop-by-hop headers are refused. |

## `upstream` (session mode)

`mode: "session"` implements RFC 10017 §7.1: OpenID Connect login and a server-side cookie session, without OAuth
between the browser and the application. Baffao keeps the login, callback, check and logout endpoints under
`base_path` (same session, CSRF and logout behaviour as the BFF) and reverse-proxies **every other path** to one
upstream application, adding the user identity. No access token is forwarded unless a route asks for it.

| Key | Default | Description |
|---|---|---|
| `url` | required | Base URL of the application (HTTPS outside `dev_mode`). |
| `public_paths` | `[]` | Path prefixes forwarded without a session. Other paths need one: navigations are redirected to the login (with `return_to`, if allowed by `oauth.return_to_allowed_paths`), other requests get `401 unauthenticated`. |
| `identity_headers.enabled` | `true` | Send identity headers. |
| `identity_headers.prefix` | `"x-baffao-"` | Header name prefix. **Every inbound header with this prefix is removed**, so clients cannot spoof them. |
| `identity_headers.claims` | `[]` | Claims sent in addition to `sub` (from the ID Token, then UserInfo with `oauth.fetch_userinfo`). `email` becomes `x-baffao-email`, `preferred_username` becomes `x-baffao-preferred-username`. |
| `identity_jwt` | `null` | Signed identity JWT, see below. |
| `access_token_routes` | `[]` | `[{ "prefix", "scopes", "resource" }]`: paths that also receive `Authorization: Bearer <access token>` (refreshed as in the BFF), for applications that call OAuth APIs. |
| `forward_cookies` | `false` | Forward the browser's cookies, except Baffao's, and return the application's `Set-Cookie`, except for Baffao's cookie names. |
| `forward_request_headers` | BFF list + `user-agent`, `cache-control`, `pragma` | Request headers forwarded. `Cookie`, `Authorization`, hop-by-hop, forwarding and identity headers are refused. |
| `forward_response_headers` | BFF list + `content-disposition`, `content-security-policy`, `link`, … | Response headers returned. |

Body limits, the timeout and client IP forwarding come from `proxy.max_request_body_bytes`,
`proxy.max_response_body_bytes`, `proxy.timeout_secs` and `proxy.forwarded`. State-changing requests (`POST`, `PUT`,
`PATCH`, `DELETE`) with `Sec-Fetch-Site: cross-site` / `same-site` or a foreign `Origin` are refused before reaching
the application; it should still protect its forms against CSRF. Redirects from the application are returned to the
browser, not followed.

Identity header values are UTF-8, percent-encoded for `%`, `,`, spaces, control and non-ASCII characters (decode
them with any URL decoder). Arrays are comma-separated; numbers, booleans and objects are JSON.

`identity_jwt`:

| Key | Default | Description |
|---|---|---|
| `header` | `"x-baffao-identity"` | Header carrying the JWT (removed from inbound requests). |
| `audience` | upstream origin | `aud` claim. |
| `lifetime_secs` | `30` | `exp - iat`, at most 60. A fresh token is signed for every request. |
| `claims` | `[]` | Claims added to `iss` (Baffao's origin), `aud`, `sub`, `iat`, `exp` and `jti`. |

The JWT is signed with `EdDSA` (Ed25519). Upstreams verify it with the keys published at
`GET <base_path>/jwks.json`, checking `iss`, `aud` and `exp`.

```json
{
  "mode": "session",
  "base_path": "/baffao",
  "session": { "same_site": "lax" },
  "upstream": {
    "url": "https://app.internal:8443",
    "public_paths": ["/assets", "/favicon.ico"],
    "identity_headers": { "claims": ["email", "name"] },
    "identity_jwt": { "claims": ["email"] }
  }
}
```

With `SameSite=Strict` (the default), users following a link from another site reach the application without their
session cookie and go through the login again; `lax` avoids that, and state-changing cross-site requests are still
refused as described above.

## `tmb` (Token-Mediating Backend)

| Key | Default | Description |
|---|---|---|
| `allowed_scopes` | `[]` | Scopes the frontend may request from `POST /auth/token`. |
| `allowed_resources` | `[]` | Resource indicators the frontend may request. |

## `rate_limit`

`enabled` (default `true`), then per-endpoint `{ "limit": n, "window_secs": s }` limits, applied per client IP
and per session: `login` (30/60 s), `callback` (30/60 s), `check` (300/60 s), `token` (120/60 s), `logout`
(30/60 s), `proxy` (1200/60 s).

## `http`

| Key | Default | Description |
|---|---|---|
| `request_body_limit_bytes` | `1048576` | Body limit of the auth endpoints. |
| `request_timeout_secs` | `60` | Global request timeout. |
| `trusted_proxies` | `[]` | CIDRs of reverse proxies whose `X-Forwarded-For` is trusted. |

## `static_files`

| Key | Default | Description |
|---|---|---|
| `path` | required | Directory to serve. |
| `spa_fallback` | `true` | Serve `index.html` for unknown paths. |
| `content_security_policy` | strict `'self'` policy | `null` disables it (warning). |
| `headers` | `{}` | Additional response headers. |

## `storage`

| Key | Default | Description |
|---|---|---|
| `type` | `"memory"` | `"memory"` (single instance), `"redis"` or `"postgres"`. |
| `redis_url` | `null` | Prefer `BAFFAO_REDIS_URL`. Requires Redis ≥ 6.2. |
| `postgres_url` | `null` | Prefer `BAFFAO_POSTGRES_URL`. Outside `dev_mode` it must contain `sslmode=require` (the server certificate is verified). |
| `postgres_ca_file` | `null` | PEM file with CA certificates trusted for PostgreSQL, in addition to the system roots. |
| `postgres_max_connections` | `16` | PostgreSQL connection pool size. |
| `key_prefix` | `"baffao:"` | Key prefix (Redis keys, PostgreSQL rows). |
| `memory_max_entries` | `100000` | In-memory store limit. |

### PostgreSQL

The schema is created and upgraded by an explicit, idempotent command, to run before the first start and after each
upgrade:

```bash
BAFFAO_POSTGRES_URL='postgres://baffao:…@db.internal/baffao?sslmode=require' baffao-server migrate
```

`serve` and `check-config` refuse to start while migrations are pending. Entries live in the `baffao_kv` table
(`key`, `value`, `expires_at`); expired rows are never returned and are purged every minute. The database user only
needs `SELECT`, `INSERT`, `UPDATE` and `DELETE` on `baffao_kv` once migrated.

Trade-offs compared with Redis:

- **Latency and load**: every session load, token cache update and rate-limit check is a SQL statement. Expect a few
  milliseconds per request instead of sub-millisecond, and size `postgres_max_connections` (per instance) against
  the database's connection limit.
- **Rate-limit counters** are row updates (`INSERT … ON CONFLICT`). They are exact, but under heavy traffic they
  produce write load and table churn; keep the edge rate limits in front of Baffao, or use
  `BackendBuilder::rate_limit_store` with a memory or Redis store for counters.
- **Expiry** is lazy: expired rows are invisible immediately but deleted by the periodic purge, so the table holds
  up to a minute of expired entries. Autovacuum must keep up with the delete rate.
- **Durability**: sessions survive restarts of the database, and no additional service is needed when PostgreSQL is
  already operated.

## `telemetry`

| Key | Default | Description |
|---|---|---|
| `log_format` | `"pretty"` | `"pretty"` or `"json"`. |
| `log_level` | `"info"` | Default filter (`RUST_LOG` overrides it). |
| `metrics.enabled` | `false` | Serve Prometheus metrics. |
| `metrics.listen` | `"127.0.0.1:9090"` | Metrics listener (`/metrics`), separate from the public one. |
| `otlp.endpoint` | `null` | OTLP/HTTP traces endpoint (requires the `otel` build feature). |
| `otlp.service_name` | `"baffao"` | `service.name` resource attribute. |
