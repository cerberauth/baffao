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
| `BAFFAO_ENCRYPTION_KEYS` | Comma-separated `id:base64` 256-bit keys. The first one encrypts and the others only decrypt (rotation). Required with Redis storage or cookie sessions outside `dev_mode`. Without it, an ephemeral key is generated. |
| `BAFFAO_REDIS_URL` | Redis URL (`rediss://` recommended), when it contains a password. |

## Top level

| Key | Default | Description |
|---|---|---|
| `mode` | `"bff"` | `"bff"` (Backend For Frontend) or `"tmb"` (Token-Mediating Backend). |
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
| `extra_authorization_params` | `{}` | Extra authorization request parameters (e.g. `prompt`). |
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
| `type` | `"memory"` | `"memory"` (single instance) or `"redis"`. |
| `redis_url` | `null` | Prefer `BAFFAO_REDIS_URL`. Requires Redis ≥ 6.2. |
| `key_prefix` | `"baffao:"` | Redis key prefix. |
| `memory_max_entries` | `100000` | In-memory store limit. |

## `telemetry`

| Key | Default | Description |
|---|---|---|
| `log_format` | `"pretty"` | `"pretty"` or `"json"`. |
| `log_level` | `"info"` | Default filter (`RUST_LOG` overrides it). |
| `metrics.enabled` | `false` | Serve Prometheus metrics. |
| `metrics.listen` | `"127.0.0.1:9090"` | Metrics listener (`/metrics`), separate from the public one. |
| `otlp.endpoint` | `null` | OTLP/HTTP traces endpoint (requires the `otel` build feature). |
| `otlp.service_name` | `"baffao"` | `service.name` resource attribute. |
