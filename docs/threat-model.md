# Threat model and deployment guidance

This document maps the threats of [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html) (§6.1.4 for the BFF,
§6.2.4 for the Token-Mediating Backend) to Baffao's defenses and to what remains the deployer's responsibility.
The requirement-by-requirement conformance statement is in [rfc10017-conformance.md](rfc10017-conformance.md).

## Choose the BFF pattern

RFC 10017 §6.2.4.4 recommends the BFF over the Token-Mediating Backend. With the BFF, malicious JavaScript running
in the application (XSS, compromised dependency) can still *use* the session while the page is open
(**client hijacking**, §6.1.4.1), but it cannot *exfiltrate* tokens: access and refresh tokens never leave the
backend. With the TMB, access tokens are handed to JavaScript and can be stolen and replayed until they expire.
Only use the TMB when the frontend must call resource servers directly. Then keep access tokens short-lived and
narrowly scoped (`tmb.allowed_scopes`, `tmb.allowed_resources`).

## Session mode: when to use it

`mode: "session"` follows RFC 10017 §7.1: for a single-domain application (server-rendered or with its own backend
API) that does not need OAuth between the browser and its backend, OpenID Connect login plus a cookie session is
simpler than a BFF. Pick it when the application only needs to know **who** the user is. Pick the BFF when the
browser calls OAuth-protected APIs, or when several resource servers are involved. Both keep tokens out of the
browser; session mode only exposes the user's identity to the upstream (and the access token on the routes listed
in `upstream.access_token_routes`).

What the upstream must trust and do:

- **Header spoofing.** Baffao removes every inbound header starting with `upstream.identity_headers.prefix`, and
  the identity JWT header, before adding its own. This only helps if the identity headers cannot reach the
  application any other way.
- **Upstream reachable without Baffao.** If clients (or other internal services) can reach the application
  directly, they can send any identity header. Make the application reachable only from Baffao (private network,
  firewall, mTLS) **or** verify the identity JWT instead of trusting headers: signature against
  `<base_path>/jwks.json`, `iss`, `aud` and `exp` (at most 60 seconds), which a direct caller cannot forge.
- **CSRF.** The session cookie is sent on navigations and form posts. Baffao refuses cross-site and same-site
  state-changing requests (`Sec-Fetch-Site`, `Origin`), but the application should keep its own CSRF tokens on forms,
  especially for browsers that send neither header.
- **Client hijacking** (§7.1.1) remains: malicious JavaScript in the application's origin acts as the user.

## Attacker capabilities and defenses

| Threat | Defense in Baffao | Deployer responsibility |
|---|---|---|
| Malicious JavaScript steals tokens | BFF: tokens stay server-side, encrypted at rest; session cookie is `HttpOnly`. TMB: only exactly-scoped, short-lived access tokens are returned, never refresh tokens. | Prevent XSS. Serve a strict Content-Security-Policy (`static_files.content_security_policy`). |
| Malicious JavaScript acts as the user (client hijacking) | Requests are limited to explicit proxy routes and methods. Rate limits apply per session. Logout revokes tokens at the AS. | Keep the proxy allow-list minimal. Use resource-server authorization. Use CSP. |
| Malicious JavaScript triggers a new login in an iframe or popup to obtain fresh tokens | The login transaction and tokens stay server-side; the callback only sets an `HttpOnly` cookie. | Have the AS refuse framing (`X-Frame-Options` / `frame-ancestors`). |
| Cross-site request forgery | Custom header on every protected request, so no simple cross-origin request can carry it. CORS only approves listed origins. `Sec-Fetch-Site: cross-site` and foreign `Origin` are rejected. `SameSite=Strict` session cookie. Logout is a `POST`. | Do not list untrusted origins in `cors.allowed_origins`. |
| Login CSRF / authorization code injection | Single-use, server-side login transaction bound to the browser by a cookie. Constant-time `state` comparison. PKCE S256. ID Token `nonce`. | — |
| Authorization server mix-up (§9.3) | RFC 9207 `iss` validation (mandatory when advertised). Exact issuer match during discovery. One AS per backend and one redirect URI. | Run one Baffao instance (or redirect URI) per authorization server. |
| Session fixation | Sessions are created only after a successful callback, with a fresh 256-bit identifier. Any previous session is deleted. | — |
| Stolen session cookie | `__Host-Http-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`. Absolute lifetime capped by the refresh token. Back-channel logout. | HTTPS everywhere (HSTS). Short `session.max_lifetime_secs`. |
| Stolen refresh token | Kept server-side and encrypted. Rotation is supported, and the session is invalidated on `invalid_grant`. | Enable refresh token rotation or sender-constraining at the AS. Set an absolute refresh token lifetime. |
| Storage compromise | Session records and transactions are encrypted (XChaCha20-Poly1305, AAD = storage key). Storage keys are hashes of session IDs. | Protect `BAFFAO_ENCRYPTION_KEYS`. Use Redis or PostgreSQL with authentication and TLS (`rediss://`, `sslmode=require`). |
| Login parameter injection | `/auth/login` only forwards `prompt`, `max_age`, `login_hint`, `acr_values` and `ui_locales` when allow-listed in `oauth.allowed_login_params`, with per-parameter value checks. Protocol parameters can never be set. The accepted values live in the server-side login transaction, and `max_age` / `acr_values` can be enforced against the ID Token on the callback. | Enforce `max_age` / `acr_values` when they are security decisions (re-authentication, MFA): a login link can be crafted without them, so the resource server or the application must also check the session's claims. |
| Open redirect | `return_to` must be a same-origin relative path whose resolved path (after dot-segment removal) is in `oauth.return_to_allowed_paths`. | — |
| Proxy abuse (SSRF, path traversal) | Explicit routes, HTTPS upstreams, rejection of dot segments, encoded separators and backslashes, a final URL check against the upstream prefix, and no redirect following. `Cookie`, `Authorization`, hop-by-hop and forwarding headers are never forwarded, and upstream `Set-Cookie` is never returned, whatever the header allow-lists say. | Point routes at the narrowest upstream base paths. |
| Information leakage | Stable error codes only. Logs never include query strings, headers or tokens. Upstream `Set-Cookie` and unlisted headers are dropped. | Keep reverse-proxy access logs free of query strings (they contain the authorization code on the callback). |
| Resource exhaustion | Rate limits per IP and per session. Bounded in-memory store. Body size limits, timeouts and a TTL on every stored item. | Configure `http.trusted_proxies` so client IPs are correct. Rate-limit at the edge too. |

## Deployment rules

### Same origin and one application per origin (§9.4)

Serve the frontend and Baffao from the **same origin** (for example `https://app.example.com` for both the SPA and
`/baffao/*`). Cookies, CORS and CSRF defenses are then the simplest and strictest. Do not host other applications
on the same origin: every script on an origin can use that origin's BFF session. Cookies with the `__Host-` prefix
cannot be shared with sibling subdomains.

### Third-party-hosted BFF (§6.1.3.4)

A BFF operated by a third party sees every token and every API request of every user. Only use a hosted BFF
operated by a party you would also trust as an OAuth client of your authorization server. Prefer running Baffao in
your own infrastructure, next to your application.

### Resource servers (§6.1.3.5)

With the BFF, all API traffic comes from Baffao's IP addresses, so resource servers lose the per-user client IP
signal. Rate-limit per access token or subject at the resource server. Enable
`proxy.forwarded: "x_forwarded_for"` or `"forwarded"` when resource servers need the client address (and trust it
only from Baffao).

### Transport and keys

- Terminate TLS in front of Baffao and enable HSTS. `dev_mode` (which allows `http`) must never be used in
  production.
- Generate encryption keys with `openssl rand -base64 32`. Rotate them by prepending a new key
  (`k2:…,k1:…`) and removing the old one after `session.max_lifetime_secs`.
- With more than one instance, use Redis or PostgreSQL storage so that sessions, login transactions, refresh locks and rate
  limits are shared.

### Cookie session mode

`session.mode: "cookie"` stores the encrypted session (tokens included) in the browser (§6.1.2.3). Logout and
back-channel logout still work through revocation markers in the shared store. Under refresh token rotation,
concurrent requests are coordinated through a short-lived server-side copy. Server-side sessions remain the default
and are recommended.

## Verification

The invariants above are checked by property tests (proxy URL confinement, header filtering) and by the fuzz
targets in [fuzz/](../fuzz/README.md) (proxy paths, `return_to`, ID Tokens, cookie sessions, `X-Forwarded-For`,
authorization responses). Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
