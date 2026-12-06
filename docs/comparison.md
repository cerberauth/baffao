# Comparison with other session, BFF and proxy approaches

How Baffao compares with other ways of keeping OAuth tokens out of the browser. Cells for other projects were
checked against their own documentation on 2026-12-07 (sources at the end). A cell marked *unverified* was not found
in that documentation: it may be supported, but we do not claim it either way. Corrections are welcome as pull
requests with a link to the vendor documentation.

| | Baffao | oauth2-proxy | Duende BFF | Curity Token Handler | FusionAuth hosted backend | mod_auth_openidc |
|---|---|---|---|---|---|---|
| Form | Standalone server, and Rust libraries | Reverse proxy, or auth endpoint for Nginx `auth_request` [1] | .NET library for ASP.NET Core [2] | OAuth Agent plus OAuth Proxy, usually an API gateway plugin [3] | Endpoints hosted by FusionAuth (`/app/login`, `/app/callback`, …) [4] | Apache HTTP Server module, OpenID Connect relying party [5] |
| RFC 10017 patterns | BFF (§6.1) and token-mediating backend (§6.2) | Reverse proxy in front of the application (closest to §7.1) | BFF (§6.1) | BFF (§6.1), split into agent and proxy | Tokens in cookies sent directly to the APIs | Relying party in front of the application (closest to §7.1) |
| Tokens kept away from JavaScript | Yes | Yes, in the session store [1] | Yes [2] | Yes, "tokens will not reach the SPA at all" [3] | Access and refresh tokens in `HttpOnly` cookies; the ID Token cookie is readable by JavaScript [4] | *unverified* |
| Calls to APIs | Allow-listed proxy routes with per-route methods, scopes and resource | Access token passed to the upstream in `X-Forwarded-Access-Token` (`pass_access_token`) [1] | Reverse proxy that exchanges the cookie for an access token [2] | OAuth Proxy translates the cookie into an access token [3] | No proxy: APIs receive the cookies directly, which requires a shared domain [4] | Access token passed to the application (`OIDC_access_token`) [6] |
| Identity passed to the upstream | Not yet (#75) | `X-Forwarded-User`, `X-Forwarded-Email`, … (`pass_user_headers`) [1] | *unverified* | *unverified* | `/app/me` returns UserInfo [4] | Claims as headers and/or environment variables [5] |
| CSRF defense for API calls | Custom header on every request, CORS allow-list, `Sec-Fetch-Site` and `Origin` checks, `SameSite=Strict` | CSRF cookie for the login flow [1]; for API calls *unverified* | `X-CSRF: 1` header and `SameSite` cookies [2] | `SameSite=Strict` and CORS [3]; custom header *unverified* | `SameSite=Lax` cookies [4]; other *unverified* | *unverified* |
| PKCE | S256 only | `plain` or `S256`, configurable [1] | *unverified* | *unverified* | Yes [4] | `S256`, `plain` or none, configurable [6] |
| Session storage | Memory, Redis, or encrypted cookie | Cookie or Redis [1] | Server-side sessions available [2] | Encrypted cookies (stateless) or a database (stateful) [3] | Cookies [4] | Server cache (shm, memcache, file, Redis) or client cookie [6] |
| Token refresh | Before expiry and on `401 invalid_token`, single-flight across instances, rotation | `cookie_refresh`, not supported by every provider [1] | Through the Access Token Management library [2] | *unverified* | `/app/refresh` endpoint [4] | `OIDCRefreshAccessTokenBeforeExpiry` [6] |
| OIDC back-channel logout | Yes | Not in the configuration reference [1] | Yes [2] | *unverified* | *unverified* | Yes [5] |
| License | MIT or Apache-2.0 | MIT [7] | Commercial license for production use [2] | Example OAuth Agent: Apache-2.0 [8]; other components *unverified* | Part of FusionAuth; *unverified* | Apache-2.0, commercial builds available [5] |

When to choose what:

- **A single-page application calling OAuth-protected APIs**: a BFF (Baffao, Duende BFF, Curity Token Handler).
  Choose by platform: Duende BFF if the backend is ASP.NET Core, the Curity Token Handler if an API gateway already
  fronts the APIs, Baffao for a standalone, language-neutral component or a Rust application.
- **A server-rendered or legacy application that only needs a login**: an authenticating reverse proxy
  (oauth2-proxy, mod_auth_openidc), which passes the user identity to the application.
- **No backend at all**: FusionAuth's hosted backend, if the application and FusionAuth share a domain.

## Sources

1. oauth2-proxy configuration overview: <https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview>
2. Duende BFF documentation: <https://docs.duendesoftware.com/bff/>
3. Curity, "The Token Handler Pattern": <https://curity.io/resources/learn/the-token-handler-pattern/>
4. FusionAuth hosted backend APIs: <https://fusionauth.io/docs/apis/hosted-backend>
5. mod_auth_openidc README: <https://github.com/OpenIDC/mod_auth_openidc>
6. mod_auth_openidc configuration reference: <https://github.com/OpenIDC/mod_auth_openidc/blob/master/auth_openidc.conf>
7. oauth2-proxy repository license: <https://github.com/oauth2-proxy/oauth2-proxy>
8. Curity OAuth Agent (Node.js) repository license: <https://github.com/curityio/oauth-agent-node-express>
