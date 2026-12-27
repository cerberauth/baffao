# RFC 10017 conformance

This document states, requirement by requirement, how Baffao conforms to
[RFC 10017 / BCP 212 "OAuth 2.0 for Browser-Based Applications"](https://www.rfc-editor.org/rfc/rfc10017.html)
(August 2026). It covers the normative requirements of §6.1.3 (Backend For Frontend) and §6.2.3 (Token-Mediating
Backend), plus the related implementation guidance of §6.1.2, §6.2.2 and §9. It was written against the RFC text.

**Status** values:

- **Implemented**: enforced by Baffao, cannot be turned off outside `dev_mode`.
- **Configurable**: the secure behaviour is the default; a configuration key can relax it (with a startup warning
  where it matters).
- **Deployer responsibility**: outside what a BFF can enforce; see [the threat model](https://www.cerberauth.com/docs/baffao/threat-model/).
- **Not implemented**: not part of the open-source distribution.

**Config** lists configuration keys (see [configuration reference](https://www.cerberauth.com/docs/baffao/configuration/)) and environment variables.
**Test** lists the tests that cover the row, as `file::function`. `cargo test -p baffao-server` fails when a
referenced configuration key or test no longer exists, or when an implemented or configurable row has no test.

## Backend For Frontend (§6.1.3)

| ID | § | Requirement | Level | Status | Config | Test |
|---|---|---|---|---|---|---|
| BFF-1 | 6.1.3.1 | The BFF acts as a confidential client with credentials established at the authorization server. | MUST | Implemented | `oauth.token_endpoint_auth_method`, `BAFFAO_CLIENT_SECRET` | `baffao-backend/tests/e2e.rs::startup_refuses_missing_credentials_and_bad_metadata`, `baffao-core/src/client_auth.rs::empty_credentials_are_refused` |
| BFF-2 | 6.1.3.1 | The BFF uses the authorization code grant as described in RFC 9700 §2.1.1 (PKCE, no implicit or password grant). | MUST | Implemented | — | `baffao-core/tests/auth_flow_test.rs::pkce_flow_end_to_end`, `baffao-core/src/pkce/tests.rs::only_s256_is_supported`, `baffao-core/src/auth_server.rs::s256_required_when_advertised`, `baffao-backend/tests/e2e.rs::callback_negative_cases` |
| BFF-3 | 6.1.3.2 | Cookies have the `Secure` flag. | MUST | Implemented | `session.secure` | `baffao-core/src/cookies.rs::insecure_flags_rejected_outside_dev_mode`, `baffao-backend/tests/e2e.rs::bff_full_flow` |
| BFF-4 | 6.1.3.2 | Cookies have the `HttpOnly` flag. The optional double-submit CSRF cookie (`csrf.mode: "double_submit"`) is not `HttpOnly` on purpose: the application must read it, and it grants no access. | MUST | Implemented | `session.http_only` | `baffao-core/src/cookies.rs::insecure_flags_rejected_outside_dev_mode`, `baffao-backend/tests/e2e.rs::bff_full_flow` |
| BFF-5 | 6.1.3.2 | Cookies have `SameSite=Strict`. The login transaction cookie is `SameSite=Lax` on purpose: it must be sent on the cross-site navigation back from the authorization server, and it is single use, short-lived and grants no access. | SHOULD | Configurable | `session.same_site` | `baffao-core/src/cookies.rs::warnings`, `baffao-backend/tests/e2e.rs::bff_full_flow` |
| BFF-6 | 6.1.3.2 | The cookie path is `/`. | SHOULD | Configurable | `session.path` | `baffao-core/src/cookies.rs::host_prefix_constraints` |
| BFF-7 | 6.1.3.2 | The `Domain` attribute is not set. | SHOULD NOT | Configurable | `session.domain` | `baffao-core/src/cookies.rs::host_prefix_constraints` |
| BFF-8 | 6.1.3.2 | Cookie names use the `__Host-Http-` prefix. | SHOULD | Configurable | `session.cookie_name`, `session.transaction_cookie_name` | `baffao-core/src/cookies.rs::defaults_are_valid`, `baffao-backend/src/config.rs::defaults_are_secure` |
| BFF-9 | 6.1.3.2 | Client-side sessions containing tokens are encrypted. Baffao always encrypts them (XChaCha20-Poly1305), and also encrypts server-side session records at rest. | SHOULD | Implemented | `session.mode`, `BAFFAO_ENCRYPTION_KEYS` | `baffao-core/src/session.rs::cookie_store_roundtrip_chunking_and_revocation`, `baffao-core/src/session.rs::server_store_roundtrip_and_encryption`, `baffao-backend/tests/e2e.rs::cookie_session_mode_flow` |
| BFF-10 | 6.1.3.3 | The BFF implements a proper CSRF defense: custom header, CORS restricted to listed origins, `Sec-Fetch-Site` and `Origin` checks, `SameSite=Strict`. | MUST | Implemented | `csrf.mode`, `csrf.reject_cross_site`, `csrf.check_origin`, `cors.allowed_origins` | `baffao-core/src/csrf.rs::cross_site_and_origin`, `baffao-backend/tests/e2e.rs::csrf_defense`, `baffao-backend/tests/e2e.rs::cors_preflight` |
| BFF-11 | 6.1.3.3.2 | The application includes a custom request header, so that cross-origin requests always need a preflight. | SHOULD | Implemented | `csrf.header_name`, `csrf.header_value` | `baffao-core/src/csrf.rs::header_required_for_every_method`, `baffao-backend/tests/e2e.rs::csrf_defense` |
| BFF-12 | 6.1.3.3.2 | When the custom header is used, every incoming request carries it. Enforced for every method on the check, logout, token, proxy and extension login endpoints. The login and callback endpoints are top-level navigations protected by the login transaction (cookie, `state`, PKCE), and back-channel logout is a server-to-server call authenticated by a signed logout token. | MUST | Implemented | `csrf.header_name` | `baffao-core/src/csrf.rs::header_required_for_every_method`, `baffao-backend/tests/e2e.rs::csrf_defense`, `baffao-backend/tests/e2e.rs::extension_points` |
| BFF-13 | 6.1.3.3.3 | Anti-forgery tokens as an alternative to the static header: a session-bound token returned by the check endpoint (`token`), or a signed double-submit cookie (`double_submit`). | — | Configurable | `csrf.mode`, `csrf.cookie_name` | `baffao-core/src/csrf.rs::token_mode`, `baffao-core/src/csrf.rs::double_submit_mode`, `baffao-backend/tests/e2e.rs::csrf_token_mode`, `baffao-backend/tests/e2e.rs::csrf_double_submit_mode` |
| BFF-14 | 6.1.3.4 | Privacy impact of a BFF provided or hosted by a third party. | — | Deployer responsibility | — | — |
| BFF-15 | 6.1.3.5 | Resource servers are aware of the BFF and adapt rate limiting and anti-abuse measures. Baffao rate-limits per client IP and session and can forward the client IP. | — | Deployer responsibility | `proxy.forwarded`, `rate_limit.enabled`, `http.trusted_proxies` | `baffao-backend/tests/e2e.rs::rate_limiting`, `baffao-backend/src/client_ip.rs::trusted_chain` |
| BFF-16 | 6.1.3.6 | Strict outbound request controls: destinations are validated against an explicit allow-list of resource servers. | MUST | Implemented | `proxy.routes` | `baffao-core/src/proxy.rs::resolves_with_prefix_boundaries`, `baffao-core/src/proxy.rs::config_validation`, `baffao-backend/tests/e2e.rs::proxy_allow_list` |
| BFF-17 | 6.1.3.6 | Path-based routing applies strict validation so that only authorized destinations are reachable (dot segments, encoded separators, backslashes, final URL kept under the upstream base, no redirect following). | MUST | Implemented | `proxy.routes` | `baffao-core/src/proxy.rs::traversal_is_rejected`, `baffao-backend/tests/e2e.rs::proxy_allow_list` |
| BFF-18 | 6.1.3.6 | HTTP methods are restricted per endpoint. | — | Implemented | `proxy.routes` | `baffao-core/src/proxy.rs::method_restriction`, `baffao-backend/tests/e2e.rs::proxy_allow_list` |
| BFF-19 | 6.1.3.6 | A dynamically configurable proxy only allows explicitly permitted hosts and paths. Baffao routes are static: validated at startup, never changed at runtime or by requests. | MUST | Implemented | `proxy.routes` | `baffao-core/src/proxy.rs::config_validation`, `baffao-backend/src/config.rs::rejects_insecure_settings` |
| BFF-20 | 6.1.3.7 | Advanced security: key-based client authentication, sender-constrained tokens. The open-source distribution exposes the `ClientAuthenticator` and `OutboundRequestSigner` extension points; implementations ship in Baffao Enterprise. | — | Not implemented | — | `baffao-backend/tests/e2e.rs::extension_points` |

## Token-Mediating Backend (§6.2.3)

| ID | § | Requirement | Level | Status | Config | Test |
|---|---|---|---|---|---|---|
| TMB-1 | 6.2.3.1 | The token-mediating backend acts as a confidential client. | MUST | Implemented | `oauth.token_endpoint_auth_method`, `BAFFAO_CLIENT_SECRET` | `baffao-backend/tests/e2e.rs::startup_refuses_missing_credentials_and_bad_metadata`, `baffao-core/src/client_auth.rs::empty_credentials_are_refused` |
| TMB-2 | 6.2.3.1 | It uses the authorization code grant as described in RFC 9700 §2.1.1. | MUST | Implemented | — | `baffao-core/tests/auth_flow_test.rs::pkce_flow_end_to_end`, `baffao-backend/tests/e2e.rs::tmb_token_endpoint` |
| TMB-3 | 6.2.3.2 | The cookie requirements of §6.1.3.2 apply (rows BFF-3 to BFF-9): the same cookie code is used in both modes. | MUST / SHOULD | Implemented | `session.secure`, `session.http_only`, `session.same_site` | `baffao-core/src/cookies.rs::defaults_are_valid`, `baffao-backend/tests/e2e.rs::tmb_token_endpoint` |
| TMB-4 | 6.2.3.3 | CSRF defenses protect the endpoints where the application obtains access tokens (`POST /auth/token`), and the check and logout endpoints. | MUST | Implemented | `csrf.header_name` | `baffao-backend/tests/e2e.rs::tmb_token_endpoint` |
| TMB-5 | 6.2.2.3 | A cached access token with a superset of the requested scopes is not returned; the refresh token is used to obtain a down-scoped token (and an audience-restricted one with RFC 8707). Tokens broader than requested are refused. | SHOULD NOT / SHOULD | Implemented | `tmb.allowed_scopes`, `tmb.allowed_resources` | `baffao-backend/tests/e2e.rs::tmb_token_endpoint`, `baffao-core/src/token.rs::cache_key_distinguishes_scope_and_resource` |
| TMB-6 | 6.2.3.4 | Key-based client authentication. Available through the `ClientAuthenticator` extension point (Baffao Enterprise). | — | Not implemented | — | — |

RFC 10017 §6.2.4.4 recommends the BFF over the token-mediating backend; Baffao defaults to `mode: "bff"` and logs a
warning in `tmb` mode.

## Related implementation guidance (§6.1.2, §6.2.2, §9)

| ID | § | Guidance | Level | Status | Config | Test |
|---|---|---|---|---|---|---|
| GEN-1 | 6.1.2.2, 6.2.2.2 | The session lifetime is capped by the refresh token lifetime, and the session is invalidated when the refresh token is rejected. | — | Implemented | `session.max_lifetime_secs`, `oauth.refresh_token_max_lifetime_secs` | `baffao-backend/tests/e2e.rs::session_lifetime_capped_by_refresh_token`, `baffao-backend/tests/e2e.rs::invalid_grant_invalidates_session`, `baffao-core/src/session.rs::expiry_is_never_extended` |
| GEN-2 | 6.1.2.3 | Client-side sessions can be revoked: logout revokes tokens at the authorization server and records a revocation marker. | — | Configurable | `session.mode`, `oauth.revoke_on_logout` | `baffao-backend/tests/e2e.rs::cookie_session_mode_flow`, `baffao-backend/tests/e2e.rs::bff_full_flow` |
| GEN-3 | 6.1.2.4 | ID Token claims are associated with the session; only configured claims are exposed to the application. | — | Configurable | `oauth.session_claims`, `oauth.fetch_userinfo` | `baffao-backend/tests/e2e.rs::bff_full_flow`, `baffao-core/tests/security_test.rs::valid_id_token` |
| GEN-4 | 9.1 | Access tokens have minimal scopes and are restricted to a single resource (RFC 8707). | — | Configurable | `oauth.scopes`, `oauth.resources`, `proxy.routes` | `baffao-backend/tests/e2e.rs::bff_full_flow`, `baffao-backend/tests/e2e.rs::tmb_token_endpoint` |
| GEN-5 | 9.3 | Authorization server mix-up mitigation (RFC 9700 §4.4): RFC 9207 `iss` validation and exact issuer matching. | — | Implemented | `oauth.issuer` | `baffao-core/src/auth.rs::state_and_iss_validation`, `baffao-core/src/auth_server.rs::exact_issuer_match`, `baffao-backend/tests/e2e.rs::callback_negative_cases` |
| GEN-6 | 9.4 | One application per origin. | — | Deployer responsibility | `cors.allowed_origins` | — |
| GEN-7 | 6.1.4.1 | A Content Security Policy limits the execution of malicious code. Baffao sets a strict policy on the static files it serves. | — | Configurable | `static_files.content_security_policy` | `baffao-backend/src/config.rs::static_files_have_a_strict_csp_by_default` |

## What no BFF solves

Conformance does not make an application immune to malicious JavaScript. The following remain open with every BFF
or token-mediating backend, Baffao included:

- **Client hijacking** (§5.2.3, §6.1.4.1): code running in the application's origin can send requests through the
  user's browser (§5.1.4) and use the session while the page is open. Only preventing the execution of malicious
  code (secure coding, dependency hygiene, CSP) stops it. Narrow proxy routes and resource-server authorization
  limit the damage.
- **Token theft in the token-mediating backend** (§6.2.4.1): access tokens handed to the frontend can be stolen
  and replayed until they expire.
- **Same-site and same-origin neighbours** (§6.1.3.3.1, §9.4): another application, or a taken-over subdomain on
  the same site, weakens `SameSite` and origin-based defenses.
- **A compromised BFF** (§6.1.4.1): the BFF holds every token. Its host, configuration and encryption keys must be
  protected like any confidential client.
- **Authorization server and resource server settings**: refresh token rotation or sender-constraining, token
  lifetimes, framing protection of the login pages and per-user rate limiting are configured outside Baffao (see
  the [authorization server checklist](https://www.cerberauth.com/docs/baffao/authorization-server-checklist/)).
