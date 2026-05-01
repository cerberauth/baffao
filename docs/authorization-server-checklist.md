# Authorization server configuration checklist

Configure the client that Baffao uses at your authorization server as follows (RFC 10017 §6.1.3.1, §6.3.2.3, §9.1,
and RFC 9700).

## Client registration

- [ ] **Confidential client**: `token_endpoint_auth_method` is `client_secret_basic` (Baffao's default) or
      `client_secret_post`, with a strong, randomly generated secret. Never register Baffao as a public client.
- [ ] **Grant types**: `authorization_code` and, if sessions should outlive the first access token,
      `refresh_token`. Never enable `implicit` or `password`.
- [ ] **Response types**: `code` only.
- [ ] **Exact redirect URI**: exactly `https://<your-origin><base_path>/auth/callback` (default
      `/baffao/auth/callback`), with no wildcards and no pattern matching.
- [ ] **Post-logout redirect URI** (RP-initiated logout only): the exact value of `oauth.post_logout_redirect_uri`.
- [ ] **Back-channel logout URI** (optional): `https://<your-origin><base_path>/auth/backchannel-logout`, with
      `backchannel_logout_session_required: true` so logout tokens carry `sid`.

## Protocol security

- [ ] **PKCE enforced** for this client (or globally) with `S256`. Advertise `code_challenge_methods_supported`.
- [ ] **`iss` in authorization responses** (RFC 9207): advertise `authorization_response_iss_parameter_supported`.
      Baffao then requires and checks it.
- [ ] **HTTPS** for the issuer and every endpoint. Baffao refuses `http` outside `dev_mode`.
- [ ] **Asymmetric ID Token signatures** (`RS256`, `PS256`, `ES256`, `EdDSA`, …) with keys published in `jwks_uri`.
      Baffao never accepts `HS*` or `none`.
- [ ] **Token revocation endpoint** (RFC 7009) enabled, so logout can revoke tokens.

## Token lifetimes and binding

- [ ] **Short-lived access tokens** (minutes). Send `expires_in`, otherwise Baffao assumes
      `oauth.default_access_token_lifetime_secs`.
- [ ] **Refresh token rotation** (or sender-constrained refresh tokens). Baffao serializes refreshes per session.
      If you use cookie sessions, allow a short reuse interval.
- [ ] **Absolute refresh token lifetime** that ends the session. Send `refresh_expires_in` if your server supports
      it; otherwise set `oauth.refresh_token_max_lifetime_secs` to the same value. Baffao never extends a session
      beyond it.
- [ ] **Audience restriction**: support RFC 8707 `resource` so access tokens are restricted to one API
      (`proxy.routes[].resource`, `tmb.allowed_resources`).
- [ ] **Down-scoping on refresh**: the AS must honour a narrower `scope` on refresh requests. Baffao rejects
      responses that grant more than was requested.

## Minimal data (§9.1)

- [ ] Grant only the scopes the application needs. Keep `oauth.scopes` minimal (`openid` plus API scopes;
      `offline_access` if your AS requires it for refresh tokens).
- [ ] **Minimal ID Token claims**: Baffao only exposes `oauth.session_claims` (default `sub`) to the frontend, but
      the ID Token should not carry more personal data than needed either.
- [ ] Consent screens describe the API access the BFF obtains on the user's behalf.

## Verification

Run `baffao-server check-config`: it discovers and validates the metadata and prints warnings (missing `iss`
support, PKCE not advertised, authentication method not advertised, missing revocation endpoint, …).
