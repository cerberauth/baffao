# Baffao with Ory Hydra

Run [Ory Hydra](https://www.ory.sh/hydra/docs/) locally and use it as Baffao's authorization server. This setup
is also used by the CI interoperability test (`baffao-backend/tests/hydra_interop.rs`).

```bash
docker compose -f examples/hydra-example/docker-compose.yml up -d --wait
```

Hydra runs in `--dev` mode over plain http, so Baffao must run with `"dev_mode": true`. Never do this in
production.

## Client registration

Register Baffao as a confidential client with PKCE enforced (see `hydra.yml`) and an exact redirect URI:

```bash
docker compose -f examples/hydra-example/docker-compose.yml exec hydra \
  hydra create client \
    --endpoint http://127.0.0.1:4445 \
    --grant-type authorization_code,refresh_token \
    --response-type code \
    --scope openid,offline_access \
    --token-endpoint-auth-method client_secret_basic \
    --redirect-uri http://127.0.0.1:3000/baffao/auth/callback \
    --format json
```

## Baffao configuration

```json
{
  "mode": "bff",
  "dev_mode": true,
  "oauth": {
    "issuer": "http://127.0.0.1:4444",
    "client_id": "<client_id from above>",
    "redirect_uri": "http://127.0.0.1:3000/baffao/auth/callback",
    "scopes": ["openid", "offline_access"]
  },
  "proxy": {
    "routes": [{ "prefix": "/api", "upstream": "http://127.0.0.1:8081", "methods": ["GET"] }]
  }
}
```

```bash
BAFFAO_CLIENT_SECRET='<client_secret from above>' cargo run -p baffao-server -- --config hydra.json serve
```

## Login and consent

`hydra.yml` points the login and consent URLs at `http://127.0.0.1:3001`. Run a login/consent application there,
or accept the requests through the admin API as the interop test does:

```bash
curl -X PUT "http://127.0.0.1:4445/admin/oauth2/auth/requests/login/accept?login_challenge=$CHALLENGE" \
  -H 'Content-Type: application/json' -d '{"subject": "alice"}'
```

## Interop test

```bash
BAFFAO_HYDRA_PUBLIC_URL=http://127.0.0.1:4444 BAFFAO_HYDRA_ADMIN_URL=http://127.0.0.1:4445 \
  cargo test -p baffao-backend --test hydra_interop -- --nocapture
```
