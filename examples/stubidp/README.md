# Baffao with StubIdP

Run [StubIdP](https://www.cerberauth.com/docs/stubidp/), a mock OpenID Connect provider, and use it as Baffao's
authorization server. The CI interoperability test (`baffao-backend/tests/stubidp_interop.rs`) uses the same setup.

```bash
docker compose -f examples/stubidp/docker-compose.yml up -d --wait
```

The compose file registers one confidential client, `baffao`, with the redirect URI
`http://127.0.0.1:3000/baffao/auth/callback`. Every login is approved as the user `alice`, without a login or consent
screen. StubIdP and this setup are for local development and tests only.

## Run Baffao

[`baffao.json`](baffao.json) sets `"dev_mode": true` and turns off `Secure` cookies to work over plain http. Never do
this in production. It proxies `/baffao/api/orders` to `http://127.0.0.1:8081`: replace that with your API.

```bash
BAFFAO_CLIENT_SECRET=baffao-local-secret cargo run -p baffao-server -- --config examples/stubidp/baffao.json serve
```

Open <http://127.0.0.1:3000/baffao/auth/login>. You come back with a session cookie, on a page that is not found because
this setup has no frontend: see [the reverse proxy examples](../reverse-proxy) for one with a page and an API.

## Interop test

```bash
BAFFAO_STUBIDP_URL=http://127.0.0.1:8484 cargo test -p baffao-backend --test stubidp_interop -- --nocapture
```
