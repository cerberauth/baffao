# Baffao behind an existing reverse proxy

You keep your reverse proxy and serve your frontend the way you already do. Send Baffao's base path, `/baffao/`, to
Baffao, so that the frontend and Baffao share one origin:

```
                           ┌─ /          → your frontend
browser ──► reverse proxy ─┤
                           └─ /baffao/   → Baffao ──► your APIs
                                              └─────► authorization server
```

| Proxy   | Configuration                                                                               |
| ------- | ------------------------------------------------------------------------------------------- |
| Nginx   | [`nginx/default.conf`](nginx/default.conf)                                                  |
| Apache  | [`apache/httpd.conf`](apache/httpd.conf)                                                    |
| Traefik | [`traefik/dynamic.yml`](traefik/dynamic.yml) and [`traefik/traefik.yml`](traefik/traefik.yml) |

## Try it

[StubIdP](https://www.cerberauth.com/docs/stubidp/) stands for your authorization server and
[whoami](https://github.com/traefik/whoami) for your API. From this directory, with `nginx`, `apache` or `traefik`:

```bash
docker compose --profile nginx up -d --wait
```

Open <http://localhost:8080>, log in (any username works) and call the API: the response shows the access token Baffao
added to the request, which the browser never receives. The browser must resolve `stubidp.localhost` to your machine,
as Chrome and Firefox do; otherwise add `127.0.0.1 stubidp.localhost` to your hosts file.

```bash
docker compose --profile nginx down
```

To run a Baffao built from this repository, build the image and set `BAFFAO_IMAGE`:

```bash
docker build -t baffao:dev ../.. && BAFFAO_IMAGE=baffao:dev docker compose --profile nginx up -d --wait
```

## What the proxy must do

- **Keep one origin.** The redirect URI is `<public origin>/baffao/auth/callback`, both in `oauth.redirect_uri` and at
  the authorization server. Do not strip the `/baffao` prefix.
- **Pass the client address.** Send `X-Forwarded-For` and list the proxy's address, and nothing wider, in
  `http.trusted_proxies`. Baffao ignores the header from any other peer. Rate limiting relies on it.
- **Keep query strings out of logs.** The callback's carries the authorization code. Nginx also writes the full request
  line to its error log when a request fails, so restrict access to that log.
- **Keep Baffao private.** Only the proxy should reach its port. Point health checks at `/healthz` on Baffao directly.
- **Leave Baffao's headers alone.** It sets `Cache-Control`, `Referrer-Policy` and cookie attributes itself.
- **Allow large cookies with `session.mode: "cookie"`.** The session is then split over several cookies, which can
  exceed the default header limits. In Nginx, set `large_client_header_buffers 4 32k;`, `proxy_buffer_size 32k;` and
  `proxy_buffers 8 32k;`. In Apache, set `LimitRequestFieldSize 32768`.

## Production

The files above serve plain http for local use, and [`baffao.json`](baffao.json) relaxes Baffao to match. In
production, terminate TLS at the proxy and remove `dev_mode` and the whole `session` block, which restores `Secure`,
`__Host-` prefixed cookies. Start from [`config/default.json`](../../config/default.json).

### Nginx

```nginx
server {
    listen 80;
    server_name app.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name app.example.com;
    ssl_certificate     /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    # The log format and the two locations of nginx/default.conf, with your Baffao address.
}
```

### Apache

Enable `ssl`, `headers`, `proxy` and `proxy_http` (`a2enmod` on Debian and Ubuntu).

```apache
<VirtualHost *:80>
    ServerName app.example.com
    Redirect permanent / https://app.example.com/
</VirtualHost>

<VirtualHost *:443>
    ServerName app.example.com
    SSLEngine on
    SSLCertificateFile    /etc/apache2/tls/fullchain.pem
    SSLCertificateKeyFile /etc/apache2/tls/privkey.pem
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"

    DocumentRoot /var/www/app
    ProxyRequests Off
    ProxyPreserveHost On
    ProxyPass        /baffao/ http://127.0.0.1:3000/baffao/
    ProxyPassReverse /baffao/ http://127.0.0.1:3000/baffao/

    # %m %U rather than %r: no query strings.
    LogFormat "%a %t \"%m %U\" %>s %b" no_query
    CustomLog ${APACHE_LOG_DIR}/access.log no_query
</VirtualHost>
```

### Traefik

[`docker-compose.prod.yml`](../../docker-compose.prod.yml) and [`traefik/`](../../traefik) deploy Baffao behind Traefik
with Let's Encrypt, HSTS and security headers.

## Session-only mode

With [`"mode": "session"`](https://www.cerberauth.com/docs/baffao/choose-a-pattern/), Baffao sits between the proxy and
one application, which receives the user's identity instead of tokens. Send **every** path to Baffao, not only
`/baffao/`, and give it the application's address:

```json
{ "mode": "session", "upstream": { "url": "https://app.internal.example.com" } }
```

## Forward authentication

Baffao has no endpoint for Nginx `auth_request` or Traefik `forwardAuth` yet: requests have to go through Baffao to be
authenticated. See [#70](https://github.com/cerberauth/baffao/issues/70).
