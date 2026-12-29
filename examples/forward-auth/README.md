# Forward authentication with Nginx or Traefik

Your reverse proxy keeps forwarding requests to your application, and asks Baffao about each one first:

```
browser ──► reverse proxy ─┬─ /baffao/ → Baffao :3000 (login, logout)
                           ├─ every other request: "who is this?" → Baffao :4180
                           └─ then, with the identity and token → your application
```

Without a session, page navigations are sent to the login and other requests get `401`. With one, the proxy adds
`X-Baffao-Sub` (and the other identity headers you configure) to the request, plus `Authorization: Bearer <access
token>` on the paths of `forward_auth.access_token_routes`. See the [deployment guide][deployment] for every setting.

| Proxy   | Directive      | Baffao endpoint | Configuration                                                |
| ------- | -------------- | --------------- | ------------------------------------------------------------ |
| Nginx   | `auth_request` | `/auth-request` | [`nginx/default.conf`](nginx/default.conf)                   |
| Traefik | `forwardAuth`  | `/forward-auth` | [`traefik/dynamic.yml`](traefik/dynamic.yml)                 |

Apache 2.4 has no equivalent of these directives: [proxy through Baffao](../reverse-proxy) instead.

## Try it

[StubIdP](https://www.cerberauth.com/docs/stubidp/) stands for your authorization server and
[whoami](https://github.com/traefik/whoami) for your application. From this directory, with `nginx` or `traefik`:

```bash
docker compose --profile nginx up -d --build --wait
```

The first run builds Baffao from this repository. Open <http://localhost:8080/api/orders> and log in (any username
works): the response shows the headers your application receives, access token included. Then
<http://localhost:8080/page> has the identity only. Your browser must resolve `stubidp.localhost` to your machine;
otherwise add `127.0.0.1 stubidp.localhost` to your hosts file.

```bash
docker compose --profile nginx down
```

## Security

- **Never expose port 4180.** Its responses carry access tokens. Do not publish it, do not route any public path to
  it, and restrict it to the proxy with your network policy.
- **Set, or remove, every header your application trusts.** The browser can send any header. The configurations here
  overwrite `Authorization`, `X-Baffao-*` and `Cookie`. With Nginx, add a `proxy_set_header` line for each identity
  header you add, or verify the [identity JWT][deployment] instead.
- **The application holds the access token.** It must not return it to the browser, as whoami does here to show it.
- **Same origin.** The application and `/baffao/` share one host, or the browser does not send the session cookie.

[deployment]: https://www.cerberauth.com/docs/baffao/deployment/
