# @cerberauth/baffao

Browser client for [Baffao](https://github.com/cerberauth/baffao), which keeps OAuth tokens out of the browser. No
dependencies.

Baffao serves this client at `/baffao/.well-known/baffao.js`, already configured. If your frontend has no bundler, use that:

```html
<script type="module">
  import { baffao } from '/baffao/.well-known/baffao.js';
</script>
```

With a bundler, install the package and create the client. The options must match the `base_path`, `proxy.path` and
`csrf` settings of the server; the values below are the defaults and can be omitted.

```js
import { createClient } from '@cerberauth/baffao';

const baffao = createClient({
  baseUrl: '/baffao',
  apiPath: '/api',
  csrf: { mode: 'header', headerName: 'X-Baffao-CSRF', headerValue: '1' },
});

const session = await baffao.checkSession();
if (!session.authenticated) baffao.login(location.pathname);

const order = await baffao.fetch('/orders/42').then((r) => r.json());

await baffao.logout();
```

| Method | |
|---|---|
| `checkSession()` | `{ authenticated, claims, expires_at }` |
| `login(returnTo?, params?)` | Leaves the page to sign the user in. `returnTo` is a path of `oauth.return_to_allowed_paths`, and `params` are those of `oauth.allowed_login_params` (`prompt`, `max_age`…) |
| `loginUrl(returnTo?, params?)` | The same, as a URL for a link |
| `logout()` | Ends the session and leaves the page |
| `fetch(path, init?)` | BFF mode: calls an API through the proxy. Resolves like `fetch`, so check `response.status`: `401` means that the user has to sign in again |
| `getToken({ scope, resource }?)` | Token-mediating mode: an access token, cached in memory. Do not put it in `localStorage`, `sessionStorage` or a cookie |

`checkSession`, `logout` and `getToken` throw a `BaffaoError` with the `status` and `code` of the answer.

Baffao protects tokens, not the page: a script injected in your frontend can still call your APIs as the user while the
page is open. Serve it with a strict Content Security Policy.
