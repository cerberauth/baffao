/** Error answered by Baffao: `code` is the `error` member of the response, when there is one. */
export class BaffaoError extends Error {
  constructor(status, code) {
    super(`Baffao answered ${status}${code ? ` (${code})` : ''}`);
    this.name = 'BaffaoError';
    this.status = status;
    this.code = code;
  }
}

/** Tokens closer to their expiry than this are requested again. */
const TOKEN_EXPIRY_MARGIN_MS = 30_000;

const errorCode = (response) =>
  response.clone().json().then((body) => body?.error, () => undefined);

const readCookie = (name) =>
  document.cookie.split('; ').find((c) => c.startsWith(`${name}=`))?.slice(name.length + 1);

/** Creates a client. The options must match the server configuration. */
export function createClient({ baseUrl = '/baffao', apiPath = '/api', csrf = {} } = {}) {
  const { mode = 'header', headerName = 'X-Baffao-CSRF', headerValue = '1', cookieName = '__Host-baffao-csrf' } = csrf;

  // Kept in memory only: browser storage would outlive the page and be readable by any script (RFC 10017 §8).
  let csrfToken;
  const tokens = new Map();

  const endpoint = (path) => new URL(`${baseUrl.replace(/\/+$/, '')}${path}`, location.href);

  const currentCsrfToken = () => (mode === 'double_submit' ? readCookie(cookieName) : csrfToken);

  const sendOnce = (url, init, csrfValue) => {
    const headers = new Headers(init.headers);
    headers.set(headerName, csrfValue);
    return fetch(url, { ...init, headers, credentials: 'include' });
  };

  /** Sends a request with the CSRF header the server expects. */
  async function send(url, init = {}) {
    if (mode === 'header') return sendOnce(url, init, headerValue);
    if (!currentCsrfToken()) await checkSession();
    // Without a session there is no token, and the server only wants the header to be present.
    const response = await sendOnce(url, init, currentCsrfToken() ?? headerValue);
    // The token is bound to the session, which another tab may have replaced. A stream cannot be sent twice.
    const stale = response.status === 403 && (await errorCode(response)) === 'csrf_violation';
    if (!stale || init.body instanceof ReadableStream) return response;
    await checkSession();
    return sendOnce(url, init, currentCsrfToken() ?? headerValue);
  }

  async function json(response) {
    if (!response.ok) throw new BaffaoError(response.status, await errorCode(response));
    return response.json();
  }

  async function checkSession() {
    // Accepts any header value in every mode but `header`: this is where the token comes from.
    const { csrf_token, ...session } = await json(await sendOnce(endpoint('/auth/check'), {}, headerValue));
    csrfToken = csrf_token;
    if (!session.authenticated) tokens.clear();
    return session;
  }

  function loginUrl(returnTo, params = {}) {
    const url = endpoint('/auth/login');
    for (const [name, value] of Object.entries({ ...params, return_to: returnTo })) {
      if (value !== undefined) url.searchParams.set(name, value);
    }
    return url.href;
  }

  function login(returnTo, params) {
    location.assign(loginUrl(returnTo, params));
  }

  async function logout() {
    const { logout_url } = await json(await send(endpoint('/auth/logout'), { method: 'POST' }));
    csrfToken = undefined;
    tokens.clear();
    location.assign(logout_url);
  }

  async function apiFetch(path, init) {
    if (!apiPath) throw new TypeError('The API proxy is only available in BFF mode');
    const root = endpoint(`${apiPath}/`);
    const url = new URL(`.${path}`, root);
    if (!path.startsWith('/') || !url.href.startsWith(root.href)) {
      throw new TypeError(`${path} is not a path of the API proxy`);
    }
    return send(url, init);
  }

  async function getToken({ scope, resource } = {}) {
    const key = JSON.stringify([scope, resource]);
    const cached = tokens.get(key);
    if (cached && cached.expiresAt - TOKEN_EXPIRY_MARGIN_MS > Date.now()) return cached.value;
    const token = await json(
      await send(endpoint('/auth/token'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope, resource }),
      }),
    );
    tokens.set(key, { value: token.access_token, expiresAt: Date.now() + token.expires_in * 1000 });
    return token.access_token;
  }

  return { checkSession, loginUrl, login, logout, fetch: apiFetch, getToken };
}
