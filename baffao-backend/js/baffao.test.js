import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

import { BaffaoError, createClient } from './baffao.js';

let requests;
let answers;
let navigations;

/** Queues the answers of the server. */
const answer = (...list) => answers.push(...list.map(([status, body]) => Response.json(body, { status })));
const SIGNED_IN = { authenticated: true, claims: { sub: 'alice' }, expires_at: 1 };

beforeEach(() => {
  requests = [];
  answers = [];
  navigations = [];
  globalThis.location = { href: 'https://app.example/page?x=1', assign: (url) => navigations.push(url) };
  globalThis.document = { cookie: '' };
  globalThis.fetch = async (url, init) => {
    requests.push({
      url: String(url),
      method: init.method ?? 'GET',
      csrf: init.headers.get('x-baffao-csrf'),
      headers: init.headers,
      credentials: init.credentials,
      body: init.body,
    });
    return answers.shift() ?? assert.fail(`unexpected request to ${url}`);
  };
});

test('checks the session', async () => {
  answer([200, SIGNED_IN]);
  assert.deepEqual(await createClient().checkSession(), SIGNED_IN);
  assert.equal(requests[0].url, 'https://app.example/baffao/auth/check');
  assert.equal(requests[0].csrf, '1');
  assert.equal(requests[0].credentials, 'include');
});

test('login navigates, with the path to come back to', () => {
  const client = createClient();
  client.login('/orders?page=2#top', { prompt: 'login', max_age: 0, login_hint: undefined });
  assert.deepEqual(navigations, [
    'https://app.example/baffao/auth/login?prompt=login&max_age=0&return_to=%2Forders%3Fpage%3D2%23top',
  ]);
  assert.equal(client.loginUrl(), 'https://app.example/baffao/auth/login');
});

test('logout is a POST and follows the URL of the server', async () => {
  answer([200, { logout_url: 'https://as.example/logout' }]);
  await createClient().logout();
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].csrf, '1');
  assert.deepEqual(navigations, ['https://as.example/logout']);
});

test('fetch calls the proxy and returns the response as is', async () => {
  answer([404, { error: 'not here' }]);
  const response = await createClient({ baseUrl: 'https://bff.example/', apiPath: '/v1' }).fetch('/orders/42?x=1', {
    method: 'PUT',
    headers: { 'Content-Type': 'text/plain', 'X-Baffao-CSRF': 'overridden' },
    credentials: 'omit',
    body: 'hello',
  });
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { error: 'not here' });
  const [request] = requests;
  assert.equal(request.url, 'https://bff.example/v1/orders/42?x=1');
  assert.equal(request.method, 'PUT');
  assert.equal(request.body, 'hello');
  assert.equal(request.headers.get('content-type'), 'text/plain');
  assert.equal(request.csrf, '1');
  assert.equal(request.credentials, 'include');
});

test('fetch never leaves the proxy', async () => {
  const client = createClient();
  for (const path of ['orders', 'https://evil.example/', '/../auth/logout', '/%2e%2e/auth/logout', '/..\\auth/logout', '']) {
    await assert.rejects(client.fetch(path), TypeError, path);
  }
  await assert.rejects(createClient({ apiPath: null }).fetch('/orders'), TypeError);
  assert.equal(requests.length, 0);

  answer([200, {}]);
  await client.fetch('//evil.example/');
  assert.equal(requests[0].url, 'https://app.example/baffao/api//evil.example/');
});

test('token mode: gets the token from the session, once', async () => {
  answer([200, { ...SIGNED_IN, csrf_token: 't1' }], [200, {}], [200, {}]);
  const client = createClient({ csrf: { mode: 'token' } });
  await client.fetch('/orders');
  await client.fetch('/orders');
  assert.deepEqual(requests.map((r) => r.csrf), ['1', 't1', 't1']);
});

test('token mode: does not expose the CSRF token', async () => {
  answer([200, { ...SIGNED_IN, csrf_token: 't1' }]);
  assert.deepEqual(await createClient({ csrf: { mode: 'token' } }).checkSession(), SIGNED_IN);
});

test('token mode: renews the token of a replaced session', async () => {
  const client = createClient({ csrf: { mode: 'token' } });
  answer(
    [200, { ...SIGNED_IN, csrf_token: 't1' }],
    [403, { error: 'csrf_violation' }],
    [200, { ...SIGNED_IN, csrf_token: 't2' }],
    [200, { ok: true }],
  );
  const response = await client.fetch('/orders', { method: 'POST', body: 'x' });
  assert.deepEqual(await response.json(), { ok: true });
  assert.deepEqual(requests.map((r) => r.csrf), ['1', 't1', '1', 't2']);
  assert.equal(requests[3].body, 'x');
});

test('token mode: a refusal of the API is not retried', async () => {
  const client = createClient({ csrf: { mode: 'token' } });
  answer([200, { ...SIGNED_IN, csrf_token: 't1' }], [403, { error: 'not yours' }]);
  const response = await client.fetch('/orders');
  assert.equal(response.status, 403);
  assert.deepEqual(await response.json(), { error: 'not yours' }, 'the body can still be read');
});

test('double-submit mode: repeats the cookie, and asks for it when missing', async () => {
  const client = createClient({ csrf: { mode: 'double_submit' } });
  document.cookie = 'x__Host-baffao-csrf=no; __Host-baffao-csrf=sig.random; other=1';
  answer([200, {}]);
  await client.fetch('/orders');
  assert.deepEqual(requests.map((r) => r.csrf), ['sig.random']);

  document.cookie = '';
  answer([200, { authenticated: false }], [401, { error: 'unauthenticated' }]);
  assert.equal((await client.fetch('/orders')).status, 401);
  assert.deepEqual(requests.slice(1).map((r) => r.url.split('/baffao')[1]), ['/auth/check', '/api/orders']);
});

test('getToken caches by scope and resource, until shortly before the expiry', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 0 });
  const client = createClient();
  answer(
    [200, { access_token: 'a', expires_in: 300 }],
    [200, { access_token: 'b', expires_in: 300 }],
    [200, { access_token: 'c', expires_in: 300 }],
  );
  assert.equal(await client.getToken(), 'a');
  assert.equal(await client.getToken({ scope: 'orders', resource: 'https://orders.example' }), 'b');
  assert.equal(await client.getToken(), 'a');
  assert.deepEqual(requests.map((r) => r.body), ['{}', '{"scope":"orders","resource":"https://orders.example"}']);
  assert.equal(requests[0].headers.get('content-type'), 'application/json');
  t.mock.timers.setTime(270_000);
  assert.equal(await client.getToken(), 'c');
});

test('getToken forgets the tokens once signed out', async () => {
  const client = createClient();
  answer(
    [200, { access_token: 'a', expires_in: 300 }],
    [200, { authenticated: false }],
    [401, { error: 'unauthenticated' }],
  );
  await client.getToken();
  await client.checkSession();
  await assert.rejects(client.getToken(), (e) => {
    assert.ok(e instanceof BaffaoError);
    assert.equal(e.status, 401);
    assert.equal(e.code, 'unauthenticated');
    return true;
  });
});

test('errors without a JSON body keep the status', async () => {
  answers.push(new Response('<html>', { status: 502 }));
  await assert.rejects(createClient().checkSession(), { name: 'BaffaoError', status: 502, code: undefined });
});
