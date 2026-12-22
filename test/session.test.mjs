import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.ts';

function session(t, initial) {
  const previous = globalThis.caches;
  t.after(() => {
    if (previous === undefined) delete globalThis.caches;
    else globalThis.caches = previous;
  });
  const data = new Map();
  if (initial) data.set('https://login-cache.invalid/session/example', Response.json(initial));
  globalThis.caches = { default: {
    match(key) { return data.get(key.url)?.clone(); },
    put(key, value) { data.set(key.url, value); },
    delete(key) { return data.delete(key.url); }
  }};
  return (action, env = {JWT_SECRET_KEY: 'test-only'}) => worker.fetch(
    new Request('https://authentication-client-worker/api/session/' + action, {
      method: 'POST', body: JSON.stringify({sessionId: 'example'})
    }), env);
}

test('resolving a remembered parent session preserves its role until revocation', async t => {
  const call = session(t, {username: 'example', role: 'parent', expires: Date.now() + 60000});
  const first = await (await call('resolve')).json();
  const next = await (await call('resolve')).json();
  assert.equal(first.username, 'example');
  assert.equal(first.role, 'parent');
  assert.equal(JSON.parse(Buffer.from(first.jwt.split('.')[1], 'base64url')).role, 'parent');
  assert.notEqual(first.oneTimeToken, next.oneTimeToken);
  assert.equal((await call('revoke')).status, 200);
  assert.equal((await call('resolve')).status, 404);
});

test('an expired session cannot be extended', async t => {
  const call = session(t, {username: 'example', expires: Date.now() - 1});
  assert.equal((await call('resolve')).status, 404);
});

test('session storage failure is distinguishable from a missing session', async t => {
  t.mock.method(console, 'warn', () => {});
  const call = session(t);
  assert.equal((await call('resolve')).status, 404);
  globalThis.caches.default.match = () => { throw new Error('test unavailable'); };
  const failed = await call('resolve');
  assert.equal(failed.status, 503);
  assert.deepEqual(await failed.json(), {error: 'unavailable'});
});
