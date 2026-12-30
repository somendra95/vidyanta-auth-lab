'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, register, login, USER } = require('./helpers');

test('example: a made-up session cookie is refused', async (t) => {
  const app = await startApp();
  t.after(() => app.close());
  await register(app);
  const res = await app.request('/api/me', { cookie: 'sid=made-up-value-the-server-never-issued-000000' });
  assert.equal(res.status, 401);
});

async function fixture(t) {
  const app = await startApp();
  t.after(() => app.close());
  await register(app);
  return app;
}
async function lock(app) {
  for (let i = 0; i < 5; i++) assert.equal((await login(app, USER.email, 'incorrect')).res.status, 401);
  assert.equal((await login(app)).res.status, 429);
}
test('email case does not change identity', async t => {
  const app = await fixture(t);
  const { res } = await login(app, USER.email.toUpperCase());
  assert.equal(res.status, 200);
  assert.equal(res.data.email, USER.email);
});
test('one account lock leaves another account usable on the same IP', async t => {
  const app = await fixture(t);
  const email = 'other@example.com';
  await register(app, { ...USER, email });
  await lock(app);
  assert.equal((await login(app, email)).res.status, 200);
});
test('blocked attempts do not extend a lock and failures reset at expiry', async t => {
  const app = await fixture(t);
  await lock(app);
  app.advance(14);
  assert.equal((await login(app)).res.headers.get('retry-after'), '60');
  app.advance(1);
  await lock(app);
});
test('one modified cookie character invalidates access', async t => {
  const app = await fixture(t);
  const { sid } = await login(app);
  const cookie = sid.header.slice(0, -1) + (sid.header.endsWith('0') ? '1' : '0');
  assert.equal((await app.request('/api/me', { cookie })).status, 401);
});
test('logging in after logout issues a fresh ID', async t => {
  const app = await fixture(t);
  const { sid } = await login(app);
  await app.request('/api/logout', { method: 'POST', cookie: sid.header });
  const next = await login(app, USER.email, USER.password, sid.header);
  assert.notEqual(next.sid.value, sid.value);
});
test('duplicate registration reveals no account status and preserves the original password', async t => {
  const app = await fixture(t);
  const fresh = await register(app, { ...USER, email: 'fresh@example.com' });
  const duplicate = await register(app, { ...USER, password: 'a-different-example-123' });
  assert.equal(duplicate.status, fresh.status);
  assert.equal(duplicate.text, fresh.text);
  assert.equal(fresh.cookies.length, 0);
  assert.equal(duplicate.cookies.length, 0);
  assert.equal((await login(app)).res.status, 200);
});
test('logs and public JSON exclude password, hash and session ID', async t => {
  const app = await fixture(t);
  const { res, sid } = await login(app);
  const me = await app.request('/api/me', { cookie: sid.header });
  const output = JSON.stringify([app.logs, res.data, me.data]);
  for (const secret of [USER.password, app.store.users.get(USER.email).passwordHash, sid.value]) {
    assert.equal(output.includes(secret), false);
  }
});

test('registration counts new and duplicate requests together without blocking login', async t => {
  const app = await fixture(t);
  const other = { ...USER, email: 'pending@example.com' };
  for (let i = 1; i < 20; i++) assert.equal((await register(app)).status, 201);
  const duplicate = await register(app);
  const fresh = await register(app, other);
  assert.equal(duplicate.status, 429);
  assert.equal(fresh.status, 429);
  assert.equal(duplicate.text, fresh.text);
  assert.equal(fresh.headers.get('retry-after'), '900');
  assert.equal(app.store.users.has(other.email), false);
  assert.equal((await login(app)).res.status, 200);
  app.advance(15);
  assert.equal((await register(app, other)).status, 201);
});

const { createLimits } = require('../src/limits');
test('S07 combines failures across sources and releases the account exactly at expiry', () => {
  let clock = 0;
  const limits = createLimits(() => clock);
  for (let i = 1; i <= 5; i++) {
    const source = '192.0.2.' + i;
    assert.equal(limits.wait(USER.email, source), 0);
    limits.failed(USER.email, source);
    clock += 1000;
  }
  const newSource = '198.51.100.23';
  assert.equal(limits.wait(USER.email, newSource), 899);
  assert.equal(limits.wait('other@example.com', newSource), 0);
  clock = 904000;
  assert.equal(limits.wait(USER.email, newSource), 0);
});

test('S09 limits a shared source separately from the account', () => {
  const limits = createLimits(() => 0);
  const campus = '192.0.2.12';
  for (let i = 0; i < 20; i++) limits.failed('student' + i + '@example.com', campus);
  assert.equal(limits.wait(USER.email, campus), 900);
  assert.equal(limits.wait(USER.email, '198.51.100.14'), 0);
});
