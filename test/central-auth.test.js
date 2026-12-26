import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import initSqlJs from 'sql.js';
import worker from '../worker/src/index.js';
import { validateSession } from '../worker/src/session.js';
import { createD1Adapter, createKvAdapter } from './support/d1.js';

const SQL = await initSqlJs();
const schema = readFileSync(new URL('../worker/schema.sql', import.meta.url), 'utf8');
const token = 'a'.repeat(43);
const origin = 'https://chat.example.com';

test('1017K grants control logins, local identity, administration, CSRF, and revocation', async () => {
  const db = new SQL.Database();
  db.exec(schema);
  const env = {
    DB: createD1Adapter(db), SESSIONS: createKvAdapter(),
    APP_ID: 'edgechat', APP_ORIGIN: origin, AUTH_ORIGIN: 'https://key.example.com',
    APP_SECRET: 'b'.repeat(43), TX_SECRET: 'c'.repeat(43)
  };
  let identity = {
    id: 'central-id', username: 'how2pl4y', displayName: 'how2pl4y', avatar: null,
    appId: 'edgechat', role: 'admin', permissions: ['chat.use', 'app.admin'],
    sessionExpiresAt: Math.floor(Date.now() / 1000) + 3600
  };
  env.AUTH = {
    verifySession: async ({ sessionToken }) => sessionToken === token && identity
      ? { ok: true, data: { user: identity } }
      : { ok: false, error: { code: 'unauthenticated', message: 'expired' } }
  };
  const request = (path, { method = 'GET', headers = {}, body } = {}) => worker.fetch(
    new Request(origin + path, { method, headers: { cookie: '__Host-1017s=' + token, ...headers }, body }),
    env, { waitUntil() {} }
  );
  const login = await request('/api/auth/session');
  assert.equal(login.status, 200);
  const { session } = await login.json();
  assert.equal(session.token, '1017k');
  assert.equal(session.username, 'how2pl4y');
  assert.equal(session.isSuperAdmin, true);
  assert.equal((await request('/api/admin/overview')).status, 200);
  assert.equal((await request('/api/auth/login', { method: 'POST' })).status, 410);
  assert.equal((await request('/api/v1/auth/login', { method: 'POST' })).status, 410);
  assert.equal((await request('/api/admin/users', { method: 'POST' })).status, 410);
  assert.equal((await request('/api/me/profile', { method: 'PATCH', body: '{"bio":"hello"}' })).status, 403);
  const { data } = await (await request('/auth/csrf')).json();
  const profileHeaders = { origin, 'x-csrf-token': data.csrfToken, 'content-type': 'application/json' };
  assert.equal((await request('/api/me/profile', {
    method: 'PATCH', headers: profileHeaders, body: '{"displayName":"tamper"}'
  })).status, 403);
  assert.equal((await request('/api/me/profile', {
    method: 'PATCH', headers: profileHeaders, body: '{"bio":"hello"}'
  })).status, 200);
  const row = await env.DB.prepare('SELECT identity_id, password_hash, password_salt FROM users').first();
  assert.deepEqual(row, { identity_id: 'central-id', password_hash: '', password_salt: '' });
  identity = { ...identity, username: 'renamed', displayName: 'renamed', role: 'member', permissions: ['chat.use'] };
  const changed = await (await request('/api/auth/session')).json();
  assert.equal(changed.session.userId, session.userId);
  assert.equal(changed.session.username, 'renamed');
  assert.equal(changed.session.isSuperAdmin, false);
  assert.equal((await request('/api/admin/overview')).status, 403);
  identity = null;
  assert.equal((await request('/api/auth/session')).status, 401);
  assert.equal((await validateSession(env, token)).ok, false);
  assert.equal((await validateSession(env, 'old-token')).ok, false);
  db.close();
});
