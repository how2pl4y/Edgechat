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

test('1017K avatar is mirrored securely and refreshed by version for other members', async () => {
  const db = new SQL.Database();
  db.exec(schema);
  const files = new Map();
  let avatar = origin + '/auth/avatar?v=1';
  let avatarCalls = 0;
  const bytes = Uint8Array.from([1, 2, 3, 4]);
  const env = {
    DB: createD1Adapter(db), SESSIONS: createKvAdapter(),
    APP_ID: 'edgechat', APP_ORIGIN: origin, AUTH_ORIGIN: 'https://key.example.com',
    APP_SECRET: 'b'.repeat(43), TX_SECRET: 'c'.repeat(43),
    EDGECHAT_ENCRYPTION_KEYRING: JSON.stringify({ activeKeyId: 'v1', keys: { v1: Buffer.alloc(32, 13).toString('base64') } }),
    FILES: {
      async put(key, body, options) { files.set(key, { body, options }); },
      async get(key) {
        const record = files.get(key);
        if (!record) return null;
        return {
          arrayBuffer: async () => record.body,
          writeHttpMetadata: headers => headers.set('content-type', record.options.httpMetadata.contentType),
          customMetadata: record.options.customMetadata
        };
      },
      async delete(key) { files.delete(key); }
    },
    AUTH: {
      verifySession: async ({ sessionToken }) => sessionToken === token
        ? { ok: true, data: { user: {
          id: 'avatar-user', username: 'avatar-user', displayName: 'avatar-user',
          appId: 'edgechat', role: 'member', permissions: ['chat.use'],
          avatar, sessionExpiresAt: Math.floor(Date.now() / 1000) + 3600
        } } }
        : { ok: false, error: { code: 'unauthenticated', message: 'expired' } },
      getAvatar: async () => { avatarCalls++; return { ok: true, data: { image: { type: 'image/png', bytes: bytes.buffer } } }; }
    }
  };
  const request = (path, signedIn = true) => worker.fetch(new Request(origin + path, {
    headers: signedIn ? { cookie: '__Host-1017s=' + token } : {}
  }), env, { waitUntil() {} });
  const login = await request('/api/auth/session');
  assert.equal(login.status, 200);
  const { session } = await login.json();
  assert.match(session.avatarUrl, /^\/files\//);
  assert.equal(avatarCalls, 1);
  const object = await request(session.avatarUrl);
  assert.equal(object.status, 200);
  assert.deepEqual(new Uint8Array(await object.arrayBuffer()), bytes);
  assert.equal((await request(session.avatarUrl, false)).status, 403);
  assert.equal((await request('/api/auth/session')).status, 200);
  assert.equal(avatarCalls, 1);
  avatar = origin + '/auth/avatar?v=2';
  const changed = (await (await request('/api/auth/session')).json()).session;
  assert.notEqual(changed.avatarUrl, session.avatarUrl);
  assert.equal(avatarCalls, 2);
  avatar = null;
  const removed = (await (await request('/api/auth/session')).json()).session;
  assert.equal(removed.avatarUrl, '');
  assert.equal(avatarCalls, 2);
  db.close();
});
