import { listMessages } from '../worker/src/data/messages.js';
import { ChannelRoom } from '../worker/src/do/ChannelRoom.js';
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

test('Device keys are scoped to one identity and DM membership, with independent revocation', async () => {
  const db = new SQL.Database();
  db.exec(schema);
  const env = {
    DB: createD1Adapter(db), SESSIONS: createKvAdapter(),
    ASSETS: { fetch: async () => new Response('<html><head></head><body></body></html>', {
      headers: { 'content-type': 'text/html' }
    }) },
    APP_ID: 'edgechat', APP_ORIGIN: origin, AUTH_ORIGIN: 'https://key.example.com',
    APP_SECRET: 'b'.repeat(43), TX_SECRET: 'c'.repeat(43)
  };
  let identity = {
    id: 'central-id', username: 'how2pl4y', displayName: 'how2pl4y', avatar: null,
    appId: 'edgechat', role: 'admin', permissions: [],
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
  const keys = '/api/me/device-keys';
  const csrf = (await (await request('/auth/csrf')).json()).data.csrfToken;
  const manage = (path='', method='POST') => request(keys+path, { method, headers: {origin,'x-csrf-token':csrf,'content-type':'application/json'}, body: JSON.stringify({name:'bot-apikey'}) });
  const device = (key, path='/inbox', body) => request('/api/device/v1'+path, {
    headers:{cookie:'',authorization:'Bearer '+key,'content-type':'application/json'},method:body?'POST':'GET',body:body && JSON.stringify(body)
  });
  assert.equal((await request(keys,{method:'POST'})).status,403);
  const admin = await (await manage()).json();
  assert.ok(admin.apiKey);
  assert.equal((await manage()).status,200);
  const userId = (await (await device(admin.apiKey)).json()).user.userId;
  assert.equal((await request('/api/admin/overview',{headers:{cookie:'',authorization:'Bearer '+admin.apiKey}})).status,401);
  assert.equal((await request(keys,{headers:{cookie:'',authorization:'Bearer '+admin.apiKey}})).status,401);
  identity={...identity,id:'second-id',username:'testuser',displayName:'Test',role:'user'};
  const user=await (await manage()).json();
  assert.ok(user.apiKey);
  assert.equal((await manage()).status,409);
  assert.equal((await manage('/'+admin.item.id,'DELETE')).status,404);
  assert.equal((await manage('/'+admin.item.id+'/rotate')).status,404);
  const listed=await (await request(keys)).json();
  assert.equal(listed.keys.length,1);
  assert.ok(!JSON.stringify(listed).includes(user.apiKey));
  const opened=await (await device(user.apiKey,'/open',{userId})).json();
  assert.ok(opened.id);
  const room='/dm/'+opened.id;
  assert.equal((await device(user.apiKey,'/dm/1/messages')).status,403);
  db.run('INSERT INTO messages(channel_id,sender_id,content) VALUES(?,?,?)',[opened.id,userId,'Hello']);
  const messages=await (await device(user.apiKey,room+'/messages')).json();
  assert.equal(messages.items[0].text,'Hello');
  assert.equal(messages.items[0].mine,false);
  assert.equal((await device(user.apiKey,room+'/read',{messageId:messages.items[0].id})).status,200);
  const pending=[];
  env.EDGECHAT_ENCRYPTION_KEYRING=JSON.stringify({activeKeyId:'v1',keys:{v1: Buffer.alloc(32,7).toString('base64')}});
  const channel=new ChannelRoom({getWebSockets:()=>[],waitUntil:p=>pending.push(p)},env);
  env.CHANNEL_ROOM={idFromName:n=>n,get:()=>channel};
  env.USER_INBOX=env.TELEGRAM_NOTIFICATIONS={idFromName:n=>n,get:()=>({fetch:async()=>Response.json({ok:true})})};
  for(let i=0;i<2;i++) {
    assert.equal((await device(user.apiKey,room+'/messages',{content:'Reply',deviceKeyName:'fake',clientMessageId:'abcdefghijkl'})).status,200);
    await Promise.all(pending.splice(0));
  }
  const peer=await (await device(admin.apiKey,room+'/messages')).json();
  assert.ok(peer.items.every(m => !('deviceKeyName' in m)));
  assert.deepEqual(peer.items.map(m=>m.text),['Hello','Reply']);
  assert.deepEqual(peer.items.map(m=>m.mine),[true,false]);
  assert.notEqual(db.exec('SELECT content FROM messages ORDER BY id DESC LIMIT 1')[0].values[0][0],'Reply');
  assert.equal((await device(admin.apiKey,room+'/messages',{content:'收到',clientMessageId:'zyxwvutsrqpo'})).status,200);
  await Promise.all(pending.splice(0));
  const inbox=await (await device(user.apiKey,'/inbox')).json();
  assert.equal(inbox.items[0].unread,1);
  const reply=await (await device(user.apiKey,room+'/messages')).json();
  assert.equal(reply.items.at(-1).text,'收到');
  db.run("UPDATE users SET is_disabled=1 WHERE identity_id='second-id'");
  assert.equal((await device(user.apiKey)).status,401);
  db.run("UPDATE users SET is_disabled=0 WHERE identity_id='second-id'");
  assert.equal((await device(user.apiKey,'/contacts')).status,200);
  const rotated=await (await manage('/'+user.item.id+'/rotate')).json();
  assert.equal((await device(user.apiKey)).status,401);
  assert.equal((await device(rotated.apiKey)).status,200);
  assert.equal((await manage('/'+user.item.id,'DELETE')).status,200);
  assert.equal((await device(rotated.apiKey)).status,401);
  const history=await listMessages(env,opened.id);
  assert.deepEqual(history.map(m=>m.deviceKeyName),[undefined,'bot-apikey','bot-apikey']);
  assert.equal(history[1].content,'Reply');
  const replacement=await (await manage()).json();
  identity={...identity,role:'guest'};
  assert.equal((await request(keys)).status,403);
  assert.equal((await device(replacement.apiKey)).status,401);
});
