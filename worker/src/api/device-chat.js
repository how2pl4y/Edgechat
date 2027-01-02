import { activeUserSql } from '../user-status.js';
import { parseJsonRequest } from '../utils.js';
import { listUserDms } from '../data/dm-queries.js';
import { getUserProfile, listActiveUsers } from '../data/users.js';
import { ensureDmChannel } from '../data/dm-provisioning.js';
import { authorizeRoom } from '../room-access.js';
import { listMessages } from '../data/messages.js';
import { markRoomRead } from '../data/unread.js';
import { submitClientRoomAction } from '../do-bridge.js';

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const digest = async key => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key))));
const eligible = `u.deleted_at IS NULL AND u.identity_id IS NOT NULL AND u.identity_role IN ('user','admin') AND ${activeUserSql('u')}`;
const keys = '/api/me/device-keys';
const device = '/api/device/v1';
const fields = 'id, name, suffix, created_at AS createdAt, rotated_at AS rotatedAt';

async function issue(c, rotate) {
  const { userId } = c.get('session');
  const db = c.env.DB;
  const key = 'ec_' + hex(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await digest(key);
  const suffix = key.slice(-6);
  let row;
  if (rotate) {
    row = await db.prepare(`UPDATE device_api_keys SET digest=?, suffix=?, rotated_at=CURRENT_TIMESTAMP
      WHERE user_id=? AND id=? RETURNING ${fields}`)
      .bind(hash,suffix,userId,Number(c.req.param('id')) || -1).first();
    if (!row) return c.json({error:'找不到此密钥'},404);
  } else {
    const input = await parseJsonRequest(c.req.raw);
    const name = typeof input?.name === 'string' ? input.name.trim() : '';
    if (!name || name.length > 48 || /[\x00-\x1f]/.test(name)) return c.json({error:'请输入 1 至 48 字的设备名称'},400);
    // One write statement serializes competing creates, including requests from different tabs.
    row = await db.prepare(`INSERT INTO device_api_keys (user_id,name,digest,suffix)
      SELECT u.id,?,?,? FROM users u WHERE u.id=? AND ${eligible}
      AND (u.identity_role='admin' OR NOT EXISTS(SELECT 1 FROM device_api_keys WHERE user_id=u.id))
      RETURNING ${fields}`).bind(name,hash,suffix,userId).first();
    if (!row) return c.json({error:'普通账号仅允许一个密钥，请轮换或删除旧密钥'},409);
  }
  return c.json({item:row,apiKey:key});
}

// Registered after the standard browser session and CSRF middleware.
export function registerKeyManagement(app) {
  app.use(keys+'/*',async (c,next)=>{
    c.header('Cache-Control','private, no-store');
    const s=c.get('session');
    if (!s?.central || !s.userId || !['user','admin'].includes(s.appRole)) return c.json({error:'需要有聊天权限的账号'},403);
    await next();
  });
  app.get(keys,async c=>{
    const {userId,appRole}=c.get('session');
    const {results}=await c.env.DB.prepare(`SELECT ${fields} FROM device_api_keys WHERE user_id=? ORDER BY id DESC`).bind(userId).all();
    return c.json({keys:results,limit:appRole==='admin'?null:1});
  });
  app.post(keys,c=>issue(c,false));
  app.post(keys+'/:id/rotate',c=>issue(c,true));
  app.delete(keys+'/:id',async c=>{
    const result=await c.env.DB.prepare('DELETE FROM device_api_keys WHERE user_id=? AND id=?')
      .bind(c.get('session').userId,Number(c.req.param('id')) || -1).run();
    return result.meta.changes ? c.json({ok:true}) : c.json({error:'找不到此密钥'},404);
  });
}

// A device key never becomes a browser session or a privileged principal.
export function registerDeviceChat(app) {
  app.use(device+'/*',async (c,next)=>{
    c.header('Cache-Control','private, no-store');
    const token=/^Bearer (ec_[0-9a-f]{64})$/.exec(c.req.header('Authorization') || '')?.[1];
    const user=token && await c.env.DB.prepare(`SELECT k.name AS deviceKeyName, u.id AS userId, u.display_name AS displayName
      FROM device_api_keys k JOIN users u ON u.id=k.user_id WHERE k.digest=? AND ${eligible}`).bind(await digest(token)).first();
    if (!user) return c.json({error:'无效的设备密钥或账号已停用'},401);
    c.set('deviceKeyName',user.deviceKeyName);
    c.set('deviceUser',{userId:user.userId,displayName:user.displayName});
    await next();
  });
  app.get(device+'/inbox',async c=>{
    const user=c.get('deviceUser');
    const dms=await listUserDms(c.env.DB,user.userId);
    return c.json({user,items:dms.map(d=>({id:d.id,name:d.otherUser.displayName,username:d.otherUser.username,unread:d.unreadCount}))});
  });
  app.get(device+'/contacts',async c=>{
    const users=await listActiveUsers(c.env.DB,c.get('deviceUser').userId);
    return c.json({items:users.map(u=>({id:u.id,name:u.displayName,username:u.username}))});
  });
  app.post(device+'/open',async c=>{
    const me=c.get('deviceUser').userId;
    const id=Number((await parseJsonRequest(c.req.raw))?.userId);
    if (!Number.isSafeInteger(id) || id<=0 || id===me || !(await getUserProfile(c.env.DB,id))) return c.json({error:'联系人无效'},404);
    const room=await ensureDmChannel(c.env.DB,me,id);
    return c.json({id:Number(room.id)});
  });
  const route=device+'/dm/:id';
  app.use(route+'/*',async (c,next)=>{
    const access=await authorizeRoom(c.env.DB,c.get('deviceUser'),'dm',Number(c.req.param('id')));
    if (!access.ok) return c.json({error:'无权访问此私聊'},403);
    c.set('deviceRoom',access.room);
    await next();
  });
  app.get(route+'/messages',async c=>{
    const before=Number(c.req.query('before') || 0);
    if (!Number.isSafeInteger(before) || before<0) return c.json({error:'无效的分页参数'},400);
    const messages=await listMessages(c.env,c.get('deviceRoom').id,before,20);
    const me=c.get('deviceUser').userId;
    return c.json({items:messages.map(m=>({id:m.id,mine:m.sender.kind==='local' && m.sender.id===me,
      text:m.content || (m.attachment?'[附件]':'[消息]'),time:m.createdAt}))});
  });
  app.post(route+'/read',async c=>{
    const messageId=Number((await parseJsonRequest(c.req.raw))?.messageId);
    if (!Number.isSafeInteger(messageId) || messageId<=0) return c.json({error:'消息编号无效'},400);
    await markRoomRead(c.env.DB,{channelId:c.get('deviceRoom').id,userId:c.get('deviceUser').userId,messageId});
    return c.json({ok:true});
  });
  app.post(route+'/messages',async c=>{
    const {content,clientMessageId}=(await parseJsonRequest(c.req.raw)) || {};
    if (typeof content!=='string' || !content.trim() || new TextEncoder().encode(content).length>8000 ||
      typeof clientMessageId!=='string' || !/^[a-zA-Z0-9_-]{12,64}$/.test(clientMessageId)) return c.json({error:'消息格式无效'},400);
    const response=await submitClientRoomAction(c.env,{room:c.get('deviceRoom'),principal:{userId:c.get('deviceUser').userId,isAdmin:false},
      deviceKeyName:c.get('deviceKeyName'),action:{type:'send',content,clientMessageId:'device:'+clientMessageId}});
    if (!response.ok) return c.json({error:'无法发送私聊消息'},response.status);
    return c.json({ok:true});
  });
}
