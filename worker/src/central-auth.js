import { create1017Key } from './1017k.js';
import { authorizationFromRow, AUTHORIZATION_COLUMNS, AUTHORIZATION_JOIN } from './rbac/authorization.ts';
import { isUserDisabled } from './user-status.js';
import { ensureGeneralChannelMembership } from './data/general-channel.js';
import { saveUploadedFile } from './api/upload.js';
import { readSessionState } from './data/session-state.ts';
import { publicFileUrl } from './utils.js';

export function centralEnabled(env) {
  return Boolean(env.APP_ID);
}

export function centralToken(request) {
  return (request.headers.get('cookie') || '').split(';').map(part => part.trim())
    .find(part => part.startsWith('__Host-1017s='))?.slice('__Host-1017s='.length) || '';
}

export function centralError(error) {
  return { ok: false, status: error.status || 503, message: '1017K 身份验证失败' };
}

export function browserSession(session) {
  return { ...session, token: '1017k' };
}

async function localIdentity(env, identity, request, key, refreshAvatar) {
  const admin = Number(identity.role === 'admin' && identity.permissions.includes('app.admin'));
  const db = env.DB;
  const select = () => db.prepare(`SELECT u.*, ${AUTHORIZATION_COLUMNS}
    FROM users u ${AUTHORIZATION_JOIN} WHERE u.identity_id = ?`).bind(identity.id).first();
  let user = await select();
  if (!user) {
    await db.prepare(`INSERT INTO users (identity_id, username, display_name, password_hash, password_salt, is_admin, is_super_admin, management_protected)
      VALUES (?, ?, ?, '', '', ?, ?, ?) ON CONFLICT(identity_id) DO NOTHING`)
      .bind(identity.id, identity.username, identity.displayName, admin, admin, admin).run();
    user = await select();
    await ensureGeneralChannelMembership(db, user.id);
  }
  if (user.deleted_at || isUserDisabled(user)) return null;
  if (user.username !== identity.username || user.display_name !== identity.displayName || Number(user.is_super_admin) !== admin || Number(user.role_id) !== 1) {
    await db.batch([
      db.prepare('UPDATE rbac_user_roles SET role_id = 1 WHERE user_id = ?').bind(user.id),
      db.prepare(`UPDATE users SET username = ?, display_name = ?, is_admin = ?, is_super_admin = ?,
        management_protected = ?, authz_version = authz_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
        .bind(identity.username, identity.displayName, admin, admin, admin, user.id)
    ]);
    user = await select();
  }
  if (refreshAvatar && (user.identity_avatar || null) !== identity.avatar) {
    let avatarKey = null;
    if (identity.avatar) {
      const response = await key.handle(new Request(identity.avatar, { headers: request.headers }));
      if (!response?.ok) throw new Error('1017K avatar unavailable');
      const type = response.headers.get('content-type');
      if (!['image/png', 'image/jpeg', 'image/webp'].includes(type)) throw new Error('Invalid 1017K avatar');
      const file = new File([await response.arrayBuffer()], '1017k-avatar.' + type.split('/')[1], { type });
      const result = await saveUploadedFile(env, { userId: user.id }, file);
      avatarKey = result.file.key;
    }
    await db.prepare('UPDATE users SET identity_avatar = ?, avatar_key = ? WHERE id = ?')
      .bind(identity.avatar, avatarKey, user.id).run();
    user = await select();
  }
  return user;
}

export async function validateCentralSession(env, token, { profile = false, room = null } = {}, originalRequest) {
  if (!token) return { ok: false, status: 401, message: '请先登录' };
  try {
    const request = originalRequest || new Request(env.APP_ORIGIN + '/', {
      headers: { cookie: '__Host-1017s=' + token }
    });
    const key = create1017Key(env);
    const identity = await key.getUser(request);
    if (!identity) return { ok: false, status: 401, message: '请先登录' };
    if (!identity.permissions.includes('chat.use') || !['admin', 'member'].includes(identity.role)) {
      return { ok: false, status: 403, message: '未获得应用权限' };
    }
    const user = await localIdentity(env, identity, request, key, profile);
    if (!user) return { ok: false, status: 403, message: '账号已不可用' };
    const session = {
      token, userId: Number(user.id), username: identity.username, displayName: identity.displayName,
      bio: user.bio || '', avatarUrl: user.avatar_key ? publicFileUrl(user.avatar_key) : '',
      ...authorizationFromRow(user), sessionVersion: Number(user.session_version), central: true
    };
    if (!room) return { ok: true, session };
    const state = await readSessionState(env.DB, session, { room });
    if (!state?.room_id) return { ok: false, status: 403, message: '无权访问该会话' };
    return { ok: true, session, room: {
      id: state.room_id, name: state.room_name, description: state.room_description,
      avatar_key: state.room_avatar_key, kind: state.room_kind, dm_key: state.room_dm_key
    } };
  } catch (error) {
    return centralError(error);
  }
}

export function legacyIdentityPath(path, method) {
  if (/^\/api\/(?:v1\/)?auth\/(?:login|refresh|change-password|verification|logout)$/.test(path)) return true;
  if (/^\/api\/(?:v1\/)?register-links(?:\/|$)/.test(path)) return true;
  if (/^\/api\/admin\/(?:register-links|login-verification)(?:\/|$)/.test(path)) return true;
  if (path === '/api/admin/users' && method === 'POST') return true;
  if (/^\/api\/admin\/users\/[^/]+\/reset-password$/.test(path)) return true;
  if (/^\/api\/admin\/rbac\/users\//.test(path)) return true;
  if (/^\/api\/v1\/realtime\//.test(path)) return true;
  return false;
}
