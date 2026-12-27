# 1017K 权限组管理与路由矩阵

## 登记与配置

- APP_ID：`edgechat`
- 显示名称：Chat
- 正式服务地址：`https://chat.10171017.xyz/`
- 精确回调：`https://chat.10171017.xyz/auth/callback`
- 认证中心：`https://key.10171017.xyz`，绑定 `1017-key.AuthService`
- Worker：`cfchat`，使用现有 `APP_SECRET` 与独立 `TX_SECRET`，均以运行时 Secret 保存。

1017K 服务管理负责标准组的授予、修改和撤销，详细权限字段留空。应用接入层以可信 `user.role` 映射功能，忽略详细权限数组。应用后台的权限组管理展示三个标准组、功能范围及已建立聊天身份的本地成员，并提供中心服务管理入口。本地成员数据来自最近一次成功校验角色的请求，会随下一次身份验证刷新。未建立聊天身份的用户、未登录和未授权访客不会出现在成员列表中。中心授权页面可查看完整授权名单。

## 路由与权限矩阵

| 页面或入口 | 访问者和中心组 | 原有认证与业务约束 | 现行校验 |
|---|---|---|---|
| `/`、`/login`、公开静态资源、`/api/health`、`/api/site`、`/api/v1/capabilities` | 匿名、无授权、guest、user、admin | 公开登录与站点信息 | Worker 优先处理，公开资源仅提供站点内容 |
| `/auth/*` | 全部，按认证路由自身要求 | 原密码登录与本地会话 | SDK PKCE、同源 Cookie、Service Binding、注销 CSRF，过期与撤权状态由中心验证 |
| `/guest`、`GET /api/auth/session`、`GET /api/me/authorization` | 显式 guest、user、admin | 本地会话检查 | 显式 guest 仅返回访客身份，匿名或无授权不能取得业务会话 |
| `/contacts`、`/settings`、普通聊天 API `/api/bootstrap`、`/api/users*`、`/api/contacts`、`/api/channels*`、`/api/dm*`、`/api/messages*`、`/api/me/*` | user、admin | 本地会话、群组角色、私信参与者、封禁、账号归属 | SDK page/API 校验，业务成员资格及封禁，所有浏览器写操作精确 Origin 与 CSRF |
| `/api/ws/*`、`/api/inbox/ws`、语音通话 | user、admin | 原房间准入、会话版本、WebSocket Origin | 握手验证中心会话及房间成员，连接期间业务操作再次验证会话 |
| `/api/upload`、`/api/uploads/*`、`/api/v1/uploads`、`/files/*` | user、admin；公开站点图标允许访客 | 上传者、附件会话归属、直传约束 | SDK 会话、业务授权、签名上传、文件读取范围 |
| `/admin/*`、`/api/admin/*`（下列已退役路由除外） | admin | 超级管理员及后台操作策略，写操作事务守卫，管理目标范围 | SDK 组校验、本地封禁、集中后台策略及 CSRF，审计记录 |
| `/admin/rbac`、`GET /api/admin/rbac/roles`、`GET /api/admin/rbac/roles/:id/members`、`GET /api/admin/audit` | admin | 本地用户组和细粒度权限编辑 | 只读标准组、本地成员和审计。中心 `/account/admin` 管理授权 |
| 原本地权限组写接口、账号创建、注册邀请、密码、登录安全配置 | 生产环境已退役 | 原本地 RBAC、密码和会话 | HTTP 410，须使用 1017K 服务管理或账号管理 |
| `/api/v1/*` 聊天协议 | user、admin，有效同源中心会话 | 旧移动客户端、WebMCP 用户密码及设备 Token | 用户登录迁移至中心，旧密码登录、刷新与 realtime ticket 退役。聊天 API 仍执行资源检查和 CSRF。旧原生客户端使用网页版 |
| Telegram Webhook、实例桥接 `/api/integrations/instance-bridge/v1` | 机器调用 | Telegram Secret、实例桥接 HMAC、绑定关系与重放校验 | 原协议签名独立验证，无需浏览器会话 |

## 账号映射及迁移

`users.identity_id` 唯一关联中心稳定 ID，`users.id` 继续作为聊天、群组、文件、私信的本地资源归属键。中心账号首次登录时建立独立本地记录。已映射用户改名时更新资料，仍使用同一业务 ID。若历史账号占用了相同用户名，唯一约束阻止自动合并，应先人工核验中心 ID 和本地数据归属，再作明确映射迁移。访客首次校验不会建号，已有聊天身份降级时保留归属及聊天历史，并阻止继续聊天。封禁和删除状态仍由应用处理。

独立部署未设置 `APP_ID` 时继续使用本地 RBAC 和原有登录流程。
