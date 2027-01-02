# 设备私聊 API

在 EdgeChat 网页「设置 → 设备 API Key」中为设备命名，创建或轮换后立即下载 pentool-edgechat.json。配置文件包含明文密钥，勿发给他人。旧密钥在轮换或删除后不能再发起请求。

管理接口 /api/me/device-keys 要求已登录的 1017K 用户，修改操作沿用 1017K CSRF 校验。普通用户限一个，管理员不限制数量。D1 保存随机密钥的 SHA-256 摘要和末六位。设备请求不联系 1017K，按 EdgeChat 本地最近同步的账号角色和停用状态授权。外部 1017K 变更需同步到 EdgeChat 后才生效。紧急撤销请在 EdgeChat 删除密钥或停用本地账号。同步降为访客、管理员降为普通用户、账号删除或更换身份时会撤销旧密钥。

通过 HTTPS 请求 /api/device/v1，使用 Authorization: Bearer <apiKey>。设备只有本人的文字私聊权限。POST 使用 JSON。

| 方法 | 路径 | 参数 |
| --- | --- | --- |
| GET | /inbox | 私聊列表和当前用户 |
| GET | /contacts | 可聊天的账号 |
| POST | /open | userId |
| GET | /dm/:id/messages | 可选 before，最多 20 条，时间正序 |
| POST | /dm/:id/messages | content 和 clientMessageId，重试同一条消息时复用 12–64 位字母数字、下划线或连字符组成的标识 |
| POST | /dm/:id/read | messageId |

部署由现有 Deploy Worker 工作流执行。数据库迁移为 2027-01-02-device-api-keys。
