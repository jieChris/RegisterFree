# Gmail API 主邮箱取件配置

这个模式用于“主 Gmail 收所有别名/转发邮件，项目按目标邮箱别名取验证码”。项目仍然从邮箱池取目标邮箱地址；区别是收件不再逐个连 IMAP，而是统一用 Gmail API 读取主邮箱。

## 项目后台配置

位置：后台 -> 系统配置 -> 邮箱来源 -> 邮箱池。

1. 邮箱来源选择“邮箱池”。
2. 打开“启用主邮箱路由”。
3. 主邮件路由方式选择“Gmail API”，也可以点“套用 Gmail API”。
4. 填这些字段：
   - `Gmail 主邮箱`：实际收件的主 Gmail。
   - `Google Client ID`：Google Cloud OAuth 客户端 ID。
   - `Google Client Secret`：OAuth 客户端密钥，留空不会覆盖旧值。
   - `Gmail Refresh Token`：OAuth 刷新令牌，留空不会覆盖旧值。
   - `Gmail 搜索条件`：默认 `newer_than:7d`，可以按 Gmail 搜索语法缩小范围。
   - `Pub/Sub Topic`：可选，格式 `projects/你的项目ID/topics/你的topic`。
   - `Webhook Token`：可选但建议填，Pub/Sub 推送时带在 URL 上。
5. 保存配置。
6. 如果配置了 Pub/Sub Topic，点“续订 Gmail Watch”测试授权和 Topic 权限。

项目会每次扫描最近 N 封邮件，并识别 `To`、`Delivered-To`、`X-Original-To` 等收件人字段；所以邮箱池里导入的是别名/隐私邮箱，邮件只要最终进到主 Gmail 就能匹配。

## Google Cloud 配置

1. 创建或选择一个 Google Cloud 项目。
2. 启用 Gmail API 和 Cloud Pub/Sub API。
3. OAuth 同意屏幕里添加测试用户，也就是你的主 Gmail。
4. 创建 OAuth Client，类型可以用 Web application 或 Desktop app。
5. 生成 refresh token，推荐 scope：
   - `https://www.googleapis.com/auth/gmail.readonly`

`users.watch` 官方允许 `gmail.readonly`、`gmail.metadata`、`gmail.modify` 或 `https://mail.google.com/` scope。本项目需要读取邮件正文验证码，所以用 `gmail.readonly` 就够。

## Pub/Sub 推送

Pub/Sub 不是必须项。不开 Pub/Sub 时，项目会用定时扫描兜底；开了以后 Gmail 有新信会推送通知，项目会立即扫一次。

1. 创建 Topic，例如 `projects/my-project/topics/gmail-watch`。
2. 给 `gmail-api-push@system.gserviceaccount.com` 授予该 Topic 的 Pub/Sub Publisher 权限。
3. 创建 Push Subscription，推送地址填：

```text
https://你的域名/internal/mail-router/gmail-pubsub?token=你的WebhookToken
```

如果是本地测试，需要先用公网反代或隧道把这个地址暴露给 Google Pub/Sub。容器内直接跑在内网时，Google 无法访问本地 `127.0.0.1`。

## Watch 续订

Gmail Watch 会过期。项目做了两层处理：

- 后台按钮“续订 Gmail Watch”可以手动续订。
- 路由器运行时发现 Watch 没有过期时间，或距离过期小于 24 小时，会自动续订；失败后默认 30 分钟再尝试。

Watch 状态会显示在后台：

- 过期：Gmail 返回的 `expiration`。
- 续订：项目最近一次成功调用 `watch`。
- 推送：项目最近一次收到 Pub/Sub 推送。

## 配额说明

当前实现使用 `messages.list` 找最近邮件，再对候选邮件调用 `messages.get(format=raw)`。按 Google 官方配额，`messages.list` 是 5 quota units，`messages.get` 是 20 quota units，`watch` 是 100 quota units。Pub/Sub 每个 Gmail 用户 Watch 的最大通知速率是每秒 1 条，超过可能丢弃，所以项目仍保留定时扫描兜底。

官方文档：

- Gmail Push Notifications: https://developers.google.cn/workspace/gmail/api/guides/push?hl=en
- Gmail `users.watch`: https://developers.google.com/workspace/gmail/api/reference/rest/v1/users/watch
- Gmail API Usage Limits: https://developers.google.cn/workspace/gmail/api/reference/quota?hl=en

