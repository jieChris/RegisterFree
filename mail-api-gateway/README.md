# Mail API Gateway

独立邮箱 API 封装服务。目标是把不同第三方邮箱 API 统一成一套可复用接口：

- 统一请求邮箱
- 统一重复拉取同一个邮箱的邮件
- 统一提取验证码
- 给其他项目返回内部取码 URL

当前已接入：

- `rapidapi_temp_gmail`：RapidAPI / EymenTakak / Temp Gmail API

## 1. 运行

```bash
cd mail-api-gateway
cp .env.example .env
# 编辑 .env，填 RAPIDAPI_KEY 和 MAIL_GATEWAY_API_KEY
npm start
```

默认监听：

```text
http://127.0.0.1:3100
```

健康检查：

```bash
curl http://127.0.0.1:3100/health
```

## 2. 环境变量

| 变量 | 说明 |
| --- | --- |
| `PORT` | 服务端口，默认 `3100` |
| `PUBLIC_BASE_URL` | 返回给外部项目使用的基础 URL，例如 `http://127.0.0.1:3100` |
| `MAIL_GATEWAY_API_KEY` | 管理接口 API Key；设置后创建/列表接口需要鉴权 |
| `RAPIDAPI_KEY` | RapidAPI Key |
| `RAPIDAPI_TEMP_GMAIL_HOST` | 默认 `temp-gmail-api.p.rapidapi.com` |
| `RAPIDAPI_TEMP_GMAIL_BASE_URL` | 默认 `https://temp-gmail-api.p.rapidapi.com` |
| `DATA_DIR` | 本地 JSON 数据目录，默认 `./data` |

## 3. 请求邮箱

```bash
curl -X POST http://127.0.0.1:3100/api/mailboxes/create \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_GATEWAY_KEY' \
  -d '{"provider":"rapidapi_temp_gmail","mode":"plus","count":1}'
```

`mode`：

- `plus`：调用 `/get-email-plus`
- `dot`：调用 `/get-email-dot`

返回示例：

```json
{
  "success": true,
  "items": [
    {
      "id": "mbx_xxx",
      "token": "tok_xxx",
      "provider": "rapidapi_temp_gmail",
      "email": "example+abc@gmail.com",
      "code_url": "http://127.0.0.1:3100/api/mailbox/code?id=mbx_xxx&token=tok_xxx",
      "import_line": "example+abc@gmail.com----http://127.0.0.1:3100/api/mailbox/code?id=mbx_xxx&token=tok_xxx"
    }
  ],
  "import_text": "example+abc@gmail.com----http://127.0.0.1:3100/api/mailbox/code?id=mbx_xxx&token=tok_xxx"
}
```

`import_line` 可直接导入使用“邮箱----取码 URL”的项目。

## 4. 重复取同一个邮箱的验证码

```bash
curl 'http://127.0.0.1:3100/api/mailbox/code?id=mbx_xxx&token=tok_xxx&count=10'
```

返回：

```json
{
  "success": true,
  "provider": "rapidapi_temp_gmail",
  "email": "example+abc@gmail.com",
  "code": "123456",
  "codes": ["123456"],
  "subject": "Your ChatGPT code is 123456",
  "body": "...",
  "received_at": "2026-07-13T10:00:00.000Z"
}
```

支持参数：

| 参数 | 说明 |
| --- | --- |
| `blocked` | 已用过的验证码，逗号分隔，例如 `123456,654321` |
| `since` / `not_before` | 只接受该时间之后的邮件，支持 ISO 时间或 Unix 时间戳 |
| `count` | 拉取邮件数量，1-50 |
| `keywords` | 验证码关键词，逗号分隔 |
| `require_keyword=0` | 不强制关键词命中，直接从邮件中找 6 位码 |

## 5. 查看邮件列表

```bash
curl 'http://127.0.0.1:3100/api/mailbox/messages?id=mbx_xxx&token=tok_xxx&count=10'
```

## 6. 和主项目对接

主项目只需要导入：

```text
邮箱----http://网关地址/api/mailbox/code?id=xxx&token=xxx
```

注册流程每次需要邮箱验证码时都会访问这个内部 URL。这个网关会反复调用 RapidAPI `/get-mails` 获取同一个邮箱的最新邮件。

## 7. 新增 provider 的方式

新增文件：

```text
src/providers/your-provider.js
```

实现两个方法：

```js
async createMailbox(options) {
  return { email, mode, providerData };
}

async fetchMessages(mailbox, options) {
  return { email: mailbox.email, messages: normalizedMessages, raw };
}
```

然后在 `src/providers/index.js` 注册即可。

