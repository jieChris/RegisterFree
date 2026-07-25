# iCloud 主邮箱 IMAP 连接操作步骤

本文档说明：拿到供应商原始 TXT 文件后，如何解析主邮箱登录字段，并通过 iCloud IMAP 连接主邮箱收件。

## 1. 原始文件格式

文件名一般是主 iCloud 邮箱：

```text
pricedominic0683@icloud.com.txt
```

文件内容第一行是主账号信息：

```text
AppleID或原账号----网页密码----Apple取码API地址 IMAP应用专用密码
```

从第二行开始是隐私邮箱/别名映射：

```text
隐私别名邮箱----展示链接/真实收件邮箱
```

## 2. IMAP 登录字段取法

连接 iCloud IMAP 只取两个字段：

```text
IMAP 用户名 = 文件名去掉 .txt
IMAP 密码   = 第一行最后一个空格后的四段应用专用密码
```

示例：

```text
文件名：pricedominic0683@icloud.com.txt
第一行：xxx@hotmail.com----Qq112233----http://...getCode3?id=329770978 biif-hdws-yduw-cpzs
```

得到：

```text
username = pricedominic0683@icloud.com
password = biif-hdws-yduw-cpzs
```

注意：第一行里的 Hotmail、网页密码、Apple 取码 API 地址不用于 iCloud IMAP 登录。

## 3. iCloud IMAP 固定配置

```text
host = imap.mail.me.com
port = 993
ssl  = true
```

连接逻辑：

```text
1. SSL 连接 imap.mail.me.com:993
2. 使用 username/password 登录
3. SELECT INBOX
4. SEARCH / FETCH 邮件
5. 解析 From、To、Subject、Date、正文
```

## 4. Python 连接示例

```python
import imaplib

username = "pricedominic0683@icloud.com"
password = "biif-hdws-yduw-cpzs"

client = imaplib.IMAP4_SSL("imap.mail.me.com", 993, timeout=20)
client.login(username, password)

client.select("INBOX", readonly=True)
typ, data = client.search(None, "ALL")

message_ids = data[0].split()
print("邮件数量:", len(message_ids))

if message_ids:
    latest_id = message_ids[-1]
    typ, fetched = client.fetch(latest_id, "(BODY.PEEK[] RFC822.SIZE FLAGS)")
    print("最新邮件已取回")

client.logout()
```

## 5. 按隐私邮箱匹配收件对象

TXT 第二行开始每一行格式：

```text
隐私别名邮箱----展示链接/真实收件邮箱
```

这些邮箱不用于登录 IMAP，而是用于匹配邮件归属。

取件时建议检查这些字段：

```text
To
Delivered-To
X-Original-To
Envelope-To
Cc
正文中的目标邮箱
```

实际流程：

```text
1. 先用主 iCloud 邮箱登录 IMAP
2. 从 TXT 后续行加载隐私邮箱/别名列表
3. 拉取 INBOX 最新邮件
4. 判断邮件收件人是否命中某个隐私邮箱/别名
5. 命中后提取验证码或通知内容
```

## 6. 常见失败原因

```text
AUTHENTICATIONFAILED
```

通常表示：

```text
1. 应用专用密码不完整，应为 xxxx-xxxx-xxxx-xxxx 四段
2. 文件名不是实际 iCloud 主邮箱
3. iCloud 应用专用密码已失效
4. 复制时多了空格、竖线或其他字符
```

## 7. 当前标准

对这类原始文件，统一按这个标准解析：

```text
文件名主 iCloud 邮箱 + 第一行最后四段应用专用密码 = IMAP 登录凭据
第二行开始的隐私邮箱/别名 = 收件匹配对象
```
