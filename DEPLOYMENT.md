# PPlus 完整部署文档

**版本标注**：完整可用可MFA，未测并发。  
本仓库支持从 GitHub 源码一键构建部署，也保留私有 GHCR 镜像部署方式。

## 1. 部署方式选择

推荐顺序：

1. **源码一键部署**：适合把本项目代码上传到 GitHub 后，在新服务器直接 clone/build。
2. **私有 GHCR 镜像部署**：适合已有 `ghcr.io/yf9436/pplus-project` 私有镜像权限的环境。
3. **本机开发部署**：适合调试，直接使用 `docker-compose.yml` 构建。

## 2. 服务器要求

- Linux x86_64，建议 Ubuntu 22.04/24.04 或 Debian 12。
- 2 核 4G 起步；实际批量任务建议更高配置。
- Docker Engine + Docker Compose plugin。
- 出站网络可访问 GitHub、npm、Python 包源、OpenAI/ChatGPT、邮箱 API、代理服务。
- 默认端口：`3000` 后台，`3307` MySQL 调试端口，`6379` Redis 本地端口。

## 3. AI 一键部署

如果仓库是公开仓库，把下面这段发给服务器上的 AI / Codex / 运维 Agent 执行即可：

```bash
export PPLUS_REPO_URL="https://github.com/jieChris/FreeAccSign.git"
export PPLUS_BRANCH="main"
export PPLUS_INSTALL_DIR="/opt/pplus"
# 如需代理，取消下一行注释并填写。留空也能先启动后台，后续在 .env.docker 或后台配置。
# export PPLUS_PROXY="http://user:pass@proxy.example.com:1000"
curl -fsSL "https://raw.githubusercontent.com/jieChris/FreeAccSign/main/scripts/ai-oneclick-deploy.sh" | bash
```

如果仓库是私有仓库，先给 AI 一个具备 `repo` 读取权限的 GitHub token，然后执行：

```bash
export GITHUB_TOKEN="ghp_xxx"
export PPLUS_REPO_URL="https://x-access-token:${GITHUB_TOKEN}@github.com/jieChris/FreeAccSign.git"
export PPLUS_BRANCH="main"
export PPLUS_INSTALL_DIR="/opt/pplus"
# export PPLUS_PROXY="http://user:pass@proxy.example.com:1000"
curl -fsSL \
  -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github.raw" \
  "https://api.github.com/repos/jieChris/FreeAccSign/contents/scripts/ai-oneclick-deploy.sh?ref=main" | bash
```

脚本会自动完成：

- 安装/检查 `git`、`curl`、`openssl`。
- 若缺少 Docker，默认通过官方脚本安装 Docker。
- clone 或更新仓库到 `/opt/pplus`。
- 复制 `.env.docker.example` 为 `.env.docker`。
- 自动生成 `ADMIN_PASSWORD`、`MYSQL_ROOT_PASSWORD`、`DB_PASSWORD`、`ADMIN_TOKEN_SECRET`。
- 强制启用 `REGISTRATION_MODE=http`、`REGISTER_SESSION_ADDON_MODE=1`。
- 强制启用 `PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE=1`。
- 使用 `docker-compose.yml` 从源码 build 并启动 MySQL、Redis、App、mail-api-gateway。
- 等待 `/healthz` 健康检查并输出后台地址。

部署成功后打开：

```text
http://SERVER_IP:3000/admin
```

初始后台密码会在脚本输出中显示，也会写入 `/opt/pplus/.env.docker`。

## 4. 手动源码部署

```bash
git clone https://github.com/jieChris/FreeAccSign.git /opt/pplus
cd /opt/pplus
cp .env.docker.example .env.docker
chmod 600 .env.docker
```

编辑 `.env.docker` 至少修改：

```dotenv
ADMIN_PASSWORD=change_to_strong_password
ADMIN_TOKEN_SECRET=change_to_random_secret
MYSQL_ROOT_PASSWORD=change_to_strong_mysql_password
DB_PASSWORD=change_to_strong_mysql_password
REGISTRATION_MODE=http
REGISTER_SESSION_ADDON_MODE=1
PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE=1
PROXY=
ORDER_PROXY=
REGISTER_PROXY=
```

启动：

```bash
docker compose -f docker-compose.yml --env-file .env.docker config --quiet
docker compose -f docker-compose.yml --env-file .env.docker up -d --build
curl -fsS http://127.0.0.1:3000/healthz
```

## 5. 私有镜像部署

如果使用 `docker-compose.deploy.yml`，需要在 `.env.docker` 里配置 GHCR 权限：

```dotenv
PPLUS_IMAGE=ghcr.io/yf9436/pplus-project:v1.0.0
PPLUS_IMAGE_REPOSITORY=ghcr.io/yf9436/pplus-project
PPLUS_DEPLOY_USERNAME=your_github_username
PPLUS_DEPLOY_TOKEN=your_github_pat_with_repo_and_read_packages
```

然后执行：

```bash
./deploy-quick.sh
```

## 6. 母号注册 / MFA / 用量检查行为

后台「母号批量注册」现在有两个流程：

- **不勾选 MFA**：提邮箱 → 注册账号 → 使用密码继续 → 输入邮箱验证码 → 注册完毕。保存邮箱和 12 位随机密码，不添加 MFA，不检查 Codex 用量。
- **勾选“注册后添加 MFA 并验登”**：基础注册完成后继续开启 Authenticator MFA，并使用全新登录态验证密码 + MFA；验证通过后检查 Codex analytics 用量周期。

用量检查控制：

```dotenv
PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE=1
```

- 未设置、空值或 `1/true/yes/on`：MFA 验登后检查用量。
- `0/false/no/off`：跳过用量检查。

检查结果用于 weekly/monthly 自动分池：

- weekly / marked → `mother_account_pool`
- monthly / 未标记 → `sub_account_pool`

当前标注：**完整可用可MFA，未测并发**。

## 7. 常用运维命令

```bash
cd /opt/pplus

docker compose -f docker-compose.yml --env-file .env.docker ps
docker compose -f docker-compose.yml --env-file .env.docker logs -f app
docker compose -f docker-compose.yml --env-file .env.docker restart app
docker compose -f docker-compose.yml --env-file .env.docker down
curl -fsS http://127.0.0.1:3000/healthz
```

数据库检查：

```bash
docker compose -f docker-compose.yml --env-file .env.docker exec mysql \
  sh -lc 'mysql --default-character-set=utf8mb4 -uroot -p"$MYSQL_ROOT_PASSWORD" -D "$MYSQL_DATABASE" -e "SHOW TABLES;"'
```

## 8. 更新代码

源码部署更新：

```bash
cd /opt/pplus
git pull --ff-only origin main
docker compose -f docker-compose.yml --env-file .env.docker up -d --build
curl -fsS http://127.0.0.1:3000/healthz
```

如果由 AI 执行更新，可直接重跑一键脚本；已有仓库会尝试快进更新。

## 9. 验收清单

```bash
cd /opt/pplus
node --check server.js
node --check mysql-store.js
python3 -m py_compile mother_batch_register.py docker/http_auth_tool/_toolcore/chatgpt_login_http.py docker/http_auth_tool/_toolcore/chatgpt_register_http.py
docker compose -f docker-compose.yml --env-file .env.docker config --quiet
curl -fsS http://127.0.0.1:3000/healthz
```

后台验收：

1. 能登录 `/admin`。
2. 系统配置能保存代理、邮箱、PayPal 等参数。
3. 母号批量注册能选择是否添加 MFA。
4. 勾选 MFA 的账号验登后会按用量结果分池。
5. 导出格式为 `邮箱--密码--MFA链接`，未添加 MFA 时第三列为空。
