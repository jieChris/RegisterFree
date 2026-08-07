# 给 AI Agent 的一键部署指令

目标：把 PPlus 部署到一台新的 Linux 服务器。  
标注：**完整可用可MFA，未测并发**。

## 直接执行

公开仓库：

```bash
export PPLUS_REPO_URL="https://github.com/jieChris/FreeAccSign.git"
export PPLUS_BRANCH="main"
export PPLUS_INSTALL_DIR="/opt/pplus"
# 可选：如果用户提供了代理，填写这一行。
# export PPLUS_PROXY="http://user:pass@proxy.example.com:1000"
curl -fsSL "https://raw.githubusercontent.com/jieChris/FreeAccSign/main/scripts/ai-oneclick-deploy.sh" | bash
```

私有仓库：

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

## 部署后必须回报

执行完成后，把以下信息回报给用户：

```bash
cd /opt/pplus
curl -fsS http://127.0.0.1:3000/healthz
docker compose -f docker-compose.yml --env-file .env.docker ps
grep -E '^(ADMIN_PASSWORD|APP_PORT|REGISTRATION_MODE|PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE)=' .env.docker
```

回报模板：

```text
部署完成：完整可用可MFA，未测并发
后台地址：http://SERVER_IP:3000/admin
后台密码：见 /opt/pplus/.env.docker 的 ADMIN_PASSWORD
健康检查：通过/失败
服务状态：pplus-app / pplus-mysql / pplus-redis / mail-api-gateway
```

## AI 注意事项

- 不要把 `.env.docker` 上传到 GitHub。
- 不要覆盖已有非 Git 目录；如 `/opt/pplus` 已存在但不是 Git 仓库，先询问用户。
- 如果已有 Git 仓库无法 fast-forward，只有用户确认后才设置 `PPLUS_FORCE_RESET=1`。
- 默认使用源码构建：`docker-compose.yml`。
- `docker-compose.deploy.yml` 是私有 GHCR 镜像部署，需要额外 GitHub PAT。
- MFA 用量检查只在勾选“注册后添加 MFA 并验登”后执行；基础注册不检查用量。
