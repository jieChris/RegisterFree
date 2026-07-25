# 私有 GHCR 部署与后台更新手册

这份手册给首次部署用户使用。只要第一次把 GitHub 账号和 token 配好，后续后台发现新版本后，管理员在「系统配置 -> 版本与更新」点击更新即可，不需要每次 SSH 手动拉代码。

## 你需要准备什么

- 一台已安装 Docker Engine 和 Docker Compose plugin 的 Linux 服务器。
- 你的 GitHub 账号已经加入私有仓库 `YF9436/pplus-project`。
- 一个由你自己的 GitHub 账号创建的 personal access token (classic)。
- 项目部署包或代码目录中有 `.env.docker.example`、`docker-compose.deploy.yml`、`deploy-quick.sh`。

不要使用别人的 GitHub token。每个客户使用自己的 GitHub 账号和自己的 token。以后人员离开或权限撤销时，删除该 GitHub 账号的仓库权限，并在服务器上更换 `.env.docker` 里的 token。

## 第一步：确认 GitHub 账号已加入仓库

1. 打开 `https://github.com/YF9436/pplus-project`。
2. 如果能看到仓库代码，说明账号已有权限。
3. 如果看到 `404` 或没有权限，请先让管理员把你的 GitHub 账号加入该私有仓库。
4. 不要继续创建 token 测试；没有仓库权限时，token 一定无法读取私有 Release，也无法拉取私有镜像。

## 第二步：创建 personal access token (classic)

1. 登录 GitHub。
2. 打开 `Settings`。
3. 打开 `Developer settings`。
4. 打开 `Personal access tokens`。
5. 选择 `Tokens (classic)`。
6. 点击 `Generate new token`，再选 `Generate new token (classic)`。
7. `Note` 填：`pplus deploy`。
8. `Expiration` 选择一个明确期限，例如 90 天或 1 年。
9. 勾选权限：
   - `repo`：用于读取私有仓库和私有 Release。
   - `read:packages`：用于拉取私有 GHCR 镜像。
10. 点击生成，复制 token。

生成后 token 只显示一次。不要发给别人，不要截图，不要贴到聊天窗口。

本项目第一版按 classic token 写手册，不使用 fine-grained token。原因是 Docker 拉取 GHCR 私有镜像时需要按 GitHub Container Registry 的 classic token 方式认证。

## 第三步：填写 `.env.docker`

在项目目录执行：

```bash
cp .env.docker.example .env.docker
chmod 600 .env.docker
```

用编辑器打开 `.env.docker`，至少填写这些字段：

```dotenv
PPLUS_IMAGE=ghcr.io/yf9436/pplus-project:v1.0.0
PPLUS_IMAGE_REPOSITORY=ghcr.io/yf9436/pplus-project
PPLUS_GITHUB_OWNER=YF9436
PPLUS_GITHUB_REPO=pplus-project
PPLUS_DEPLOY_USERNAME=your_github_username
PPLUS_DEPLOY_TOKEN=paste_your_github_pat_here
PPLUS_UPDATER_TOKEN=

ADMIN_PASSWORD=change_me_admin_password
MYSQL_ROOT_PASSWORD=change_me_mysql_root_password
DB_PASSWORD=change_me_mysql_root_password
PROXY=http://user:pass@proxy.example.com:1000
SMS_API_KEY=...
PAYPAL_PASSWORD=...
```

字段说明：

| 字段 | 怎么填 |
|---|---|
| `PPLUS_IMAGE` | 当前要运行的镜像 tag。首次部署建议填正式版本，例如 `ghcr.io/yf9436/pplus-project:v1.0.0`。后台更新成功后，updater 会自动改这个字段。 |
| `PPLUS_IMAGE_REPOSITORY` | 固定填 `ghcr.io/yf9436/pplus-project`。 |
| `PPLUS_GITHUB_OWNER` | 固定填 `YF9436`。 |
| `PPLUS_GITHUB_REPO` | 固定填 `pplus-project`。 |
| `PPLUS_DEPLOY_USERNAME` | 你的 GitHub 用户名，不是邮箱。 |
| `PPLUS_DEPLOY_TOKEN` | 第二步创建的 personal access token (classic)。 |
| `PPLUS_UPDATER_TOKEN` | 留空即可，`deploy-quick.sh` 首次运行会自动生成内部 token。 |
| `ADMIN_PASSWORD` | 后台管理员初始密码。 |
| `MYSQL_ROOT_PASSWORD` / `DB_PASSWORD` | 数据库密码，建议两个保持一致。 |
| `PROXY` | 支付和激活阶段使用的代理。 |
| `SMS_API_KEY` | 接码平台 key 或完整取码 URL。 |
| `PAYPAL_PASSWORD` | PayPal 注册/登录使用的密码配置。 |

安全规则：

- 不要把 `.env.docker` 提交到 Git。
- 不要把 `.env.docker` 发给客服、群聊或其他客户。
- 排查问题时可以发错误文字，但必须先删掉 token、密码、代理账号密码。

## 第四步：首次部署

在项目目录执行：

```bash
chmod +x deploy-quick.sh
./deploy-quick.sh
```

脚本会自动做这些事：

- 检查 Docker 和 Docker Compose。
- 如果 `PPLUS_UPDATER_TOKEN` 为空，自动生成并写回 `.env.docker`。
- 使用 `PPLUS_DEPLOY_USERNAME` / `PPLUS_DEPLOY_TOKEN` 登录 `ghcr.io`。
- 校验 `docker-compose.deploy.yml`。
- 启动 MySQL、Redis、app、updater。
- 等待 `http://127.0.0.1:3000/healthz` 健康检查通过。

成功时会看到类似：

```text
PPlus is running: http://127.0.0.1:3000/admin
```

浏览器打开：

```text
http://服务器IP:3000/admin
```

用 `.env.docker` 里的 `ADMIN_PASSWORD` 登录。

## 第五步：后台更新

后台位置：

- 左侧导航「系统配置」有红点：表示发现新版本或上次更新失败需要处理。
- 「概览中心」顶部会出现更新提示。
- 「系统配置」顶部有「版本与更新」面板。

更新流程：

1. 打开「系统配置」。
2. 查看「版本与更新」面板里的当前版本、最新版本、发布时间和更新说明。
3. 点击「检查更新」可以手动刷新远程 Release。
4. 确认没有前台任务、后台任务、库存调度任务正在运行。
5. 点击「立即更新」。
6. 弹窗会显示更新阶段和日志：检查版本、登录镜像仓库、拉取镜像、重建服务、健康检查。
7. 健康检查通过后，刷新后台即可看到新版本。

更新会短暂重启 app 服务。MySQL、Redis、成品文件、日志、截图等 Docker volume 不会被删除。

如果当前有运行中任务，后台会禁用更新按钮并显示阻塞原因。不要强行 SSH 重启，等任务结束后再更新。

## 回滚说明

更新成功后，updater 会保存上一镜像。需要回滚时：

1. 打开「系统配置 -> 版本与更新」。
2. 点击「详情」。
3. 点击「回滚」。

回滚只切换 app 镜像，不回滚 MySQL 数据。如果新版本已经执行过数据库结构变更，回滚前必须先确认该版本是否允许回滚。

## token 过期或轮换

当 token 过期、泄露或用户离职时：

1. 在 GitHub 删除旧 token。
2. 按第二步重新创建 personal access token (classic)。
3. 在服务器上编辑 `.env.docker`：

```dotenv
PPLUS_DEPLOY_USERNAME=your_github_username
PPLUS_DEPLOY_TOKEN=new_pat_here
```

4. 重启 updater：

```bash
docker compose -f docker-compose.deploy.yml --env-file .env.docker up -d updater
```

5. 回后台「系统配置 -> 版本与更新」点击「检查更新」。

## 常见错误

| 现象 | 原因 | 处理 |
|---|---|---|
| GitHub Release 读取失败，401/403 | token 错误、过期，或权限不足 | 重新创建 classic token，勾选 `repo` 和 `read:packages`。 |
| GitHub Release 读取失败，404 | GitHub 账号没有加入私有仓库，或仓库还没有正式 Release | 先确认能打开 `https://github.com/YF9436/pplus-project`，再让管理员发布 Release。 |
| `denied` / `unauthorized` 拉取 GHCR 镜像失败 | token 没有 `read:packages`，或 GHCR package 没有继承仓库权限 | 重新创建 token；项目管理员检查 GHCR package 是否连接到 `YF9436/pplus-project` 并继承仓库权限。 |
| updater 不可用 | `PPLUS_UPDATER_TOKEN` 不一致、updater 容器没启动、compose 不是部署版 | 执行 `docker compose -f docker-compose.deploy.yml --env-file .env.docker ps`，确认 `pplus-updater` 正在运行。 |
| 「立即更新」按钮不能点 | 有前台任务、后台任务、库存调度或任务日志仍是 running | 等任务结束，或在后台停止任务后再更新。 |
| 健康检查失败 | 新镜像启动失败，或配置错误 | 打开详情看日志；执行 `docker compose -f docker-compose.deploy.yml --env-file .env.docker logs --tail=120 app`。 |
| 回滚按钮不能点 | 没有上一成功镜像记录 | 手动把 `.env.docker` 的 `PPLUS_IMAGE` 改回旧 tag，再执行部署命令。 |

## 管理员发布新版本时要做什么

这部分给项目管理员使用，普通客户不需要操作。

1. 构建镜像时写入版本、commit 和构建时间：

```bash
docker build \
  --build-arg PPLUS_VERSION=v1.0.1 \
  --build-arg PPLUS_REVISION="$(git rev-parse HEAD)" \
  --build-arg PPLUS_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -t ghcr.io/yf9436/pplus-project:v1.0.1 \
  -t ghcr.io/yf9436/pplus-project:latest \
  .
```

2. 推送镜像：

```bash
docker push ghcr.io/yf9436/pplus-project:v1.0.1
docker push ghcr.io/yf9436/pplus-project:latest
```

3. 在 GitHub 创建同名 Release/tag，例如 `v1.0.1`。
4. Release notes 写清更新内容和是否允许回滚。
5. 确认 GHCR package 已连接到 `YF9436/pplus-project`，并继承仓库权限。

后台检查更新以 GitHub latest Release 为准，实际部署镜像 tag 与 Release tag 必须一致。

## 官方参考

- GitHub Container Registry authentication and permissions: <https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry>
- GitHub Releases API: <https://docs.github.com/en/rest/releases/releases?apiVersion=2022-11-28>
- Docker login `--password-stdin`: <https://docs.docker.com/reference/cli/docker/login/>
- Docker Compose up: <https://docs.docker.com/reference/cli/docker/compose/up/>
