# PPlus Docker 离线包使用说明

这份文档用于部署已经导出的 Docker 包。Docker 版包含应用镜像 `pplus:latest`、内置 MySQL 镜像 `mysql:8.0`、Redis 镜像 `redis:7-alpine`，以及已经烘进应用镜像的 HTTP/协议注册工具 `_toolcore`。默认会使用新的 Docker 数据卷，不会迁移本机原项目数据库。

## 1. 文件说明

离线包目录一般包含这些文件：

```text
pplus-docker-images-YYYYMMDD-HHMMSS.tar
docker-compose.yml
.env.docker.example
README.md
使用说明.md
```

其中：

- `pplus-docker-images-*.tar`：Docker 镜像包，包含 `pplus:latest`、`mysql:8.0` 和 `redis:7-alpine`。
- `docker-compose.yml`：启动应用、内置 MySQL 和 Redis。
- `.env.docker.example`：配置模板，不含真实密码和代理密钥。
- `.env.docker`：你需要自己从模板复制出来，本文件不要发给别人。

## 2. 导入镜像

在离线包目录打开 PowerShell，执行：

```powershell
docker load -i .\pplus-docker-images-YYYYMMDD-HHMMSS.tar
```

确认镜像已导入：

```powershell
docker images
```

应该能看到：

```text
pplus   latest
mysql   8.0
redis   7-alpine
```

## 3. 创建配置文件

复制配置模板：

```powershell
copy .env.docker.example .env.docker
notepad .env.docker
```

离线包部署时，启动命令不要加 `--build`，因为镜像已经在 tar 包里。

## 4. 推荐基础配置

如果这台机器还在运行本地版项目，建议这样避开端口冲突：

```dotenv
APP_PORT=3001
MYSQL_PORT=3308
REDIS_PORT=6380
```

含义：

- `APP_PORT`：宿主机访问后台的端口，例如 `3001` 对应 `http://127.0.0.1:3001/admin`。
- `MYSQL_PORT`：宿主机访问 Docker 内置 MySQL 的端口，仅用于调试或外部连接。
- `REDIS_PORT`：宿主机访问 Docker 内置 Redis 的端口，仅用于 BullMQ 排查。
- 容器内部应用永远连接 `mysql:3306`，不需要改。
- 容器内部应用永远连接 `redis:6379`，不需要改。

如果这台机器没有运行本地版，也可以使用：

```dotenv
APP_PORT=3000
MYSQL_PORT=3307
REDIS_PORT=6379
```

## 5. 数据库配置

Docker 版默认使用内置 MySQL，数据存在 Docker volume：`pplus_mysql_data`。

推荐保持：

```dotenv
DB_NAME=plus_papay
DB_USER=root
```

需要自己改强密码，并保持 `MYSQL_ROOT_PASSWORD` 和 `DB_PASSWORD` 一致：

```dotenv
MYSQL_ROOT_PASSWORD=改成你的强密码
DB_PASSWORD=改成你的强密码
```

注意：

- 第一次启动会自动建空库和表。
- 不会读取或迁移你本地 MySQL 的数据。
- `ADMIN_PASSWORD`、注册模式等默认值只在第一次初始化空库时写入。
- 如果 Docker 数据卷已经存在，后面修改 `.env.docker` 不会覆盖数据库里已保存的后台配置。

如果你明确要清空 Docker 数据库重来：

```powershell
docker compose --env-file .env.docker down -v
docker compose --env-file .env.docker up -d
```

`down -v` 会删除 Docker 数据库和运行数据，谨慎使用。

## 5.1 Redis / BullMQ 队列配置

Docker 版默认启用 Redis/BullMQ，用于后台成品生产队列：

```dotenv
PRODUCT_GENERATION_QUEUE_MODE=bullmq
PRODUCT_GENERATION_QUEUE_ENABLED=1
PRODUCT_GENERATION_QUEUE_REQUIRED=1
PRODUCT_GENERATION_REDIS_URL=redis://redis:6379
PRODUCT_GENERATION_QUEUE_WORKER_ENABLED=1
PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY=1
PRODUCT_GENERATION_QUEUE_GRANULARITY=unit
```

保持默认即可。`PRODUCT_GENERATION_QUEUE_REQUIRED=1` 表示 Redis 不可用时不静默降级，直接暴露启动或请求错误，避免生产任务进入不可预期状态。

`PRODUCT_GENERATION_QUEUE_GRANULARITY=unit` 是正式生产默认模式：每个成品尝试会独立进入 BullMQ，成功/失败/资产尝试会原子汇总到同一个任务日志。某个单元失败时，系统会在总尝试预算内自动补发新的单元任务；停止任务时会清理等待/延迟单元，并通知正在运行的单元终止当前子进程。任务日志会同时显示请求并发、worker 实际并发和本批生效并发；实际启动数量受 `PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY` 限制。需要临时回退旧批次队列时，可改为 `PRODUCT_GENERATION_QUEUE_GRANULARITY=batch`。

Redis 数据存在 Docker volume：`pplus_redis_data`。

## 6. 后台配置

设置后台登录密码：

```dotenv
ADMIN_PASSWORD=改成你的后台密码
```

建议设置一个随机 token secret：

```dotenv
ADMIN_TOKEN_SECRET=任意一串长随机字符
```

启动后访问：

```text
http://127.0.0.1:APP_PORT/admin
```

例如：

```text
http://127.0.0.1:3001/admin
```

## 7. 注册模式配置

初始注册模式：

```dotenv
REGISTRATION_MODE=http
REGISTER_SESSION_ADDON_MODE=1
```

可选值：

- `http`：HTTP/协议注册模式，Docker 镜像内已包含 `_toolcore`，推荐默认使用。
- `browser`：浏览器注册模式，Docker 镜像内也自带浏览器环境。

后台面板里也可以修改注册模式，路径是：

```text
后台 -> 系统配置 -> 注册模式
```

面板保存后会写入数据库，后续新任务按面板配置执行，一般不需要重启容器。

## 8. HTTP 注册模式的 _toolcore

本离线包已经把 `_toolcore` 烘进镜像，容器内路径是：

```text
/opt/http_auth_tool/_toolcore
```

默认配置保持：

```dotenv
REGISTRATION_MODE=http
HTTP_REGISTER_TOOL_ROOT=/opt/http_auth_tool
```

离线包目录里也保留了一份代码副本，方便检查：

```text
docker/http_auth_tool/_toolcore
```

正常使用不需要手动挂载这个目录，也不需要重新构建镜像。

## 9. 代理配置

代理分两层理解：

- 面板里的代理配置：业务任务实际使用的代理，例如注册代理、付款/PayPal 代理。
- `.env.docker` 里的 `CLIPROXY_*`：当你使用本机 Clash 或本机链式代理时，容器如何连回 Windows 主机。

### 9.1 直接使用远程代理

如果你的代理是远程地址，例如：

```text
http://user:pass@proxy.example.com:10000
```

可以直接在后台面板里填，不需要特殊 Docker 配置。

### 9.2 使用 Windows 本机代理

Docker 容器里不能用 `127.0.0.1` 访问 Windows 主机本身。需要使用：

```dotenv
CLIPROXY_PRE_PROXY_HOST=host.docker.internal
CLIPROXY_PRE_PROXY_PORT=7897
```

如果你的 Windows 本机 Clash/Socks 端口是 `7897`，就保持上面这样。

### 9.3 当前 cliproxy 链式代理配置方式

如果你使用本项目的 `cliproxy-chain.js` 链式代理，推荐：

```dotenv
CLIPROXY_PRE_PROXY_HOST=host.docker.internal
CLIPROXY_PRE_PROXY_PORT=7897
CLIPROXY_UPSTREAM_PROXY=http://账号-session-{session}:密码@代理域名:端口
```

然后在后台面板的主代理里填：

```text
http://127.0.0.1:18997
```

这里的 `127.0.0.1:18997` 是容器内部启动的链式代理端口，不是 Windows 主机端口。

### 9.4 PayPal 代理和注册代理不同

可以不同，没有问题。注册代理和付款/PayPal 代理是不同配置项，按你的业务需要分别填即可。

## 10. 启动

离线包启动：

```powershell
docker compose --env-file .env.docker up -d
```

不要加 `--build`。只有在源码目录重新构建镜像时才使用：

```powershell
docker compose --env-file .env.docker up -d --build
```

## 11. 检查状态

查看容器：

```powershell
docker compose --env-file .env.docker ps
```

正常应该看到：

```text
pplus-app     Up ... healthy
pplus-mysql   Up ... healthy
pplus-redis   Up ... healthy
```

检查接口：

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:3001/healthz
```

正常返回类似：

```json
{"ok":true,"service":"plus-papay","uptime":10}
```

查看应用日志：

```powershell
docker compose --env-file .env.docker logs -f app
```

应用日志里应该有：

```text
Redis/BullMQ worker ready
数据库表检查完成
```

检查 Redis：

```powershell
docker compose --env-file .env.docker exec redis redis-cli ping
```

正常返回：

```text
PONG
```

查看 MySQL 日志：

```powershell
docker compose --env-file .env.docker logs -f mysql
```

## 12. 停止和重启

停止但保留数据：

```powershell
docker compose --env-file .env.docker down
```

重新启动：

```powershell
docker compose --env-file .env.docker up -d
```

重启应用容器：

```powershell
docker compose --env-file .env.docker restart app
```

重启全部：

```powershell
docker compose --env-file .env.docker restart
```

## 13. 数据和文件保存位置

Docker 版使用这些 volume：

```text
pplus_mysql_data
pplus_redis_data
pplus_product_files
pplus_logs
pplus_debug_screenshots
```

含义：

- `pplus_mysql_data`：内置 MySQL 数据。
- `pplus_redis_data`：内置 Redis / BullMQ 队列数据。
- `pplus_product_files`：成品/协议等运行文件。
- `pplus_logs`：日志。
- `pplus_debug_screenshots`：调试截图。

## 13.1 成品号池生产方式

后台路径：

```text
后台 -> 成品号池
```

顶部控制台包含：

- `成品目标库存`：希望保持的可交付成品数量。
- `候选缓冲库存`：提前准备的候选账号数量。
- `库存计算方式`：决定待协议账号是否临时抵扣目标库存，默认 `平衡`。
- `单次数量`：原来的单轮生产数量。
- `手动预热`：手动预热候选账号数量。
- `自动预热候选`：补库存/持续运行时自动补候选。
- `自动生产成品`：补库存/持续运行时自动生产正式成品。
- `补库存到目标`：达到目标库存后自动结束。
- `持续运行`：长期保持目标库存，不足时自动补。
- `预热候选`：只准备候选，不做正式支付激活。
- `单次生产`：原来的单轮生产。

推荐生产方式：

1. 设置 `成品目标库存`，例如 `20`。
2. 设置 `候选缓冲库存`，例如 `3` 或 `5`。
3. 保持 `自动预热候选` 和 `自动生产成品` 开启。
4. 短期补货点 `补库存到目标`。
5. 长期守库存点 `持续运行`。

注意：

- 候选预热只是提前完成 HTTP 注册、checkout link 和 0 元预筛。
- 正式成品生产仍会执行 Stripe 金额校验、PayPal 激活、Plus 确认、待协议占位和资产预约/释放。
- `已开通` 是列表状态，表示支付激活流程已经确认 Plus 生效；`待补协议` 表示 Plus 已开通但协议文件还没补齐。
- `可交付` 必须同时满足 `plus_confirmed=1`、`product_assets.status='正常'`、`file_path` 非空、未出库；历史遗留的“正常但没有协议文件”记录会在服务启动时回退为 `待协议`，不会进入 CDK 出库。
- `有效库存` = `可交付` + 当前模式允许抵扣的 `待补协议`。
- `已出库` 是已经交付或上传供应商仓库的历史成品号，只用于和列表总数对账，不参与库存目标。
- 成品列表里的 `已出库` 开关可以手动改出库状态；从已出库改回未出库后，如果账号满足可交付条件，会重新计入库存。
- `严格 strict` 不抵扣待补协议；`平衡 balanced` 只抵扣 `PRODUCT_STOCK_PENDING_CREDIT_TTL_MS` 时间窗口内的待补协议；`宽松 loose` 抵扣全部待补协议。
- 首次升级会把历史 `正常` 且已有协议文件的成品按旧规则回填为 `已开通`，之后新账号只由生产成功路径写入 Plus 确认标记。
- Docker 默认使用 BullMQ unit 队列执行正式成品生产；`单次生产`、`补库存到目标`、`持续运行`触发的正式生产都会进入同一个队列体系。
- PayPal 短信验证按页面状态确认：填写 6 位验证码不算成功，必须看到验证码弹窗消失或最终确认按钮出现。PayPal 提示 `Sorry, something went wrong. Get a new code.` 时，会先在当前短信页点 `Get a new code` / `Resend`，重发上限由 `PAYPAL_SMS_RESEND_LIMIT` 控制，默认 `2` 次。接码供应商返回 `查询码错误` / `查询码已到期`、PayPal 拒绝验证码、验证码弹窗卡住时，会优先在当前 PayPal 页面换手机号，换号次数由 `PAYPAL_INLINE_PHONE_SWITCH_LIMIT` 控制，默认 `20` 次。
- 手机号资产选择优先使用未使用 / 使用次数少的号码；同等使用次数下，PayPal 拒绝次数少的号码优先。后台手机号池会展示 PayPal 拒绝计数，达到 `PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10` 后自动禁用。
- 短信日志默认精简，只保留发送、等待、收到新码、提交成功、换号等关键状态。排查接码接口原始返回、selector 或验证码填写策略时，再设置 `PAYPAL_SMS_VERBOSE_LOG=1`。
- 邮箱管理列表已支持分页，和手机号、银行卡、CDK、成品、日志、截图列表使用同一套分页控件。
- Docker 或 Node 重启后，单次 `补库存到目标` 不会自动恢复；`持续运行` 会按已保存的目标库存、候选缓冲和库存计算方式自动恢复。

查看 volume：

```powershell
docker volume ls | findstr pplus
```

## 14. 常见问题

### 批量生产遇到“致命错误”是否停止整批

默认不会因为代理、页面、网络这类泛化致命错误停止整批：

```dotenv
PRODUCT_GENERATION_ABORT_ON_FATAL=0
```

系统会继续重试或换号。只有“支付已成功但协议提取失败 / 已占位入库”仍会停止整批，这是为了避免重复扣费。

如果想恢复旧行为，遇到致命错误就停止整批：

```dotenv
PRODUCT_GENERATION_ABORT_ON_FATAL=1
```

### 端口被占用

如果 `3000` 被本地版占用，把 `.env.docker` 改成：

```dotenv
APP_PORT=3001
```

如果 `3307` 被本地 MySQL 占用，把 `.env.docker` 改成：

```dotenv
MYSQL_PORT=3308
```

改完重启：

```powershell
docker compose --env-file .env.docker up -d
```

### 修改 .env.docker 后没有生效

先重建容器配置：

```powershell
docker compose --env-file .env.docker up -d
```

但注意：已经写入数据库的后台配置不会被 `.env.docker` 覆盖。注册模式、代理、后台配置建议在面板里修改。

### HTTP 模式失败

检查：

- 面板注册模式是否为 `http`。
- `HTTP_REGISTER_TOOL_ROOT=/opt/http_auth_tool` 是否保持默认。
- 镜像是否是新版：`docker exec pplus-app test -d /opt/http_auth_tool/_toolcore` 没有报错就是存在。

### 容器访问不到本机代理

检查：

```dotenv
CLIPROXY_PRE_PROXY_HOST=host.docker.internal
CLIPROXY_PRE_PROXY_PORT=7897
```

不要在这里写 Windows 主机的 `127.0.0.1`。
