# Quick Deploy

This bundle contains the application source, Docker Compose files, and a preconfigured `.env.docker` template.

## Requirements

- Linux server
- Docker Engine
- Docker Compose plugin
- Internet access for pulling base images and installing build dependencies
- A GitHub account that has access to `YF9436/pplus-project`
- A personal access token (classic) with private repository access and `read:packages`

## Deploy

```bash
tar -xzf pplus-quick-deploy-*.tar.gz
cd pplus-project-*
cp .env.docker.example .env.docker
# Edit .env.docker first. See docs/private-ghcr-deploy-guide.md.
chmod +x deploy-quick.sh
./deploy-quick.sh
```

Open:

```text
http://SERVER_IP:3000/admin
```

## Required runtime settings

Edit `.env.docker` before the first start:

```dotenv
PPLUS_IMAGE=ghcr.io/yf9436/pplus-project:v1.0.0
PPLUS_IMAGE_REPOSITORY=ghcr.io/yf9436/pplus-project
PPLUS_GITHUB_OWNER=YF9436
PPLUS_GITHUB_REPO=pplus-project
PPLUS_DEPLOY_USERNAME=your_github_username
PPLUS_DEPLOY_TOKEN=paste_your_github_pat_here
ADMIN_PASSWORD=change_me_admin_password
MYSQL_ROOT_PASSWORD=change_me_mysql_root_password
DB_PASSWORD=change_me_mysql_root_password
PROXY=http://user:pass@proxy.example.com:1000
ORDER_PROXY=http://user:pass@proxy.example.com:1000
REGISTER_PROXY=http://user:pass@proxy.example.com:1000
SMS_API_KEY=...
PAYPAL_PASSWORD=...
```

`PPLUS_DEPLOY_USERNAME` and `PPLUS_DEPLOY_TOKEN` are used only by `deploy-quick.sh` and the updater sidecar. The main app does not receive the GitHub token and does not mount the Docker socket.

Docker deployment starts MySQL and Redis with the app. Redis/BullMQ is enabled by default for admin product generation:

```dotenv
PRODUCT_GENERATION_QUEUE_MODE=bullmq
PRODUCT_GENERATION_QUEUE_ENABLED=1
PRODUCT_GENERATION_QUEUE_REQUIRED=1
PRODUCT_GENERATION_REDIS_URL=redis://redis:6379
PRODUCT_GENERATION_QUEUE_WORKER_ENABLED=1
PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY=1
PRODUCT_GENERATION_QUEUE_GRANULARITY=unit
```

`PRODUCT_GENERATION_QUEUE_GRANULARITY=unit` is the default production queue mode. Each finished-product attempt is queued as an independent BullMQ unit and aggregated into the parent task log. Failed units are replaced within the total attempt budget. The task log records both the requested product concurrency and the actual BullMQ worker concurrency; the effective launch count is capped by the worker. Use `batch` only as a temporary rollback mode.

Candidate prewarming and stock targets are controlled by:

```dotenv
PRODUCT_CANDIDATE_POOL_ENABLED=1
PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED=1
PRODUCT_STOCK_TARGET_READY=0
PRODUCT_CANDIDATE_TARGET_PREPARED=3
PRODUCT_STOCK_PENDING_CREDIT_TTL_MS=1800000
```

Values already saved in MySQL app configuration take priority after the first initialization. Use the admin panel for normal production changes.

## Operations

```bash
docker compose -f docker-compose.deploy.yml --env-file .env.docker ps
docker compose -f docker-compose.deploy.yml --env-file .env.docker logs -f app
docker compose -f docker-compose.deploy.yml --env-file .env.docker exec redis redis-cli ping
curl -sS http://127.0.0.1:3000/healthz
docker compose -f docker-compose.deploy.yml --env-file .env.docker restart app
docker compose -f docker-compose.deploy.yml --env-file .env.docker down
```

Healthy startup should show:

- `pplus-app` healthy
- `pplus-mysql` healthy
- `pplus-redis` healthy
- app log line `Redis/BullMQ worker ready`
- app log line `数据库表检查完成`

## Product stock production

Open `Admin -> 成品号池`.

- `成品目标库存`: target deliverable product inventory.
- `候选缓冲库存`: prepared account candidate buffer.
- `库存计算方式`: choose how pending-protocol products credit the target stock.
- `补库存到目标`: refill until the target stock is reached, then stop.
- `持续运行`: keep the stock controller running and refill whenever stock drops.
- `预热候选`: prepare candidates only.
- `单次生产`: run the original one-shot batch.

The stock controller is a scheduler. It does not skip Stripe amount validation, PayPal activation, Plus confirmation, pending-protocol placeholders, or runtime asset reservation. Docker finished-product generation uses the same BullMQ unit queue for `单次生产`, `补库存到目标`, and `持续运行` generation children. After Docker or Node restarts, saved `持续运行` stock controllers are restored automatically; one-shot `补库存到目标` tasks are not restored.

Deliverable stock requires `plus_confirmed=1`, `product_assets.status='正常'`, and a non-empty `file_path`. `strict` stock counting credits no pending-protocol products, `balanced` credits only pending-protocol products inside `PRODUCT_STOCK_PENDING_CREDIT_TTL_MS`, and `loose` credits all pending-protocol products. In the admin UI this appears as `可交付`, `有效库存`, `待补协议`, `临时抵扣`, and `已出库` so full-list rows are not confused with stock-target rows. The product list shipped switch can be toggled manually; switching a row back to unshipped makes it count again when it is otherwise deliverable. Legacy rows that are `正常` without a protocol file are repaired back to `待协议` on startup and cannot be delivered by CDK.

PayPal SMS is state-driven in production: a 6-digit code is not treated as accepted until the SMS modal closes or the final PayPal confirmation appears. Provider-fatal responses such as `查询码错误`, PayPal-rejected codes, and stuck `Enter your code` modals first try same-page phone switching through `PAYPAL_INLINE_PHONE_SWITCH_LIMIT` before the parent flow retries with fresh assets. Phone assets are selected by low usage first; explicit PayPal phone rejections are counted, shown in the admin phone pool, and disabled after `PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD` rejections. SMS logs are concise by default; set `PAYPAL_SMS_VERBOSE_LOG=1` only when you need provider response text, selectors, and input-strategy diagnostics.

Current production defaults are `PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20`, `PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10`, `PAYPAL_SMS_RESEND_LIMIT=2`, and `PAYPAL_SMS_VERBOSE_LOG=0`.

Admin email management uses the same table pagination controls as the phone, card, CDK, product, log, and screenshot lists.

Version updates are in `Admin -> 系统配置 -> 版本与更新`. The red dot on `系统配置` means a newer GitHub Release exists. Click `立即更新` only when no foreground/background production task is running. Rollback switches only the app image; it does not roll back MySQL data.

Do not share `.env.docker`. It contains runtime secrets.
