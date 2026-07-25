# Docker package

This package runs the Node service, Playwright browser automation, protocol export flow, MySQL, and Redis in Docker Compose.

## Quick start

```bash
cp .env.docker.example .env.docker
docker compose --env-file .env.docker up -d --build
```

Open `http://localhost:3000/admin` and log in with `ADMIN_PASSWORD`.

## Services

Compose starts:

- `app`: Node/Playwright application.
- `mysql`: MySQL 8.0, stored in `pplus_mysql_data`.
- `redis`: Redis 7, stored in `pplus_redis_data`, used by BullMQ.

Docker deployment enables BullMQ admin product generation by default:

```dotenv
PRODUCT_GENERATION_QUEUE_MODE=bullmq
PRODUCT_GENERATION_QUEUE_ENABLED=1
PRODUCT_GENERATION_QUEUE_REQUIRED=1
PRODUCT_GENERATION_REDIS_URL=redis://redis:6379
PRODUCT_GENERATION_QUEUE_WORKER_ENABLED=1
PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY=1
PRODUCT_GENERATION_QUEUE_GRANULARITY=unit
```

If Redis is unavailable and `PRODUCT_GENERATION_QUEUE_REQUIRED=1`, startup/request handling fails instead of silently falling back. Local non-Docker runs can keep the queue disabled.

`PRODUCT_GENERATION_QUEUE_GRANULARITY=unit` is the production default. Each finished-product attempt is its own BullMQ job and is aggregated atomically into the parent task log. Failed unit jobs can enqueue replacement attempts within the configured attempt budget. Task logs show requested product concurrency, configured worker concurrency, and the effective worker count. Set the value to `batch` only for emergency rollback to the old batch queue behavior.

## HTTP register mode

HTTP/protocol register mode is included in the Docker image. Use:

```dotenv
REGISTRATION_MODE=http
HTTP_REGISTER_TOOL_ROOT=/opt/http_auth_tool
```

The image contains:

```text
/opt/http_auth_tool/_toolcore
```

Browser register mode is still available by setting `REGISTRATION_MODE=browser` or changing it in the admin panel.

## Product candidate and stock production

The admin product pool contains four production controls:

- `预热候选`: prepare HTTP-registered account candidates with checkout links and optional 0 USD precheck.
- `单次生产`: run the original one-shot finished product batch.
- `补库存到目标`: refill finished-product stock until the configured target is reached.
- `持续运行`: keep a stock controller running and refill whenever inventory drops.

PayPal SMS handling is state-driven: entering a 6-digit code is not accepted as success until PayPal leaves the code modal or shows final confirmation. Provider-fatal responses such as `查询码错误`, rejected codes, and stuck `Enter your code` modals first switch phone on the current PayPal page, bounded by `PAYPAL_INLINE_PHONE_SWITCH_LIMIT`. Phone assets are selected by low usage first; explicit PayPal phone rejections are counted, shown in the admin phone pool, and disabled after `PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD` rejections. SMS logs are concise by default; set `PAYPAL_SMS_VERBOSE_LOG=1` only when you need provider response text, selectors, and input-strategy diagnostics.

Admin email management uses the same table pagination controls as the phone, card, CDK, product, log, and screenshot lists.

Related environment defaults:

```dotenv
PRODUCT_CANDIDATE_POOL_ENABLED=1
PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED=1
PRODUCT_STOCK_TARGET_READY=0
PRODUCT_CANDIDATE_TARGET_PREPARED=3
PRODUCT_STOCK_COUNTING_MODE=balanced
PRODUCT_STOCK_PENDING_CREDIT_TTL_MS=1800000
PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20
PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10
PAYPAL_SMS_RESEND_LIMIT=2
PAYPAL_SMS_VERBOSE_LOG=0
```

The stock controller only schedules existing candidate preparation and finished-product generation. It does not skip Stripe amount validation, PayPal recovery, Plus activation verification, pending-protocol placeholders, runtime asset reservation/release, or no-promo pool-email exclusion.

Product state is split into Plus confirmation and protocol readiness:

- `plus_confirmed=1` means the payment activation flow confirmed Plus.
- `可交付` requires `plus_confirmed=1`, `product_assets.status='正常'`, a non-empty `file_path`, active state, and unshipped state.
- `有效库存` is deliverable stock plus credited pending-protocol rows.
- `已出库` is shipped historical inventory for reconciliation only; it does not count toward the target.
- The product list shipped switch can be toggled manually; switching a row back to unshipped makes it count again when it is otherwise deliverable.
- `strict` credits no pending-protocol rows.
- `balanced` is the default and only credits pending-protocol rows inside `PRODUCT_STOCK_PENDING_CREDIT_TTL_MS`.
- `loose` credits all pending-protocol rows.

Pending-protocol rows are not deliverable until protocol repair writes the file path; startup repair moves legacy normal rows without a protocol file back to `待协议`. On first upgrade, legacy normal rows with a protocol file are backfilled as Plus confirmed to preserve existing production inventory.

Docker finished-product generation uses the same BullMQ unit queue for `单次生产`, `补库存到目标`, and `持续运行` generation children.

After an app container restart, `持续运行` is restored automatically from saved target stock, candidate buffer, and stock counting mode. One-shot `补库存到目标` tasks are not auto-restored.

## Persistent data

Compose creates volumes for:

- `pplus_mysql_data`
- `pplus_redis_data`
- `pplus_product_files`
- `pplus_logs`
- `pplus_debug_screenshots`

Do not bake `.env`, `product_files`, logs, or screenshots into the image.

## Verification

```bash
docker compose --env-file .env.docker ps
curl -sS http://127.0.0.1:3000/healthz
docker compose --env-file .env.docker exec redis redis-cli ping
docker compose --env-file .env.docker logs --tail 100 app
```

Expected signals:

- `pplus-app`, `pplus-mysql`, and `pplus-redis` are healthy.
- Redis returns `PONG`.
- app logs include `Redis/BullMQ worker ready`.
- app logs include `数据库表检查完成`.
