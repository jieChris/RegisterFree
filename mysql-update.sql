-- 从旧版 schema 升级到当前本地代码所需结构
-- 执行前请确认已选择正确数据库，例如: USE gpt;

-- 1. cdk_codes 扩展字段
ALTER TABLE cdk_codes
    ADD COLUMN IF NOT EXISTS type VARCHAR(16) NOT NULL DEFAULT '自助' AFTER updated_at,
    ADD COLUMN IF NOT EXISTS fail_count INT NOT NULL DEFAULT 0 AFTER type,
    ADD COLUMN IF NOT EXISTS cooldown_until TIMESTAMP NULL DEFAULT NULL AFTER fail_count;

-- 2. 成品号池
CREATE TABLE IF NOT EXISTS product_assets (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    password VARCHAR(255) NULL,
    token TEXT NULL,
    file_path VARCHAR(512) NULL,
    status VARCHAR(32) NOT NULL DEFAULT '正常',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    shipped TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_product_assets_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. 保险兜底：如果 product_assets 是旧表结构，补齐字段
ALTER TABLE product_assets
    ADD COLUMN IF NOT EXISTS password VARCHAR(255) NULL AFTER email,
    ADD COLUMN IF NOT EXISTS token TEXT NULL AFTER password,
    ADD COLUMN IF NOT EXISTS file_path VARCHAR(512) NULL AFTER token,
    ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT '正常' AFTER file_path,
    ADD COLUMN IF NOT EXISTS is_active TINYINT(1) NOT NULL DEFAULT 1 AFTER status,
    ADD COLUMN IF NOT EXISTS shipped TINYINT(1) NOT NULL DEFAULT 0 AFTER is_active,
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP AFTER shipped,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP AFTER created_at;

-- 4. 保险兜底：如果唯一索引不存在，补上
ALTER TABLE product_assets
    ADD UNIQUE KEY IF NOT EXISTS uniq_product_assets_email (email);

-- 5. 邮箱池母号注册失败原因双语标注
ALTER TABLE pool_emails
    ADD COLUMN IF NOT EXISTS mother_register_failure_code VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS mother_register_failure_en VARCHAR(128) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS mother_register_failure_zh VARCHAR(128) NOT NULL DEFAULT '';

-- 6. 子号号池 Sub2API OAuth 提交状态
ALTER TABLE sub_account_pool
    ADD COLUMN IF NOT EXISTS sub2api_submitted TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sub2api_submitted_at TIMESTAMP NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS sub2api_account_id VARCHAR(128) NULL,
    ADD COLUMN IF NOT EXISTS sub2api_last_error TEXT NULL,
    ADD COLUMN IF NOT EXISTS sub2api_last_attempt_at TIMESTAMP NULL DEFAULT NULL;

ALTER TABLE sub_account_pool
    ADD KEY IF NOT EXISTS idx_sub_account_pool_source_active (source_pool_email_id, is_active),
    ADD KEY IF NOT EXISTS idx_sub_account_pool_sub2api (is_active, sub2api_submitted, id);

ALTER TABLE mother_account_pool
    ADD KEY IF NOT EXISTS idx_mother_account_pool_source_active (source_pool_email_id, is_active);

-- 7. 邮箱池接码资源字段
ALTER TABLE pool_emails
    ADD COLUMN IF NOT EXISTS code_resource_key CHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS pool_email_source VARCHAR(32) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS pool_email_requested_at TIMESTAMP NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS pool_email_expires_at TIMESTAMP NULL DEFAULT NULL;

ALTER TABLE pool_emails
    ADD KEY IF NOT EXISTS idx_pool_emails_code_resource (code_resource_key, in_use, locked_at),
    ADD KEY IF NOT EXISTS idx_pool_emails_code_resource_used (code_resource_key, is_active, no_promo, mother_registered, mother_register_fail_count),
    ADD KEY IF NOT EXISTS idx_pool_emails_source_expire (pool_email_source, pool_email_expires_at, registered, mother_registered, in_use),
    ADD KEY IF NOT EXISTS idx_pool_emails_mother_batch_pick (is_active, registered, mother_registered, product_success, no_promo, in_use, locked_at, id);

-- 8. 邮箱池删除前归档表：保持与 pool_emails 同结构，导出/清空/手动删除前先 REPLACE 进去
CREATE TABLE IF NOT EXISTS pool_email_archive LIKE pool_emails;
