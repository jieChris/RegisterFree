const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const mysql = require('mysql2/promise');
const { isDirectProxyValue, normalizePaymentNetworkMode } = require('./payment-network');
const { normalizePaypalSignupEmailStrategy } = require('./paypal-signup-email');
const { countActivationErrorCodes } = require('./activation-error-codes');

const DB_HOST = process.env.DB_HOST || '127.0.0.1';
const DB_PORT = Number(process.env.DB_PORT || 3306);
const DB_NAME = process.env.DB_NAME || 'gpt';
const DB_USER = process.env.DB_USER || 'root';
const DB_PASSWORD = process.env.DB_PASSWORD || '';

const SCHEMA_PATH = path.join(__dirname, 'mysql-schema.sql');
const DEFAULT_ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || 'admin');
const TASK_LOG_MESSAGE_MAX_CHARS = 240;
const TASK_EVENT_LOG_MESSAGE_MAX_CHARS = Math.max(1024, Number(process.env.TASK_EVENT_LOG_MESSAGE_MAX_CHARS || 8192) || 8192);
const TASK_EVENT_LOG_BATCH_SIZE = Math.max(25, Math.min(1000, Number(process.env.TASK_EVENT_LOG_BATCH_SIZE || 250) || 250));
const TASK_EVENT_LOG_FLUSH_MS = Math.max(100, Math.min(5000, Number(process.env.TASK_EVENT_LOG_FLUSH_MS || 750) || 750));
const TASK_EVENT_LOG_QUEUE_LIMIT = Math.max(TASK_EVENT_LOG_BATCH_SIZE, Number(process.env.TASK_EVENT_LOG_QUEUE_LIMIT || 50000) || 50000);
const TASK_EVENT_LOG_RETENTION_DAYS = Math.max(1, Number(process.env.TASK_EVENT_LOG_RETENTION_DAYS || 30) || 30);
const ADMIN_PRODUCT_GENERATION_MAX_COUNT = Math.max(1, Number(process.env.ADMIN_PRODUCT_GENERATION_MAX_COUNT || 999) || 999);
const MOTHER_BATCH_REGISTER_MAX_PER_CODE_RESOURCE = (() => {
    const raw = process.env.MOTHER_BATCH_REGISTER_MAX_PER_CODE_RESOURCE
        || process.env.MOTHER_BATCH_MAX_PER_CODE_RESOURCE
        || '6';
    const n = Math.floor(Number(raw));
    return Math.max(1, Math.min(20, Number.isFinite(n) && n > 0 ? n : 2));
})();
const POOL_EMAIL_CLASSIFICATION_QUERY_CHUNK_SIZE = Math.max(
    100,
    Math.min(1000, Number(process.env.POOL_EMAIL_CLASSIFICATION_QUERY_CHUNK_SIZE || 500) || 500)
);
const POOL_EMAIL_ARCHIVE_COLUMNS = [
    'id',
    'email',
    'password',
    'client_id',
    'refresh_token',
    'registered',
    'registered_at',
    'product_success',
    'product_success_at',
    'no_promo',
    'no_promo_at',
    'mother_registered',
    'mother_registered_at',
    'mother_password',
    'mother_mfa_link',
    'mother_exported',
    'mother_exported_at',
    'mother_login_verified',
    'mother_login_verified_at',
    'mother_register_fail_count',
    'mother_register_last_error',
    'mother_register_failure_code',
    'mother_register_failure_en',
    'mother_register_failure_zh',
    'mother_register_failed_at',
    'mother_register_cooldown_until',
    'codex_usage_limit_type',
    'codex_usage_limit_marked',
    'codex_usage_limit_checked_at',
    'split_mother',
    'split_child',
    'split_parent_id',
    'split_parent_email',
    'split_index',
    'split_created_at',
    'code_resource_key',
    'pool_email_source',
    'pool_email_requested_at',
    'pool_email_expires_at',
    'in_use',
    'locked_at',
    'locked_by',
    'sort_order',
    'is_active',
    'created_at',
    'updated_at'
];


function motherBatchRegisterAliasRankSql(alias = 'pe') {
    const emailExpr = `LOWER(${alias}.email)`;
    return `CASE
        WHEN ${emailExpr} REGEXP '[+]g[0-9]+@'
        THEN CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(${emailExpr}, '+g', -1), '@', 1) AS UNSIGNED)
        ELSE 0
    END`;
}

function motherBatchRegisterRootEmailSql(alias = 'pe') {
    return `LOWER(CONCAT(
        SUBSTRING_INDEX(SUBSTRING_INDEX(${alias}.email, '@', 1), '+', 1),
        '@',
        SUBSTRING_INDEX(${alias}.email, '@', -1)
    ))`;
}

function classifyPoolEmailFailureReason(input = {}) {
    const raw = String(input.error
        ?? input.message
        ?? input.raw
        ?? input.mother_register_last_error
        ?? '').replace(/\s+/g, ' ').trim();
    const text = raw.toLowerCase();
    const failCount = Math.max(0, Number(input.failCount ?? input.mother_register_fail_count ?? 0) || 0);
    const noPromo = Boolean(input.noPromo || input.no_promo);
    const cooling = Boolean(input.cooling || input.mother_register_cooling);
    const hasFailureSignal = Boolean(raw || failCount > 0 || noPromo || cooling);
    if (!hasFailureSignal) {
        return null;
    }
    const makeReason = (code, en, zh) => ({ code, en, zh, raw });
    if (/service_restart_interrupted|restart interrupted|服务重启/.test(text)) {
        return makeReason('SERVICE_RESTART_INTERRUPTED', 'Service restart interrupted', '服务重启中断');
    }
    if (/user_already_exists|already exists|already registered|邮箱已被注册|已被注册/.test(text)) {
        return makeReason('EMAIL_ALREADY_REGISTERED', 'Email already registered', '邮箱已被注册');
    }
    if (/smsbower_code_limit|maximum\s+number\s+of\s+codes\s+reached|mailid.*(?:limit|上限)|可收验证码次数上限|收码上限/.test(text)) {
        return makeReason('SMS_CODE_LIMIT_REACHED', 'SMS code limit reached', '接码验证码次数上限');
    }
    if (/http_auth_otp_failed|no usable code|未在超时内获取到可用邮箱验证码|本轮未收到邮箱验证码|验证码.*超时|otp.*timeout|verification code.*timeout/.test(text)) {
        return makeReason('EMAIL_OTP_TIMEOUT', 'Email OTP timeout', '邮箱验证码超时/未收到');
    }
    if (/add_password_unconfirmed_after_timeout/.test(text)) {
        return makeReason('ADD_PASSWORD_UNCONFIRMED', 'Add-password state unconfirmed', '添加密码状态未确认');
    }
    if (/(http 注册失败|submit_email|submit_otp|http_auth_otp_failed|邮箱提交失败|邮箱验证码提交失败).*?(rate_limit_exceeded|http\s*429|请求过多|too many requests)|(rate_limit_exceeded|http\s*429|请求过多|too many requests).*?(http 注册失败|submit_email|submit_otp|http_auth_otp_failed|邮箱提交失败|邮箱验证码提交失败)/.test(text)) {
        return makeReason('OPENAI_AUTH_RATE_LIMIT', 'OpenAI auth/register rate limited', 'OpenAI 注册接口限流');
    }
    if (/rate_limit_exceeded|http\s*429|请求过多|too many requests/.test(text)) {
        return makeReason('EMAIL_API_RATE_LIMIT', 'Email API rate limited', '邮箱/取码接口限流');
    }
    if (/add_password_button_not_found|not_logged_in_on_security_page|security 页面可见文本未命中|security.*not found/.test(text)) {
        return makeReason('SECURITY_PAGE_UNAVAILABLE', 'Security page unavailable', '安全设置页不可用');
    }
    if (/add_password_challenge_blocked|http_auth_challenge_blocked|http_register_challenge_blocked|cloudflare|captcha|challenge-error-text|enable javascript and cookies|cf_chl|安全验证|风控/.test(text)) {
        return makeReason('RISK_CHALLENGE_BLOCKED', 'Risk challenge blocked', '安全验证/风控拦截');
    }
    if (/add_password_failed|add_password|password_set|reset-password|existing_password_current_password_missing/.test(text)) {
        return makeReason('ADD_PASSWORD_FAILED', 'Password setup failed', '设置密码失败');
    }
    if (/fresh_mfa_login_failed|recent_login_failed|recent_login_password_not_verified|password_not_verified|no_access_token_after_verify|全新登录/.test(text)) {
        return makeReason('FRESH_LOGIN_VERIFY_FAILED', 'Fresh login verification failed', '全新登录/MFA 验证失败');
    }
    if (/no_mfa_secret|mfa_totp_secret_empty|no_mfa_link_for_export|mfa|authenticator|totp/.test(text)) {
        return makeReason('MFA_SETUP_FAILED', 'MFA setup failed', 'MFA 设置失败');
    }
    if (/register_proxy_session_missing_access_token|proxy|socks|tunnel|econnreset|etimedout|econnrefused|connection|timeout|timed out|tls|ssl|代理|网络/.test(text)) {
        return makeReason('PROXY_OR_NETWORK_FAILURE', 'Proxy or network failure', '代理或网络失败');
    }
    if (/register_failed|http_register|create account|sign.?up|注册失败/.test(text)) {
        return makeReason('REGISTER_FAILED', 'Account registration failed', '账号注册失败');
    }
    if (/usage|codex|analytics|额度/.test(text)) {
        return makeReason('USAGE_LIMIT_CHECK_FAILED', 'Usage limit check failed', 'Codex 额度检测失败');
    }
    if (/user_stopped|任务已停止|用户停止|stopped/.test(text)) {
        return makeReason('USER_STOPPED', 'Task stopped by user', '用户停止任务');
    }
    if (noPromo) {
        return makeReason('NO_PROMOTION', 'No 0 USD promotion', '无 0 元优惠资格');
    }
    if (!raw) {
        return makeReason('FAILURE_REASON_MISSING', 'Failure reason missing', '失败原因未记录');
    }
    return makeReason('UNKNOWN_FAILURE', 'Unknown failure', '未分类失败');
}

function poolEmailRegistrationFailedSql(alias = 'pe') {
    const a = String(alias || 'pe').trim() || 'pe';
    return `(
        COALESCE(${a}.mother_register_fail_count, 0) > 0
        OR TRIM(COALESCE(${a}.mother_register_last_error, '')) <> ''
        OR TRIM(COALESCE(${a}.mother_register_failure_code, '')) <> ''
        OR TRIM(COALESCE(${a}.mother_register_failure_en, '')) <> ''
        OR TRIM(COALESCE(${a}.mother_register_failure_zh, '')) <> ''
        OR ${a}.mother_register_failed_at IS NOT NULL
        OR ${a}.mother_register_cooldown_until IS NOT NULL
    )`;
}

// 注册池严格只允许“全新邮箱”：未注册、未成功、无母号材料、无任何历史失败记录。
// 失败记录需要管理员手动“解除冷却/清除失败”后才会重新进入候选，避免冷却到期后自动回流。
function poolEmailFreshRegistrationSql(alias = 'pe') {
    const a = String(alias || 'pe').trim() || 'pe';
    return `COALESCE(${a}.registered, 0) = 0
        AND ${a}.registered_at IS NULL
        AND COALESCE(${a}.mother_registered, 0) = 0
        AND ${a}.mother_registered_at IS NULL
        AND COALESCE(${a}.mother_login_verified, 0) = 0
        AND ${a}.mother_login_verified_at IS NULL
        AND LENGTH(TRIM(COALESCE(${a}.mother_password, ''))) = 0
        AND LENGTH(TRIM(COALESCE(${a}.mother_mfa_link, ''))) = 0
        AND COALESCE(${a}.product_success, 0) = 0
        AND ${a}.product_success_at IS NULL
        AND COALESCE(${a}.no_promo, 0) = 0
        AND NOT ${poolEmailRegistrationFailedSql(a)}`;
}

function poolEmailSuccessSql(alias = 'pe') {
    const a = String(alias || 'pe').trim() || 'pe';
    return `(COALESCE(${a}.registered, 0) = 1
        OR COALESCE(${a}.mother_registered, 0) = 1
        OR COALESCE(${a}.product_success, 0) = 1)`;
}

function poolEmailDuplicateImportResettableFailureSql(alias = 'pe') {
    const a = String(alias || 'pe').trim() || 'pe';
    return `(NOT ${poolEmailSuccessSql(a)}
        AND (
            ${poolEmailRegistrationFailedSql(a)}
            OR COALESCE(${a}.no_promo, 0) = 1
        ))`;
}

function poolEmailDuplicateImportReusableSql(alias = 'pe') {
    const a = String(alias || 'pe').trim() || 'pe';
    return `((${poolEmailFreshRegistrationSql(a)}) OR ${poolEmailDuplicateImportResettableFailureSql(a)})`;
}

function poolEmailRowIsDuplicateImportResettableFailure(row = {}) {
    return Boolean(row && row.email && !poolEmailRowIsSuccess(row) && poolEmailRowHasFailureSignal(row));
}

function poolEmailRowHasFailureSignal(row = {}) {
    return Number(row.mother_register_fail_count || 0) > 0
        || String(row.mother_register_last_error || '').trim() !== ''
        || String(row.mother_register_failure_code || '').trim() !== ''
        || String(row.mother_register_failure_en || '').trim() !== ''
        || String(row.mother_register_failure_zh || '').trim() !== ''
        || row.mother_register_failed_at != null
        || row.mother_register_cooldown_until != null
        || Number(row.no_promo || 0) === 1;
}

function poolEmailRowIsSuccess(row = {}) {
    return Number(row.registered || 0) === 1
        || Number(row.mother_registered || 0) === 1
        || Number(row.product_success || 0) === 1;
}

function poolEmailRowIsPasswordlessRegisteredCandidate(row = {}) {
    if (!row || poolEmailRowIsSuccess(row) || !poolEmailRowHasFailureSignal(row)) {
        return false;
    }
    const raw = String(row.mother_register_last_error || '');
    const text = raw.toLowerCase();
    return text.includes('passwordless_login')
        && (
            text.includes('passwordless_not_available')
            || raw.includes('当前登录页未开放邮箱验证码登录')
        );
}

function classifyPoolEmailRow(row = {}, fallbackEmail = '') {
    const email = String(row?.email || fallbackEmail || '').trim().toLowerCase();
    const matched = Boolean(row && row.email);
    if (!matched) {
        return {
            email,
            category: 'unknown',
            sourceTable: '',
            matched: false,
            reasonCode: 'NOT_FOUND',
            reasonEn: 'Not found',
            reasonZh: '未命中'
        };
    }

    if (poolEmailRowIsSuccess(row)) {
        let reasonCode = 'REGISTERED';
        let reasonEn = 'Registered';
        let reasonZh = '注册成功';
        if (Number(row.product_success || 0) === 1) {
            reasonCode = 'PRODUCT_SUCCESS';
            reasonEn = 'Product success';
            reasonZh = '成品/Plus 成功';
        } else if (Number(row.mother_registered || 0) === 1) {
            reasonCode = 'MOTHER_REGISTERED';
            reasonEn = 'Mother account registered';
            reasonZh = '母号注册成功';
        }
        return {
            email,
            category: 'registered',
            sourceTable: String(row.source_table || ''),
            matched: true,
            id: Number(row.id || 0) || null,
            reasonCode,
            reasonEn,
            reasonZh
        };
    }

    if (poolEmailRowIsPasswordlessRegisteredCandidate(row)) {
        return {
            email,
            category: 'suspected',
            sourceTable: String(row.source_table || ''),
            matched: true,
            id: Number(row.id || 0) || null,
            reasonCode: 'PASSWORDLESS_REGISTERED_CANDIDATE',
            reasonEn: 'Passwordless login not available, likely registered',
            reasonZh: '疑似已注册/疑似成功'
        };
    }

    if (poolEmailRowHasFailureSignal(row)) {
        const fallbackFailureReason = classifyPoolEmailFailureReason({
            error: row.mother_register_last_error || '',
            failCount: Number(row.mother_register_fail_count || 0),
            noPromo: Number(row.no_promo || 0) === 1,
            cooling: row.mother_register_cooldown_until != null
        });
        return {
            email,
            category: 'failed',
            sourceTable: String(row.source_table || ''),
            matched: true,
            id: Number(row.id || 0) || null,
            reasonCode: row.mother_register_failure_code || fallbackFailureReason?.code || 'UNKNOWN_FAILURE',
            reasonEn: row.mother_register_failure_en || fallbackFailureReason?.en || 'Unknown failure',
            reasonZh: row.mother_register_failure_zh || fallbackFailureReason?.zh || '未分类失败'
        };
    }

    return {
        email,
        category: 'unknown',
        sourceTable: String(row.source_table || ''),
        matched: true,
        id: Number(row.id || 0) || null,
        reasonCode: 'NO_CLASSIFICATION_SIGNAL',
        reasonEn: 'No classification signal',
        reasonZh: '未注册/未失败/无可分类信号'
    };
}

function normalizeEmailList(values = []) {
    const seen = new Set();
    const out = [];
    for (const value of Array.isArray(values) ? values : []) {
        const email = String(value || '').trim().toLowerCase();
        if (!email || !email.includes('@') || seen.has(email)) {
            continue;
        }
        seen.add(email);
        out.push(email);
    }
    return out;
}

function chunkList(items = [], size = 500) {
    const chunks = [];
    const chunkSize = Math.max(1, Number(size) || 500);
    for (let i = 0; i < items.length; i += chunkSize) {
        chunks.push(items.slice(i, i + chunkSize));
    }
    return chunks;
}

let pool = null;
let taskEventLogQueue = [];
let taskEventLogFlushTimer = null;
let taskEventLogFlushPromise = null;

function normalizeProductStockCountingMode(value) {
    const mode = String(value || '').trim().toLowerCase();
    return ['strict', 'balanced', 'loose'].includes(mode) ? mode : 'balanced';
}

function normalizeProductProtocolRepairWorkers(rawValue) {
    const maxWorkers = Math.max(1, Math.min(16, Number(process.env.PPLUS_MAX_PROTOCOL_REPAIR_WORKERS || 8) || 8));
    const requested = Math.floor(Number(rawValue) || 1);
    return Math.max(1, Math.min(maxWorkers, requested));
}

function normalizeTaskLogMessage(value) {
    if (value == null) {
        return null;
    }
    const text = String(value).replace(/\0/g, '');
    if (!text) {
        return null;
    }
    const chars = Array.from(text);
    if (chars.length <= TASK_LOG_MESSAGE_MAX_CHARS) {
        return text;
    }
    return `${chars.slice(0, TASK_LOG_MESSAGE_MAX_CHARS - 3).join('')}...`;
}

function normalizeTaskEventLogEntry(entry) {
    const jobKey = String(entry?.jobKey || entry?.job_key || '').trim().slice(0, 64);
    if (!jobKey) {
        return null;
    }
    const rawMessage = String(entry?.text ?? entry?.message ?? '').replace(/\0/g, '').replace(/\r/g, '');
    const message = Array.from(rawMessage).slice(0, TASK_EVENT_LOG_MESSAGE_MAX_CHARS).join('');
    if (!message.trim()) {
        return null;
    }
    return {
        jobKey,
        level: String(entry?.level || 'log').slice(0, 24),
        source: String(entry?.source || '').slice(0, 64),
        message,
        createdAt: new Date(Number(entry?.ts || Date.now()) || Date.now())
    };
}

function scheduleTaskEventLogFlush(delayMs = TASK_EVENT_LOG_FLUSH_MS) {
    if (taskEventLogFlushTimer) {
        return;
    }
    taskEventLogFlushTimer = setTimeout(() => {
        taskEventLogFlushTimer = null;
        flushTaskEventLogs().catch((error) => {
            console.warn(`[TaskEventLog] flush failed: ${error.message || error}`);
        });
    }, delayMs);
    taskEventLogFlushTimer.unref?.();
}

function enqueueTaskEventLog(entry) {
    const normalized = normalizeTaskEventLogEntry(entry);
    if (!normalized) {
        return;
    }

    if (taskEventLogQueue.length >= TASK_EVENT_LOG_QUEUE_LIMIT) {
        taskEventLogQueue.shift();
    }
    taskEventLogQueue.push(normalized);

    if (taskEventLogQueue.length >= TASK_EVENT_LOG_BATCH_SIZE) {
        flushTaskEventLogs().catch((error) => {
            console.warn(`[TaskEventLog] flush failed: ${error.message || error}`);
        });
    } else {
        scheduleTaskEventLogFlush();
    }
}

async function insertTaskEventLogBatch(batch) {
    if (!batch.length) {
        return;
    }
    const placeholders = batch.map(() => '(?, ?, ?, ?, ?)').join(', ');
    const params = [];
    for (const item of batch) {
        params.push(item.jobKey, item.level, item.source, item.message, item.createdAt);
    }
    await runQuery(
        `INSERT INTO task_event_logs (job_key, level, source, message, created_at)
         VALUES ${placeholders}`,
        params
    );
}

async function flushTaskEventLogs() {
    if (taskEventLogFlushPromise) {
        return taskEventLogFlushPromise;
    }

    taskEventLogFlushPromise = (async () => {
        while (taskEventLogQueue.length > 0) {
            const batch = taskEventLogQueue.splice(0, TASK_EVENT_LOG_BATCH_SIZE);
            await insertTaskEventLogBatch(batch);
        }
    })().finally(() => {
        taskEventLogFlushPromise = null;
        if (taskEventLogQueue.length > 0) {
            scheduleTaskEventLogFlush(0);
        }
    });

    return taskEventLogFlushPromise;
}

async function pruneTaskEventLogs() {
    const cutoff = new Date(Date.now() - (TASK_EVENT_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000));
    await runExecute(
        'DELETE FROM task_event_logs WHERE created_at < ? LIMIT 10000',
        [cutoff]
    );
}

function getPool() {
    if (!pool) {
        const connectionLimit = Math.max(2, Number(process.env.DB_POOL_LIMIT || 60) || 60);
        const queueLimitRaw = process.env.DB_POOL_QUEUE_LIMIT;
        const queueLimit = queueLimitRaw == null || queueLimitRaw === ''
            ? connectionLimit * 5
            : Math.max(0, Number(queueLimitRaw) || 0);
        const connectTimeoutMs = Math.max(1000, Number(process.env.DB_CONNECT_TIMEOUT_MS || 10000) || 10000);
        const idleTimeoutMs = Math.max(0, Number(process.env.DB_IDLE_TIMEOUT_MS ?? (5 * 60 * 1000)) || 0);
        const defaultMaxIdle = Math.ceil(connectionLimit / 2);
        const maxIdle = Math.max(
            1,
            Math.min(connectionLimit, Number(process.env.DB_POOL_MAX_IDLE || defaultMaxIdle) || defaultMaxIdle)
        );
        pool = mysql.createPool({
            host: DB_HOST,
            port: DB_PORT,
            user: DB_USER,
            password: DB_PASSWORD,
            database: DB_NAME,
            charset: 'utf8mb4',
            waitForConnections: true,
            // 10 并发任务 × 每任务最多 3 个子流程同时操作 DB + 后台/前台请求，保守预留 60
            connectionLimit,
            queueLimit,
            connectTimeout: connectTimeoutMs,
            idleTimeout: idleTimeoutMs,
            maxIdle,
            namedPlaceholders: false,
            multipleStatements: true,
            enableKeepAlive: true,
            keepAliveInitialDelay: 10000
        });
        console.log(`[MySQL] 连接池就绪 limit=${connectionLimit} queueLimit=${queueLimit} connectTimeout=${connectTimeoutMs}ms idleTimeout=${idleTimeoutMs}ms maxIdle=${maxIdle}`);
    }

    return pool;
}

// 资产占用最长保留时间（ms），超过这个时长仍未释放视为崩溃，自动回收
const ASSET_LOCK_STALE_MS = Number(process.env.ASSET_LOCK_STALE_MS || 15 * 60 * 1000);
const POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS = Math.max(
    ASSET_LOCK_STALE_MS,
    Number(process.env.POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS || 60 * 60 * 1000) || (60 * 60 * 1000)
);

function createPasswordHash(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
    return `scrypt$${salt}$${hash}`;
}

async function runQuery(sql, params = [], options = {}) {
    const executor = options.connection || getPool();

    try {
        const [rows] = await executor.query(sql, params);
        return rows;
    } catch (error) {
        const detail = error && error.message ? error.message : String(error);
        const wrapped = new Error(`MySQL 执行失败: ${detail}`);
        wrapped.cause = error;
        wrapped.code = error?.code;
        wrapped.errno = error?.errno;
        wrapped.sqlState = error?.sqlState;
        throw wrapped;
    }
}

async function runExecute(sql, params = [], options = {}) {
    const executor = options.connection || getPool();

    try {
        const [result] = await executor.execute(sql, params);
        return result;
    } catch (error) {
        const detail = error && error.message ? error.message : String(error);
        const wrapped = new Error(`MySQL 执行失败: ${detail}`);
        wrapped.cause = error;
        wrapped.code = error?.code;
        wrapped.errno = error?.errno;
        wrapped.sqlState = error?.sqlState;
        throw wrapped;
    }
}

async function withTransaction(callback) {
    const connection = await getPool().getConnection();
    try {
        await connection.beginTransaction();
        const result = await callback(connection);
        await connection.commit();
        return result;
    } catch (error) {
        await connection.rollback();
        throw error;
    } finally {
        connection.release();
    }
}

function normalizePhonePool(phonePool) {
    return (phonePool || [])
        .filter((item) => item && item.phone)
        .map((item, index) => {
            const isActive = normalizeAssetActiveFlag(item);
            const paypalRejectedCount = Math.max(0, Number(item.paypal_rejected_count || item.paypalRejectedCount || 0) || 0);
            return [
                normalizePhoneAssetValue(item.phone),
                String(item.key || ''),
                index,
                isActive,
                isActive ? '正常' : '已报废',
                paypalRejectedCount
            ];
        })
        .filter((row) => row[0]);
}

function normalizePhoneAssetValue(rawPhone) {
    const digits = String(rawPhone || '').replace(/\D/g, '');
    if (!digits) {
        return '';
    }
    if (digits.length === 11 && digits.startsWith('1')) {
        return digits.slice(1);
    }
    return digits;
}

function normalizeCardPool(cardPool) {
    return (cardPool || [])
        .filter((item) => item && item.number)
        .map((item, index) => [
            String(item.number),
            String(item.expiry || ''),
            String(item.cvc || ''),
            String(item.name || item.card_holder_name || '').slice(0, 128),
            String(item.address || item.billing_address || '').slice(0, 255),
            String(item.city || item.billing_city || '').slice(0, 128),
            String(item.state || item.billing_state || '').slice(0, 64),
            String(item.zip || item.billing_zip || '').slice(0, 32),
            String(item.country || item.billing_country || '').slice(0, 8),
            index,
            normalizeAssetActiveFlag(item)
        ]);
}

function normalizeAssetActiveFlag(item) {
    const status = String(item?.status || '').trim().toLowerCase();
    const activeValue = String(item?.is_active ?? '').trim().toLowerCase();
    const inactiveStatuses = new Set(['invalid', 'inactive', 'disabled', '已报废', '已作废', '作废', '报废']);
    return item?.is_active === 0
        || item?.is_active === false
        || activeValue === '0'
        || activeValue === 'false'
        || inactiveStatuses.has(status)
        ? 0
        : 1;
}

function normalizeCdks(cdks) {
    return [...new Set((cdks || []).filter(Boolean).map((item) => String(item).trim()))];
}

function currencyForCountry(country) {
    const code = String(country || '').trim().toUpperCase();
    const map = {
        US: 'USD',
        JP: 'JPY',
        ID: 'IDR',
        DE: 'EUR',
        FR: 'EUR',
        ES: 'EUR',
        IT: 'EUR',
        NL: 'EUR',
        IE: 'EUR',
        PT: 'EUR',
        AT: 'EUR',
        BE: 'EUR',
        FI: 'EUR',
        GB: 'GBP',
        UK: 'GBP',
        CA: 'CAD',
        AU: 'AUD',
        SG: 'SGD'
    };
    return map[code] || 'USD';
}

function normalizeEmailDomainConfig(raw) {
    return String(raw || '')
        .trim()
        .replace(/^@+/, '')
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/\s+/g, '')
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '');
}

function normalizeCloudmailSubdomainConfig(raw, domain = '') {
    let value = normalizeEmailDomainConfig(raw);
    const root = normalizeEmailDomainConfig(domain);
    if (root && value === root) {
        return '';
    }
    if (root && value.endsWith(`.${root}`)) {
        value = value.slice(0, -root.length - 1);
    }
    return value.replace(/\.+/g, '.').replace(/^\.+|\.+$/g, '');
}

function normalizePoolEmailApiUrlValue(raw) {
    let value = String(raw || '').trim();
    if (!value) {
        return '';
    }
    // 用户手动粘贴 email----url 时，如果分隔符多打了一个 '-'，会变成 -http://...
    // 这里归一化成标准 URL，否则母号批量注册会认为它不是邮箱 API URL。
    value = value.replace(/^-+(?=https?:\/\/)/i, '');
    if (/^https?:\/\//i.test(value)) {
        return value;
    }
    if (/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?\/\S+/.test(value)) {
        return `https://${value}`;
    }
    return value;
}

function normalizePoolEmailSplitCount(rawValue, fallback = 5) {
    const n = Math.floor(Number(rawValue));
    if (!Number.isFinite(n)) {
        return Math.max(0, Math.min(999, Math.floor(Number(fallback) || 0)));
    }
    return Math.max(0, Math.min(999, n));
}

function normalizePoolEmailSplitMode(rawValue) {
    const value = String(rawValue || '').trim().toLowerCase();
    return ['gmail_googlemail', 'gmail-googlemail', 'googlemail', 'dual'].includes(value)
        ? 'gmail_googlemail'
        : 'standard';
}

const DEFAULT_POOL_EMAIL_SPLIT_SUFFIX = '+gol{NN}';

function normalizePoolEmailSplitSuffix(rawValue, fallback = DEFAULT_POOL_EMAIL_SPLIT_SUFFIX) {
    let value = String(rawValue == null ? '' : rawValue).trim().toLowerCase();
    if (!value) {
        value = String(fallback || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX).trim().toLowerCase();
    }
    value = value
        .replace(/\s+/g, '')
        .replace(/\{(?:index|idx|number|num)\}/gi, '{n}');
    if (!value.startsWith('+')) {
        value = `+${value.replace(/^\++/, '')}`;
    }
    value = value.slice(0, 80);
    const sample = value.replace(/\{n+\}/gi, '1');
    if (!/^\+[a-z0-9._-]+$/i.test(sample) || sample.length < 2) {
        if (fallback && String(fallback) !== String(rawValue)) {
            return normalizePoolEmailSplitSuffix(fallback, DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
        }
        return DEFAULT_POOL_EMAIL_SPLIT_SUFFIX;
    }
    return value.replace(/\{n+\}/g, (token) => `{${'N'.repeat(Math.max(1, token.length - 2))}}`);
}

function renderPoolEmailSplitSuffix(index, maxIndex = 99, splitSuffixInput = DEFAULT_POOL_EMAIL_SPLIT_SUFFIX) {
    const n = Number(index);
    const max = Math.max(1, normalizePoolEmailSplitCount(maxIndex, 99) || 99);
    const defaultWidth = Math.max(2, String(max).length);
    const suffix = normalizePoolEmailSplitSuffix(splitSuffixInput);
    if (!Number.isInteger(n) || n < 1 || n > max) {
        return '';
    }
    if (/\{n+\}/i.test(suffix)) {
        return suffix.replace(/\{n+\}/gi, (token) => {
            const placeholderWidth = Math.max(1, token.length - 2);
            if (placeholderWidth <= 1) {
                return String(n);
            }
            return String(n).padStart(Math.max(placeholderWidth, String(max).length), '0');
        });
    }
    const numbered = suffix.match(/^(.*?)(\d+)$/);
    if (numbered) {
        const start = Math.max(0, Number.parseInt(numbered[2], 10) || 0);
        return `${numbered[1]}${String(start + n - 1).padStart(numbered[2].length, '0')}`;
    }
    return `${suffix}${String(n).padStart(defaultWidth, '0')}`;
}

function buildPoolEmailSplitChildAddresses(email, index, maxIndex = 99, splitMode = 'standard', splitSuffixInput = DEFAULT_POOL_EMAIL_SPLIT_SUFFIX) {
    const value = String(email || '').trim().toLowerCase();
    const at = value.lastIndexOf('@');
    const n = Number(index);
    const max = Math.max(1, normalizePoolEmailSplitCount(maxIndex, 99) || 99);
    if (at <= 0 || at >= value.length - 1 || !Number.isInteger(n) || n < 1 || n > max) {
        return [];
    }
    const local = value.slice(0, at);
    const domain = value.slice(at + 1);
    const suffix = renderPoolEmailSplitSuffix(n, max, splitSuffixInput);
    if (!suffix) {
        return [];
    }
    const splitLocal = `${local}${suffix}`;
    const domains = [domain];
    if (normalizePoolEmailSplitMode(splitMode) === 'gmail_googlemail') {
        if (domain === 'gmail.com') {
            domains.push('googlemail.com');
        } else if (domain === 'googlemail.com') {
            domains.push('gmail.com');
        }
    }
    return [...new Set(domains)]
        .map((item) => `${splitLocal}@${item}`);
}

function buildPoolEmailSplitChildAddress(email, index, maxIndex = 99) {
    return buildPoolEmailSplitChildAddresses(email, index, maxIndex, 'standard', DEFAULT_POOL_EMAIL_SPLIT_SUFFIX)[0] || '';
}

function normalizePoolEmailCodeResourceKey(raw) {
    const value = normalizePoolEmailApiUrlValue(raw).trim();
    if (!/^https?:\/\//i.test(value)) {
        return '';
    }
    return crypto.createHash('sha256').update(value).digest('hex');
}

function normalizeOrderProxyExpectedCountry(value, fallback = 'JP') {
    const raw = String(value == null ? (fallback || 'JP') : value).trim().toUpperCase();
    if (!raw || ['0', 'OFF', 'FALSE', 'ANY', '*'].includes(raw)) {
        return '';
    }
    return raw.slice(0, 2);
}

async function initializeBaseData() {
    const defaultRegistrationMode = String(process.env.PPLUS_DEFAULT_REGISTRATION_MODE || 'browser').toLowerCase() === 'http'
        ? 'http'
        : 'browser';
    const defaultRegisterSessionAddonMode = String(process.env.PPLUS_DEFAULT_REGISTER_SESSION_ADD_MODE || process.env.PPLUS_DEFAULT_REGISTER_SESSION_ADDON_MODE || '0').trim() === '1'
        ? '1'
        : '0';
    const defaultMotherBatchRegistrationMode = String(process.env.PPLUS_DEFAULT_MOTHER_BATCH_REGISTRATION_MODE || process.env.MOTHER_BATCH_REGISTRATION_MODE || 'browser').trim().toLowerCase() === 'http'
        ? 'http'
        : 'browser';
    const defaultCheckoutBillingCountry = String(process.env.PPLUS_DEFAULT_CHECKOUT_BILLING_COUNTRY || 'US')
        .trim()
        .toUpperCase() || 'US';
    const defaultCheckoutBillingCurrency = String(process.env.PPLUS_DEFAULT_CHECKOUT_BILLING_CURRENCY || '')
        .trim()
        .toUpperCase() || currencyForCountry(defaultCheckoutBillingCountry);
    const defaultCheckoutLinkKind = String(process.env.PPLUS_DEFAULT_CHECKOUT_LINK_KIND || process.env.CHECKOUT_LINK_KIND || 'pay_openai')
        .trim()
        .toLowerCase() || 'pay_openai';
    const defaultPaypalSignupEmailStrategy = normalizePaypalSignupEmailStrategy(
        process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY
        || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY
        || 'gmail'
    );
    const defaultPrebuildCheckoutLinkInRegister = String(
        process.env.PPLUS_PREBUILD_CHECKOUT_LINK_IN_REGISTER
        || process.env.PREBUILD_CHECKOUT_LINK_IN_REGISTER
        || '1'
    ).trim() === '0' ? '0' : '1';
    const defaultOrderProxyExpectedCountry = normalizeOrderProxyExpectedCountry(
        process.env.PPLUS_ORDER_PROXY_EXPECT_COUNTRY
        || process.env.REQUIRE_ORDER_PROXY_COUNTRY
        || process.env.ORDER_PROXY_EXPECT_COUNTRY
        || 'JP'
    );
    const defaultProxy = String(process.env.PROXY || '').trim();
    const defaultOrderProxy = String(process.env.ORDER_PROXY || '').trim();
    const defaultRegisterProxy = String(process.env.REGISTER_PROXY || process.env.REGISTER_PROXY_URL || 'direct').trim() || 'direct';
    const defaultPaymentNetworkMode = normalizePaymentNetworkMode(
        process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || '',
        defaultProxy
    );
    const defaultBrowserHeadful = String(process.env.HEADFUL || '0').trim() === '1' ? '1' : '0';
    const defaultAutoProductProtocolRepair = String(process.env.PPLUS_AUTO_PRODUCT_PROTOCOL_REPAIR || '0').trim() === '1' ? '1' : '0';
    const defaultAutoProductProtocolRepairWorkers = String(normalizeProductProtocolRepairWorkers(
        process.env.PPLUS_AUTO_PRODUCT_PROTOCOL_REPAIR_WORKERS || '1'
    ));
    const defaultPoolMasterImapEnabled = String(process.env.POOL_EMAIL_MASTER_IMAP_ENABLED || process.env.PPLUS_POOL_MASTER_IMAP_ENABLED || '0').trim() === '1' ? '1' : '0';
    const defaultPoolEmailApiEnabled = String(process.env.POOL_EMAIL_API_ENABLED || process.env.PPLUS_POOL_EMAIL_API_ENABLED || '1').trim() === '0' ? '0' : '1';
    const defaultPoolMasterMode = String(process.env.POOL_EMAIL_MASTER_MODE || process.env.PPLUS_POOL_MASTER_MODE || 'imap').trim().toLowerCase() === 'gmail_api'
        ? 'gmail_api'
        : 'imap';
    const defaultProductCandidatePoolEnabled = String(process.env.PRODUCT_CANDIDATE_POOL_ENABLED || '0').trim() === '1' ? '1' : '0';
    const defaultProductCandidateAmountPrecheckEnabled = String(process.env.PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED || '1').trim() === '0' ? '0' : '1';
    const defaultProductStockTargetReady = String(Math.max(0, Number(process.env.PRODUCT_STOCK_TARGET_READY || 0) || 0));
    const defaultProductCandidateTargetPrepared = String(Math.max(0, Number(process.env.PRODUCT_CANDIDATE_TARGET_PREPARED || 3) || 3));
    const defaultProductStockPendingCreditTtlMs = String(Math.max(60 * 1000, Number(process.env.PRODUCT_STOCK_PENDING_CREDIT_TTL_MS || 30 * 60 * 1000) || 30 * 60 * 1000));

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'proxy', defaultProxy,
            'order_proxy', defaultOrderProxy,
            'register_proxy', defaultRegisterProxy,
            'registration_mode', defaultRegistrationMode,
            'browser_headful', defaultBrowserHeadful,
            'admin_password_hash', createPasswordHash(DEFAULT_ADMIN_PASSWORD),
            'admin_password_version', '1',
            'max_concurrent_activations', '1',
            'max_background_concurrent', '1',
            'maintenance_mode', '0',
            'maintenance_mode_drain', '0',
            'pool_email_enabled', '0',
            'pool_email_imap_host', 'outlook.office365.com',
            'pool_email_include_junk', '1',
            'random_email_domain', 'chiyiyi.cloud',
            'email_source', 'random',
            'inbox_api_base', 'https://temp-email-api.jzqkwl.com',
            'inbox_email_domain', '',
            'inbox_email_domains', ''
        ]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'register_session_addon_mode', defaultRegisterSessionAddonMode,
            'mother_batch_registration_mode', defaultMotherBatchRegistrationMode,
            'prebuild_checkout_link_in_register', defaultPrebuildCheckoutLinkInRegister,
            'order_proxy_expected_country', defaultOrderProxyExpectedCountry,
            'checkout_billing_country', defaultCheckoutBillingCountry,
            'checkout_billing_currency', defaultCheckoutBillingCurrency,
            'checkout_link_kind', defaultCheckoutLinkKind,
            'paypal_signup_email_strategy', defaultPaypalSignupEmailStrategy,
            'payment_network_mode', defaultPaymentNetworkMode
        ]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'auto_product_protocol_repair', defaultAutoProductProtocolRepair,
            'auto_product_protocol_repair_workers', defaultAutoProductProtocolRepairWorkers,
            'product_candidate_pool_enabled', defaultProductCandidatePoolEnabled,
            'product_candidate_amount_precheck_enabled', defaultProductCandidateAmountPrecheckEnabled,
            'product_stock_controller_mode', 'off',
            'product_stock_counting_mode', normalizeProductStockCountingMode(process.env.PRODUCT_STOCK_COUNTING_MODE || 'balanced'),
            'product_stock_target_ready', defaultProductStockTargetReady,
            'product_candidate_target_prepared', defaultProductCandidateTargetPrepared,
            'product_stock_auto_prepare_candidates', '1',
            'product_stock_auto_generate', '1',
            'product_stock_pending_credit_ttl_ms', defaultProductStockPendingCreditTtlMs
        ]
    );

    // 「补 RT」是否允许走浏览器（兜底开关）。默认 0 = 关闭，admin 后台点「补 RT」会拒绝执行
    // 仅在需要应急时手动开启，开完记得关回去
    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        ['protocol_browser_fallback', '0']
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        ['pool_email_api_enabled', defaultPoolEmailApiEnabled]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'pool_email_master_imap_enabled', defaultPoolMasterImapEnabled,
            'pool_email_master_imap_host', String(process.env.POOL_EMAIL_MASTER_IMAP_HOST || process.env.X9_IMAP_HOST || 'imap.mail.me.com').trim() || 'imap.mail.me.com',
            'pool_email_master_imap_port', String(process.env.POOL_EMAIL_MASTER_IMAP_PORT || process.env.X9_IMAP_PORT || '993').trim() || '993',
            'pool_email_master_imap_user', String(process.env.POOL_EMAIL_MASTER_IMAP_USER || process.env.X9_IMAP_USER || '').trim(),
            'pool_email_master_imap_password', String(process.env.POOL_EMAIL_MASTER_IMAP_PASSWORD || process.env.X9_IMAP_PASS || ''),
            'pool_email_master_imap_folder', String(process.env.POOL_EMAIL_MASTER_IMAP_FOLDER || process.env.X9_IMAP_FOLDER || 'INBOX').trim() || 'INBOX',
            'pool_email_master_imap_latest_n', String(process.env.POOL_EMAIL_MASTER_IMAP_LATEST_N || process.env.X9_IMAP_LATEST_N || '120').trim() || '120'
        ]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'pool_email_master_mode', defaultPoolMasterMode,
            'pool_email_gmail_user', String(process.env.POOL_EMAIL_GMAIL_USER || '').trim(),
            'pool_email_gmail_client_id', String(process.env.POOL_EMAIL_GMAIL_CLIENT_ID || '').trim(),
            'pool_email_gmail_client_secret', String(process.env.POOL_EMAIL_GMAIL_CLIENT_SECRET || ''),
            'pool_email_gmail_refresh_token', String(process.env.POOL_EMAIL_GMAIL_REFRESH_TOKEN || ''),
            'pool_email_gmail_query', String(process.env.POOL_EMAIL_GMAIL_QUERY || 'newer_than:7d').trim() || 'newer_than:7d',
            'pool_email_gmail_watch_topic', String(process.env.POOL_EMAIL_GMAIL_WATCH_TOPIC || '').trim(),
            'pool_email_gmail_pubsub_token', String(process.env.POOL_EMAIL_GMAIL_PUBSUB_TOKEN || '').trim(),
            'pool_email_gmail_history_id', '',
            'pool_email_gmail_watch_expiration', '',
            'pool_email_gmail_last_watch_at', '',
            'pool_email_gmail_last_push_at', ''
        ]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'supplier_warehouse_base_url', '',
            'supplier_warehouse_username', '',
            'supplier_warehouse_password', '',
            'supplier_warehouse_auto_upload', '0',
            'supplier_warehouse_access_token', '',
            'supplier_warehouse_token_expires_at', ''
        ]
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'tiger_sms_api_key', String(process.env.TIGER_SMS_API_KEY || '').trim(),
            'tiger_sms_base_url', String(process.env.TIGER_SMS_BASE_URL || 'https://api.tiger-sms.com').trim().replace(/\/+$/, '') || 'https://api.tiger-sms.com',
            'tiger_sms_service_code', String(process.env.TIGER_SMS_SERVICE_CODE || '').trim(),
            'tiger_sms_country', String(process.env.TIGER_SMS_COUNTRY || '6').trim() || '6',
            'tiger_sms_max_price', String(process.env.TIGER_SMS_MAX_PRICE || '').trim()
        ]
    );

    const sub2ApiConfigPairs = [
        ['sub2api_submit_target', String(process.env.SUB2API_SUBMIT_TARGET || process.env.OAUTH_SUBMIT_TARGET || 'sub2api').trim() || 'sub2api'],
        ['sub2api_base_url', String(process.env.SUB2API_BASE_URL || '').trim().replace(/\/+$/, '')],
        ['sub2api_admin_token', String(process.env.SUB2API_ADMIN_TOKEN || '').trim()],
        ['sub2api_admin_auth_type', String(process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key').trim() || 'api_key'],
        ['sub2api_openai_redirect_uri', String(process.env.SUB2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback'],
        ['sub2api_openai_group_ids', String(process.env.SUB2API_OPENAI_GROUP_IDS || '').trim()],
        ['sub2api_openai_proxy_id', String(process.env.SUB2API_OPENAI_PROXY_ID || '').trim()],
        ['sub2api_openai_concurrency', String(process.env.SUB2API_OPENAI_CONCURRENCY || '1').trim() || '1'],
        ['sub2api_openai_priority', String(process.env.SUB2API_OPENAI_PRIORITY || '50').trim() || '50'],
        ['sub2api_openai_name_prefix', String(process.env.SUB2API_OPENAI_NAME_PREFIX || '').trim()],
        ['codex2api_base_url', String(process.env.CODEX2API_BASE_URL || '').trim().replace(/\/+$/, '')],
        ['codex2api_admin_secret', String(process.env.CODEX2API_ADMIN_SECRET || '').trim()],
        ['codex2api_admin_auth_type', String(process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key').trim() || 'admin_key'],
        ['codex2api_openai_redirect_uri', String(process.env.CODEX2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback'],
        ['codex2api_openai_name_prefix', String(process.env.CODEX2API_OPENAI_NAME_PREFIX || '').trim()]
    ];
    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES ${sub2ApiConfigPairs.map(() => '(?, ?)').join(', ')}
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        sub2ApiConfigPairs.flat()
    );

    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = app_config.config_value;`,
        [
            'cloudmail_enabled', String(process.env.CLOUDMAIL_ENABLED || '').trim() === '1' ? '1' : '0',
            'cloudmail_base_url', String(process.env.CLOUDMAIL_BASE_URL || '').trim().replace(/\/+$/, ''),
            'cloudmail_public_token', String(process.env.CLOUDMAIL_PUBLIC_TOKEN || '').trim(),
            'cloudmail_admin_email', String(process.env.CLOUDMAIL_ADMIN_EMAIL || '').trim(),
            'cloudmail_admin_password', String(process.env.CLOUDMAIL_ADMIN_PASSWORD || ''),
            'cloudmail_domain', normalizeEmailDomainConfig(process.env.CLOUDMAIL_DOMAIN || ''),
            'cloudmail_subdomain', normalizeCloudmailSubdomainConfig(process.env.CLOUDMAIL_SUBDOMAIN || '', process.env.CLOUDMAIL_DOMAIN || '')
        ]
    );
}

async function hasColumn(tableName, columnName) {
    const rows = await runQuery(
        `SELECT COUNT(*) AS count
         FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = ?
           AND TABLE_NAME = ?
           AND COLUMN_NAME = ?`,
        [DB_NAME, tableName, columnName]
    );

    return Number(rows[0]?.count || 0) > 0;
}

async function ensureColumn(tableName, columnName, columnDefinition) {
    if (await hasColumn(tableName, columnName)) {
        return false;
    }

    await runQuery(`ALTER TABLE \`${tableName}\` ADD COLUMN \`${columnName}\` ${columnDefinition}`);
    return true;
}

async function ensureIndex(tableName, indexName, columnNames) {
    const rows = await runQuery(
        `SELECT COLUMN_NAME
         FROM information_schema.STATISTICS
         WHERE TABLE_SCHEMA = ?
           AND TABLE_NAME = ?
           AND INDEX_NAME = ?
         ORDER BY SEQ_IN_INDEX`,
        [DB_NAME, tableName, indexName]
    );
    const existingColumns = rows.map((row) => String(row.COLUMN_NAME || ''));
    const expectedColumns = columnNames.map((column) => String(column || ''));
    if (existingColumns.length === expectedColumns.length
        && existingColumns.every((column, index) => column === expectedColumns[index])) {
        return false;
    }

    if (existingColumns.length > 0) {
        await runQuery(`DROP INDEX \`${indexName}\` ON \`${tableName}\``);
    }
    await runQuery(
        `ALTER TABLE \`${tableName}\` ADD INDEX \`${indexName}\` (${expectedColumns.map((column) => `\`${column}\``).join(', ')})`
    );
    return true;
}

async function ensureLegacyColumns() {
    await ensureColumn('app_config', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('app_config', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');

    await ensureColumn('phone_assets', 'sms_api_key', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('phone_assets', 'usage_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'success_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'sms_no_code_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'paypal_rejected_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'sort_order', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('phone_assets', 'status', "VARCHAR(32) NOT NULL DEFAULT '正常'");
    await ensureColumn('phone_assets', 'in_use', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('phone_assets', 'locked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('phone_assets', 'locked_by', 'VARCHAR(64) NULL DEFAULT NULL');
    await ensureColumn('phone_assets', 'last_reserved_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('phone_assets', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('phone_assets', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');

    await ensureColumn('card_assets', 'card_expiry', "VARCHAR(16) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'card_cvc', "VARCHAR(16) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'card_holder_name', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'billing_address', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'billing_city', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'billing_state', "VARCHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'billing_zip', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'billing_country', "VARCHAR(8) NOT NULL DEFAULT ''");
    await ensureColumn('card_assets', 'usage_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('card_assets', 'success_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('card_assets', 'sort_order', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('card_assets', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('card_assets', 'status', "VARCHAR(32) NOT NULL DEFAULT '正常'");
    await ensureColumn('card_assets', 'in_use', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('card_assets', 'locked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('card_assets', 'locked_by', 'VARCHAR(64) NULL DEFAULT NULL');
    await ensureColumn('card_assets', 'last_reserved_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('card_assets', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('card_assets', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');

    await ensureIndex('phone_assets', 'idx_phone_assets_pick', ['is_active', 'in_use', 'locked_at', 'usage_count', 'paypal_rejected_count', 'last_reserved_at']);
    await ensureIndex('card_assets', 'idx_card_assets_pick', ['is_active', 'in_use', 'locked_at', 'usage_count', 'last_reserved_at']);

    await ensureColumn('cdk_codes', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('cdk_codes', 'shipped_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('cdk_codes', 'used_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('cdk_codes', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('cdk_codes', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureColumn('cdk_codes', 'type', "VARCHAR(16) NOT NULL DEFAULT '自助'");

    await ensureColumn('task_logs', 'token_preview', "VARCHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('task_logs', 'phone', 'VARCHAR(32) NULL');
    await ensureColumn('task_logs', 'cdk_code', 'VARCHAR(32) NULL');
    await ensureColumn('task_logs', 'card_last4', 'VARCHAR(4) NULL');
    await ensureColumn('task_logs', 'status', "VARCHAR(32) NOT NULL DEFAULT 'running'");
    await ensureColumn('task_logs', 'message', 'VARCHAR(255) NULL');
    await ensureColumn('task_logs', 'progress', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('task_logs', 'display_time', "VARCHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('task_logs', 'raw_output', 'MEDIUMTEXT NULL');
    await ensureColumn('task_logs', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('task_logs', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');

    await ensureColumn('product_assets', 'password', 'VARCHAR(255) NULL');
    await ensureColumn('pool_emails', 'client_id', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'refresh_token', 'TEXT NULL');
    await ensureColumn('pool_emails', 'product_success', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'product_success_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'no_promo', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'no_promo_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'mother_registered', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'mother_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'mother_password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'mother_mfa_link', 'TEXT NULL');
    await ensureColumn('pool_emails', 'mother_exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'mother_exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'mother_login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'mother_login_verified_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'mother_register_fail_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'mother_register_last_error', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'mother_register_failure_code', "VARCHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'mother_register_failure_en', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'mother_register_failure_zh', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'mother_register_failed_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'mother_register_cooldown_until', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'codex_usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'codex_usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'codex_usage_limit_checked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'split_mother', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'split_child', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'split_parent_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'split_parent_email', 'VARCHAR(255) NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'split_index', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('pool_emails', 'split_created_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'code_resource_key', "CHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'pool_email_source', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('pool_emails', 'pool_email_requested_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_emails', 'pool_email_expires_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureIndex('pool_emails', 'idx_pool_emails_split_parent', ['split_parent_id', 'split_child', 'split_index']);
    await ensureIndex('pool_emails', 'idx_pool_emails_code_resource', ['code_resource_key', 'in_use', 'locked_at']);
    await ensureIndex('pool_emails', 'idx_pool_emails_code_resource_used', ['code_resource_key', 'is_active', 'no_promo', 'mother_registered', 'mother_register_fail_count']);
    await ensureIndex('pool_emails', 'idx_pool_emails_source_expire', ['pool_email_source', 'pool_email_expires_at', 'registered', 'mother_registered', 'in_use']);
    await ensureIndex('pool_emails', 'idx_pool_emails_mother_batch_pick', ['is_active', 'registered', 'mother_registered', 'product_success', 'no_promo', 'in_use', 'locked_at', 'id']);
    await runExecute(`CREATE TABLE IF NOT EXISTS pool_email_archive LIKE pool_emails`);
    await ensureColumn('pool_email_archive', 'code_resource_key', "CHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('pool_email_archive', 'pool_email_source', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('pool_email_archive', 'pool_email_requested_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('pool_email_archive', 'pool_email_expires_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureIndex('pool_email_archive', 'idx_pool_emails_code_resource', ['code_resource_key', 'in_use', 'locked_at']);
    await ensureIndex('pool_email_archive', 'idx_pool_emails_code_resource_used', ['code_resource_key', 'is_active', 'no_promo', 'mother_registered', 'mother_register_fail_count']);
    await ensureIndex('pool_email_archive', 'idx_pool_emails_source_expire', ['pool_email_source', 'pool_email_expires_at', 'registered', 'mother_registered', 'in_use']);
    await ensureIndex('pool_email_archive', 'idx_pool_emails_mother_batch_pick', ['is_active', 'registered', 'mother_registered', 'product_success', 'no_promo', 'in_use', 'locked_at', 'id']);
    await runExecute(
        `UPDATE pool_emails
         SET split_mother = 1
         WHERE is_active = 1
           AND COALESCE(split_child, 0) = 0
           AND COALESCE(split_mother, 0) = 0`
    );
    await runExecute(
        `UPDATE pool_emails
         SET code_resource_key = SHA2(TRIM(password), 256)
         WHERE (code_resource_key IS NULL OR code_resource_key = '')
           AND (LOWER(TRIM(password)) LIKE 'http://%' OR LOWER(TRIM(password)) LIKE 'https://%')`
    );
    await runExecute(
        `UPDATE pool_emails
            SET pool_email_source = 'smsbower',
                pool_email_requested_at = COALESCE(pool_email_requested_at, created_at, CURRENT_TIMESTAMP),
                pool_email_expires_at = COALESCE(pool_email_expires_at, TIMESTAMPADD(MINUTE, 25, COALESCE(pool_email_requested_at, created_at, CURRENT_TIMESTAMP)))
          WHERE (pool_email_source IS NULL OR pool_email_source = '')
            AND LOWER(TRIM(password)) LIKE 'http%'
            AND LOWER(TRIM(password)) REGEXP 'smsbower\.'`
    );

    await runExecute(
        `CREATE TABLE IF NOT EXISTS pool_email_code_resource_locks (
            resource_key CHAR(64) NOT NULL PRIMARY KEY,
            pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            locked_by VARCHAR(64) NULL DEFAULT NULL,
            locked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            KEY idx_pool_email_code_resource_locks_pool_email (pool_email_id),
            KEY idx_pool_email_code_resource_locks_locked_at (locked_at)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );

    await runExecute(
        `CREATE TABLE IF NOT EXISTS sub_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'monthly',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            verify_status VARCHAR(16) NOT NULL DEFAULT 'pending',
            verify_last_error TEXT NULL,
            verify_attempt_count INT NOT NULL DEFAULT 0,
            verify_last_attempt_at TIMESTAMP NULL DEFAULT NULL,
            verify_locked_by VARCHAR(128) NOT NULL DEFAULT '',
            verify_locked_at TIMESTAMP NULL DEFAULT NULL,
            session_fetch_last_error TEXT NULL,
            session_fetch_last_attempt_at TIMESTAMP NULL DEFAULT NULL,
            session_fetched TINYINT(1) NOT NULL DEFAULT 0,
            session_fetched_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_sub_account_pool_email (email),
            KEY idx_sub_account_pool_source (source_pool_email_id),
            KEY idx_sub_account_pool_source_active (source_pool_email_id, is_active),
            KEY idx_sub_account_pool_export (is_active, exported, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('sub_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('sub_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('sub_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('sub_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'monthly'");
    await ensureColumn('sub_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'sub2api_submitted', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_pool', 'sub2api_submitted_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'sub2api_account_id', 'VARCHAR(128) NULL');
    await ensureColumn('sub_account_pool', 'sub2api_last_error', 'TEXT NULL');
    await ensureColumn('sub_account_pool', 'sub2api_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'session_fetch_last_error', 'TEXT NULL');
    await ensureColumn('sub_account_pool', 'session_fetch_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'session_fetched', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_pool', 'session_fetched_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('sub_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('sub_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_source_active', ['source_pool_email_id', 'is_active']);
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_active_id', ['is_active', 'id']);
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_export', ['is_active', 'exported', 'id']);
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_sub2api', ['is_active', 'sub2api_submitted', 'id']);
    await ensureIndex('sub_account_pool', 'idx_sub_account_pool_session_fetched', ['is_active', 'session_fetched', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS unverified_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'unverified',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_unverified_account_pool_email (email),
            KEY idx_unverified_account_pool_source (source_pool_email_id),
            KEY idx_unverified_account_pool_source_active (source_pool_email_id, is_active),
            KEY idx_unverified_account_pool_export (is_active, exported, id),
            KEY idx_unverified_account_pool_verify (is_active, verify_status, verify_locked_at, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('unverified_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('unverified_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('unverified_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('unverified_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'unverified'");
    await ensureColumn('unverified_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unverified_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unverified_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unverified_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'sub2api_submitted', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unverified_account_pool', 'sub2api_submitted_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'sub2api_account_id', 'VARCHAR(128) NULL');
    await ensureColumn('unverified_account_pool', 'sub2api_last_error', 'TEXT NULL');
    await ensureColumn('unverified_account_pool', 'sub2api_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'verify_status', "VARCHAR(16) NOT NULL DEFAULT 'pending'");
    await ensureColumn('unverified_account_pool', 'verify_last_error', 'TEXT NULL');
    await ensureColumn('unverified_account_pool', 'verify_attempt_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('unverified_account_pool', 'verify_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'verify_locked_by', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('unverified_account_pool', 'verify_locked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unverified_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('unverified_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('unverified_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('unverified_account_pool', 'idx_unverified_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('unverified_account_pool', 'idx_unverified_account_pool_source_active', ['source_pool_email_id', 'is_active']);
    await ensureIndex('unverified_account_pool', 'idx_unverified_account_pool_export', ['is_active', 'exported', 'id']);
    await ensureIndex('unverified_account_pool', 'idx_unverified_account_pool_sub2api', ['is_active', 'sub2api_submitted', 'id']);
    await ensureIndex('unverified_account_pool', 'idx_unverified_account_pool_verify', ['is_active', 'verify_status', 'verify_locked_at', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS unknown_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'unknown',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 1,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_unknown_account_pool_email (email),
            KEY idx_unknown_account_pool_source (source_pool_email_id),
            KEY idx_unknown_account_pool_source_active (source_pool_email_id, is_active),
            KEY idx_unknown_account_pool_export (is_active, exported, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('unknown_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('unknown_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('unknown_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('unknown_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'unknown'");
    await ensureColumn('unknown_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unknown_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('unknown_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unknown_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unknown_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unknown_account_pool', 'sub2api_submitted', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('unknown_account_pool', 'sub2api_submitted_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unknown_account_pool', 'sub2api_account_id', 'VARCHAR(128) NULL');
    await ensureColumn('unknown_account_pool', 'sub2api_last_error', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'sub2api_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('unknown_account_pool', 'reason', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'last_error', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'storage_state_path', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'session_artifact_path', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'trace_path', 'TEXT NULL');
    await ensureColumn('unknown_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('unknown_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('unknown_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('unknown_account_pool', 'idx_unknown_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('unknown_account_pool', 'idx_unknown_account_pool_source_active', ['source_pool_email_id', 'is_active']);
    await ensureIndex('unknown_account_pool', 'idx_unknown_account_pool_export', ['is_active', 'exported', 'id']);
    await ensureIndex('unknown_account_pool', 'idx_unknown_account_pool_sub2api', ['is_active', 'sub2api_submitted', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS mfa_pending_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            code_url TEXT NULL,
            source_type VARCHAR(32) NOT NULL DEFAULT 'registered',
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT '',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            flow_stage VARCHAR(32) NOT NULL DEFAULT 'mfa_required',
            status VARCHAR(16) NOT NULL DEFAULT 'pending',
            last_error TEXT NULL,
            attempt_count INT NOT NULL DEFAULT 0,
            last_attempt_at TIMESTAMP NULL DEFAULT NULL,
            locked_by VARCHAR(128) NOT NULL DEFAULT '',
            locked_at TIMESTAMP NULL DEFAULT NULL,
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_mfa_pending_account_pool_email (email),
            KEY idx_mfa_pending_account_pool_source (source_pool_email_id),
            KEY idx_mfa_pending_account_pool_pick (is_active, status, locked_at, id),
            KEY idx_mfa_pending_account_pool_stage (is_active, flow_stage, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('mfa_pending_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('mfa_pending_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('mfa_pending_account_pool', 'code_url', 'TEXT NULL');
    await ensureColumn('mfa_pending_account_pool', 'source_type', "VARCHAR(32) NOT NULL DEFAULT 'registered'");
    await ensureColumn('mfa_pending_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('mfa_pending_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('mfa_pending_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT ''");
    await ensureColumn('mfa_pending_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('mfa_pending_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('mfa_pending_account_pool', 'flow_stage', "VARCHAR(32) NOT NULL DEFAULT 'mfa_required'");
    await ensureColumn('mfa_pending_account_pool', 'status', "VARCHAR(16) NOT NULL DEFAULT 'pending'");
    await ensureColumn('mfa_pending_account_pool', 'last_error', 'TEXT NULL');
    await ensureColumn('mfa_pending_account_pool', 'attempt_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('mfa_pending_account_pool', 'last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('mfa_pending_account_pool', 'locked_by', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('mfa_pending_account_pool', 'locked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('mfa_pending_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('mfa_pending_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('mfa_pending_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('mfa_pending_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('mfa_pending_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('mfa_pending_account_pool', 'idx_mfa_pending_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('mfa_pending_account_pool', 'idx_mfa_pending_account_pool_pick', ['is_active', 'status', 'locked_at', 'id']);
    await ensureIndex('mfa_pending_account_pool', 'idx_mfa_pending_account_pool_stage', ['is_active', 'flow_stage', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS register_only_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            code_url TEXT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'register_only',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            storage_state_path TEXT NULL,
            session_artifact_path TEXT NULL,
            trace_path TEXT NULL,
            reason VARCHAR(128) NOT NULL DEFAULT '',
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            sub2api_submitted TINYINT(1) NOT NULL DEFAULT 0,
            sub2api_submitted_at TIMESTAMP NULL DEFAULT NULL,
            sub2api_account_id VARCHAR(128) NULL,
            sub2api_last_error TEXT NULL,
            sub2api_last_attempt_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_register_only_account_pool_email (email),
            KEY idx_register_only_account_pool_source (source_pool_email_id),
            KEY idx_register_only_account_pool_active (is_active, id),
            KEY idx_register_only_account_pool_export (is_active, exported, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('register_only_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('register_only_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('register_only_account_pool', 'code_url', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('register_only_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'register_only'");
    await ensureColumn('register_only_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('register_only_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('register_only_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('register_only_account_pool', 'storage_state_path', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'session_artifact_path', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'trace_path', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'reason', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('register_only_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('register_only_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('register_only_account_pool', 'sub2api_submitted', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('register_only_account_pool', 'sub2api_submitted_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('register_only_account_pool', 'sub2api_account_id', 'VARCHAR(128) NULL');
    await ensureColumn('register_only_account_pool', 'sub2api_last_error', 'TEXT NULL');
    await ensureColumn('register_only_account_pool', 'sub2api_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('register_only_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('register_only_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('register_only_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('register_only_account_pool', 'idx_register_only_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('register_only_account_pool', 'idx_register_only_account_pool_active', ['is_active', 'id']);
    await ensureIndex('register_only_account_pool', 'idx_register_only_account_pool_export', ['is_active', 'exported', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS sub2_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_type VARCHAR(32) NOT NULL DEFAULT '',
            source_account_id BIGINT UNSIGNED NULL DEFAULT NULL,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT '',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            sub2api_account_id VARCHAR(128) NULL,
            sub2api_submitted_at TIMESTAMP NULL DEFAULT NULL,
            sub2api_last_attempt_at TIMESTAMP NULL DEFAULT NULL,
            sub2api_group_ids VARCHAR(255) NOT NULL DEFAULT '',
            sub2api_name VARCHAR(255) NOT NULL DEFAULT '',
            sub2api_priority INT NOT NULL DEFAULT 0,
            sub2api_concurrency INT NOT NULL DEFAULT 0,
            oauth_mode VARCHAR(32) NOT NULL DEFAULT '',
            phone_number VARCHAR(64) NOT NULL DEFAULT '',
            proxy_source VARCHAR(128) NOT NULL DEFAULT '',
            proxy_reused TINYINT(1) NOT NULL DEFAULT 0,
            fingerprint_id VARCHAR(128) NOT NULL DEFAULT '',
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_sub2_account_pool_email (email),
            KEY idx_sub2_account_pool_source (source_pool_type, source_account_id),
            KEY idx_sub2_account_pool_source_email (source_pool_email_id),
            KEY idx_sub2_account_pool_active (is_active, id),
            KEY idx_sub2_account_pool_export (is_active, exported, id),
            KEY idx_sub2_account_pool_submitted (is_active, sub2api_submitted_at, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('sub2_account_pool', 'source_pool_type', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'source_account_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('sub2_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('sub2_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'sub2api_account_id', 'VARCHAR(128) NULL');
    await ensureColumn('sub2_account_pool', 'sub2api_submitted_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'sub2api_last_attempt_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'sub2api_group_ids', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'sub2api_name', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'sub2api_priority', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'sub2api_concurrency', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'oauth_mode', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'phone_number', "VARCHAR(64) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'proxy_source', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'proxy_reused', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'fingerprint_id', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('sub2_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub2_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub2_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('sub2_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('sub2_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_source', ['source_pool_type', 'source_account_id']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_source_email', ['source_pool_email_id']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_active', ['is_active', 'id']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_active_source_email', ['is_active', 'source_pool_email_id']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_active_email', ['is_active', 'email']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_export', ['is_active', 'exported', 'id']);
    await ensureIndex('sub2_account_pool', 'idx_sub2_account_pool_submitted', ['is_active', 'sub2api_submitted_at', 'id']);

    await runExecute(
        `CREATE TABLE IF NOT EXISTS sub_account_session_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_account_id BIGINT UNSIGNED NULL DEFAULT NULL,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'monthly',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 0,
            login_verified TINYINT(1) NOT NULL DEFAULT 1,
            session_json LONGTEXT NULL,
            access_token LONGTEXT NULL,
            access_token_issued_at TIMESTAMP NULL DEFAULT NULL,
            access_token_expires_at TIMESTAMP NULL DEFAULT NULL,
            storage_state_path TEXT NULL,
            session_artifact_path TEXT NULL,
            proxy_source VARCHAR(128) NOT NULL DEFAULT '',
            proxy_reused TINYINT(1) NOT NULL DEFAULT 0,
            fingerprint_id VARCHAR(128) NOT NULL DEFAULT '',
            status VARCHAR(16) NOT NULL DEFAULT 'active',
            last_error TEXT NULL,
            fetched_at TIMESTAMP NULL DEFAULT NULL,
            exported_session TINYINT(1) NOT NULL DEFAULT 0,
            exported_session_at TIMESTAMP NULL DEFAULT NULL,
            exported_at TINYINT(1) NOT NULL DEFAULT 0,
            exported_at_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_sub_account_session_pool_email (email),
            KEY idx_sub_account_session_pool_source (source_account_id, source_pool_email_id),
            KEY idx_sub_account_session_pool_source_email (source_pool_email_id),
            KEY idx_sub_account_session_pool_active (is_active, id),
            KEY idx_sub_account_session_pool_export_session (is_active, exported_session, id),
            KEY idx_sub_account_session_pool_export_at (is_active, exported_at, id),
            KEY idx_sub_account_session_pool_fetched (is_active, fetched_at, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('sub_account_session_pool', 'source_account_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('sub_account_session_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('sub_account_session_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('sub_account_session_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'monthly'");
    await ensureColumn('sub_account_session_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_session_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('sub_account_session_pool', 'session_json', 'LONGTEXT NULL');
    await ensureColumn('sub_account_session_pool', 'access_token', 'LONGTEXT NULL');
    await ensureColumn('sub_account_session_pool', 'access_token_issued_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'access_token_expires_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'storage_state_path', 'TEXT NULL');
    await ensureColumn('sub_account_session_pool', 'session_artifact_path', 'TEXT NULL');
    await ensureColumn('sub_account_session_pool', 'proxy_source', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('sub_account_session_pool', 'proxy_reused', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_session_pool', 'fingerprint_id', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('sub_account_session_pool', 'status', "VARCHAR(16) NOT NULL DEFAULT 'active'");
    await ensureColumn('sub_account_session_pool', 'last_error', 'TEXT NULL');
    await ensureColumn('sub_account_session_pool', 'fetched_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'exported_session', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_session_pool', 'exported_session_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'exported_at', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('sub_account_session_pool', 'exported_at_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('sub_account_session_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('sub_account_session_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('sub_account_session_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_source', ['source_account_id', 'source_pool_email_id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_source_email', ['source_pool_email_id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_active', ['is_active', 'id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_active_source_account', ['is_active', 'source_account_id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_active_source_email', ['is_active', 'source_pool_email_id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_active_email', ['is_active', 'email']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_export_session', ['is_active', 'exported_session', 'id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_export_at', ['is_active', 'exported_at', 'id']);
    await ensureIndex('sub_account_session_pool', 'idx_sub_account_session_pool_fetched', ['is_active', 'fetched_at', 'id']);

    await runExecute(
        `UPDATE sub_account_pool sap
            JOIN sub_account_session_pool sess
              ON sess.is_active = 1
             AND (
                    sess.source_account_id = sap.id
                 OR sess.source_pool_email_id = sap.source_pool_email_id
                 OR LOWER(sess.email) = LOWER(sap.email)
             )
            SET sap.session_fetched = 1,
                sap.session_fetched_at = COALESCE(sess.fetched_at, sap.session_fetched_at, CURRENT_TIMESTAMP),
                sap.session_fetch_last_error = '',
                sap.session_fetch_last_attempt_at = COALESCE(sap.session_fetch_last_attempt_at, sess.fetched_at, CURRENT_TIMESTAMP),
                sap.updated_at = CURRENT_TIMESTAMP`
    );

    await runExecute(
        `CREATE TABLE IF NOT EXISTS mother_account_pool (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source_pool_email_id BIGINT UNSIGNED NULL DEFAULT NULL,
            email VARCHAR(255) NOT NULL,
            password VARCHAR(255) NOT NULL DEFAULT '',
            mfa_link TEXT NULL,
            usage_limit_type VARCHAR(16) NOT NULL DEFAULT 'weekly',
            usage_limit_marked TINYINT(1) NOT NULL DEFAULT 1,
            login_verified TINYINT(1) NOT NULL DEFAULT 0,
            source_registered_at TIMESTAMP NULL DEFAULT NULL,
            exported TINYINT(1) NOT NULL DEFAULT 0,
            exported_at TIMESTAMP NULL DEFAULT NULL,
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uniq_mother_account_pool_email (email),
            KEY idx_mother_account_pool_source (source_pool_email_id),
            KEY idx_mother_account_pool_source_active (source_pool_email_id, is_active),
            KEY idx_mother_account_pool_export (is_active, exported, id)
         ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
    );
    await ensureColumn('mother_account_pool', 'source_pool_email_id', 'BIGINT UNSIGNED NULL DEFAULT NULL');
    await ensureColumn('mother_account_pool', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('mother_account_pool', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('mother_account_pool', 'mfa_link', 'TEXT NULL');
    await ensureColumn('mother_account_pool', 'usage_limit_type', "VARCHAR(16) NOT NULL DEFAULT 'weekly'");
    await ensureColumn('mother_account_pool', 'usage_limit_marked', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('mother_account_pool', 'login_verified', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('mother_account_pool', 'source_registered_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('mother_account_pool', 'exported', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('mother_account_pool', 'exported_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('mother_account_pool', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('mother_account_pool', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('mother_account_pool', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('mother_account_pool', 'idx_mother_account_pool_source', ['source_pool_email_id']);
    await ensureIndex('mother_account_pool', 'idx_mother_account_pool_source_active', ['source_pool_email_id', 'is_active']);
    await ensureIndex('mother_account_pool', 'idx_mother_account_pool_export', ['is_active', 'exported', 'id']);

    await ensureColumn('product_assets', 'imap_key', 'VARCHAR(64) NULL');
    await ensureColumn('product_assets', 'claimed_cdk', 'VARCHAR(32) NULL');
    await ensureColumn('product_assets', 'token', 'TEXT NULL');
    await ensureColumn('product_assets', 'refresh_token', 'TEXT NULL');
    await ensureColumn('product_assets', 'session_token', 'TEXT NULL');
    await ensureColumn('product_assets', 'account_id', 'VARCHAR(128) NULL');
    await ensureColumn('product_assets', 'token_issued_at', 'BIGINT NULL');
    await ensureColumn('product_assets', 'token_expires_at', 'BIGINT NULL');
    await ensureColumn('product_assets', 'session_file_path', 'VARCHAR(512) NULL');
    await ensureColumn('product_assets', 'file_path', 'VARCHAR(512) NULL');
    await ensureColumn('product_assets', 'status', "VARCHAR(32) NOT NULL DEFAULT '正常'");
    await ensureColumn('product_assets', 'plus_confirmed', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('product_assets', 'is_active', 'TINYINT(1) NOT NULL DEFAULT 1');
    await ensureColumn('product_assets', 'shipped', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('product_assets', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('product_assets', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await runExecute(
        `UPDATE product_assets
         SET status = '待协议'
         WHERE status = '正常'
           AND COALESCE(TRIM(file_path), '') = ''
           AND COALESCE(shipped, 0) = 0`
    );

    await ensureColumn('product_account_candidates', 'email', 'VARCHAR(255) NOT NULL');
    await ensureColumn('product_account_candidates', 'password', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'access_token', 'MEDIUMTEXT NULL');
    await ensureColumn('product_account_candidates', 'session_json', 'MEDIUMTEXT NULL');
    await ensureColumn('product_account_candidates', 'session_artifact_path', "VARCHAR(512) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'prebuilt_paypal_url', 'TEXT NULL');
    await ensureColumn('product_account_candidates', 'email_source', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'pool_email_id', 'BIGINT UNSIGNED NOT NULL DEFAULT 0');
    await ensureColumn('product_account_candidates', 'pool_email', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'pool_email_api_url', 'TEXT NULL');
    await ensureColumn('product_account_candidates', 'inbox_jwt', 'TEXT NULL');
    await ensureColumn('product_account_candidates', 'inbox_api_base', "VARCHAR(512) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'cloudmail_enabled', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('product_account_candidates', 'status', "VARCHAR(32) NOT NULL DEFAULT 'prepared'");
    await ensureColumn('product_account_candidates', 'reserved_by', "VARCHAR(128) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'reserved_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('product_account_candidates', 'used_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('product_account_candidates', 'expires_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('product_account_candidates', 'attempt_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('product_account_candidates', 'last_error', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('product_account_candidates', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('product_account_candidates', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');

    await ensureColumn('runtime_resource_scores', 'resource_type', 'VARCHAR(32) NOT NULL');
    await ensureColumn('runtime_resource_scores', 'resource_key', 'VARCHAR(255) NOT NULL');
    await ensureColumn('runtime_resource_scores', 'resource_label', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('runtime_resource_scores', 'success_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('runtime_resource_scores', 'failure_count', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('runtime_resource_scores', 'last_outcome', "VARCHAR(32) NOT NULL DEFAULT ''");
    await ensureColumn('runtime_resource_scores', 'last_reason', "VARCHAR(255) NOT NULL DEFAULT ''");
    await ensureColumn('runtime_resource_scores', 'score', 'INT NOT NULL DEFAULT 0');
    await ensureColumn('runtime_resource_scores', 'cooldown_until', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'in_use', 'TINYINT(1) NOT NULL DEFAULT 0');
    await ensureColumn('runtime_resource_scores', 'locked_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'locked_by', 'VARCHAR(128) NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'last_reserved_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'last_success_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'last_failure_at', 'TIMESTAMP NULL DEFAULT NULL');
    await ensureColumn('runtime_resource_scores', 'created_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP');
    await ensureColumn('runtime_resource_scores', 'updated_at', 'TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
    await ensureIndex('runtime_resource_scores', 'idx_runtime_resource_scores_lock', ['resource_type', 'in_use', 'locked_at', 'cooldown_until']);

}

async function syncPoolEmailProductSuccessFlags() {
    await runExecute(
        `UPDATE pool_emails pe
         INNER JOIN product_assets p
            ON LOWER(p.email) = LOWER(pe.email)
           AND COALESCE(p.plus_confirmed, 0) = 1
         SET pe.product_success = 1,
             pe.product_success_at = COALESCE(pe.product_success_at, p.created_at, CURRENT_TIMESTAMP),
             pe.in_use = 0,
             pe.locked_at = NULL,
             pe.locked_by = NULL
         WHERE pe.product_success = 0`
    );
}

async function syncProductPlusConfirmedFlags() {
    await runExecute(
        `UPDATE product_assets
         SET plus_confirmed = 1
         WHERE COALESCE(plus_confirmed, 0) = 0
           AND status = '待协议'`
    );
    await runExecute(
        `UPDATE product_assets p
         INNER JOIN pool_emails pe
            ON LOWER(pe.email) = LOWER(p.email)
           AND pe.product_success = 1
         SET p.plus_confirmed = 1
         WHERE COALESCE(p.plus_confirmed, 0) = 0`
    );
    const rows = await runQuery(
        `SELECT config_value
         FROM app_config
         WHERE config_key = 'product_plus_confirmed_legacy_backfill_done'
         LIMIT 1`
    );
    if (String(rows[0]?.config_value || '') !== '1') {
        await runExecute(
            `UPDATE product_assets
             SET plus_confirmed = 1
             WHERE COALESCE(plus_confirmed, 0) = 0
               AND status = '正常'
               AND COALESCE(TRIM(file_path), '') <> ''`
        );
        await setAppConfigValue('product_plus_confirmed_legacy_backfill_done', '1');
    }
}

function normalizeProductAccountCandidateRow(row) {
    if (!row) {
        return null;
    }
    return {
        id: Number(row.id || 0),
        email: String(row.email || ''),
        password: String(row.password || ''),
        accessToken: String(row.access_token || ''),
        sessionJson: String(row.session_json || ''),
        sessionArtifactPath: String(row.session_artifact_path || ''),
        prebuiltPayPalUrl: String(row.prebuilt_paypal_url || ''),
        emailSource: String(row.email_source || ''),
        poolEmailId: Number(row.pool_email_id || 0),
        poolEmail: String(row.pool_email || ''),
        poolEmailApiUrl: String(row.pool_email_api_url || ''),
        inboxJwt: String(row.inbox_jwt || ''),
        inboxApiBase: String(row.inbox_api_base || ''),
        cloudmailEnabled: Boolean(Number(row.cloudmail_enabled || 0)),
        status: String(row.status || ''),
        reservedBy: String(row.reserved_by || ''),
        reservedAt: row.reserved_at || null,
        usedAt: row.used_at || null,
        expiresAt: row.expires_at || null,
        attemptCount: Number(row.attempt_count || 0),
        lastError: String(row.last_error || ''),
        createdAt: row.created_at || null,
        updatedAt: row.updated_at || null
    };
}

async function upsertProductAccountCandidate(candidate = {}) {
    const email = String(candidate.email || '').trim().toLowerCase();
    if (!email) {
        throw new Error('候选账号缺少 email');
    }
    const expiresAt = candidate.expiresAt
        ? new Date(candidate.expiresAt)
        : new Date(Date.now() + Math.max(5 * 60 * 1000, Number(process.env.PRODUCT_CANDIDATE_TTL_MS || 20 * 60 * 1000) || 20 * 60 * 1000));
    await runExecute(
        `INSERT INTO product_account_candidates
            (email, password, access_token, session_json, session_artifact_path, prebuilt_paypal_url, email_source,
             pool_email_id, pool_email, pool_email_api_url, inbox_jwt, inbox_api_base,
             cloudmail_enabled, status, reserved_by, reserved_at, used_at, expires_at,
             attempt_count, last_error)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'prepared', '', NULL, NULL, ?, 0, '')
         ON DUPLICATE KEY UPDATE
             password = VALUES(password),
             access_token = VALUES(access_token),
             session_json = VALUES(session_json),
             session_artifact_path = VALUES(session_artifact_path),
             prebuilt_paypal_url = VALUES(prebuilt_paypal_url),
             email_source = VALUES(email_source),
             pool_email_id = VALUES(pool_email_id),
             pool_email = VALUES(pool_email),
             pool_email_api_url = VALUES(pool_email_api_url),
             inbox_jwt = VALUES(inbox_jwt),
             inbox_api_base = VALUES(inbox_api_base),
             cloudmail_enabled = VALUES(cloudmail_enabled),
             status = 'prepared',
             reserved_by = '',
             reserved_at = NULL,
             used_at = NULL,
             expires_at = VALUES(expires_at),
             attempt_count = 0,
             last_error = ''`,
        [
            email,
            String(candidate.password || ''),
            String(candidate.accessToken || candidate.access_token || ''),
            typeof candidate.sessionJson === 'string'
                ? candidate.sessionJson
                : JSON.stringify(candidate.sessionData || candidate.session || candidate.session_json || {}),
            String(candidate.sessionArtifactPath || candidate.session_artifact_path || ''),
            String(candidate.prebuiltPayPalUrl || candidate.prebuilt_paypal_url || ''),
            String(candidate.emailSource || candidate.email_source || ''),
            Number(candidate.poolEmailId || candidate.pool_email_id || 0) || 0,
            String(candidate.poolEmail || candidate.pool_email || ''),
            String(candidate.poolEmailApiUrl || candidate.pool_email_api_url || ''),
            String(candidate.inboxJwt || candidate.inbox_jwt || ''),
            String(candidate.inboxApiBase || candidate.inbox_api_base || ''),
            candidate.cloudmailEnabled || candidate.cloudmail_enabled ? 1 : 0,
            expiresAt
        ]
    );
    const rows = await runQuery(
        `SELECT *
         FROM product_account_candidates
         WHERE email = ?
         LIMIT 1`,
        [email]
    );
    return normalizeProductAccountCandidateRow(rows[0]);
}

async function getProductAccountCandidateStats() {
    const rows = await runQuery(
        `SELECT
            COUNT(*) AS total,
            COALESCE(SUM(
                status = 'prepared'
                AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
                AND COALESCE(access_token, '') <> ''
                AND COALESCE(prebuilt_paypal_url, '') <> ''
            ), 0) AS prepared,
            COALESCE(SUM(status = 'prepared' AND expires_at IS NOT NULL AND expires_at <= CURRENT_TIMESTAMP), 0) AS expired,
            COALESCE(SUM(status = 'reserved'), 0) AS reserved,
            COALESCE(SUM(status = 'used'), 0) AS used,
            COALESCE(SUM(status = 'failed'), 0) AS failed,
            COALESCE(SUM(status = 'prepared' AND last_error LIKE 'payment-transient:%'), 0) AS payment_transient,
            COALESCE(SUM(status = 'failed' AND (
                last_error LIKE '%AMOUNT_VALIDATION_FAILED%'
                OR last_error LIKE '%0 元资格%'
                OR last_error LIKE '%无 0 元资格%'
                OR last_error LIKE '%no_promo%'
            )), 0) AS no_promo
         FROM product_account_candidates`
    );
    const row = rows[0] || {};
    return {
        total: Number(row.total || 0),
        prepared: Number(row.prepared || 0),
        expired: Number(row.expired || 0),
        reserved: Number(row.reserved || 0),
        used: Number(row.used || 0),
        failed: Number(row.failed || 0),
        paymentTransient: Number(row.payment_transient || 0),
        noPromo: Number(row.no_promo || 0)
    };
}

async function getProductStockStats(options = {}) {
    const pendingCreditTtlMs = Math.max(
        60 * 1000,
        Number(options.pendingCreditTtlMs || process.env.PRODUCT_STOCK_PENDING_CREDIT_TTL_MS || 30 * 60 * 1000) || 30 * 60 * 1000
    );
    const stockCountingMode = normalizeProductStockCountingMode(
        options.stockCountingMode
        || options.stock_counting_mode
        || process.env.PRODUCT_STOCK_COUNTING_MODE
        || 'balanced'
    );
    const pendingCreditSince = new Date(Date.now() - pendingCreditTtlMs);
    const rows = await runQuery(
        `SELECT
            COUNT(*) AS total,
            COALESCE(SUM(COALESCE(plus_confirmed, 0) = 1 AND COALESCE(is_active, 1) = 1 AND COALESCE(shipped, 0) = 0), 0) AS plus_confirmed,
            COALESCE(SUM(COALESCE(plus_confirmed, 0) = 1 AND status = '正常' AND COALESCE(TRIM(file_path), '') <> '' AND COALESCE(is_active, 1) = 1 AND COALESCE(shipped, 0) = 0), 0) AS ready,
            COALESCE(SUM(COALESCE(plus_confirmed, 0) = 1 AND status = '待协议' AND COALESCE(is_active, 1) = 1 AND COALESCE(shipped, 0) = 0), 0) AS pending_protocol,
            COALESCE(SUM(COALESCE(plus_confirmed, 0) = 1 AND status = '待协议' AND COALESCE(is_active, 1) = 1 AND COALESCE(shipped, 0) = 0 AND created_at >= ?), 0) AS pending_protocol_recent,
            COALESCE(SUM(status = '封禁'), 0) AS disabled,
            COALESCE(SUM(COALESCE(shipped, 0) = 1), 0) AS shipped
         FROM product_assets`,
        [pendingCreditSince]
    );
    const row = rows[0] || {};
    const pendingProtocol = Number(row.pending_protocol || 0);
    const pendingProtocolRecent = Number(row.pending_protocol_recent || 0);
    const pendingProtocolCredited = stockCountingMode === 'strict'
        ? 0
        : (stockCountingMode === 'loose' ? pendingProtocol : pendingProtocolRecent);
    return {
        total: Number(row.total || 0),
        plusConfirmed: Number(row.plus_confirmed || 0),
        ready: Number(row.ready || 0),
        pendingProtocol,
        pendingProtocolRecent,
        pendingProtocolCredited,
        disabled: Number(row.disabled || 0),
        shipped: Number(row.shipped || 0),
        pendingCreditTtlMs,
        stockCountingMode
    };
}

async function reserveProductAccountCandidate(ownerKey, options = {}) {
    const owner = String(ownerKey || '').trim().slice(0, 128);
    if (!owner) {
        throw new Error('候选账号预留缺少 ownerKey');
    }
    const excludedCandidateIds = [...new Set(
        (Array.isArray(options.excludedCandidateIds || options.excluded_candidate_ids)
            ? (options.excludedCandidateIds || options.excluded_candidate_ids)
            : [])
            .map((id) => Number(id))
            .filter((id) => Number.isInteger(id) && id > 0)
    )];
    const excludedSql = excludedCandidateIds.length
        ? ` AND id NOT IN (${excludedCandidateIds.map(() => '?').join(', ')})`
        : '';
    const now = new Date();
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT *
             FROM product_account_candidates
             WHERE status = 'prepared'
               AND (expires_at IS NULL OR expires_at > ?)
               AND COALESCE(access_token, '') <> ''
               AND COALESCE(prebuilt_paypal_url, '') <> ''
               ${excludedSql}
             ORDER BY id ASC
             LIMIT 1
             FOR UPDATE`,
            [now, ...excludedCandidateIds],
            { connection }
        );
        const row = rows[0];
        if (!row) {
            return null;
        }
        await runExecute(
            `UPDATE product_account_candidates
             SET status = 'reserved',
                 reserved_by = ?,
                 reserved_at = ?,
                 attempt_count = attempt_count + 1
             WHERE id = ?`,
            [owner, now, row.id],
            { connection }
        );
        return normalizeProductAccountCandidateRow({
            ...row,
            status: 'reserved',
            reserved_by: owner,
            reserved_at: now,
            attempt_count: Number(row.attempt_count || 0) + 1
        });
    });
}

async function markProductAccountCandidateUsed(candidateId) {
    const id = Number(candidateId || 0);
    if (!id) {
        return false;
    }
    const result = await runExecute(
        `UPDATE product_account_candidates
         SET status = 'used',
             used_at = CURRENT_TIMESTAMP,
             reserved_by = '',
             reserved_at = NULL
         WHERE id = ?`,
        [id]
    );
    return Number(result.affectedRows || 0) > 0;
}

async function releaseProductAccountCandidate(candidateId, options = {}) {
    const id = Number(candidateId || 0);
    if (!id) {
        return false;
    }
    const failed = Boolean(options.failed);
    const nextStatus = failed ? 'failed' : 'prepared';
    const failureCode = String(options.failureCode || options.failure_code || '').trim();
    const lastError = options.error
        ? `${failureCode ? `${failureCode}: ` : ''}${String(options.error)}`
        : null;
    const result = await runExecute(
        `UPDATE product_account_candidates
         SET status = ?,
             reserved_by = '',
             reserved_at = NULL,
             last_error = COALESCE(?, last_error)
         WHERE id = ?`,
        [
            nextStatus,
            lastError ? lastError.slice(0, 255) : null,
            id
        ]
    );
    return Number(result.affectedRows || 0) > 0;
}

function normalizeRuntimeResourceScoreInput(input = {}) {
    const resourceType = String(input.resourceType || input.resource_type || '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '_')
        .slice(0, 32);
    const resourceKey = String(input.resourceKey || input.resource_key || '')
        .trim()
        .slice(0, 255);
    if (!resourceType || !resourceKey) {
        return null;
    }

    const outcomeRaw = String(input.outcome || '').trim().toLowerCase();
    const outcome = outcomeRaw === 'success' ? 'success' : 'failure';
    const cooldownMs = Math.max(0, Number(input.cooldownMs || input.cooldown_ms || 0) || 0);
    const rawScoreDelta = input.scoreDelta ?? input.score_delta;
    const scoreDelta = Number.isFinite(Number(rawScoreDelta))
        ? Number(rawScoreDelta)
        : (outcome === 'success' ? 5 : -10);

    return {
        resourceType,
        resourceKey,
        resourceLabel: String(input.resourceLabel || input.resource_label || '').trim().slice(0, 255),
        outcome,
        reason: String(input.reason || '').trim().slice(0, 255),
        cooldownUntil: outcome === 'failure' && cooldownMs > 0
            ? new Date(Date.now() + cooldownMs)
            : null,
        scoreDelta: Math.max(-100, Math.min(100, Math.round(scoreDelta)))
    };
}

function normalizeRuntimeResourceScoreRow(row) {
    if (!row) {
        return null;
    }
    return {
        id: Number(row.id || 0),
        resourceType: String(row.resource_type || ''),
        resourceKey: String(row.resource_key || ''),
        resourceLabel: String(row.resource_label || ''),
        successCount: Number(row.success_count || 0),
        failureCount: Number(row.failure_count || 0),
        lastOutcome: String(row.last_outcome || ''),
        lastReason: String(row.last_reason || ''),
        score: Number(row.score || 0),
        cooldownUntil: row.cooldown_until || null,
        lastSuccessAt: row.last_success_at || null,
        lastFailureAt: row.last_failure_at || null,
        createdAt: row.created_at || null,
        updatedAt: row.updated_at || null
    };
}

async function recordRuntimeResourceOutcome(input = {}) {
    const normalized = normalizeRuntimeResourceScoreInput(input);
    if (!normalized) {
        return null;
    }

    const successCount = normalized.outcome === 'success' ? 1 : 0;
    const failureCount = normalized.outcome === 'failure' ? 1 : 0;
    const now = new Date();
    await runExecute(
        `INSERT INTO runtime_resource_scores
            (resource_type, resource_key, resource_label, success_count, failure_count,
             last_outcome, last_reason, score, cooldown_until, last_success_at, last_failure_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
             resource_label = IF(VALUES(resource_label) <> '', VALUES(resource_label), resource_label),
             success_count = success_count + VALUES(success_count),
             failure_count = failure_count + VALUES(failure_count),
             last_outcome = VALUES(last_outcome),
             last_reason = VALUES(last_reason),
             score = GREATEST(-100, LEAST(100, score + VALUES(score))),
             cooldown_until = CASE
                 WHEN VALUES(last_outcome) = 'success' THEN NULL
                 WHEN VALUES(cooldown_until) IS NOT NULL THEN VALUES(cooldown_until)
                 ELSE cooldown_until
             END,
             last_success_at = COALESCE(VALUES(last_success_at), last_success_at),
             last_failure_at = COALESCE(VALUES(last_failure_at), last_failure_at)`,
        [
            normalized.resourceType,
            normalized.resourceKey,
            normalized.resourceLabel,
            successCount,
            failureCount,
            normalized.outcome,
            normalized.reason,
            normalized.scoreDelta,
            normalized.cooldownUntil,
            normalized.outcome === 'success' ? now : null,
            normalized.outcome === 'failure' ? now : null
        ]
    );

    const rows = await runQuery(
        `SELECT *
         FROM runtime_resource_scores
         WHERE resource_type = ?
           AND resource_key = ?
         LIMIT 1`,
        [normalized.resourceType, normalized.resourceKey]
    );
    return normalizeRuntimeResourceScoreRow(rows[0]);
}

async function getRuntimeResourceCooldown(resourceType, resourceKey) {
    const normalized = normalizeRuntimeResourceScoreInput({
        resourceType,
        resourceKey,
        outcome: 'failure'
    });
    if (!normalized) {
        return null;
    }
    const rows = await runQuery(
        `SELECT *
         FROM runtime_resource_scores
         WHERE resource_type = ?
           AND resource_key = ?
           AND cooldown_until IS NOT NULL
           AND cooldown_until > CURRENT_TIMESTAMP
         LIMIT 1`,
        [normalized.resourceType, normalized.resourceKey]
    );
    return normalizeRuntimeResourceScoreRow(rows[0]);
}

async function ensureReady() {
    const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');
    await runQuery(schemaSql);
    await ensureLegacyColumns();
    await pruneTaskEventLogs();
    await syncProductPlusConfirmedFlags();
    await syncPoolEmailProductSuccessFlags();
    await syncWeeklyMotherAccountsToMotherPool();
    await syncMonthlyMotherAccountsToSubPool();
    await syncUnverifiedMotherAccountsToUnverifiedPool();
    await syncUnknownMotherAccountsToUnknownPool();
    await syncMfaPendingAccountsToPendingPool();
    await migrateExistingSub2apiSubmittedAccountsToSub2Pool();
    await syncProductPlusConfirmedFlags();
    await initializeBaseData();
}

function parseAdminProductGenerationTask(row) {
    const cdkCode = String(row?.cdk_code || '');
    let payload = null;

    try {
        payload = row?.raw_output ? JSON.parse(row.raw_output) : null;
    } catch (_) { }

    let targetCount = 0;
    let completedCount = 0;
    let successCount = 0;
    let failedCount = 0;
    let workerCount = 0;
    let aborted = false;
    let lastError = '';

    if (payload && payload.kind === 'admin_product_generation') {
        targetCount = Math.max(0, Number(payload.targetCount) || 0);
        completedCount = Math.max(0, Number(payload.completedCount) || 0);
        successCount = Math.max(0, Number(payload.successCount) || 0);
        failedCount = Math.max(0, Number(payload.failedCount) || 0);
        workerCount = Math.max(0, Number(payload.workerCount) || 0);
        aborted = Boolean(payload.aborted);
        lastError = String(payload.lastError || '').trim();
    }

    if (!targetCount) {
        const match = cdkCode.match(/^ADMIN_PRODUCT_GEN:(\d+)$/);
        targetCount = match ? Math.max(0, Number(match[1]) || 0) : 0;
    }

    completedCount = Math.min(targetCount, completedCount);
    const remainingCount = Math.max(0, targetCount - completedCount);

    return {
        jobKey: String(row?.job_key || ''),
        cdkCode,
        status: String(row?.status || ''),
        targetCount,
        completedCount,
        remainingCount,
        successCount,
        failedCount,
        workerCount,
        aborted,
        lastError
    };
}

function parseProductCandidatePreparationTask(row) {
    const cdkCode = String(row?.cdk_code || '');
    let payload = null;

    try {
        payload = row?.raw_output ? JSON.parse(row.raw_output) : null;
    } catch (_) { }

    let targetCount = 0;
    let preparedCount = 0;
    let failedCount = 0;
    let attemptCount = 0;
    let maxTotalAttempts = 0;
    let aborted = false;
    let lastError = '';

    if (payload && payload.kind === 'product_candidate_preparation') {
        targetCount = Math.max(0, Number(payload.targetCount) || 0);
        preparedCount = Math.max(0, Number(payload.preparedCount) || 0);
        failedCount = Math.max(0, Number(payload.failedCount) || 0);
        attemptCount = Math.max(0, Number(payload.attemptCount) || 0);
        maxTotalAttempts = Math.max(0, Number(payload.maxTotalAttempts) || 0);
        aborted = Boolean(payload.aborted);
        lastError = String(payload.lastError || '').trim();
    }

    if (!targetCount) {
        const match = cdkCode.match(/^PRODUCT_CANDIDATE_PREP:(\d+)$/);
        targetCount = match ? Math.max(0, Number(match[1]) || 0) : 0;
    }

    return {
        jobKey: String(row?.job_key || ''),
        cdkCode,
        status: String(row?.status || ''),
        targetCount,
        preparedCount: Math.min(targetCount || preparedCount, preparedCount),
        failedCount,
        attemptCount,
        maxTotalAttempts,
        aborted,
        lastError
    };
}

function parseProductStockControllerTask(row) {
    const cdkCode = String(row?.cdk_code || '');
    let payload = null;

    try {
        payload = row?.raw_output ? JSON.parse(row.raw_output) : null;
    } catch (_) { }

    let targetReady = 0;
    let readyStock = 0;
    let effectiveReady = 0;
    let candidatePrepared = 0;
    let failureCount = 0;

    if (payload && payload.kind === 'product_stock_controller') {
        targetReady = Math.max(0, Number(payload.targetReady) || 0);
        readyStock = Math.max(0, Number(payload.readyStock) || 0);
        effectiveReady = Math.max(0, Number(payload.effectiveReady) || readyStock);
        candidatePrepared = Math.max(0, Number(payload.candidatePrepared) || 0);
        failureCount = Math.max(0, Number(payload.failureCount) || 0);
    }

    if (!targetReady) {
        const match = cdkCode.match(/^PRODUCT_STOCK_CTL:(\d+)$/);
        targetReady = match ? Math.max(0, Number(match[1]) || 0) : 0;
    }

    return {
        jobKey: String(row?.job_key || ''),
        cdkCode,
        status: String(row?.status || ''),
        targetReady,
        readyStock,
        effectiveReady,
        candidatePrepared,
        failureCount
    };
}

function isResumableProductGenerationTask(task) {
    if (!task || task.remainingCount <= 0 || !task.aborted) {
        return false;
    }

    const message = String(task.lastError || '');
    return message.includes('系统维护中')
        || message.includes('余额不足')
        || message.includes('代理')
        || message.includes('无法获取有效的 Access Token')
        || message.includes('页面仍无法正常显示');
}

async function getResumableAdminProductGeneration() {
    const runningRows = await runQuery(
        `SELECT job_key, cdk_code, raw_output, status
         FROM task_logs
         WHERE status = 'running'
           AND cdk_code LIKE 'ADMIN_PRODUCT_GEN:%'
         ORDER BY created_at DESC, id DESC`
    );

    if (runningRows.length > 0) {
        return null;
    }

    const failedRows = await runQuery(
        `SELECT job_key, cdk_code, raw_output, status
         FROM task_logs
         WHERE status = 'failed'
           AND cdk_code LIKE 'ADMIN_PRODUCT_GEN:%'
         ORDER BY created_at DESC, id DESC
         LIMIT 20`
    );

    for (const row of failedRows) {
        const task = parseAdminProductGenerationTask(row);
        if (isResumableProductGenerationTask(task)) {
            return task;
        }
    }

    return null;
}

async function getAdminData() {
    const adminConfigKeys = [
        'proxy',
        'order_proxy',
        'register_proxy',
        'payment_network_mode',
        'registration_mode',
        'browser_headful',
        'max_concurrent_activations',
        'max_background_concurrent',
        'maintenance_mode',
        'maintenance_mode_drain',
        'register_session_addon_mode',
        'mother_batch_registration_mode',
        'prebuild_checkout_link_in_register',
        'order_proxy_expected_country',
        'checkout_billing_country',
        'checkout_billing_currency',
        'checkout_link_kind',
        'paypal_signup_email_strategy',
        'auto_product_protocol_repair',
        'auto_product_protocol_repair_workers',
        'protocol_browser_fallback',
        'pool_email_enabled',
        'pool_email_api_enabled',
        'pool_email_imap_host',
        'pool_email_include_junk',
        'pool_email_master_imap_enabled',
        'pool_email_master_mode',
        'pool_email_master_imap_host',
        'pool_email_master_imap_port',
        'pool_email_master_imap_user',
        'pool_email_master_imap_password',
        'pool_email_master_imap_folder',
        'pool_email_master_imap_latest_n',
        'pool_email_gmail_user',
        'pool_email_gmail_client_id',
        'pool_email_gmail_client_secret',
        'pool_email_gmail_refresh_token',
        'pool_email_gmail_query',
        'pool_email_gmail_watch_topic',
        'pool_email_gmail_pubsub_token',
        'pool_email_gmail_history_id',
        'pool_email_gmail_watch_expiration',
        'pool_email_gmail_last_watch_at',
        'pool_email_gmail_last_push_at',
        'random_email_domain',
        'email_source',
        'inbox_api_base',
        'inbox_email_domain',
        'inbox_email_domains',
        'cloudmail_enabled',
        'cloudmail_base_url',
        'cloudmail_public_token',
        'cloudmail_admin_email',
        'cloudmail_admin_password',
        'cloudmail_domain',
        'cloudmail_subdomain',
        'supplier_warehouse_base_url',
        'supplier_warehouse_username',
        'supplier_warehouse_password',
        'supplier_warehouse_auto_upload',
        'supplier_warehouse_access_token',
        'tiger_sms_api_key',
        'tiger_sms_base_url',
        'tiger_sms_service_code',
        'tiger_sms_country',
        'tiger_sms_max_price',
        'tiger_sms_count',
        'mother_batch_register_count',
        'mother_batch_register_concurrency',
        'mother_batch_auto_request_api',
        'mother_batch_auto_request_api_provider',
        'mother_batch_enable_mfa',
        'mfa_pending_concurrency',
        'unverified_reverify_concurrency',
        'pool_email_api_provider',
        'pool_email_split_count',
        'pool_email_split_mode',
        'pool_email_split_suffix',
        'sub2api_submit_target',
        'sub2api_base_url',
        'sub2api_admin_token',
        'sub2api_admin_auth_type',
        'sub2api_openai_redirect_uri',
        'sub2api_openai_group_ids',
        'sub2api_openai_proxy_id',
        'sub2api_openai_concurrency',
        'sub2api_openai_priority',
        'sub2api_openai_name_prefix',
        'codex2api_base_url',
        'codex2api_admin_secret',
        'codex2api_admin_auth_type',
        'codex2api_openai_redirect_uri',
        'codex2api_openai_name_prefix',
        'cdk_count',
        'cdk_generate_type',
        'product_gen_count',
        'product_candidate_prepare_count',
        'product_protocol_repair_workers',
        'product_select_credential_count',
        'product_candidate_pool_enabled',
        'product_candidate_amount_precheck_enabled',
        'product_stock_controller_mode',
        'product_stock_counting_mode',
        'product_stock_target_ready',
        'product_candidate_target_prepared',
        'product_stock_auto_prepare_candidates',
        'product_stock_auto_generate',
        'product_stock_pending_credit_ttl_ms',
        'smsbower_api_key',
        'smsbower_service_code',
        'smsbower_service_name',
        'smsbower_domain',
        'smsbower_count',
        'smsbower_split_count',
        'smsbower_split_mode',
        'smsbower_split_suffix',
        'smsbower_max_price',
        'gmailnator_api_key',
        'gmailnator_host',
        'gmailnator_types',
        'gmailnator_count',
        'gmailnator_split_count',
        'gmailnator_split_mode',
        'gmailnator_split_suffix',
        'mail_gateway_base_url',
        'mail_gateway_api_key',
        'mail_gateway_provider',
        'mail_gateway_mode',
        'mail_gateway_count',
        'mail_gateway_split_count',
        'mail_gateway_split_mode',
        'mail_gateway_split_suffix'
    ];
    const poolEmailOverviewQuery = buildPoolEmailListWhere({ status: 'all' });
    const excludeSub2PoolSql = (alias) => `NOT EXISTS (
               SELECT 1
                 FROM sub2_account_pool sub2_filter
                WHERE sub2_filter.is_active = 1
                  AND (sub2_filter.source_pool_email_id = ${alias}.source_pool_email_id OR LOWER(sub2_filter.email) = LOWER(${alias}.email))
                LIMIT 1
           )`;
    const [configRows, phoneRows, cardRows, logRows, statsRows, cdkStatsRows, accountPoolStatsRows] = await Promise.all([
        runQuery(
            `SELECT config_key, config_value
             FROM app_config
             WHERE config_key IN (${adminConfigKeys.map(() => '?').join(', ')})`,
            adminConfigKeys
        ),
        runQuery(
            `SELECT phone, sms_api_key, usage_count, success_count, sms_no_code_count, paypal_rejected_count, is_active, status
             FROM phone_assets
             ORDER BY sort_order ASC, id ASC`
        ),
        runQuery(
            `SELECT card_number, card_expiry, card_cvc,
                    card_holder_name, billing_address, billing_city, billing_state, billing_zip, billing_country,
                    usage_count, success_count, is_active, status
             FROM card_assets
             ORDER BY sort_order ASC, id ASC`
        ),
        runQuery(
            `SELECT l.job_key, l.display_time, l.token_preview, l.cdk_code, l.phone, l.card_last4, l.status, l.message, l.progress, l.raw_output, c.type AS cdk_type
             FROM task_logs l
             LEFT JOIN cdk_codes c ON l.cdk_code = c.cdk_code
             WHERE NOT (
                l.cdk_code LIKE 'PRODUCT_PROTOCOL_AUTO:%'
                OR l.raw_output LIKE '%"automatic":true%'
             )
             ORDER BY l.created_at DESC, l.id DESC
             LIMIT 200`
        ),
        runQuery(
            `SELECT
                COUNT(*) AS total,
                COALESCE(SUM(status = 'success'), 0) AS success,
                COALESCE(SUM(status IN ('failed', 'card_invalid')), 0) AS failed
             FROM task_logs
             WHERE NOT (
                cdk_code LIKE 'PRODUCT_PROTOCOL_AUTO:%'
                OR raw_output LIKE '%"automatic":true%'
             )`
        ),
        runQuery(
            `SELECT
                COUNT(*) AS total,
                COALESCE(SUM(used_at IS NOT NULL), 0) AS used_count,
                COALESCE(SUM(used_at IS NULL), 0) AS unused_count
             FROM cdk_codes
             WHERE is_active = 1`
        ),
        runQuery(
            `SELECT
                (SELECT COUNT(*)
                   FROM pool_emails pe
                  WHERE ${poolEmailOverviewQuery.whereSql}) AS pool_email_total,
                (SELECT COUNT(*)
                   FROM mother_account_pool ma
                  WHERE ma.is_active = 1
                    AND ${excludeSub2PoolSql('ma')}) AS mother_account_total,
                (SELECT COUNT(*)
                   FROM sub_account_pool sa
                  WHERE sa.is_active = 1
                    AND ${excludeSub2PoolSql('sa')}) AS sub_account_total,
                (SELECT COUNT(*)
                   FROM mfa_pending_account_pool mpa
                  WHERE mpa.is_active = 1
                    AND ${excludeSub2PoolSql('mpa')}) AS mfa_pending_account_total,
                (SELECT COUNT(*)
                   FROM register_only_account_pool ro
                  WHERE ro.is_active = 1
                    AND ${excludeSub2PoolSql('ro')}) AS register_only_account_total,
                (SELECT COUNT(*)
                   FROM unverified_account_pool ua
                  WHERE ua.is_active = 1
                    AND ${excludeSub2PoolSql('ua')}) AS unverified_account_total,
                (SELECT COUNT(*)
                   FROM unknown_account_pool uk
                  WHERE uk.is_active = 1
                    AND ${excludeSub2PoolSql('uk')}) AS unknown_account_total,
                (SELECT COUNT(*)
                   FROM sub2_account_pool s2
                  WHERE s2.is_active = 1) AS sub2_account_total,
                (SELECT COUNT(*)
                   FROM sub_account_session_pool sess
                  WHERE sess.is_active = 1) AS sub_account_session_total`,
            poolEmailOverviewQuery.params
        )
    ]);

    const stats = statsRows[0] || {};
    const cdkStats = cdkStatsRows[0] || {};
    const accountPoolStats = accountPoolStatsRows[0] || {};
    const configMap = Object.fromEntries(configRows.map((row) => [row.config_key, row.config_value]));
    const productPendingRows = await runQuery(
        `SELECT cdk_code, raw_output
         FROM task_logs
         WHERE status = 'running'
           AND cdk_code LIKE 'ADMIN_PRODUCT_GEN:%'`
    );
    const productStockControllerRows = await runQuery(
        `SELECT job_key, message, progress, raw_output, cdk_code
         FROM task_logs
         WHERE status = 'running'
           AND cdk_code LIKE 'PRODUCT_STOCK_CTL:%'
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );

    const productPendingTotal = productPendingRows.reduce((sum, row) => {
        const task = parseAdminProductGenerationTask(row);
        return sum + task.remainingCount;
    }, 0);
    const resumableTask = await getResumableAdminProductGeneration();
    const candidateStats = await getProductAccountCandidateStats();
    const pendingCreditTtlMs = Math.max(
        60 * 1000,
        Number(configMap.product_stock_pending_credit_ttl_ms || process.env.PRODUCT_STOCK_PENDING_CREDIT_TTL_MS || 30 * 60 * 1000) || 30 * 60 * 1000
    );
    const stockCountingMode = normalizeProductStockCountingMode(configMap.product_stock_counting_mode || process.env.PRODUCT_STOCK_COUNTING_MODE || 'balanced');
    const stockStats = await getProductStockStats({ pendingCreditTtlMs, stockCountingMode });
    const stockTargetReady = Math.max(0, Number(configMap.product_stock_target_ready || process.env.PRODUCT_STOCK_TARGET_READY || 0) || 0);
    const candidateTargetPreparedRaw = configMap.product_candidate_target_prepared ?? process.env.PRODUCT_CANDIDATE_TARGET_PREPARED ?? '3';
    const candidateTargetPreparedParsed = Number(candidateTargetPreparedRaw);
    const candidateTargetPrepared = Number.isFinite(candidateTargetPreparedParsed)
        ? Math.max(0, candidateTargetPreparedParsed)
        : 3;
    const stockEffectiveReady = stockStats.ready + stockStats.pendingProtocolCredited;
    const productStockController = productStockControllerRows[0] || null;
    const accountPoolTotal = Number(accountPoolStats.mother_account_total || 0)
        + Number(accountPoolStats.sub_account_total || 0)
        + Number(accountPoolStats.mfa_pending_account_total || 0)
        + Number(accountPoolStats.register_only_account_total || 0)
        + Number(accountPoolStats.unverified_account_total || 0)
        + Number(accountPoolStats.unknown_account_total || 0)
        + Number(accountPoolStats.sub2_account_total || 0)
        + Number(accountPoolStats.sub_account_session_total || 0);

    return {
        config: {
            proxy: configMap.proxy || '',
            order_proxy: configMap.order_proxy || '',
            register_proxy: configMap.register_proxy || '',
            payment_network_mode: normalizePaymentNetworkMode(configMap.payment_network_mode, configMap.proxy || ''),
            registration_mode: ['browser', 'http'].includes(String(configMap.registration_mode || '').toLowerCase())
                ? String(configMap.registration_mode).toLowerCase()
                : 'browser',
            browser_headful: String(configMap.browser_headful || process.env.HEADFUL || '0') === '1',
            max_concurrent_activations: Math.max(1, Number(configMap.max_concurrent_activations || 1)),
            max_background_concurrent: Math.max(1, Number(configMap.max_background_concurrent || 1)),
            maintenance_mode: String(configMap.maintenance_mode || '0') === '1',
            maintenance_mode_drain: String(configMap.maintenance_mode_drain || '0') === '1',
            register_session_addon_mode: String(configMap.register_session_addon_mode || '0') === '1',
            mother_batch_registration_mode: ['browser', 'http'].includes(String(configMap.mother_batch_registration_mode || '').trim().toLowerCase())
                ? String(configMap.mother_batch_registration_mode || '').trim().toLowerCase()
                : (String(process.env.PPLUS_DEFAULT_MOTHER_BATCH_REGISTRATION_MODE || process.env.MOTHER_BATCH_REGISTRATION_MODE || 'browser').trim().toLowerCase() === 'http' ? 'http' : 'browser'),
            prebuild_checkout_link_in_register: String(configMap.prebuild_checkout_link_in_register || '1') !== '0',
            order_proxy_expected_country: normalizeOrderProxyExpectedCountry(configMap.order_proxy_expected_country, 'JP'),
            checkout_billing_country: String(configMap.checkout_billing_country || 'US').trim().toUpperCase() || 'US',
            checkout_billing_currency: String(configMap.checkout_billing_currency || 'USD').trim().toUpperCase() || 'USD',
            checkout_link_kind: String(configMap.checkout_link_kind || 'pay_openai').trim().toLowerCase() === 'codex_team'
                ? 'codex_team'
                : 'pay_openai',
            paypal_signup_email_strategy: normalizePaypalSignupEmailStrategy(configMap.paypal_signup_email_strategy || 'gmail'),
            auto_product_protocol_repair: String(configMap.auto_product_protocol_repair || '0') === '1',
            auto_product_protocol_repair_workers: normalizeProductProtocolRepairWorkers(configMap.auto_product_protocol_repair_workers || 1),
            protocol_browser_fallback: String(configMap.protocol_browser_fallback || '0') === '1',
            email_source: String(configMap.cloudmail_enabled || '0') === '1' && String(configMap.email_source || '') === 'random'
                ? 'cloudmail'
                : ['random', 'pool', 'inbox', 'cloudmail'].includes(String(configMap.email_source || ''))
                ? String(configMap.email_source)
                : (String(configMap.pool_email_enabled || '0') === '1'
                    ? 'pool'
                    : (String(configMap.cloudmail_enabled || '0') === '1' ? 'cloudmail' : 'random')),
            pool_email_enabled: String(configMap.pool_email_enabled || '0') === '1',
            pool_email_api_enabled: String(configMap.pool_email_api_enabled || '1') !== '0',
            pool_email_imap_host: String(configMap.pool_email_imap_host || 'outlook.office365.com').trim() || 'outlook.office365.com',
            pool_email_include_junk: String(configMap.pool_email_include_junk || '1') === '1',
            pool_email_master_imap_enabled: String(configMap.pool_email_master_imap_enabled || '0') === '1',
            pool_email_master_mode: String(configMap.pool_email_master_mode || 'imap').trim().toLowerCase() === 'gmail_api'
                ? 'gmail_api'
                : 'imap',
            pool_email_master_imap_host: String(configMap.pool_email_master_imap_host || 'imap.mail.me.com').trim() || 'imap.mail.me.com',
            pool_email_master_imap_port: Math.max(1, Math.min(65535, Number(configMap.pool_email_master_imap_port || 993) || 993)),
            pool_email_master_imap_user: String(configMap.pool_email_master_imap_user || '').trim(),
            pool_email_master_imap_password_set: String(configMap.pool_email_master_imap_password || '').trim().length > 0,
            pool_email_master_imap_folder: String(configMap.pool_email_master_imap_folder || 'INBOX').trim() || 'INBOX',
            pool_email_master_imap_latest_n: Math.max(10, Math.min(1000, Number(configMap.pool_email_master_imap_latest_n || 120) || 120)),
            pool_email_gmail_user: String(configMap.pool_email_gmail_user || '').trim(),
            pool_email_gmail_client_id: String(configMap.pool_email_gmail_client_id || '').trim(),
            pool_email_gmail_client_secret_set: String(configMap.pool_email_gmail_client_secret || '').trim().length > 0,
            pool_email_gmail_refresh_token_set: String(configMap.pool_email_gmail_refresh_token || '').trim().length > 0,
            pool_email_gmail_query: String(configMap.pool_email_gmail_query || 'newer_than:7d').trim() || 'newer_than:7d',
            pool_email_gmail_watch_topic: String(configMap.pool_email_gmail_watch_topic || '').trim(),
            pool_email_gmail_pubsub_token_set: String(configMap.pool_email_gmail_pubsub_token || '').trim().length > 0,
            pool_email_gmail_history_id: String(configMap.pool_email_gmail_history_id || '').trim(),
            pool_email_gmail_watch_expiration: String(configMap.pool_email_gmail_watch_expiration || '').trim(),
            pool_email_gmail_last_watch_at: String(configMap.pool_email_gmail_last_watch_at || '').trim(),
            pool_email_gmail_last_push_at: String(configMap.pool_email_gmail_last_push_at || '').trim(),
            random_email_domain: String(configMap.random_email_domain || 'chiyiyi.cloud').trim().replace(/^@/, '') || 'chiyiyi.cloud',
            inbox_api_base: String(configMap.inbox_api_base || 'https://temp-email-api.jzqkwl.com').trim().replace(/\/+$/, '') || 'https://temp-email-api.jzqkwl.com',
            inbox_email_domain: String(configMap.inbox_email_domain || '').trim().replace(/^@/, ''),
            inbox_email_domains: String(configMap.inbox_email_domains || '').split(/[\n,;\s]+/).map((d) => d.trim().replace(/^@/, '')).filter(Boolean),
            cloudmail_enabled: String(configMap.cloudmail_enabled || '0') === '1',
            cloudmail_base_url: String(configMap.cloudmail_base_url || '').trim().replace(/\/+$/, ''),
            cloudmail_public_token_set: String(configMap.cloudmail_public_token || '').trim().length > 0,
            cloudmail_admin_email: String(configMap.cloudmail_admin_email || '').trim(),
            cloudmail_admin_password_set: String(configMap.cloudmail_admin_password || '').trim().length > 0,
            cloudmail_domain: normalizeEmailDomainConfig(configMap.cloudmail_domain || ''),
            cloudmail_subdomain: normalizeCloudmailSubdomainConfig(configMap.cloudmail_subdomain || '', configMap.cloudmail_domain || ''),
            supplier_warehouse_base_url: String(configMap.supplier_warehouse_base_url || '').trim().replace(/\/+$/, ''),
            supplier_warehouse_username: String(configMap.supplier_warehouse_username || '').trim(),
            supplier_warehouse_password_set: String(configMap.supplier_warehouse_password || '').trim().length > 0,
            supplier_warehouse_auto_upload: String(configMap.supplier_warehouse_auto_upload || '0') === '1',
            supplier_warehouse_token_cached: String(configMap.supplier_warehouse_access_token || '').trim().length > 0,
            tiger_sms_api_key_set: String(configMap.tiger_sms_api_key || process.env.TIGER_SMS_API_KEY || '').trim().length > 0,
            tiger_sms_base_url: String(configMap.tiger_sms_base_url || process.env.TIGER_SMS_BASE_URL || 'https://api.tiger-sms.com').trim().replace(/\/+$/, '') || 'https://api.tiger-sms.com',
            tiger_sms_service_code: String(configMap.tiger_sms_service_code || process.env.TIGER_SMS_SERVICE_CODE || '').trim(),
            tiger_sms_country: String(configMap.tiger_sms_country || process.env.TIGER_SMS_COUNTRY || '6').trim() || '6',
            tiger_sms_max_price: String(configMap.tiger_sms_max_price || process.env.TIGER_SMS_MAX_PRICE || '').trim(),
            tiger_sms_count: Math.max(1, Math.min(50, Number(configMap.tiger_sms_count ?? process.env.TIGER_SMS_COUNT ?? 1) || 1)),
            mother_batch_register_count: Math.max(1, Math.min(999, Number(configMap.mother_batch_register_count ?? 1) || 1)),
            mother_batch_register_concurrency: Math.max(1, Math.min(20, Number(configMap.mother_batch_register_concurrency ?? process.env.MOTHER_BATCH_REGISTER_DEFAULT_CONCURRENCY ?? 1) || 1)),
            mother_batch_auto_request_api: String(configMap.mother_batch_auto_request_api || '0') === '1',
            mother_batch_auto_request_api_provider: ['smsbower', 'gmailnator', 'mail_gateway'].includes(String(configMap.mother_batch_auto_request_api_provider || '').trim().toLowerCase())
                ? String(configMap.mother_batch_auto_request_api_provider || '').trim().toLowerCase()
                : 'smsbower',
            mother_batch_enable_mfa: String(configMap.mother_batch_enable_mfa || '0') === '1',
            mfa_pending_concurrency: Math.max(1, Math.min(10, Number(configMap.mfa_pending_concurrency ?? 1) || 1)),
            unverified_reverify_concurrency: Math.max(1, Math.min(10, Number(configMap.unverified_reverify_concurrency ?? 1) || 1)),
            pool_email_api_provider: ['smsbower', 'gmailnator', 'mail_gateway'].includes(String(configMap.pool_email_api_provider || '').trim().toLowerCase())
                ? String(configMap.pool_email_api_provider || '').trim().toLowerCase()
                : 'smsbower',
            pool_email_split_count: Math.max(1, Math.min(999, Number(configMap.pool_email_split_count ?? 5) || 5)),
            pool_email_split_mode: normalizePoolEmailSplitMode(configMap.pool_email_split_mode || 'standard'),
            pool_email_split_suffix: normalizePoolEmailSplitSuffix(configMap.pool_email_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX),
            sub2api_submit_target: ['codex2api', 'codex2', 'codex'].includes(String(configMap.sub2api_submit_target || process.env.SUB2API_SUBMIT_TARGET || process.env.OAUTH_SUBMIT_TARGET || 'sub2api').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_')) ? 'codex2api' : 'sub2api',
            sub2api_base_url: String(configMap.sub2api_base_url || process.env.SUB2API_BASE_URL || '').trim().replace(/\/+$/, ''),
            sub2api_admin_token_set: String(configMap.sub2api_admin_token || process.env.SUB2API_ADMIN_TOKEN || '').trim().length > 0,
            sub2api_admin_auth_type: ['api_key', 'bearer'].includes(String(configMap.sub2api_admin_auth_type || process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key').trim().toLowerCase())
                ? String(configMap.sub2api_admin_auth_type || process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key').trim().toLowerCase()
                : 'api_key',
            sub2api_openai_redirect_uri: String(configMap.sub2api_openai_redirect_uri || process.env.SUB2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback',
            sub2api_openai_group_ids: String(configMap.sub2api_openai_group_ids || process.env.SUB2API_OPENAI_GROUP_IDS || '').trim(),
            sub2api_openai_proxy_id: String(configMap.sub2api_openai_proxy_id || process.env.SUB2API_OPENAI_PROXY_ID || '').trim(),
            sub2api_openai_concurrency: Math.max(0, Number(configMap.sub2api_openai_concurrency || process.env.SUB2API_OPENAI_CONCURRENCY || 1) || 1),
            sub2api_openai_priority: Math.max(0, Number(configMap.sub2api_openai_priority || process.env.SUB2API_OPENAI_PRIORITY || 50) || 50),
            sub2api_openai_name_prefix: String(configMap.sub2api_openai_name_prefix || process.env.SUB2API_OPENAI_NAME_PREFIX || '').trim(),
            codex2api_base_url: String(configMap.codex2api_base_url || process.env.CODEX2API_BASE_URL || '').trim().replace(/\/+$/, ''),
            codex2api_admin_secret_set: String(configMap.codex2api_admin_secret || process.env.CODEX2API_ADMIN_SECRET || '').trim().length > 0,
            codex2api_admin_auth_type: ['admin_key', 'bearer'].includes(String(configMap.codex2api_admin_auth_type || process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key').trim().toLowerCase())
                ? String(configMap.codex2api_admin_auth_type || process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key').trim().toLowerCase()
                : 'admin_key',
            codex2api_openai_redirect_uri: String(configMap.codex2api_openai_redirect_uri || process.env.CODEX2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback',
            codex2api_openai_name_prefix: String(configMap.codex2api_openai_name_prefix || process.env.CODEX2API_OPENAI_NAME_PREFIX || '').trim(),
            cdk_count: Math.max(1, Math.min(100, Number(configMap.cdk_count ?? 1) || 1)),
            cdk_generate_type: String(configMap.cdk_generate_type || '自助').trim() === '成品' ? '成品' : '自助',
            product_gen_count: Math.max(1, Math.min(ADMIN_PRODUCT_GENERATION_MAX_COUNT, Number(configMap.product_gen_count ?? 1) || 1)),
            product_candidate_prepare_count: Math.max(1, Math.min(ADMIN_PRODUCT_GENERATION_MAX_COUNT, Number(configMap.product_candidate_prepare_count ?? 1) || 1)),
            product_protocol_repair_workers: normalizeProductProtocolRepairWorkers(configMap.product_protocol_repair_workers || 1),
            product_select_credential_count: Math.max(1, Math.min(1000, Number(configMap.product_select_credential_count ?? 1) || 1)),
            product_candidate_pool_enabled: String(configMap.product_candidate_pool_enabled || process.env.PRODUCT_CANDIDATE_POOL_ENABLED || '0') === '1',
            product_candidate_amount_precheck_enabled: String(configMap.product_candidate_amount_precheck_enabled || process.env.PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED || '1') !== '0',
            product_stock_controller_mode: ['off', 'refill', 'continuous'].includes(String(configMap.product_stock_controller_mode || 'off').trim().toLowerCase())
                ? String(configMap.product_stock_controller_mode || 'off').trim().toLowerCase()
                : 'off',
            product_stock_counting_mode: stockCountingMode,
            product_stock_target_ready: stockTargetReady,
            product_candidate_target_prepared: candidateTargetPrepared,
            product_stock_auto_prepare_candidates: String(configMap.product_stock_auto_prepare_candidates || '1') !== '0',
            product_stock_auto_generate: String(configMap.product_stock_auto_generate || '1') !== '0',
            product_stock_pending_credit_ttl_ms: pendingCreditTtlMs,
            smsbower_api_key_set: String(configMap.smsbower_api_key || '').trim().length > 0,
            smsbower_service_code: String(configMap.smsbower_service_code || 'chatgpt').trim() || 'chatgpt',
            smsbower_service_name: String(configMap.smsbower_service_name || '').trim(),
            smsbower_domain: String(configMap.smsbower_domain || 'gmail.com').trim() || 'gmail.com',
            smsbower_count: Math.max(1, Math.min(50, Number(configMap.smsbower_count ?? 1) || 1)),
            smsbower_split_count: normalizePoolEmailSplitCount(configMap.smsbower_split_count ?? 5, 5),
            smsbower_split_mode: normalizePoolEmailSplitMode(configMap.smsbower_split_mode || 'gmail_googlemail'),
            smsbower_split_suffix: normalizePoolEmailSplitSuffix(configMap.smsbower_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX),
            smsbower_max_price: String(configMap.smsbower_max_price || '').trim(),
            gmailnator_api_key_set: String(configMap.gmailnator_api_key || '').trim().length > 0,
            gmailnator_host: String(configMap.gmailnator_host || 'gmailnator.p.rapidapi.com').trim() || 'gmailnator.p.rapidapi.com',
            gmailnator_types: String(configMap.gmailnator_types || 'public_gmail_dot,public_gmail_plus,public_googlemail').trim() || 'public_gmail_dot,public_gmail_plus,public_googlemail',
            gmailnator_count: Math.max(1, Math.min(50, Number(configMap.gmailnator_count ?? 1) || 1)),
            gmailnator_split_count: Math.max(0, Math.min(999, Number(configMap.gmailnator_split_count || 5) || 5)),
            gmailnator_split_mode: normalizePoolEmailSplitMode(configMap.gmailnator_split_mode || 'gmail_googlemail'),
            gmailnator_split_suffix: normalizePoolEmailSplitSuffix(configMap.gmailnator_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX),
            mail_gateway_base_url: String(configMap.mail_gateway_base_url || process.env.MAIL_GATEWAY_BASE_URL || 'http://mail-api-gateway:3100').trim().replace(/\/+$/, '') || 'http://mail-api-gateway:3100',
            mail_gateway_api_key_set: String(configMap.mail_gateway_api_key || process.env.MAIL_GATEWAY_API_KEY || '').trim().length > 0,
            mail_gateway_provider: String(configMap.mail_gateway_provider || 'rapidapi_temp_gmail').trim() || 'rapidapi_temp_gmail',
            mail_gateway_mode: String(configMap.mail_gateway_mode || 'plus').trim().toLowerCase() === 'dot' ? 'dot' : 'plus',
            mail_gateway_count: Math.max(1, Math.min(50, Number(configMap.mail_gateway_count ?? 1) || 1)),
            mail_gateway_split_count: Math.max(0, Math.min(999, Number(configMap.mail_gateway_split_count || 0) || 0)),
            mail_gateway_split_mode: normalizePoolEmailSplitMode(configMap.mail_gateway_split_mode || 'standard'),
            mail_gateway_split_suffix: normalizePoolEmailSplitSuffix(configMap.mail_gateway_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX),
            phone_pool: phoneRows.map((row) => ({
                phone: row.phone,
                key: row.sms_api_key,
                usage_count: Number(row.usage_count || 0),
                success_count: Number(row.success_count || 0),
                sms_no_code_count: Number(row.sms_no_code_count || 0),
                paypal_rejected_count: Number(row.paypal_rejected_count || 0),
                is_active: Number(row.is_active || 0),
                status: Number(row.is_active || 0) === 1
                    ? 'normal'
                    : String(row.status || 'invalid').trim() || 'invalid'
            })),
            card_pool: cardRows.map((row) => ({
                number: row.card_number,
                expiry: row.card_expiry,
                cvc: row.card_cvc,
                name: row.card_holder_name || '',
                address: row.billing_address || '',
                city: row.billing_city || '',
                state: row.billing_state || '',
                zip: row.billing_zip || '',
                country: row.billing_country || '',
                usage_count: Number(row.usage_count || 0),
                success_count: Number(row.success_count || 0),
                is_active: Number(row.is_active || 0),
                status: Number(row.is_active || 0) === 1
                    ? 'normal'
                    : String(row.status || 'invalid').trim() || 'invalid'
            }))
        },
        stats: {
            total: Number(stats.total || 0),
            success: Number(stats.success || 0),
            failed: Number(stats.failed || 0),
            cdk_total: Number(cdkStats.total || 0),
            cdk_used: Number(cdkStats.used_count || 0),
            cdk_unused: Number(cdkStats.unused_count || 0),
            pool_email_total: Number(accountPoolStats.pool_email_total || 0),
            account_pool_total: accountPoolTotal,
            mother_account_total: Number(accountPoolStats.mother_account_total || 0),
            sub_account_total: Number(accountPoolStats.sub_account_total || 0),
            mfa_pending_account_total: Number(accountPoolStats.mfa_pending_account_total || 0),
            register_only_account_total: Number(accountPoolStats.register_only_account_total || 0),
            unverified_account_total: Number(accountPoolStats.unverified_account_total || 0),
            unknown_account_total: Number(accountPoolStats.unknown_account_total || 0),
            sub2_account_total: Number(accountPoolStats.sub2_account_total || 0),
            sub_account_session_total: Number(accountPoolStats.sub_account_session_total || 0),
            product_total: stockStats.total,
            product_plus_confirmed: stockStats.plusConfirmed,
            product_ready: stockStats.ready,
            product_pending_protocol: stockStats.pendingProtocol,
            product_pending_protocol_recent: stockStats.pendingProtocolRecent,
            product_pending_protocol_credited: stockStats.pendingProtocolCredited,
            product_stock_effective_ready: stockEffectiveReady,
            product_stock_counting_mode: stockStats.stockCountingMode,
            product_stock_target_ready: stockTargetReady,
            product_stock_deficit: Math.max(0, stockTargetReady - stockEffectiveReady),
            product_disabled: stockStats.disabled,
            product_shipped: stockStats.shipped,
            product_pending: productPendingTotal,
            product_resume_available: Boolean(resumableTask),
            product_resume_count: Number(resumableTask?.remainingCount || 0),
            product_resume_message: resumableTask
                ? `系统错误中断，剩余 ${resumableTask.remainingCount} 个待继续生产`
                : '',
            product_resume_job_key: resumableTask?.jobKey || '',
            product_candidate_total: candidateStats.total,
            product_candidate_prepared: candidateStats.prepared,
            product_candidate_expired: candidateStats.expired,
            product_candidate_reserved: candidateStats.reserved,
            product_candidate_used: candidateStats.used,
            product_candidate_failed: candidateStats.failed,
            product_candidate_payment_transient: candidateStats.paymentTransient,
            product_candidate_no_promo: candidateStats.noPromo,
            product_stock_controller_running: Boolean(productStockController),
            product_stock_controller_job_key: productStockController?.job_key || '',
            product_stock_controller_message: productStockController?.message || '',
            product_stock_controller_progress: Number(productStockController?.progress || 0)
        },
        logs: logRows.map((row) => {
            const activationErrorCounts = countActivationErrorCodes(`${row.raw_output || ''}\n${row.message || ''}`);
            const cdkCode = String(row.cdk_code || '');
            const isAdminProductGeneration = cdkCode.startsWith('ADMIN_PRODUCT_GEN:');
            const isProductCandidatePreparation = cdkCode.startsWith('PRODUCT_CANDIDATE_PREP:');
            const isProductStockController = cdkCode.startsWith('PRODUCT_STOCK_CTL:');
            const productTask = isAdminProductGeneration
                ? parseAdminProductGenerationTask(row)
                : (isProductCandidatePreparation
                    ? parseProductCandidatePreparationTask(row)
                    : (isProductStockController ? parseProductStockControllerTask(row) : null));
            return {
                id: row.job_key,
                time: row.display_time,
                token: isAdminProductGeneration
                    ? '系统生成'
                    : (isProductCandidatePreparation
                        ? '候选预热'
                        : (isProductStockController ? '库存调度' : row.token_preview)),
                cdk: isAdminProductGeneration || isProductCandidatePreparation || isProductStockController ? '系统生成' : (row.cdk_code || ''),
                type: isAdminProductGeneration
                    ? '成品生产'
                    : (isProductCandidatePreparation
                        ? '候选预热'
                        : (isProductStockController ? '库存调度' : (row.cdk_type || '自助'))),
                phone: row.phone,
                message: row.message || '',
                activationErrorCounts,
                cardLast4: row.card_last4 || '',
                status: row.status,
                progress: Number(row.progress || 0),
                rawOutput: row.raw_output || '',
                productSuccessCount: isProductCandidatePreparation
                    ? productTask?.preparedCount ?? null
                    : (isProductStockController
                        ? productTask?.effectiveReady ?? null
                        : (productTask ? productTask.successCount : null)),
                productTargetCount: isProductStockController
                    ? productTask?.targetReady ?? null
                    : (productTask ? productTask.targetCount : null),
                productCompletedCount: isProductCandidatePreparation
                    ? productTask?.attemptCount ?? null
                    : (productTask ? productTask.completedCount : null),
                productFailedCount: isProductStockController
                    ? productTask?.failureCount ?? null
                    : (productTask ? productTask.failedCount : null)
            };
        })
    };
}

async function saveConfig(config) {
    const proxy = String(config?.proxy || '');
    const orderProxy = String(config?.order_proxy ?? '').trim();
    const registerProxy = String(config?.register_proxy ?? '').trim() || 'direct';
    const paymentNetworkMode = normalizePaymentNetworkMode(config?.payment_network_mode, proxy);
    const registrationMode = ['browser', 'http'].includes(String(config?.registration_mode || '').toLowerCase())
        ? String(config.registration_mode).toLowerCase()
        : 'browser';
    const browserHeadful = config?.browser_headful ? '1' : '0';
    const maxConcurrentActivations = Math.max(1, Number(config?.max_concurrent_activations || 1));
    const maxBackgroundConcurrent = Math.max(1, Number(config?.max_background_concurrent || 1));
    const maintenanceMode = config?.maintenance_mode ? '1' : '0';
    const maintenanceModeDrain = config?.maintenance_mode_drain ? '1' : '0';
    const registerSessionAddonMode = config?.register_session_addon_mode ? '1' : '0';
    const motherBatchRegistrationMode = ['browser', 'http'].includes(String(config?.mother_batch_registration_mode || '').trim().toLowerCase())
        ? String(config?.mother_batch_registration_mode || '').trim().toLowerCase()
        : 'browser';
    const prebuildCheckoutLinkInRegister = config?.prebuild_checkout_link_in_register ? '1' : '0';
    const orderProxyExpectedCountry = normalizeOrderProxyExpectedCountry(config?.order_proxy_expected_country, 'JP');
    const checkoutBillingCountry = String(config?.checkout_billing_country || 'US').trim().toUpperCase() || 'US';
    const checkoutBillingCurrency = String(config?.checkout_billing_currency || 'USD').trim().toUpperCase() || 'USD';
    const checkoutLinkKind = String(config?.checkout_link_kind || 'pay_openai').trim().toLowerCase() === 'codex_team'
        ? 'codex_team'
        : 'pay_openai';
    const paypalSignupEmailStrategy = normalizePaypalSignupEmailStrategy(config?.paypal_signup_email_strategy || 'gmail');
    const autoProductProtocolRepair = config?.auto_product_protocol_repair ? '1' : '0';
    const autoProductProtocolRepairWorkers = normalizeProductProtocolRepairWorkers(config?.auto_product_protocol_repair_workers || 1);
    const protocolBrowserFallback = config?.protocol_browser_fallback ? '1' : '0';
    const emailSource = ['random', 'pool', 'inbox', 'cloudmail'].includes(String(config?.email_source))
        ? String(config.email_source)
        : (config?.pool_email_enabled ? 'pool' : 'random');
    // 兼容旧字段：email_source 是真相，pool_email_enabled 由它派生
    const poolEmailEnabled = emailSource === 'pool' ? '1' : '0';
    const poolEmailImapHost = String(config?.pool_email_imap_host || 'outlook.office365.com').trim() || 'outlook.office365.com';
    const poolEmailApiEnabled = config?.pool_email_api_enabled === false || String(config?.pool_email_api_enabled || '1') === '0'
        ? '0'
        : '1';
    const poolEmailIncludeJunk = config?.pool_email_include_junk === false || String(config?.pool_email_include_junk || '1') === '0'
        ? '0'
        : '1';
    const poolEmailMasterImapEnabled = config?.pool_email_master_imap_enabled ? '1' : '0';
    const poolEmailMasterMode = String(config?.pool_email_master_mode || 'imap').trim().toLowerCase() === 'gmail_api'
        ? 'gmail_api'
        : 'imap';
    const poolEmailMasterImapHost = String(config?.pool_email_master_imap_host || 'imap.mail.me.com').trim() || 'imap.mail.me.com';
    const poolEmailMasterImapPort = Math.max(1, Math.min(65535, Number(config?.pool_email_master_imap_port || 993) || 993));
    const poolEmailMasterImapUser = String(config?.pool_email_master_imap_user || '').trim();
    const poolEmailMasterImapPassword = String(config?.pool_email_master_imap_password || '');
    const poolEmailMasterImapFolder = String(config?.pool_email_master_imap_folder || 'INBOX').trim() || 'INBOX';
    const poolEmailMasterImapLatestN = Math.max(10, Math.min(1000, Number(config?.pool_email_master_imap_latest_n || 120) || 120));
    const poolEmailGmailUser = String(config?.pool_email_gmail_user || '').trim();
    const poolEmailGmailClientId = String(config?.pool_email_gmail_client_id || '').trim();
    const poolEmailGmailClientSecret = String(config?.pool_email_gmail_client_secret || '');
    const poolEmailGmailRefreshToken = String(config?.pool_email_gmail_refresh_token || '');
    const poolEmailGmailQuery = String(config?.pool_email_gmail_query || 'newer_than:7d').trim() || 'newer_than:7d';
    const poolEmailGmailWatchTopic = String(config?.pool_email_gmail_watch_topic || '').trim();
    const poolEmailGmailPubsubToken = String(config?.pool_email_gmail_pubsub_token || '').trim();
    const randomEmailDomain = String(config?.random_email_domain || 'chiyiyi.cloud')
        .trim()
        .replace(/^@/, '')
        .toLowerCase()
        || 'chiyiyi.cloud';
    const inboxApiBase = String(config?.inbox_api_base || 'https://temp-email-api.jzqkwl.com')
        .trim().replace(/\/+$/, '') || 'https://temp-email-api.jzqkwl.com';
    const inboxEmailDomain = String(config?.inbox_email_domain || '').trim().replace(/^@/, '').toLowerCase();
    // 多域名（一行一个 / 逗号 / 空格分隔）
    const inboxEmailDomainsList = (() => {
        const raw = config?.inbox_email_domains;
        if (Array.isArray(raw)) {
            return raw.map((d) => String(d || '').trim().replace(/^@/, '').toLowerCase()).filter(Boolean);
        }
        return String(raw || '')
            .split(/[\n,;\s]+/)
            .map((d) => d.trim().replace(/^@/, '').toLowerCase())
            .filter(Boolean);
    })();
    const inboxEmailDomainsRaw = inboxEmailDomainsList.join('\n');
    const cloudmailEnabled = emailSource === 'cloudmail' ? '1' : '0';
    const cloudmailBaseUrl = String(config?.cloudmail_base_url || '').trim().replace(/\/+$/, '');
    const cloudmailPublicToken = String(config?.cloudmail_public_token || '').trim();
    const cloudmailAdminEmail = String(config?.cloudmail_admin_email || '').trim();
    const cloudmailAdminPassword = String(config?.cloudmail_admin_password || '');
    const cloudmailDomain = normalizeEmailDomainConfig(config?.cloudmail_domain || '');
    const cloudmailSubdomain = normalizeCloudmailSubdomainConfig(config?.cloudmail_subdomain || '', cloudmailDomain);
    const supplierWarehouseBaseUrl = String(config?.supplier_warehouse_base_url || '').trim().replace(/\/+$/, '');
    const supplierWarehouseUsername = String(config?.supplier_warehouse_username || '').trim();
    const supplierWarehousePassword = String(config?.supplier_warehouse_password || '').trim();
    const supplierWarehouseAutoUpload = config?.supplier_warehouse_auto_upload ? '1' : '0';
    const tigerSmsApiKey = String(config?.tiger_sms_api_key || '').trim();
    const tigerSmsBaseUrl = String(config?.tiger_sms_base_url || process.env.TIGER_SMS_BASE_URL || 'https://api.tiger-sms.com').trim().replace(/\/+$/, '') || 'https://api.tiger-sms.com';
    const tigerSmsServiceCode = String(config?.tiger_sms_service_code || '').trim();
    const tigerSmsCountry = String(config?.tiger_sms_country || process.env.TIGER_SMS_COUNTRY || '6').trim() || '6';
    const tigerSmsMaxPrice = String(config?.tiger_sms_max_price || '').trim();
    const tigerSmsCount = Math.max(1, Math.min(50, Number(config?.tiger_sms_count ?? 1) || 1));
    const motherBatchRegisterCount = Math.max(1, Math.min(999, Number(config?.mother_batch_register_count ?? 1) || 1));
    const motherBatchRegisterConcurrency = Math.max(1, Math.min(20, Number(config?.mother_batch_register_concurrency ?? 1) || 1));
    const motherBatchAutoRequestApi = config?.mother_batch_auto_request_api ? '1' : '0';
    const motherBatchAutoRequestApiProvider = ['smsbower', 'gmailnator', 'mail_gateway'].includes(String(config?.mother_batch_auto_request_api_provider || '').trim().toLowerCase())
        ? String(config.mother_batch_auto_request_api_provider).trim().toLowerCase()
        : 'smsbower';
    const motherBatchEnableMfa = config?.mother_batch_enable_mfa ? '1' : '0';
    const mfaPendingConcurrency = Math.max(1, Math.min(10, Number(config?.mfa_pending_concurrency ?? 1) || 1));
    const unverifiedReverifyConcurrency = Math.max(1, Math.min(10, Number(config?.unverified_reverify_concurrency ?? 1) || 1));
    const poolEmailApiProvider = ['smsbower', 'gmailnator', 'mail_gateway'].includes(String(config?.pool_email_api_provider || '').trim().toLowerCase())
        ? String(config.pool_email_api_provider).trim().toLowerCase()
        : 'smsbower';
    const poolEmailSplitCount = Math.max(1, Math.min(999, Number(config?.pool_email_split_count ?? 5) || 5));
    const poolEmailSplitMode = normalizePoolEmailSplitMode(config?.pool_email_split_mode || 'standard');
    const poolEmailSplitSuffix = normalizePoolEmailSplitSuffix(config?.pool_email_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
    const sub2apiSubmitTarget = ['codex2api', 'codex2', 'codex'].includes(String(config?.sub2api_submit_target || process.env.SUB2API_SUBMIT_TARGET || process.env.OAUTH_SUBMIT_TARGET || 'sub2api').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_')) ? 'codex2api' : 'sub2api';
    const sub2apiBaseUrl = String(config?.sub2api_base_url || process.env.SUB2API_BASE_URL || '').trim().replace(/\/+$/, '');
    const sub2apiAdminToken = String(config?.sub2api_admin_token || '').trim();
    const sub2apiAdminAuthType = ['api_key', 'bearer'].includes(String(config?.sub2api_admin_auth_type || process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key').trim().toLowerCase())
        ? String(config?.sub2api_admin_auth_type || process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key').trim().toLowerCase()
        : 'api_key';
    const sub2apiOpenaiRedirectUri = String(config?.sub2api_openai_redirect_uri || process.env.SUB2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback';
    const sub2apiOpenaiGroupIds = String(config?.sub2api_openai_group_ids || '').trim();
    const sub2apiOpenaiProxyId = String(config?.sub2api_openai_proxy_id || '').trim();
    const sub2apiOpenaiConcurrency = Math.max(0, Number(config?.sub2api_openai_concurrency ?? process.env.SUB2API_OPENAI_CONCURRENCY ?? 1) || 1);
    const sub2apiOpenaiPriority = Math.max(0, Number(config?.sub2api_openai_priority ?? process.env.SUB2API_OPENAI_PRIORITY ?? 50) || 50);
    const sub2apiOpenaiNamePrefix = String(config?.sub2api_openai_name_prefix || '').trim();
    const codex2apiBaseUrl = String(config?.codex2api_base_url || process.env.CODEX2API_BASE_URL || '').trim().replace(/\/+$/, '');
    const codex2apiAdminSecret = String(config?.codex2api_admin_secret || '').trim();
    const codex2apiAdminAuthType = ['admin_key', 'bearer'].includes(String(config?.codex2api_admin_auth_type || process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key').trim().toLowerCase())
        ? String(config?.codex2api_admin_auth_type || process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key').trim().toLowerCase()
        : 'admin_key';
    const codex2apiOpenaiRedirectUri = String(config?.codex2api_openai_redirect_uri || process.env.CODEX2API_OPENAI_REDIRECT_URI || 'http://localhost:1455/auth/callback').trim() || 'http://localhost:1455/auth/callback';
    const codex2apiOpenaiNamePrefix = String(config?.codex2api_openai_name_prefix || '').trim();
    const cdkCount = Math.max(1, Math.min(100, Number(config?.cdk_count ?? 1) || 1));
    const cdkGenerateType = String(config?.cdk_generate_type || '自助').trim() === '成品' ? '成品' : '自助';
    const productGenCount = Math.max(1, Math.min(ADMIN_PRODUCT_GENERATION_MAX_COUNT, Number(config?.product_gen_count ?? 1) || 1));
    const productCandidatePrepareCount = Math.max(1, Math.min(ADMIN_PRODUCT_GENERATION_MAX_COUNT, Number(config?.product_candidate_prepare_count ?? 1) || 1));
    const productProtocolRepairWorkers = normalizeProductProtocolRepairWorkers(config?.product_protocol_repair_workers || 1);
    const productSelectCredentialCount = Math.max(1, Math.min(1000, Number(config?.product_select_credential_count ?? 1) || 1));
    const smsbowerApiKey = String(config?.smsbower_api_key || '').trim();
    const smsbowerServiceCode = String(config?.smsbower_service_code || 'chatgpt').trim() || 'chatgpt';
    const smsbowerServiceName = String(config?.smsbower_service_name || '').trim();
    const smsbowerDomain = String(config?.smsbower_domain || 'gmail.com').trim() || 'gmail.com';
    const smsbowerCount = Math.max(1, Math.min(50, Number(config?.smsbower_count ?? 1) || 1));
    const smsbowerSplitCount = normalizePoolEmailSplitCount(config?.smsbower_split_count ?? 5, 5);
    const smsbowerSplitMode = normalizePoolEmailSplitMode(config?.smsbower_split_mode || 'gmail_googlemail');
    const smsbowerSplitSuffix = normalizePoolEmailSplitSuffix(config?.smsbower_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
    const smsbowerMaxPrice = String(config?.smsbower_max_price || '').trim();
    const gmailnatorApiKey = String(config?.gmailnator_api_key || '').trim();
    const gmailnatorHost = String(config?.gmailnator_host || 'gmailnator.p.rapidapi.com').trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '') || 'gmailnator.p.rapidapi.com';
    const gmailnatorTypes = String(config?.gmailnator_types || 'public_gmail_dot,public_gmail_plus,public_googlemail').trim() || 'public_gmail_dot,public_gmail_plus,public_googlemail';
    const gmailnatorCount = Math.max(1, Math.min(50, Number(config?.gmailnator_count ?? 1) || 1));
    const gmailnatorSplitCount = Math.max(0, Math.min(999, Number(config?.gmailnator_split_count ?? 5) || 5));
    const gmailnatorSplitMode = normalizePoolEmailSplitMode(config?.gmailnator_split_mode || 'gmail_googlemail');
    const gmailnatorSplitSuffix = normalizePoolEmailSplitSuffix(config?.gmailnator_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
    const mailGatewayBaseUrl = String(config?.mail_gateway_base_url || process.env.MAIL_GATEWAY_BASE_URL || 'http://mail-api-gateway:3100').trim().replace(/\/+$/, '') || 'http://mail-api-gateway:3100';
    const mailGatewayApiKey = String(config?.mail_gateway_api_key || '').trim();
    const mailGatewayProvider = String(config?.mail_gateway_provider || 'rapidapi_temp_gmail').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_') || 'rapidapi_temp_gmail';
    const mailGatewayMode = String(config?.mail_gateway_mode || 'plus').trim().toLowerCase() === 'dot' ? 'dot' : 'plus';
    const mailGatewayCount = Math.max(1, Math.min(50, Number(config?.mail_gateway_count ?? 1) || 1));
    const mailGatewaySplitCount = Math.max(0, Math.min(999, Number(config?.mail_gateway_split_count ?? 0) || 0));
    const mailGatewaySplitMode = normalizePoolEmailSplitMode(config?.mail_gateway_split_mode || 'standard');
    const mailGatewaySplitSuffix = normalizePoolEmailSplitSuffix(config?.mail_gateway_split_suffix || DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
    const phonePool = normalizePhonePool(Array.isArray(config?.phone_pool) ? config.phone_pool : []);
    const cardPool = normalizeCardPool(Array.isArray(config?.card_pool) ? config.card_pool : []);

    await withTransaction(async (connection) => {
        const appConfigPairs = [
            ['proxy', proxy],
            ['order_proxy', orderProxy],
            ['register_proxy', registerProxy],
            ['payment_network_mode', paymentNetworkMode],
            ['registration_mode', registrationMode],
            ['browser_headful', browserHeadful],
            ['max_concurrent_activations', String(maxConcurrentActivations)],
            ['max_background_concurrent', String(maxBackgroundConcurrent)],
            ['maintenance_mode', maintenanceMode],
            ['maintenance_mode_drain', maintenanceModeDrain],
            ['register_session_addon_mode', registerSessionAddonMode],
            ['mother_batch_registration_mode', motherBatchRegistrationMode],
            ['prebuild_checkout_link_in_register', prebuildCheckoutLinkInRegister],
            ['order_proxy_expected_country', orderProxyExpectedCountry],
            ['checkout_billing_country', checkoutBillingCountry],
            ['checkout_billing_currency', checkoutBillingCurrency],
            ['checkout_link_kind', checkoutLinkKind],
            ['paypal_signup_email_strategy', paypalSignupEmailStrategy],
            ['auto_product_protocol_repair', autoProductProtocolRepair],
            ['auto_product_protocol_repair_workers', String(autoProductProtocolRepairWorkers)],
            ['protocol_browser_fallback', protocolBrowserFallback],
            ['pool_email_enabled', poolEmailEnabled],
            ['pool_email_api_enabled', poolEmailApiEnabled],
            ['pool_email_imap_host', poolEmailImapHost],
            ['pool_email_include_junk', poolEmailIncludeJunk],
            ['pool_email_master_imap_enabled', poolEmailMasterImapEnabled],
            ['pool_email_master_mode', poolEmailMasterMode],
            ['pool_email_master_imap_host', poolEmailMasterImapHost],
            ['pool_email_master_imap_port', String(poolEmailMasterImapPort)],
            ['pool_email_master_imap_user', poolEmailMasterImapUser],
            ['pool_email_master_imap_folder', poolEmailMasterImapFolder],
            ['pool_email_master_imap_latest_n', String(poolEmailMasterImapLatestN)],
            ['pool_email_gmail_user', poolEmailGmailUser],
            ['pool_email_gmail_client_id', poolEmailGmailClientId],
            ['pool_email_gmail_query', poolEmailGmailQuery],
            ['pool_email_gmail_watch_topic', poolEmailGmailWatchTopic],
            ['random_email_domain', randomEmailDomain],
            ['email_source', emailSource],
            ['inbox_api_base', inboxApiBase],
            ['inbox_email_domain', inboxEmailDomain],
            ['inbox_email_domains', inboxEmailDomainsRaw],
            ['cloudmail_enabled', cloudmailEnabled],
            ['cloudmail_base_url', cloudmailBaseUrl],
            ['cloudmail_admin_email', cloudmailAdminEmail],
            ['cloudmail_domain', cloudmailDomain],
            ['cloudmail_subdomain', cloudmailSubdomain],
            ['supplier_warehouse_base_url', supplierWarehouseBaseUrl],
            ['supplier_warehouse_username', supplierWarehouseUsername],
            ['supplier_warehouse_auto_upload', supplierWarehouseAutoUpload],
            ['supplier_warehouse_access_token', ''],
            ['supplier_warehouse_token_expires_at', ''],
            ['tiger_sms_base_url', tigerSmsBaseUrl],
            ['tiger_sms_service_code', tigerSmsServiceCode],
            ['tiger_sms_country', tigerSmsCountry],
            ['tiger_sms_max_price', tigerSmsMaxPrice],
            ['tiger_sms_count', String(tigerSmsCount)],
            ['mother_batch_register_count', String(motherBatchRegisterCount)],
            ['mother_batch_register_concurrency', String(motherBatchRegisterConcurrency)],
            ['mother_batch_auto_request_api', motherBatchAutoRequestApi],
            ['mother_batch_auto_request_api_provider', motherBatchAutoRequestApiProvider],
            ['mother_batch_enable_mfa', motherBatchEnableMfa],
            ['mfa_pending_concurrency', String(mfaPendingConcurrency)],
            ['unverified_reverify_concurrency', String(unverifiedReverifyConcurrency)],
            ['pool_email_api_provider', poolEmailApiProvider],
            ['pool_email_split_count', String(poolEmailSplitCount)],
            ['pool_email_split_mode', poolEmailSplitMode],
            ['pool_email_split_suffix', poolEmailSplitSuffix],
            ['sub2api_submit_target', sub2apiSubmitTarget],
            ['sub2api_base_url', sub2apiBaseUrl],
            ['sub2api_admin_auth_type', sub2apiAdminAuthType],
            ['sub2api_openai_redirect_uri', sub2apiOpenaiRedirectUri],
            ['sub2api_openai_group_ids', sub2apiOpenaiGroupIds],
            ['sub2api_openai_proxy_id', sub2apiOpenaiProxyId],
            ['sub2api_openai_concurrency', String(sub2apiOpenaiConcurrency)],
            ['sub2api_openai_priority', String(sub2apiOpenaiPriority)],
            ['sub2api_openai_name_prefix', sub2apiOpenaiNamePrefix],
            ['codex2api_base_url', codex2apiBaseUrl],
            ['codex2api_admin_auth_type', codex2apiAdminAuthType],
            ['codex2api_openai_redirect_uri', codex2apiOpenaiRedirectUri],
            ['codex2api_openai_name_prefix', codex2apiOpenaiNamePrefix],
            ['cdk_count', String(cdkCount)],
            ['cdk_generate_type', cdkGenerateType],
            ['product_gen_count', String(productGenCount)],
            ['product_candidate_prepare_count', String(productCandidatePrepareCount)],
            ['product_protocol_repair_workers', String(productProtocolRepairWorkers)],
            ['product_select_credential_count', String(productSelectCredentialCount)],
            ['smsbower_service_code', smsbowerServiceCode],
            ['smsbower_service_name', smsbowerServiceName],
            ['smsbower_domain', smsbowerDomain],
            ['smsbower_count', String(smsbowerCount)],
            ['smsbower_split_count', String(smsbowerSplitCount)],
            ['smsbower_split_mode', smsbowerSplitMode],
            ['smsbower_split_suffix', smsbowerSplitSuffix],
            ['smsbower_max_price', smsbowerMaxPrice],
            ['gmailnator_host', gmailnatorHost],
            ['gmailnator_types', gmailnatorTypes],
            ['gmailnator_count', String(gmailnatorCount)],
            ['gmailnator_split_count', String(gmailnatorSplitCount)],
            ['gmailnator_split_mode', gmailnatorSplitMode],
            ['gmailnator_split_suffix', gmailnatorSplitSuffix],
            ['mail_gateway_base_url', mailGatewayBaseUrl],
            ['mail_gateway_provider', mailGatewayProvider],
            ['mail_gateway_mode', mailGatewayMode],
            ['mail_gateway_count', String(mailGatewayCount)],
            ['mail_gateway_split_count', String(mailGatewaySplitCount)],
            ['mail_gateway_split_mode', mailGatewaySplitMode],
            ['mail_gateway_split_suffix', mailGatewaySplitSuffix]
        ];
        await runExecute(
            `INSERT INTO app_config (config_key, config_value)
             VALUES ${appConfigPairs.map(() => '(?, ?)').join(', ')}
             ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
            appConfigPairs.flat(),
            { connection }
        );

        if (cloudmailPublicToken) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['cloudmail_public_token', cloudmailPublicToken],
                { connection }
            );
        }

        if (poolEmailMasterImapPassword) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['pool_email_master_imap_password', poolEmailMasterImapPassword],
                { connection }
            );
        }

        if (poolEmailGmailClientSecret) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['pool_email_gmail_client_secret', poolEmailGmailClientSecret],
                { connection }
            );
        }

        if (poolEmailGmailRefreshToken) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['pool_email_gmail_refresh_token', poolEmailGmailRefreshToken],
                { connection }
            );
        }

        if (poolEmailGmailPubsubToken) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['pool_email_gmail_pubsub_token', poolEmailGmailPubsubToken],
                { connection }
            );
        }

        if (cloudmailAdminPassword) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['cloudmail_admin_password', cloudmailAdminPassword],
                { connection }
            );
        }

        if (supplierWarehousePassword) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['supplier_warehouse_password', supplierWarehousePassword],
                { connection }
            );
        }

        if (smsbowerApiKey) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['smsbower_api_key', smsbowerApiKey],
                { connection }
            );
        }

        if (tigerSmsApiKey) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['tiger_sms_api_key', tigerSmsApiKey],
                { connection }
            );
        }

        if (sub2apiAdminToken) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['sub2api_admin_token', sub2apiAdminToken],
                { connection }
            );
        }

        if (codex2apiAdminSecret) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['codex2api_admin_secret', codex2apiAdminSecret],
                { connection }
            );
        }

        if (gmailnatorApiKey) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['gmailnator_api_key', gmailnatorApiKey],
                { connection }
            );
        }

        if (mailGatewayApiKey) {
            await runExecute(
                `INSERT INTO app_config (config_key, config_value)
                 VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
                ['mail_gateway_api_key', mailGatewayApiKey],
                { connection }
            );
        }

        if (phonePool.length > 0) {
            const phones = phonePool.map((item) => item[0]);
            const phonePlaceholders = phones.map(() => '?').join(', ');
            await runExecute(
                `DELETE FROM phone_assets
                 WHERE phone NOT IN (${phonePlaceholders})`,
                phones,
                { connection }
            );
            await connection.query(
                `INSERT INTO phone_assets (phone, sms_api_key, sort_order, is_active, status, paypal_rejected_count) VALUES ?
                 ON DUPLICATE KEY UPDATE
                    sms_api_key = VALUES(sms_api_key),
                    sort_order = VALUES(sort_order),
                    is_active = VALUES(is_active),
                    status = VALUES(status),
                    paypal_rejected_count = VALUES(paypal_rejected_count)`,
                [phonePool]
            );
        } else {
            await runExecute(`DELETE FROM phone_assets`, [], { connection });
        }

        if (cardPool.length > 0) {
            const cardNumbers = cardPool.map((item) => item[0]);
            const cardPlaceholders = cardNumbers.map(() => '?').join(', ');
            await runExecute(
                `DELETE FROM card_assets
                 WHERE card_number NOT IN (${cardPlaceholders})`,
                cardNumbers,
                { connection }
            );
            for (const card of cardPool) {
                const result = await runExecute(
                    `UPDATE card_assets
                     SET card_expiry = ?,
                         card_cvc = ?,
                         card_holder_name = ?,
                         billing_address = ?,
                         billing_city = ?,
                         billing_state = ?,
                         billing_zip = ?,
                         billing_country = ?,
                         sort_order = ?,
                         is_active = ?
                     WHERE card_number = ?`,
                    [card[1], card[2], card[3], card[4], card[5], card[6], card[7], card[8], card[9], card[10], card[0]],
                    { connection }
                );
                if (result.affectedRows === 0) {
                    await runExecute(
                        `INSERT INTO card_assets (
                            card_number, card_expiry, card_cvc,
                            card_holder_name, billing_address, billing_city, billing_state, billing_zip, billing_country,
                            sort_order, is_active
                         )
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                        card,
                        { connection }
                    );
                }
            }
        } else {
            await runExecute(`DELETE FROM card_assets`, [], { connection });
        }
    });
}

async function listCdks() {
    const rows = await runQuery(
        `SELECT cdk_code, shipped_at, used_at, type
         FROM cdk_codes
         WHERE is_active = 1
         ORDER BY created_at DESC, id DESC`
    );

    const runningRows = await runQuery(
        `SELECT cdk_code, MAX(updated_at) AS updated_at
         FROM task_logs
         WHERE status = 'running'
           AND cdk_code IS NOT NULL
         GROUP BY cdk_code`
    );
    const runningSet = new Set(runningRows.map((row) => String(row.cdk_code || '').trim()).filter(Boolean));

    return rows.map((row) => ({
        code: row.cdk_code,
        status: runningSet.has(String(row.cdk_code || '').trim())
            ? 'processing'
            : (row.used_at ? 'used' : 'unused'),
        type: row.type || '自助',
        shipped: Boolean(row.shipped_at),
        shipped_at: row.shipped_at
            ? new Date(row.shipped_at).toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-')
            : null,
        used_at: row.used_at
            ? new Date(row.used_at).toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-')
            : null
    }));
}

async function markCdkShipped(cdk) {
    const result = await runExecute(
        `UPDATE cdk_codes
         SET shipped_at = COALESCE(shipped_at, CURRENT_TIMESTAMP)
         WHERE cdk_code = ?
           AND is_active = 1`,
        [String(cdk)]
    );
    return result.affectedRows > 0;
}
async function insertCdks(cdks, options = {}) {
    const normalized = normalizeCdks(cdks);
    if (normalized.length === 0) {
        return {
            insertedCount: 0,
            duplicateCount: 0,
            totalCount: 0
        };
    }

    const values = normalized.map((cdk) => [cdk, 1, options.type || '自助']);
    console.log(`正在插入 ${values.length} 个 CDK, 类型: ${options.type || '自助'}`);

    const [result] = await getPool().query(
        `INSERT INTO cdk_codes (cdk_code, is_active, type) VALUES ?`,
        [values]
    );

    const insertedCount = Number(result?.affectedRows || 0);
    console.log(`插入完成, 影响行数: ${insertedCount}`);

    return {
        insertedCount,
        duplicateCount: Math.max(0, normalized.length - insertedCount),
        totalCount: normalized.length
    };
}

async function deleteCdk(cdk) {
    await runExecute(`DELETE FROM cdk_codes WHERE cdk_code = ?`, [String(cdk)]);
}

async function verifyCdk(cdk) {
    const rows = await runQuery(
        `SELECT COUNT(*) AS count
         FROM cdk_codes
         WHERE cdk_code = ?
           AND is_active = 1
           AND used_at IS NULL`,
        [String(cdk)]
    );

    return Number(rows[0]?.count || 0) > 0;
}

async function verifyCdkDetails(cdk) {
    const rows = await runQuery(
        `SELECT * FROM cdk_codes
         WHERE cdk_code = ?
           AND is_active = 1`,
        [String(cdk)]
    );
    return rows[0] || null;
}

async function recordCdkFailure(cdk) {
    // 增加失败次数
    await runExecute(
        `UPDATE cdk_codes 
         SET fail_count = fail_count + 1 
         WHERE cdk_code = ?`,
        [String(cdk)]
    );

    // 检查是否达到 3 次
    const cdkDetails = await verifyCdkDetails(cdk);
    if (cdkDetails && cdkDetails.fail_count >= 3) {
        // 达到 3 次，设置 10 分钟冷却，并重置失败次数
        await runExecute(
            `UPDATE cdk_codes 
             SET cooldown_until = DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 10 MINUTE),
                 fail_count = 0
             WHERE cdk_code = ?`,
            [String(cdk)]
        );
        return true; // 触发了冷却
    }
    return false;
}

async function resetCdkFailure(cdk) {
    await runExecute(
        `UPDATE cdk_codes 
         SET fail_count = 0, cooldown_until = NULL 
         WHERE cdk_code = ?`,
        [String(cdk)]
    );
}

async function getActivationAttemptLimit(scopeType, scopeKey) {
    const rows = await runQuery(
        `SELECT scope_type, scope_key, fail_count, cooldown_until
         FROM activation_attempt_limits
         WHERE scope_type = ?
           AND scope_key = ?
         LIMIT 1`,
        [String(scopeType), String(scopeKey)]
    );
    return rows[0] || null;
}

async function recordActivationAttemptFailure(scopeType, scopeKey) {
    await runExecute(
        `INSERT INTO activation_attempt_limits (scope_type, scope_key, fail_count, cooldown_until)
         VALUES (?, ?, 1, NULL)
         ON DUPLICATE KEY UPDATE fail_count = fail_count + 1`,
        [String(scopeType), String(scopeKey)]
    );

    const limit = await getActivationAttemptLimit(scopeType, scopeKey);
    if (limit && Number(limit.fail_count || 0) >= 3) {
        await runExecute(
            `UPDATE activation_attempt_limits
             SET cooldown_until = DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 10 MINUTE),
                 fail_count = 0
             WHERE scope_type = ?
               AND scope_key = ?`,
            [String(scopeType), String(scopeKey)]
        );
        return true;
    }
    return false;
}

async function resetActivationAttemptFailure(scopeType, scopeKey) {
    await runExecute(
        `DELETE FROM activation_attempt_limits
         WHERE scope_type = ?
           AND scope_key = ?`,
        [String(scopeType), String(scopeKey)]
    );
}

async function markCdkUsed(cdk) {
    const result = await runExecute(
        `UPDATE cdk_codes
         SET used_at = CURRENT_TIMESTAMP
         WHERE cdk_code = ?
           AND is_active = 1
           AND used_at IS NULL`,
        [String(cdk)]
    );
    return result.affectedRows > 0;
}

async function markCdkUnused(cdk) {
    await runExecute(
        `UPDATE cdk_codes
         SET used_at = NULL
         WHERE cdk_code = ?
           AND is_active = 1`,
        [String(cdk)]
    );
}

async function importPhoneAssets(phoneAssets = [], options = {}) {
    const seen = new Set();
    const rows = [];
    const inputItems = Array.isArray(phoneAssets) ? phoneAssets : [];

    for (const item of inputItems) {
        if (!item || typeof item !== 'object') {
            continue;
        }
        const phone = normalizePhoneAssetValue(item.phone || item.phoneNumber || item.number || item.mobile);
        if (!phone || seen.has(phone)) {
            continue;
        }
        seen.add(phone);
        rows.push({
            phone,
            key: String(item.key || item.sms_api_key || item.smsApiKey || item.url || item.statusUrl || item.status_url || '').trim()
        });
    }

    if (!rows.length) {
        return {
            total: 0,
            imported: 0,
            updated: 0,
            skipped: inputItems.length
        };
    }

    const phones = rows.map((row) => row.phone);
    const placeholders = phones.map(() => '?').join(', ');
    const existingRows = await runQuery(
        `SELECT phone
         FROM phone_assets
         WHERE phone IN (${placeholders})`,
        phones
    );
    const existingSet = new Set(existingRows.map((row) => String(row.phone || '').trim()).filter(Boolean));
    const orderRows = await runQuery(
        `SELECT COALESCE(MAX(sort_order), -1) + 1 AS next_order
         FROM phone_assets`
    );
    const nextOrder = Math.max(0, Number(orderRows[0]?.next_order || 0) || 0);
    const values = rows.map((row, index) => [
        row.phone,
        row.key,
        nextOrder + index,
        1,
        '正常',
        0,
        0,
        0
    ]);

    await getPool().query(
        `INSERT INTO phone_assets (
            phone, sms_api_key, sort_order, is_active, status,
            paypal_rejected_count, sms_no_code_count, in_use
         ) VALUES ?
         ON DUPLICATE KEY UPDATE
            sms_api_key = VALUES(sms_api_key),
            sort_order = VALUES(sort_order),
            is_active = 1,
            status = '正常',
            paypal_rejected_count = 0,
            sms_no_code_count = 0,
            in_use = 0,
            locked_at = NULL,
            locked_by = NULL`,
        [values]
    );

    const updated = rows.filter((row) => existingSet.has(row.phone)).length;
    const imported = rows.length - updated;
    return {
        total: rows.length,
        imported,
        updated,
        skipped: Math.max(0, inputItems.length - rows.length)
    };
}

async function deletePhoneAsset(phone) {
    if (!phone) {
        return;
    }

    await runExecute(
        `UPDATE phone_assets
         SET is_active = 0,
             status = '已报废',
             in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE phone = ?`,
        [String(phone)]
    );
}

async function recordPhoneSmsNoCodeFailure(phone, threshold = 2) {
    const normalizedPhone = String(phone || '').trim();
    if (!normalizedPhone) {
        return { phone: normalizedPhone, count: 0, threshold: Number(threshold || 2), deactivated: false, updated: false };
    }

    const limit = Math.max(1, Number(threshold || 2) || 2);
    const rows = await runQuery(
        `SELECT sms_no_code_count, is_active
         FROM phone_assets
         WHERE phone = ?
         LIMIT 1`,
        [normalizedPhone]
    );
    if (!rows.length) {
        return { phone: normalizedPhone, count: 0, threshold: limit, deactivated: false, updated: false };
    }

    const nextCount = Math.max(0, Number(rows[0].sms_no_code_count || 0)) + 1;
    const shouldDeactivate = nextCount >= limit;
    await runExecute(
        shouldDeactivate
            ? `UPDATE phone_assets
               SET sms_no_code_count = ?,
                   is_active = 0,
                   status = '已报废',
                   in_use = 0,
                   locked_at = NULL,
                   locked_by = NULL
               WHERE phone = ?`
            : `UPDATE phone_assets
               SET sms_no_code_count = ?
               WHERE phone = ?`,
        [nextCount, normalizedPhone]
    );

    return {
        phone: normalizedPhone,
        count: nextCount,
        threshold: limit,
        deactivated: shouldDeactivate,
        updated: true
    };
}

async function recordPhonePaypalRejectedFailure(phone, threshold = 10) {
    const normalizedPhone = normalizePhoneAssetValue(phone);
    if (!normalizedPhone) {
        return { phone: normalizedPhone, count: 0, threshold: Number(threshold || 10), deactivated: false, updated: false };
    }

    const limit = Math.max(1, Number(threshold || 10) || 10);
    const rows = await runQuery(
        `SELECT paypal_rejected_count
         FROM phone_assets
         WHERE phone = ?
         LIMIT 1`,
        [normalizedPhone]
    );
    if (!rows.length) {
        return { phone: normalizedPhone, count: 0, threshold: limit, deactivated: false, updated: false };
    }

    const nextCount = Math.max(0, Number(rows[0].paypal_rejected_count || 0)) + 1;
    const shouldDeactivate = nextCount >= limit;
    await runExecute(
        shouldDeactivate
            ? `UPDATE phone_assets
               SET paypal_rejected_count = ?,
                   is_active = 0,
                   status = 'PayPal拒绝过多',
                   in_use = 0,
                   locked_at = NULL,
                   locked_by = NULL
               WHERE phone = ?`
            : `UPDATE phone_assets
               SET paypal_rejected_count = ?
               WHERE phone = ?`,
        [nextCount, normalizedPhone]
    );

    return {
        phone: normalizedPhone,
        count: nextCount,
        threshold: limit,
        deactivated: shouldDeactivate,
        updated: true
    };
}

async function resetPhoneSmsNoCodeFailures(phone) {
    const normalizedPhone = String(phone || '').trim();
    if (!normalizedPhone) {
        return { phone: normalizedPhone, updated: false };
    }
    const result = await runExecute(
        `UPDATE phone_assets
         SET sms_no_code_count = 0
         WHERE phone = ?
           AND sms_no_code_count <> 0`,
        [normalizedPhone]
    );
    return {
        phone: normalizedPhone,
        updated: Number(result.affectedRows || 0) > 0
    };
}

async function deleteCardAsset(cardNumber) {
    if (!cardNumber) {
        return;
    }

    await runExecute(
        `UPDATE card_assets
         SET is_active = 0,
             status = '已报废'
         WHERE card_number = ?`,
        [String(cardNumber)]
    );
}

// 在事务里挑一个未占用资产并立即标记 in_use；无可用资产时返回 null 而不是阻塞。
// 用 FOR UPDATE SKIP LOCKED 避免两个并发任务同时抢同一行。
async function reserveAssetRow(connection, table, columns, ownerKey, options = {}) {
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const colList = ['id', ...columns].join(', ');
    const excludedIds = [...new Set(
        (Array.isArray(options.excludedIds) ? options.excludedIds : [])
            .map((id) => Number(id))
            .filter((id) => Number.isInteger(id) && id > 0)
    )];
    const excludedSql = excludedIds.length > 0
        ? ` AND id NOT IN (${excludedIds.map(() => '?').join(', ')})`
        : '';
    const resourceType = String(options.resourceType || '').trim();
    const resourceKeyPrefix = String(options.resourceKeyPrefix || '').trim();
    const cooldownSql = resourceType && resourceKeyPrefix
        ? ` AND NOT EXISTS (
                SELECT 1
                FROM runtime_resource_scores rrs
                WHERE rrs.resource_type = ?
                  AND rrs.resource_key = CONCAT(?, id)
                  AND rrs.cooldown_until IS NOT NULL
                  AND rrs.cooldown_until > CURRENT_TIMESTAMP
             )`
        : '';
    const cooldownParams = resourceType && resourceKeyPrefix ? [resourceType, resourceKeyPrefix] : [];
    const orderSql = table === 'phone_assets'
        ? `usage_count ASC, paypal_rejected_count ASC, COALESCE(last_reserved_at, '1970-01-01') ASC, sort_order ASC, id ASC`
        : `usage_count ASC, COALESCE(last_reserved_at, '1970-01-01') ASC, sort_order ASC, id ASC`;
    const [rows] = await connection.query(
        `SELECT ${colList}
         FROM ${table}
         WHERE is_active = 1
           AND (in_use = 0 OR locked_at IS NULL OR locked_at < ?)
           ${excludedSql}
           ${cooldownSql}
         ORDER BY ${orderSql}
         LIMIT 1
         FOR UPDATE SKIP LOCKED`,
        [staleThreshold, ...excludedIds, ...cooldownParams]
    );

    if (!rows.length) {
        return null;
    }

    const row = rows[0];
    await connection.query(
        `UPDATE ${table}
         SET in_use = 1,
             locked_at = CURRENT_TIMESTAMP,
             locked_by = ?,
             last_reserved_at = CURRENT_TIMESTAMP,
             usage_count = usage_count + 1
         WHERE id = ?`,
        [String(ownerKey || '').slice(0, 64) || null, row.id]
    );

    return row;
}

function buildEmptyRuntimeAssets(extra = {}) {
    return {
        phoneAssetId: null,
        cardAssetId: null,
        phone: { phone: '未配置', key: '', usage_count: 0 },
        card: { number: '', expiry: '', cvc: '', name: '', address: '', city: '', state: '', zip: '', country: '', usage_count: 0 },
        proxy: '',
        proxyResourceKey: '',
        proxyResourceLabel: '',
        available: false,
        ...extra
    };
}

function hashRuntimeResourceValue(value) {
    return crypto.createHash('sha256')
        .update(String(value || ''))
        .digest('hex')
        .slice(0, 16);
}

function describeProxyRuntimeResource(proxyUrl) {
    const raw = String(proxyUrl || '').trim();
    if (!raw || isDirectProxyValue(raw)) {
        return { key: '', label: '' };
    }
    let label = 'proxy';
    try {
        const parsed = new URL(raw);
        label = `${parsed.protocol.replace(/:$/, '')}:${parsed.hostname || 'proxy'}${parsed.port ? `:${parsed.port}` : ''}`;
    } catch (_) {
        label = 'proxy';
    }
    const fingerprint = hashRuntimeResourceValue(raw);
    return {
        key: `proxy:${fingerprint}`,
        label: `${label}#${fingerprint.slice(0, 8)}`
    };
}

function parseProxyPoolEntries(rawValue = '') {
    return String(rawValue || '')
        .split(/\r?\n/)
        .map((value) => value.trim())
        .filter((value) => value && !isDirectProxyValue(value))
        .map((value) => ({
            raw: value,
            resource: describeProxyRuntimeResource(value)
        }))
        .filter((entry) => entry.resource.key);
}

async function pickAvailableRuntimeProxy(connection, proxyRows) {
    const proxyEntries = parseProxyPoolEntries(proxyRows?.[0]?.config_value || '');

    if (!proxyEntries.length) {
        return { proxy: '', proxyResourceKey: '', proxyResourceLabel: '' };
    }

    const keys = [...new Set(proxyEntries.map((entry) => entry.resource.key))];
    const [cooldownRows] = await connection.query(
        `SELECT resource_key
         FROM runtime_resource_scores
         WHERE resource_type = 'payment_proxy'
           AND resource_key IN (${keys.map(() => '?').join(', ')})
           AND cooldown_until IS NOT NULL
           AND cooldown_until > CURRENT_TIMESTAMP`,
        keys
    );
    const cooledKeys = new Set(cooldownRows.map((row) => String(row.resource_key || '')));
    const available = proxyEntries.filter((entry) => !cooledKeys.has(entry.resource.key));
    if (!available.length) {
        return { proxy: '', proxyResourceKey: '', proxyResourceLabel: '' };
    }
    const picked = available[Math.floor(Math.random() * available.length)];
    return {
        proxy: substituteProxySession(picked.raw),
        proxyResourceKey: picked.resource.key,
        proxyResourceLabel: picked.resource.label
    };
}

function normalizeRuntimeResourceType(value, fallback = 'proxy') {
    return String(value || fallback || 'proxy')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '_')
        .slice(0, 32) || fallback;
}

async function reserveActiveProxy(input = {}) {
    const configKey = String(input.configKey || input.config_key || 'proxy').trim() || 'proxy';
    const resourceType = normalizeRuntimeResourceType(input.resourceType || input.resource_type || configKey || 'proxy', 'proxy');
    const ownerKey = String(input.ownerKey || input.owner_key || '').slice(0, 128) || null;
    const excludedKeys = new Set(
        (Array.isArray(input.excludeResourceKeys || input.exclude_resource_keys)
            ? (input.excludeResourceKeys || input.exclude_resource_keys)
            : [])
            .map((value) => String(value || '').trim())
            .filter(Boolean)
    );
    const staleMinutes = Math.max(5, Math.min(24 * 60, Number(input.staleMinutes || input.stale_minutes || 90) || 90));

    const rows = await runQuery(
        `SELECT config_value FROM app_config WHERE config_key = ? LIMIT 1`,
        [configKey]
    );
    const rawValue = String(rows[0]?.config_value || '');
    if (isDirectProxyValue(rawValue)) {
        return {
            proxy: '',
            proxyRaw: '',
            proxyResourceKey: '',
            proxyResourceLabel: '',
            proxyPoolSize: 0,
            unavailableReason: ''
        };
    }
    const proxyEntries = parseProxyPoolEntries(rawValue);
    if (!proxyEntries.length) {
        return {
            proxy: '',
            proxyRaw: '',
            proxyResourceKey: '',
            proxyResourceLabel: '',
            proxyPoolSize: 0,
            unavailableReason: ''
        };
    }

    return withTransaction(async (connection) => {
        for (const entry of proxyEntries) {
            await connection.execute(
                `INSERT INTO runtime_resource_scores
                    (resource_type, resource_key, resource_label)
                 VALUES (?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    resource_label = IF(VALUES(resource_label) <> '', VALUES(resource_label), resource_label)`,
                [resourceType, entry.resource.key, entry.resource.label]
            );
        }

        const candidates = proxyEntries.filter((entry) => !excludedKeys.has(entry.resource.key));
        if (!candidates.length) {
            return {
                proxy: '',
                proxyRaw: '',
                proxyResourceKey: '',
                proxyResourceLabel: '',
                proxyPoolSize: proxyEntries.length,
                unavailableReason: 'all_excluded'
            };
        }

        const keys = candidates.map((entry) => entry.resource.key);
        const [lockRows] = await connection.query(
            `SELECT resource_key
               FROM runtime_resource_scores
              WHERE resource_type = ?
                AND resource_key IN (${keys.map(() => '?').join(', ')})
                AND (cooldown_until IS NULL OR cooldown_until <= CURRENT_TIMESTAMP)
                AND (COALESCE(in_use, 0) = 0
                     OR locked_at IS NULL
                     OR locked_at < TIMESTAMPADD(MINUTE, ?, CURRENT_TIMESTAMP))
              ORDER BY score DESC,
                       failure_count ASC,
                       COALESCE(last_reserved_at, '1970-01-01') ASC,
                       RAND()
              LIMIT 1
              FOR UPDATE SKIP LOCKED`,
            [resourceType, ...keys, -staleMinutes]
        );
        if (!lockRows.length) {
            return {
                proxy: '',
                proxyRaw: '',
                proxyResourceKey: '',
                proxyResourceLabel: '',
                proxyPoolSize: proxyEntries.length,
                unavailableReason: 'busy_or_cooling'
            };
        }

        const pickedKey = String(lockRows[0].resource_key || '');
        const picked = candidates.find((entry) => entry.resource.key === pickedKey) || candidates[0];
        await connection.execute(
            `UPDATE runtime_resource_scores
                SET in_use = 1,
                    locked_at = CURRENT_TIMESTAMP,
                    locked_by = ?,
                    last_reserved_at = CURRENT_TIMESTAMP
              WHERE resource_type = ?
                AND resource_key = ?`,
            [ownerKey, resourceType, picked.resource.key]
        );

        return {
            proxy: substituteProxySession(picked.raw),
            proxyRaw: picked.raw,
            proxyResourceKey: picked.resource.key,
            proxyResourceLabel: picked.resource.label,
            proxyPoolSize: proxyEntries.length,
            unavailableReason: ''
        };
    });
}

async function releaseActiveProxy(input = {}) {
    const resourceType = normalizeRuntimeResourceType(input.resourceType || input.resource_type || 'proxy', 'proxy');
    const resourceKey = String(input.resourceKey || input.resource_key || '').trim();
    if (!resourceKey) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE runtime_resource_scores
            SET in_use = 0,
                locked_at = NULL,
                locked_by = NULL
          WHERE resource_type = ?
            AND resource_key = ?`,
        [resourceType, resourceKey]
    );
    return Number(result?.affectedRows || 0);
}

async function releaseAssetByIdInTransaction(connection, table, id) {
    if (!id) {
        return;
    }
    await connection.query(
        `UPDATE ${table}
         SET in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE id = ?
           AND COALESCE(mother_registered, 0) = 0`,
        [Number(id)]
    );
}

async function updatePhoneAssetStatus(phone, isActive) {
    const normalizedPhone = String(phone || '').trim();
    if (!normalizedPhone) {
        return { updated: false, changed: false };
    }

    const activeFlag = isActive ? 1 : 0;
    const status = activeFlag ? '正常' : '已报废';
    const result = activeFlag
        ? await runExecute(
            `UPDATE phone_assets
             SET is_active = 1,
                 status = ?,
                 sms_no_code_count = 0,
                 paypal_rejected_count = 0
             WHERE phone = ?`,
            [status, normalizedPhone]
        )
        : await runExecute(
            `UPDATE phone_assets
             SET is_active = 0,
                 status = ?,
                 in_use = 0,
                 locked_at = NULL,
                 locked_by = NULL
             WHERE phone = ?`,
            [status, normalizedPhone]
        );

    return {
        updated: Number(result.affectedRows || 0) > 0,
        changed: Number(result.changedRows || 0) > 0,
        phone: normalizedPhone,
        is_active: activeFlag,
        status
    };
}

async function getRuntimeAssetAvailability() {
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const [phoneRows, cardRows] = await Promise.all([
        runQuery(
            `SELECT
                COUNT(*) AS total_active,
                COALESCE(SUM(CASE WHEN in_use = 1 AND locked_at >= ? THEN 1 ELSE 0 END), 0) AS busy,
                COALESCE(SUM(CASE
                    WHEN (in_use = 0 OR locked_at IS NULL OR locked_at < ?)
                     AND NOT EXISTS (
                        SELECT 1
                        FROM runtime_resource_scores rrs
                        WHERE rrs.resource_type = 'phone'
                          AND rrs.resource_key = CONCAT('phone_asset:', phone_assets.id)
                          AND rrs.cooldown_until IS NOT NULL
                          AND rrs.cooldown_until > CURRENT_TIMESTAMP
                     )
                    THEN 1 ELSE 0 END), 0) AS available
             FROM phone_assets
             WHERE is_active = 1`,
            [staleThreshold, staleThreshold]
        ),
        runQuery(
            `SELECT
                COUNT(*) AS total_active,
                COALESCE(SUM(CASE WHEN in_use = 1 AND locked_at >= ? THEN 1 ELSE 0 END), 0) AS busy,
                COALESCE(SUM(CASE
                    WHEN (in_use = 0 OR locked_at IS NULL OR locked_at < ?)
                     AND NOT EXISTS (
                        SELECT 1
                        FROM runtime_resource_scores rrs
                        WHERE rrs.resource_type = 'card'
                          AND rrs.resource_key = CONCAT('card_asset:', card_assets.id)
                          AND rrs.cooldown_until IS NOT NULL
                          AND rrs.cooldown_until > CURRENT_TIMESTAMP
                     )
                    THEN 1 ELSE 0 END), 0) AS available
             FROM card_assets
             WHERE is_active = 1`,
            [staleThreshold, staleThreshold]
        )
    ]);
    const phone = phoneRows[0] || {};
    const card = cardRows[0] || {};
    const phoneActive = Number(phone.total_active || 0);
    const cardActive = Number(card.total_active || 0);
    const phoneAvailable = Number(phone.available || 0);
    const cardAvailable = Number(card.available || 0);

    return {
        phoneActive,
        cardActive,
        phoneBusy: Number(phone.busy || 0),
        cardBusy: Number(card.busy || 0),
        phoneAvailable,
        cardAvailable,
        totalPairs: Math.min(phoneActive, cardActive),
        availablePairs: Math.min(phoneAvailable, cardAvailable)
    };
}

async function reserveRuntimeAssets(ownerKey = '', options = {}) {
    return withTransaction(async (connection) => {
        const readProxyRows = async () => {
            const [proxyRows] = await connection.query(`SELECT config_value FROM app_config WHERE config_key = ? LIMIT 1`, ['proxy']);
            return proxyRows;
        };
        const phoneRow = await reserveAssetRow(
            connection,
            'phone_assets',
            ['phone', 'sms_api_key', 'usage_count'],
            ownerKey,
            {
                excludedIds: options.excludedPhoneAssetIds || options.excludePhoneAssetIds || [],
                resourceType: 'phone',
                resourceKeyPrefix: 'phone_asset:'
            }
        );
        if (!phoneRow) {
            const proxyRows = await readProxyRows();
            const proxyPick = await pickAvailableRuntimeProxy(connection, proxyRows);
            return buildEmptyRuntimeAssets({
                unavailableReason: 'NO_FREE_PHONE',
                ...proxyPick
            });
        }

        const cardRow = await reserveAssetRow(
            connection,
            'card_assets',
            [
                'card_number',
                'card_expiry',
                'card_cvc',
                'card_holder_name',
                'billing_address',
                'billing_city',
                'billing_state',
                'billing_zip',
                'billing_country',
                'usage_count'
            ],
            ownerKey,
            {
                excludedIds: options.excludedCardAssetIds || options.excludeCardAssetIds || [],
                resourceType: 'card',
                resourceKeyPrefix: 'card_asset:'
            }
        );

        if (!cardRow) {
            await releaseAssetByIdInTransaction(connection, 'phone_assets', phoneRow.id);
            const proxyRows = await readProxyRows();
            const proxyPick = await pickAvailableRuntimeProxy(connection, proxyRows);
            return buildEmptyRuntimeAssets({
                unavailableReason: 'NO_FREE_CARD',
                ...proxyPick
            });
        }

        const proxyRows = await readProxyRows();
        const proxyPick = await pickAvailableRuntimeProxy(connection, proxyRows);

        return {
            phoneAssetId: phoneRow?.id || null,
            cardAssetId: cardRow?.id || null,
            phone: phoneRow
                ? {
                    phone: phoneRow.phone,
                    key: phoneRow.sms_api_key,
                    usage_count: Number(phoneRow.usage_count || 0)
                }
                : { phone: '未配置', key: '', usage_count: 0 },
            card: cardRow
                ? {
                    number: cardRow.card_number,
                    expiry: cardRow.card_expiry,
                    cvc: cardRow.card_cvc,
                    name: cardRow.card_holder_name || '',
                    address: cardRow.billing_address || '',
                    city: cardRow.billing_city || '',
                    state: cardRow.billing_state || '',
                    zip: cardRow.billing_zip || '',
                    country: cardRow.billing_country || '',
                    usage_count: Number(cardRow.usage_count || 0)
                }
                : { number: '', expiry: '', cvc: '', name: '', address: '', city: '', state: '', zip: '', country: '', usage_count: 0 },
            proxy: proxyPick.proxy,
            proxyResourceKey: proxyPick.proxyResourceKey,
            proxyResourceLabel: proxyPick.proxyResourceLabel,
            available: true
        };
    });
}

async function reservePhoneAsset(ownerKey = '', options = {}) {
    return withTransaction(async (connection) => {
        const phoneRow = await reserveAssetRow(
            connection,
            'phone_assets',
            ['phone', 'sms_api_key', 'usage_count'],
            ownerKey,
            {
                excludedIds: options.excludedPhoneAssetIds || options.excludePhoneAssetIds || [],
                resourceType: 'phone',
                resourceKeyPrefix: 'phone_asset:'
            }
        );
        if (!phoneRow) {
            return {
                phoneAssetId: null,
                phone: { phone: '未配置', key: '', usage_count: 0 },
                available: false,
                unavailableReason: 'NO_FREE_PHONE'
            };
        }
        return {
            phoneAssetId: phoneRow.id,
            phone: {
                phone: phoneRow.phone,
                key: phoneRow.sms_api_key,
                usage_count: Number(phoneRow.usage_count || 0)
            },
            available: true
        };
    });
}

async function releaseAssetById(table, id) {
    if (!id) {
        return;
    }
    await runExecute(
        `UPDATE ${table}
         SET in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE id = ?`,
        [Number(id)]
    );
}

async function releaseRuntimeAssets({ phoneAssetId, cardAssetId } = {}) {
    const tasks = [];
    if (phoneAssetId) tasks.push(releaseAssetById('phone_assets', phoneAssetId));
    if (cardAssetId) tasks.push(releaseAssetById('card_assets', cardAssetId));
    if (tasks.length) {
        await Promise.all(tasks);
    }
}

// 兜底：把超过 ASSET_LOCK_STALE_MS 仍未释放的锁强制清理（任务进程崩溃后回收用）
async function releaseStaleAssetLocks() {
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const codeResourceStaleThreshold = new Date(Date.now() - POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS);
    const [phoneResult, cardResult, poolResult, codeResourceResult] = await Promise.all([
        runExecute(
            `UPDATE phone_assets
             SET in_use = 0, locked_at = NULL, locked_by = NULL
             WHERE in_use = 1 AND (locked_at IS NULL OR locked_at < ?)`,
            [staleThreshold]
        ),
        runExecute(
            `UPDATE card_assets
             SET in_use = 0, locked_at = NULL, locked_by = NULL
             WHERE in_use = 1 AND (locked_at IS NULL OR locked_at < ?)`,
            [staleThreshold]
        ),
        runExecute(
            `UPDATE pool_emails
             SET in_use = 0, locked_at = NULL, locked_by = NULL
             WHERE product_success = 0
               AND in_use = 1
               AND (locked_at IS NULL OR locked_at < ?)`,
            [staleThreshold]
        ),
        runExecute(
            `DELETE FROM pool_email_code_resource_locks
             WHERE locked_at IS NULL OR locked_at < ?`,
            [codeResourceStaleThreshold]
        ).catch(() => ({ affectedRows: 0 }))
    ]);

    return {
        phoneReleased: Number(phoneResult?.affectedRows || 0),
        cardReleased: Number(cardResult?.affectedRows || 0),
        poolReleased: Number(poolResult?.affectedRows || 0),
        poolCodeResourceReleased: Number(codeResourceResult?.affectedRows || 0)
    };
}

function extractMotherBatchActiveEmailFromTask(row = {}) {
    const message = String(row.message || '');
    const messageMatch = message.match(/正在注册母号\s+([^\s(（]+)/i);
    if (messageMatch && /@/.test(messageMatch[1] || '')) {
        return String(messageMatch[1]).trim();
    }
    try {
        const payload = JSON.parse(String(row.raw_output || '{}'));
        const active = Array.isArray(payload.activeSlots) ? payload.activeSlots : [];
        for (const item of active) {
            const email = String(item?.email || '').trim();
            if (email && /@/.test(email)) return email;
        }
    } catch (_) { }
    return '';
}

async function failRunningTasksAfterRestart() {
    const runningMotherTasks = await runQuery(
        `SELECT job_key, cdk_code, message, raw_output
           FROM task_logs
          WHERE status = 'running'
            AND cdk_code LIKE 'MOTHER_BATCH_REGISTER:%'`
    ).catch(() => []);

    for (const row of runningMotherTasks) {
        const email = extractMotherBatchActiveEmailFromTask(row);
        if (!email) continue;
        const failureReason = classifyPoolEmailFailureReason({ error: 'SERVICE_RESTART_INTERRUPTED' });
        await runExecute(
            `UPDATE pool_emails
                SET in_use = 0,
                    locked_at = NULL,
                    locked_by = NULL,
                    mother_register_fail_count = COALESCE(mother_register_fail_count, 0) + 1,
                    mother_register_last_error = 'SERVICE_RESTART_INTERRUPTED',
                    mother_register_failure_code = ?,
                    mother_register_failure_en = ?,
                    mother_register_failure_zh = ?,
                    mother_register_failed_at = CURRENT_TIMESTAMP,
                    mother_register_cooldown_until = DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 120 MINUTE)
              WHERE LOWER(email) = LOWER(?)
                AND COALESCE(mother_registered, 0) = 0`,
            [failureReason?.code || '', failureReason?.en || '', failureReason?.zh || '', email]
        ).catch(() => { });
    }

    const result = await runExecute(
        `UPDATE task_logs
         SET status = 'failed',
             message = LEFT(CASE
                 WHEN message IS NULL OR message = ''
                     THEN '服务重启后任务已中止，请重新发起'
                 ELSE CONCAT(message, '（服务重启后已中止，请重新发起）')
             END, ${TASK_LOG_MESSAGE_MAX_CHARS}),
             progress = GREATEST(progress, 100)
         WHERE status = 'running'`
    );
    return Number(result?.affectedRows || 0);
}

// 启动时先把所有 in_use 标记彻底重置（崩溃重启场景）
async function resetAllAssetLocks() {
    await Promise.all([
        runExecute(`UPDATE phone_assets SET in_use = 0, locked_at = NULL, locked_by = NULL WHERE in_use = 1`),
        runExecute(`UPDATE card_assets SET in_use = 0, locked_at = NULL, locked_by = NULL WHERE in_use = 1`),
        runExecute(`UPDATE pool_emails SET in_use = 0, locked_at = NULL, locked_by = NULL WHERE product_success = 0 AND in_use = 1`),
        runExecute(`UPDATE runtime_resource_scores SET in_use = 0, locked_at = NULL, locked_by = NULL WHERE in_use = 1`).catch(() => ({ affectedRows: 0 })),
        runExecute(`DELETE FROM pool_email_code_resource_locks`).catch(() => ({ affectedRows: 0 }))
    ]);
}

// 支持两种格式：
//   1) Outlook/MS OAuth2:  email----password----client_id----refresh_token
//   2) 邮箱 API:            email----https://example.com/query/email
//   3) 简单密码:            email\tpassword   或   email password
//   4) 主邮箱 IMAP 模式:    email
function parsePoolEmailDoubleDashLine(line) {
    const raw = String(line || '').trim();
    if (!raw || raw.includes('----')) {
        return null;
    }
    const marker = raw.indexOf('--');
    if (marker <= 0) {
        return null;
    }
    const email = raw.slice(0, marker).trim().toLowerCase();
    if (!email || !email.includes('@')) {
        return null;
    }
    const rest = raw.slice(marker + 2).trim();
    if (!rest) {
        return { email, password: '', clientId: '', refreshToken: '' };
    }
    const urlMatch = rest.match(/(?:^|--)(https?:\/\/\S+)$/i);
    if (urlMatch) {
        // 兼容导出/回导格式：邮箱--密码--取码链接。
        // 当前邮箱池没有独立 code_url 字段，邮箱 API 链接仍按既有约定写入 password 字段；中间密码暂不污染 client_id。
        const codeUrl = normalizePoolEmailApiUrlValue(urlMatch[1]);
        return { email, password: codeUrl, clientId: '', refreshToken: '' };
    }
    return { email, password: rest, clientId: '', refreshToken: '' };
}

// 支持多种格式：
//   1) Outlook/MS OAuth2:  email----password----client_id----refresh_token
//   2) 邮箱 API:            email----https://example.com/query/email
//   3) 回导格式:            email--password--https://example.com/query/email
//   4) 简单密码:            email\tpassword   或   email password
//   5) 主邮箱 IMAP 模式:    email
function parseMailTxtImport(text) {
    const lines = String(text || '').split(/\r?\n/);
    const out = [];
    let skipped = 0;

    for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) {
            continue;
        }

        let email = '';
        let password = '';
        let clientId = '';
        let refreshToken = '';

        if (line.includes('----')) {
            const segs = line.split('----').map((seg) => seg.trim());
            if (segs.length >= 4 && segs[0].includes('@')) {
                email = segs[0].toLowerCase();
                password = segs[1] || '';
                clientId = segs[2] || '';
                refreshToken = segs.slice(3).join('----').trim();
            } else if (segs.length >= 2 && segs[0].includes('@')) {
                email = segs[0].toLowerCase();
                password = segs.slice(1).join('----').trim();
            } else {
                skipped += 1;
                continue;
            }
        } else {
            const doubleDashRow = parsePoolEmailDoubleDashLine(line);
            if (doubleDashRow) {
                email = doubleDashRow.email;
                password = doubleDashRow.password;
                clientId = doubleDashRow.clientId;
                refreshToken = doubleDashRow.refreshToken;
            } else {
                let parts = line.split('\t').map((seg) => seg.trim()).filter(Boolean);
                if (parts.length < 2) {
                    parts = line.split(/\s+/).filter(Boolean);
                }
                if (parts.length < 1 || !parts[0].includes('@')) {
                    skipped += 1;
                    continue;
                }
                email = parts[0].toLowerCase();
                password = parts.slice(1).join(' ').trim();
            }
        }

        if (!email) {
            skipped += 1;
            continue;
        }

        password = normalizePoolEmailApiUrlValue(password);
        out.push({ email, password, clientId, refreshToken });
    }

    return { rows: out, skipped };
}

async function resetPoolEmailFailureStateForImport(connection, id) {
    const numericId = Number(id || 0);
    if (!numericId) {
        return { affectedRows: 0, locksReleased: 0 };
    }
    const [lockResult] = await connection.execute(
        `DELETE FROM pool_email_code_resource_locks WHERE pool_email_id = ?`,
        [numericId]
    ).catch(() => [{ affectedRows: 0 }]);
    const [updateResult] = await connection.execute(
        `UPDATE pool_emails
            SET is_active = 1,
                no_promo = 0,
                no_promo_at = NULL,
                mother_register_fail_count = 0,
                mother_register_last_error = '',
                mother_register_failure_code = '',
                mother_register_failure_en = '',
                mother_register_failure_zh = '',
                mother_register_failed_at = NULL,
                mother_register_cooldown_until = NULL,
                in_use = 0,
                locked_at = NULL,
                locked_by = NULL
          WHERE id = ?
            AND NOT ${poolEmailSuccessSql('pool_emails')}`,
        [numericId]
    );
    return {
        affectedRows: Number(updateResult?.affectedRows || 0),
        locksReleased: Number(lockResult?.affectedRows || 0)
    };
}

async function bulkImportPoolEmails(text) {
    const { rows, skipped } = parseMailTxtImport(text);
    let applied = 0;
    let oauthCount = 0;
    let apiCount = 0;
    let resetFailedCount = 0;

    await withTransaction(async (connection) => {
        for (let i = 0; i < rows.length; i++) {
            const { email, password, clientId, refreshToken } = rows[i];
            const codeResourceKey = normalizePoolEmailCodeResourceKey(password);
            if (refreshToken) {
                oauthCount += 1;
            }
            if (/^https?:\/\//i.test(String(password || '').trim())) {
                apiCount += 1;
            }
            const [existingRows] = await connection.query(
                `SELECT *
                   FROM pool_emails
                  WHERE LOWER(email) = LOWER(?)
                  LIMIT 1
                  FOR UPDATE`,
                [email]
            );
            const existing = existingRows[0] || null;
            const resetFailed = poolEmailRowIsDuplicateImportResettableFailure(existing);
            await connection.execute(
                `INSERT INTO pool_emails (email, password, client_id, refresh_token, sort_order, is_active, split_mother, split_child, code_resource_key,
                                          pool_email_source, pool_email_requested_at, pool_email_expires_at)
                 VALUES (?, ?, ?, ?, ?, 1, 1, 0, ?, '', NULL, NULL)
                 ON DUPLICATE KEY UPDATE
                    password = VALUES(password),
                    code_resource_key = VALUES(code_resource_key),
                    pool_email_source = '',
                    pool_email_requested_at = NULL,
                    pool_email_expires_at = NULL,
                    client_id = CASE WHEN VALUES(client_id) <> '' THEN VALUES(client_id) ELSE pool_emails.client_id END,
                    refresh_token = CASE WHEN VALUES(refresh_token) IS NOT NULL AND VALUES(refresh_token) <> ''
                                         THEN VALUES(refresh_token)
                                         ELSE pool_emails.refresh_token END,
                    split_mother = CASE WHEN COALESCE(pool_emails.split_child, 0) = 1 THEN 0 ELSE 1 END,
                    split_child = COALESCE(pool_emails.split_child, 0),
                    is_active = 1`,
                [email, password, clientId || '', refreshToken || null, i, codeResourceKey]
            );
            if (resetFailed && existing?.id) {
                const resetResult = await resetPoolEmailFailureStateForImport(connection, existing.id);
                if (Number(resetResult?.affectedRows || 0) > 0) {
                    resetFailedCount += 1;
                }
            }
            applied += 1;
        }
    });

    return { applied, parsed: rows.length, skipped, oauthCount, apiCount, resetFailedCount };
}

async function lookupPoolEmailRowsByEmails(emails = []) {
    const normalizedEmails = normalizeEmailList(emails);
    const map = new Map();
    if (!normalizedEmails.length) {
        return map;
    }

    for (const chunk of chunkList(normalizedEmails, POOL_EMAIL_CLASSIFICATION_QUERY_CHUNK_SIZE)) {
        const placeholders = chunk.map(() => '?').join(', ');
        const activeRows = await runQuery(
            `SELECT 'pool_emails' AS source_table, pe.*
               FROM pool_emails pe
              WHERE LOWER(pe.email) IN (${placeholders})`,
            chunk
        );
        for (const row of activeRows) {
            const email = String(row.email || '').trim().toLowerCase();
            if (email) {
                map.set(email, row);
            }
        }

        const archiveRows = await runQuery(
            `SELECT 'pool_email_archive' AS source_table, pea.*
               FROM pool_email_archive pea
              WHERE LOWER(pea.email) IN (${placeholders})`,
            chunk
        ).catch((error) => {
            if (/pool_email_archive/i.test(error.message || '')) {
                return [];
            }
            throw error;
        });
        for (const row of archiveRows) {
            const email = String(row.email || '').trim().toLowerCase();
            if (email && !map.has(email)) {
                map.set(email, row);
            }
        }
    }

    return map;
}

async function classifyPoolEmailList(emails = []) {
    const normalizedEmails = normalizeEmailList(emails);
    const rowsByEmail = await lookupPoolEmailRowsByEmails(normalizedEmails);
    const counts = {
        registered: 0,
        failed: 0,
        suspected: 0,
        unknown: 0
    };
    const items = normalizedEmails.map((email) => {
        const item = classifyPoolEmailRow(rowsByEmail.get(email), email);
        counts[item.category] = Number(counts[item.category] || 0) + 1;
        return item;
    });
    return {
        requested: normalizedEmails.length,
        items,
        counts
    };
}

async function classifyPoolEmailText(text) {
    const { rows, skipped } = parseMailTxtImport(text);
    const emails = normalizeEmailList(rows.map((row) => row.email));
    const result = await classifyPoolEmailList(emails);
    return {
        parsed: rows.length,
        unique: emails.length,
        skipped,
        ...result
    };
}

function normalizePoolEmailListOptions(options = {}) {
    const page = Math.max(1, Math.floor(Number(options.page || 1) || 1));
    const pageSize = Math.max(1, Math.min(500, Math.floor(Number(options.pageSize || options.limit || 50) || 50)));
    const keyword = String(options.keyword || options.search || '').trim().slice(0, 255);
    const status = String(options.status || options.filter || 'all').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_') || 'all';
    return { page, pageSize, keyword, status, offset: (page - 1) * pageSize };
}

function escapeSqlLike(value = '') {
    return String(value || '').replace(/[\\%_]/g, (m) => `\\${m}`);
}

function buildPoolEmailListWhere(options = {}) {
    const normalized = normalizePoolEmailListOptions(options);
    const where = [
        'pe.is_active = 1',
        `NOT EXISTS (
               SELECT 1
                 FROM sub_account_pool sap
                WHERE sap.is_active = 1
                  AND sap.source_pool_email_id = pe.id
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM sub_account_pool sap_email
                WHERE sap_email.is_active = 1
                  AND sap_email.email = pe.email
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM mother_account_pool mapool
                WHERE mapool.is_active = 1
                  AND mapool.source_pool_email_id = pe.id
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM mother_account_pool mapool_email
                WHERE mapool_email.is_active = 1
                  AND mapool_email.email = pe.email
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM unverified_account_pool uap
                WHERE uap.is_active = 1
                  AND (uap.source_pool_email_id = pe.id OR uap.email = pe.email)
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM unknown_account_pool ukp
                WHERE ukp.is_active = 1
                  AND (ukp.source_pool_email_id = pe.id OR ukp.email = pe.email)
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM mfa_pending_account_pool mpa
                WHERE mpa.is_active = 1
                  AND (mpa.source_pool_email_id = pe.id OR mpa.email = pe.email)
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM register_only_account_pool rop
                WHERE rop.is_active = 1
                  AND (rop.source_pool_email_id = pe.id OR rop.email = pe.email)
                LIMIT 1
           )`,
        `NOT EXISTS (
               SELECT 1
                 FROM sub2_account_pool sub2ap
                WHERE sub2ap.is_active = 1
                  AND (sub2ap.source_pool_email_id = pe.id OR sub2ap.email = pe.email)
                LIMIT 1
           )`
    ];
    const params = [];
    if (normalized.keyword) {
        const like = `%${escapeSqlLike(normalized.keyword)}%`;
        where.push('(pe.email LIKE ? OR CAST(pe.id AS CHAR) = ?)');
        params.push(like, normalized.keyword);
    }

    const apiUrlSql = "(LOWER(TRIM(pe.password)) LIKE 'http://%' OR LOWER(TRIM(pe.password)) LIKE 'https://%')";
    const passwordSql = `(LENGTH(TRIM(pe.password)) > 0
                       AND LOWER(TRIM(pe.password)) NOT LIKE 'http://%'
                       AND LOWER(TRIM(pe.password)) NOT LIKE 'https://%')`;
    const oauthSql = '(pe.refresh_token IS NOT NULL AND LENGTH(TRIM(pe.refresh_token)) > 0)';
    const coolingSql = '(pe.mother_register_cooldown_until IS NOT NULL AND pe.mother_register_cooldown_until > CURRENT_TIMESTAMP)';
    const failureSql = poolEmailRegistrationFailedSql('pe');
    switch (normalized.status) {
        case 'available':
        case 'fresh':
            where.push(poolEmailFreshRegistrationSql('pe'));
            break;
        case 'unregistered':
            where.push('COALESCE(pe.registered, 0) = 0');
            where.push('COALESCE(pe.mother_registered, 0) = 0');
            where.push('COALESCE(pe.product_success, 0) = 0');
            break;
        case 'registered':
            where.push('(COALESCE(pe.registered, 0) = 1 OR COALESCE(pe.mother_registered, 0) = 1)');
            break;
        case 'mother_registered':
        case 'mother':
            where.push('COALESCE(pe.mother_registered, 0) = 1');
            break;
        case 'unverified':
            where.push('COALESCE(pe.mother_registered, 0) = 1');
            where.push('COALESCE(pe.mother_login_verified, 0) = 0');
            where.push("LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0");
            where.push("LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0");
            break;
        case 'verified':
            where.push('COALESCE(pe.mother_login_verified, 0) = 1');
            break;
        case 'failed':
            where.push(`(${failureSql})`);
            break;
        case 'cooling':
            where.push(coolingSql);
            break;
        case 'api':
        case 'api_url':
            where.push(apiUrlSql);
            break;
        case 'oauth':
        case 'oauth2':
            where.push(oauthSql);
            break;
        case 'password':
            where.push(passwordSql);
            break;
        case 'smsbower':
            where.push("LOWER(COALESCE(pe.pool_email_source, '')) = 'smsbower'");
            break;
        case 'gmailnator':
            where.push("LOWER(COALESCE(pe.pool_email_source, '')) = 'gmailnator'");
            break;
        case 'mail_gateway':
        case 'gateway':
            where.push("LOWER(COALESCE(pe.pool_email_source, '')) = 'mail_gateway'");
            break;
        case 'exported':
            where.push('COALESCE(pe.mother_exported, 0) = 1');
            break;
        case 'plus':
            where.push(`EXISTS (
                SELECT 1
                  FROM product_assets pa_filter
                 WHERE pa_filter.email = pe.email
                   AND COALESCE(pa_filter.plus_confirmed, 0) = 1
                 LIMIT 1
            )`);
            break;
        case 'no_promo':
            where.push('COALESCE(pe.no_promo, 0) = 1');
            break;
        case 'all':
        default:
            break;
    }
    return { ...normalized, whereSql: where.join('\n           AND '), params };
}

function normalizePoolEmailRows(rows = [], splitChildCountByParentId = new Map()) {
    return rows.map((row) => {
        const motherRegisterFailCount = Number(row.mother_register_fail_count || 0);
        const noPromo = Number(row.no_promo || 0) === 1;
        const motherRegisterCooling = Number(row.mother_register_cooling || 0) === 1;
        const hasFailureSignal = motherRegisterFailCount > 0
            || noPromo
            || motherRegisterCooling
            || Boolean(String(row.mother_register_last_error || '').trim());
        const fallbackFailureReason = classifyPoolEmailFailureReason({
            error: row.mother_register_last_error || '',
            failCount: motherRegisterFailCount,
            noPromo,
            cooling: motherRegisterCooling
        });
        const failureReasonCode = hasFailureSignal ? String(row.mother_register_failure_code || fallbackFailureReason?.code || '').trim() : '';
        const failureReasonEn = hasFailureSignal ? String(row.mother_register_failure_en || fallbackFailureReason?.en || '').trim() : '';
        const failureReasonZh = hasFailureSignal ? String(row.mother_register_failure_zh || fallbackFailureReason?.zh || '').trim() : '';
        return {
            id: row.id,
            email: row.email,
            has_password: Number(row.has_password || 0) === 1,
            has_api_url: Number(row.has_api_url || 0) === 1,
            has_oauth: Number(row.has_oauth || 0) === 1,
            registered: Number(row.registered || 0) === 1,
            registered_at: row.registered_at,
            mother_registered: Number(row.mother_registered || 0) === 1,
            mother_registered_at: row.mother_registered_at,
            has_mother_password: Number(row.has_mother_password || 0) === 1,
            has_mother_mfa: Number(row.has_mother_mfa || 0) === 1,
            mother_exported: Number(row.mother_exported || 0) === 1,
            mother_exported_at: row.mother_exported_at,
            mother_login_verified: Number(row.mother_login_verified || 0) === 1,
            mother_login_verified_at: row.mother_login_verified_at,
            codex_usage_limit_type: row.codex_usage_limit_type || '',
            codex_usage_limit_marked: Number(row.codex_usage_limit_marked || 0) === 1,
            codex_usage_limit_checked_at: row.codex_usage_limit_checked_at,
            split_mother: Number(row.split_mother || 0) === 1,
            split_child: Number(row.split_child || 0) === 1,
            split_parent_id: row.split_parent_id || null,
            split_parent_email: row.split_parent_email || '',
            split_index: Number(row.split_index || 0),
            split_created_at: row.split_created_at,
            split_child_count: Number(splitChildCountByParentId.get(Number(row.id)) || 0),
            product_success: Number(row.product_success || 0) === 1,
            product_success_at: row.product_success_at,
            no_promo: noPromo,
            no_promo_at: row.no_promo_at,
            has_plus: Number(row.has_plus || 0) === 1,
            in_use: Number(row.in_use || 0) === 1,
            locked_at: row.locked_at,
            pool_email_source: row.pool_email_source || '',
            pool_email_requested_at: row.pool_email_requested_at,
            pool_email_expires_at: row.pool_email_expires_at,
            mother_register_fail_count: motherRegisterFailCount,
            mother_register_last_error: row.mother_register_last_error || '',
            mother_register_failure_code: failureReasonCode,
            mother_register_failure_en: failureReasonEn,
            mother_register_failure_zh: failureReasonZh,
            failure_reason_code: failureReasonCode,
            failure_reason_en: failureReasonEn,
            failure_reason_zh: failureReasonZh,
            failure_reason_raw: row.mother_register_last_error || '',
            mother_register_failed_at: row.mother_register_failed_at,
            mother_register_cooldown_until: row.mother_register_cooldown_until,
            mother_register_cooling: motherRegisterCooling,
            created_at: row.created_at
        };
    });
}

async function getPoolEmailSplitChildCountsForRows(rows = []) {
    const ids = Array.from(new Set((Array.isArray(rows) ? rows : [])
        .map((row) => Number(row.id || 0))
        .filter((id) => Number.isInteger(id) && id > 0)));
    if (!ids.length) {
        return new Map();
    }
    const splitRows = await runQuery(
        `SELECT parent_id, COUNT(DISTINCT child_id) AS child_count
           FROM (
                SELECT child.id AS child_id,
                       child.split_parent_id AS parent_id
                  FROM pool_emails child
                 WHERE child.is_active = 1
                   AND child.split_child = 1
                   AND child.split_parent_id IN (${ids.map(() => '?').join(', ')})
                UNION ALL
                SELECT child.id AS child_id,
                       parent.id AS parent_id
                  FROM pool_emails child
                  JOIN pool_emails parent
                    ON parent.email = child.split_parent_email
                 WHERE child.is_active = 1
                   AND child.split_child = 1
                   AND parent.id IN (${ids.map(() => '?').join(', ')})
                   AND child.split_parent_email IS NOT NULL
                   AND child.split_parent_email <> ''
           ) split_map
          WHERE parent_id IS NOT NULL
          GROUP BY parent_id`,
        [...ids, ...ids]
    );
    return new Map(splitRows.map((row) => [
        Number(row.parent_id),
        Number(row.child_count || 0)
    ]));
}

async function listPoolEmails(options = {}) {
    const query = buildPoolEmailListWhere(options);
    const rows = await runQuery(
        `SELECT pe.id, pe.email,
                CASE WHEN LOWER(TRIM(pe.password)) LIKE 'http://%' OR LOWER(TRIM(pe.password)) LIKE 'https://%' THEN 1 ELSE 0 END AS has_api_url,
                CASE WHEN LENGTH(TRIM(pe.password)) > 0
                       AND LOWER(TRIM(pe.password)) NOT LIKE 'http://%'
                       AND LOWER(TRIM(pe.password)) NOT LIKE 'https://%'
                     THEN 1 ELSE 0 END AS has_password,
                CASE WHEN pe.refresh_token IS NOT NULL AND LENGTH(TRIM(pe.refresh_token)) > 0 THEN 1 ELSE 0 END AS has_oauth,
                pe.registered, pe.registered_at, pe.product_success, pe.product_success_at,
                COALESCE(pe.mother_registered, 0) AS mother_registered,
                pe.mother_registered_at,
                CASE WHEN LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0 THEN 1 ELSE 0 END AS has_mother_password,
                CASE WHEN LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mother_mfa,
                COALESCE(pe.mother_exported, 0) AS mother_exported,
                pe.mother_exported_at,
                COALESCE(pe.mother_login_verified, 0) AS mother_login_verified,
                pe.mother_login_verified_at,
                COALESCE(pe.codex_usage_limit_type, '') AS codex_usage_limit_type,
                COALESCE(pe.codex_usage_limit_marked, 0) AS codex_usage_limit_marked,
                pe.codex_usage_limit_checked_at,
                COALESCE(pe.split_mother, 0) AS split_mother,
                COALESCE(pe.split_child, 0) AS split_child,
                pe.split_parent_id,
                pe.split_parent_email,
                COALESCE(pe.split_index, 0) AS split_index,
                pe.split_created_at,
                pe.in_use, pe.locked_at, pe.is_active, pe.created_at,
                COALESCE(pe.pool_email_source, '') AS pool_email_source,
                pe.pool_email_requested_at, pe.pool_email_expires_at,
                COALESCE(pe.mother_register_fail_count, 0) AS mother_register_fail_count,
                COALESCE(pe.mother_register_last_error, '') AS mother_register_last_error,
                COALESCE(pe.mother_register_failure_code, '') AS mother_register_failure_code,
                COALESCE(pe.mother_register_failure_en, '') AS mother_register_failure_en,
                COALESCE(pe.mother_register_failure_zh, '') AS mother_register_failure_zh,
                pe.mother_register_failed_at,
                pe.mother_register_cooldown_until,
                CASE WHEN pe.mother_register_cooldown_until IS NOT NULL
                       AND pe.mother_register_cooldown_until > CURRENT_TIMESTAMP
                     THEN 1 ELSE 0 END AS mother_register_cooling,
                COALESCE(pe.no_promo, 0) AS no_promo,
                pe.no_promo_at,
                CASE WHEN EXISTS (
                    SELECT 1
                      FROM product_assets pa
                     WHERE pa.email = pe.email
                       AND COALESCE(pa.plus_confirmed, 0) = 1
                     LIMIT 1
                ) THEN 1 ELSE 0 END AS has_plus
         FROM pool_emails pe
         WHERE ${query.whereSql}
         ORDER BY pe.id ASC
         LIMIT ? OFFSET ?`,
        [...query.params, query.pageSize, query.offset]
    );
    const countRows = await runQuery(
        `SELECT COUNT(*) AS total
           FROM pool_emails pe
          WHERE ${query.whereSql}`,
        query.params
    );
    const total = Number(countRows[0]?.total || 0);
    const splitChildCountByParentId = await getPoolEmailSplitChildCountsForRows(rows);
    const items = normalizePoolEmailRows(rows, splitChildCountByParentId);
    if (options && (options.paginated || Object.prototype.hasOwnProperty.call(options, 'page') || Object.prototype.hasOwnProperty.call(options, 'pageSize') || Object.prototype.hasOwnProperty.call(options, 'keyword') || Object.prototype.hasOwnProperty.call(options, 'status'))) {
        return {
            items,
            page: query.page,
            pageSize: query.pageSize,
            total,
            totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
            status: query.status,
            keyword: query.keyword
        };
    }
    return items;
}

async function getPoolEmailCredentials(id) {
    const rows = await runQuery(
        `SELECT id, email, password, client_id, refresh_token, registered, is_active
         FROM pool_emails
         WHERE id = ?
         LIMIT 1`,
        [Number(id)]
    );

    const row = rows[0];
    if (!row || Number(row.is_active || 0) !== 1) {
        return null;
    }

    return {
        id: row.id,
        email: row.email,
        password: row.password || '',
        clientId: row.client_id || '',
        refreshToken: row.refresh_token || '',
        registered: Number(row.registered || 0) === 1
    };
}

async function listFailedPoolEmailCodeLinkExportRows(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    const where = [
        'pe.is_active = 1',
        poolEmailRegistrationFailedSql('pe')
    ];
    const params = [];
    if (normalizedIds.length > 0) {
        where.push(`pe.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT pe.id,
                pe.email,
                pe.password,
                COALESCE(pe.mother_register_fail_count, 0) AS mother_register_fail_count,
                COALESCE(pe.mother_register_last_error, '') AS mother_register_last_error,
                COALESCE(pe.mother_register_failure_code, '') AS mother_register_failure_code,
                COALESCE(pe.mother_register_failure_en, '') AS mother_register_failure_en,
                COALESCE(pe.mother_register_failure_zh, '') AS mother_register_failure_zh,
                pe.mother_register_failed_at,
                pe.mother_register_cooldown_until,
                COALESCE(pe.registered, 0) AS registered,
                pe.registered_at,
                COALESCE(pe.mother_registered, 0) AS mother_registered,
                pe.mother_registered_at,
                pe.created_at
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
          ORDER BY pe.id ASC`,
        params
    );
    return rows.map((row) => {
        const codeLink = normalizePoolEmailApiUrlValue(row.password || '');
        const fallbackFailureReason = classifyPoolEmailFailureReason({
            error: row.mother_register_last_error || '',
            failCount: Number(row.mother_register_fail_count || 0)
        });
        return {
            id: row.id,
            email: row.email,
            codeLink: /^https?:\/\//i.test(codeLink) ? codeLink : '',
            failCount: Number(row.mother_register_fail_count || 0),
            lastError: row.mother_register_last_error || '',
            failureCode: row.mother_register_failure_code || fallbackFailureReason?.code || '',
            failureEn: row.mother_register_failure_en || fallbackFailureReason?.en || '',
            failureZh: row.mother_register_failure_zh || fallbackFailureReason?.zh || '',
            failedAt: row.mother_register_failed_at,
            cooldownUntil: row.mother_register_cooldown_until,
            registered: Number(row.registered || 0) === 1,
            registeredAt: row.registered_at,
            motherRegistered: Number(row.mother_registered || 0) === 1,
            motherRegisteredAt: row.mother_registered_at,
            createdAt: row.created_at
        };
    });
}

async function listPasswordlessRegisteredCandidateExportRows(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    const where = [
        'pe.is_active = 1',
        'COALESCE(pe.registered, 0) = 0',
        'COALESCE(pe.mother_registered, 0) = 0',
        poolEmailRegistrationFailedSql('pe'),
        `(
            pe.mother_register_last_error LIKE '%"stage": "passwordless_login"%'
            OR pe.mother_register_last_error LIKE '%passwordless_login%'
        )`,
        `(
            pe.mother_register_last_error LIKE '%passwordless_not_available%'
            OR pe.mother_register_last_error LIKE '%当前登录页未开放邮箱验证码登录%'
        )`
    ];
    const params = [];
    if (normalizedIds.length > 0) {
        where.push(`pe.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT pe.id,
                pe.email,
                pe.password,
                COALESCE(pe.mother_register_fail_count, 0) AS mother_register_fail_count,
                COALESCE(pe.mother_register_last_error, '') AS mother_register_last_error,
                COALESCE(pe.mother_register_failure_code, '') AS mother_register_failure_code,
                COALESCE(pe.mother_register_failure_en, '') AS mother_register_failure_en,
                COALESCE(pe.mother_register_failure_zh, '') AS mother_register_failure_zh,
                pe.mother_register_failed_at,
                pe.mother_register_cooldown_until,
                pe.created_at
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
          ORDER BY pe.id ASC`,
        params
    );
    return rows.map((row) => {
        const codeLink = normalizePoolEmailApiUrlValue(row.password || '');
        const fallbackFailureReason = classifyPoolEmailFailureReason({
            error: row.mother_register_last_error || '',
            failCount: Number(row.mother_register_fail_count || 0)
        });
        return {
            id: row.id,
            email: row.email,
            codeLink: /^https?:\/\//i.test(codeLink) ? codeLink : '',
            failCount: Number(row.mother_register_fail_count || 0),
            lastError: row.mother_register_last_error || '',
            failureCode: row.mother_register_failure_code || fallbackFailureReason?.code || '',
            failureEn: row.mother_register_failure_en || fallbackFailureReason?.en || '',
            failureZh: row.mother_register_failure_zh || fallbackFailureReason?.zh || '',
            failedAt: row.mother_register_failed_at,
            cooldownUntil: row.mother_register_cooldown_until,
            createdAt: row.created_at
        };
    });
}

async function listMotherBatchCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = Array.isArray(ids)
        ? ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)
        : [];
    const where = [
        'is_active = 1',
        'COALESCE(mother_registered, 0) = 1',
        "LENGTH(TRIM(COALESCE(mother_password, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length > 0) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, email, mother_password, mother_mfa_link, mother_registered_at,
                COALESCE(mother_exported, 0) AS mother_exported, mother_exported_at,
                COALESCE(mother_login_verified, 0) AS mother_login_verified, mother_login_verified_at,
                codex_usage_limit_type, codex_usage_limit_marked
         FROM pool_emails
         WHERE ${where.join(' AND ')}
         ORDER BY id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        email: row.email,
        password: row.mother_password || '',
        mfaLink: row.mother_mfa_link || '',
        motherRegisteredAt: row.mother_registered_at,
        motherExported: Number(row.mother_exported || 0) === 1,
        motherExportedAt: row.mother_exported_at,
        motherLoginVerified: Number(row.mother_login_verified || 0) === 1,
        motherLoginVerifiedAt: row.mother_login_verified_at,
        usageLimitType: row.codex_usage_limit_type || '',
        usageLimitMarked: Number(row.codex_usage_limit_marked || 0) === 1
    }));
}

async function markMotherBatchCredentialsExported(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE pool_emails
         SET mother_exported = 1,
             mother_exported_at = CURRENT_TIMESTAMP
         WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function deactivateDownflowPoolRecord(tableName, filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    if (!['mother_account_pool', 'sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool'].includes(tableName) || (!id && !email)) {
        return 0;
    }
    const where = [];
    const params = [];
    if (id > 0) {
        where.push('source_pool_email_id = ?');
        params.push(id);
    }
    if (email) {
        where.push('LOWER(email) = LOWER(?)');
        params.push(email);
    }
    const result = await runExecute(
        `UPDATE ${tableName}
            SET is_active = 0,
                updated_at = CURRENT_TIMESTAMP
          WHERE is_active = 1
            AND (${where.join(' OR ')})`,
        params
    );
    return Number(result?.affectedRows || 0);
}

async function deactivateConflictingDownflowPoolRecords(activeTableName, peerTableNames = []) {
    const allowedTables = new Set(['mother_account_pool', 'sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool']);
    const activeTable = String(activeTableName || '').trim();
    if (!allowedTables.has(activeTable)) {
        return 0;
    }
    const peers = Array.from(new Set((Array.isArray(peerTableNames) ? peerTableNames : [])
        .map((item) => String(item || '').trim())
        .filter((item) => allowedTables.has(item) && item !== activeTable)));
    let deactivated = 0;
    for (const peerTable of peers) {
        const result = await runExecute(
            `UPDATE ${peerTable} peer
                JOIN ${activeTable} active_pool
                  ON active_pool.is_active = 1
                 AND (
                        (active_pool.source_pool_email_id IS NOT NULL AND peer.source_pool_email_id = active_pool.source_pool_email_id)
                        OR LOWER(peer.email) = LOWER(active_pool.email)
                     )
               SET peer.is_active = 0,
                   peer.updated_at = CURRENT_TIMESTAMP
             WHERE peer.is_active = 1`
        );
        deactivated += Number(result?.affectedRows || 0);
    }
    return deactivated;
}

async function deactivatePeerPoolsForSync(activeTableName, peerTableNames = [], filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    if (id > 0 || email) {
        let deactivated = 0;
        for (const peerTable of peerTableNames) {
            deactivated += await deactivateDownflowPoolRecord(peerTable, { id, email });
        }
        return deactivated;
    }
    return deactivateConflictingDownflowPoolRecords(activeTableName, peerTableNames);
}

function normalizeMfaPendingAccountListOptions(options = {}) {
    const page = Math.max(1, Math.floor(Number(options.page || 1) || 1));
    const pageSize = Math.max(1, Math.min(500, Math.floor(Number(options.pageSize || options.limit || 50) || 50)));
    const keyword = String(options.keyword || options.search || '').trim().slice(0, 255);
    const status = String(options.status || options.filter || 'all').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_') || 'all';
    const flowStage = String(options.flowStage || options.flow_stage || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_');
    const ids = normalizeAccountPoolIds(options.ids);
    return {
        page,
        pageSize,
        keyword,
        status,
        flowStage,
        ids,
        offset: (page - 1) * pageSize,
        paginated: Boolean(
            options.paginated
            || Object.prototype.hasOwnProperty.call(options, 'page')
            || Object.prototype.hasOwnProperty.call(options, 'pageSize')
            || Object.prototype.hasOwnProperty.call(options, 'limit')
            || Object.prototype.hasOwnProperty.call(options, 'keyword')
            || Object.prototype.hasOwnProperty.call(options, 'search')
            || Object.prototype.hasOwnProperty.call(options, 'status')
            || Object.prototype.hasOwnProperty.call(options, 'filter')
            || Object.prototype.hasOwnProperty.call(options, 'flowStage')
            || Object.prototype.hasOwnProperty.call(options, 'flow_stage')
        )
    };
}

function buildMfaPendingAccountWhere(options = {}) {
    const query = normalizeMfaPendingAccountListOptions(options);
    const where = ['mpa.is_active = 1'];
    const params = [];
    if (query.keyword) {
        const like = `%${escapeSqlLike(query.keyword)}%`;
        where.push('(mpa.email LIKE ? OR CAST(mpa.id AS CHAR) = ? OR CAST(mpa.source_pool_email_id AS CHAR) = ?)');
        params.push(like, query.keyword, query.keyword);
    }
    if (query.ids.length) {
        where.push(`mpa.id IN (${query.ids.map(() => '?').join(', ')})`);
        params.push(...query.ids);
    }
    switch (query.status) {
        case 'pending':
        case 'ready':
            where.push(`mpa.status IN ('pending', 'failed')`);
            break;
        case 'running':
            where.push(`mpa.status = 'running'`);
            break;
        case 'failed':
            where.push(`mpa.status = 'failed'`);
            break;
        case 'completed':
        case 'success':
            where.push(`mpa.status = 'success'`);
            break;
        default:
            break;
    }
    if (query.flowStage && ['password_required', 'mfa_required', 'verify_required', 'ready', 'completed'].includes(query.flowStage)) {
        where.push('mpa.flow_stage = ?');
        params.push(query.flowStage);
    }
    return { ...query, whereSql: where.join('\n           AND '), params };
}

function isMfaPendingSyncTransientError(error) {
    const code = String(error?.code || error?.cause?.code || '');
    const errno = Number(error?.errno || error?.cause?.errno || 0);
    const message = String(error?.message || error?.cause?.message || error || '');
    return code === 'ER_LOCK_DEADLOCK'
        || code === 'ER_LOCK_WAIT_TIMEOUT'
        || errno === 1213
        || errno === 1205
        || /Deadlock found|Lock wait timeout|Query execution was interrupted/i.test(message);
}

async function syncMfaPendingAccountsToPendingPool(options = {}) {
    const maxAttempts = Math.max(1, Math.min(5, Number(options.attempts || 3) || 3));
    let lastError = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        try {
            const sourceRows = await runExecute(
        `INSERT INTO mfa_pending_account_pool (
             source_pool_email_id, email, code_url, source_type,
             password, mfa_link, usage_limit_type, usage_limit_marked,
             login_verified, flow_stage, status, is_active
         )
         SELECT pe.id,
                pe.email,
                pe.password,
                CASE WHEN COALESCE(pe.mother_registered, 0) = 1 THEN 'mother' ELSE 'registered' END,
                LEFT(COALESCE(NULLIF(TRIM(pe.mother_password), ''), NULLIF(TRIM(pa.password), ''), ''), 255),
                COALESCE(pe.mother_mfa_link, ''),
                COALESCE(pe.codex_usage_limit_type, ''),
                COALESCE(pe.codex_usage_limit_marked, 0),
                COALESCE(pe.mother_login_verified, 0),
                CASE
                    WHEN LENGTH(TRIM(COALESCE(NULLIF(TRIM(pe.mother_password), ''), NULLIF(TRIM(pa.password), ''), ''))) = 0
                        THEN 'password_required'
                    WHEN LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) = 0
                        THEN 'mfa_required'
                    WHEN COALESCE(pe.mother_login_verified, 0) = 0
                        THEN 'verify_required'
                    ELSE 'ready'
                END,
                'pending',
                1
           FROM pool_emails pe
           LEFT JOIN (
                SELECT LOWER(email) AS email_key, MAX(password) AS password
                  FROM product_assets
                 WHERE COALESCE(is_active, 1) = 1
                 GROUP BY LOWER(email)
           ) pa ON pa.email_key = LOWER(pe.email)
          WHERE pe.is_active = 1
            AND NOT EXISTS (
                SELECT 1
                  FROM sub_account_pool sap
                 WHERE sap.is_active = 1
                   AND (sap.source_pool_email_id = pe.id OR LOWER(sap.email) = LOWER(pe.email))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM mother_account_pool map
                 WHERE map.is_active = 1
                   AND (map.source_pool_email_id = pe.id OR LOWER(map.email) = LOWER(pe.email))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM unverified_account_pool uap
                 WHERE uap.is_active = 1
                   AND (uap.source_pool_email_id = pe.id OR LOWER(uap.email) = LOWER(pe.email))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM unknown_account_pool ukp
                 WHERE ukp.is_active = 1
                   AND (ukp.source_pool_email_id = pe.id OR LOWER(ukp.email) = LOWER(pe.email))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM register_only_account_pool rop
                 WHERE rop.is_active = 1
                   AND (rop.source_pool_email_id = pe.id OR LOWER(rop.email) = LOWER(pe.email))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM sub2_account_pool s2p
                 WHERE s2p.is_active = 1
                   AND (s2p.source_pool_email_id = pe.id OR LOWER(s2p.email) = LOWER(pe.email))
            )
            AND (
                (
                    COALESCE(pe.mother_registered, 0) = 1
                    AND LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0
                    AND LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) = 0
                )
                OR (
                    COALESCE(pe.registered, 0) = 1
                    AND COALESCE(pe.mother_registered, 0) = 0
                    AND (
                        LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0
                        OR LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0
                        OR LENGTH(TRIM(COALESCE(pa.password, ''))) > 0
                    )
                )
            )
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             code_url = VALUES(code_url),
             source_type = VALUES(source_type),
             password = CASE
                 WHEN mfa_pending_account_pool.status = 'running' THEN mfa_pending_account_pool.password
                 ELSE VALUES(password)
             END,
             mfa_link = CASE
                 WHEN mfa_pending_account_pool.status = 'running' THEN mfa_pending_account_pool.mfa_link
                 ELSE VALUES(mfa_link)
             END,
             usage_limit_type = VALUES(usage_limit_type),
             usage_limit_marked = VALUES(usage_limit_marked),
             login_verified = VALUES(login_verified),
             flow_stage = CASE
                 WHEN mfa_pending_account_pool.status = 'running' THEN mfa_pending_account_pool.flow_stage
                 ELSE VALUES(flow_stage)
             END,
             status = CASE
                 WHEN mfa_pending_account_pool.status IN ('running', 'failed') THEN mfa_pending_account_pool.status
                 ELSE 'pending'
             END,
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`
            );
            return Number(sourceRows?.affectedRows || 0);
        } catch (error) {
            lastError = error;
            if (!isMfaPendingSyncTransientError(error) || attempt >= maxAttempts) {
                throw error;
            }
            const delayMs = 150 * attempt + Math.floor(Math.random() * 150);
            await new Promise((resolve) => setTimeout(resolve, delayMs));
        }
    }
    throw lastError;
}

function mapMfaPendingAccountRow(row = {}) {
    return {
        id: row.id,
        source_pool_email_id: row.source_pool_email_id || null,
        source_email: row.source_email || '',
        email: row.email || '',
        source_type: row.source_type || 'registered',
        has_password: Number(row.has_password || 0) === 1,
        has_mfa: Number(row.has_mfa || 0) === 1,
        usage_limit_type: row.usage_limit_type || '',
        usage_limit_marked: Number(row.usage_limit_marked || 0) === 1,
        login_verified: Number(row.login_verified || 0) === 1,
        flow_stage: row.flow_stage || '',
        status: row.status || 'pending',
        last_error: row.last_error || '',
        attempt_count: Number(row.attempt_count || 0),
        last_attempt_at: row.last_attempt_at,
        locked_at: row.locked_at,
        exported: Number(row.exported || 0) === 1,
        exported_at: row.exported_at,
        is_active: Number(row.is_active || 0) === 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function listMfaPendingAccounts(options = {}) {
    await syncMfaPendingAccountsToPendingPool();
    const query = buildMfaPendingAccountWhere(options);
    const rows = await runQuery(
        `SELECT mpa.id,
                mpa.source_pool_email_id,
                mpa.email,
                mpa.source_type,
                CASE WHEN LENGTH(TRIM(COALESCE(mpa.password, ''))) > 0 THEN 1 ELSE 0 END AS has_password,
                CASE WHEN LENGTH(TRIM(COALESCE(mpa.mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mfa,
                COALESCE(mpa.usage_limit_type, '') AS usage_limit_type,
                COALESCE(mpa.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(mpa.login_verified, 0) AS login_verified,
                COALESCE(mpa.flow_stage, '') AS flow_stage,
                COALESCE(mpa.status, 'pending') AS status,
                COALESCE(mpa.last_error, '') AS last_error,
                COALESCE(mpa.attempt_count, 0) AS attempt_count,
                mpa.last_attempt_at,
                mpa.locked_at,
                COALESCE(mpa.exported, 0) AS exported,
                mpa.exported_at,
                mpa.is_active,
                mpa.created_at,
                mpa.updated_at,
                pe.email AS source_email
           FROM mfa_pending_account_pool mpa
           LEFT JOIN pool_emails pe ON pe.id = mpa.source_pool_email_id
          WHERE ${query.whereSql}
          ORDER BY mpa.id ASC
          LIMIT ? OFFSET ?`,
        [...query.params, query.pageSize, query.offset]
    );
    const countRows = await runQuery(
        `SELECT COUNT(*) AS total
           FROM mfa_pending_account_pool mpa
          WHERE ${query.whereSql}`,
        query.params
    );
    const total = Number(countRows[0]?.total || 0);
    const items = rows.map(mapMfaPendingAccountRow);
    if (query.paginated) {
        return {
            items,
            page: query.page,
            pageSize: query.pageSize,
            total,
            totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
            keyword: query.keyword,
            status: query.status,
            flowStage: query.flowStage
        };
    }
    return items;
}

async function getMfaPendingAccountCredentials(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return [];
    }
    await syncMfaPendingAccountsToPendingPool();
    const rows = await runQuery(
        `SELECT mpa.id,
                mpa.source_pool_email_id,
                mpa.email,
                mpa.code_url,
                mpa.source_type,
                mpa.password,
                COALESCE(mpa.mfa_link, '') AS mfa_link,
                COALESCE(mpa.usage_limit_type, '') AS usage_limit_type,
                COALESCE(mpa.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(mpa.login_verified, 0) AS login_verified,
                COALESCE(mpa.flow_stage, '') AS flow_stage,
                COALESCE(mpa.status, 'pending') AS status,
                COALESCE(mpa.last_error, '') AS last_error,
                COALESCE(mpa.attempt_count, 0) AS attempt_count
           FROM mfa_pending_account_pool mpa
          WHERE mpa.is_active = 1
            AND mpa.id IN (${normalizedIds.map(() => '?').join(', ')})
          ORDER BY mpa.id ASC`,
        normalizedIds
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        sourceType: row.source_type || 'registered',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        flowStage: row.flow_stage || '',
        status: row.status || 'pending',
        lastError: row.last_error || '',
        attemptCount: Number(row.attempt_count || 0)
    }));
}

async function reserveMfaPendingAccount(id, ownerKey = '') {
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return null;
    }
    const owner = String(ownerKey || '').slice(0, 128);
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT mpa.id,
                    mpa.source_pool_email_id,
                    mpa.email,
                    mpa.code_url,
                    mpa.source_type,
                    mpa.password,
                    COALESCE(mpa.mfa_link, '') AS mfa_link,
                    COALESCE(mpa.usage_limit_type, '') AS usage_limit_type,
                    COALESCE(mpa.usage_limit_marked, 0) AS usage_limit_marked,
                    COALESCE(mpa.login_verified, 0) AS login_verified,
                    COALESCE(mpa.flow_stage, '') AS flow_stage,
                    COALESCE(mpa.status, 'pending') AS status,
                    COALESCE(mpa.attempt_count, 0) AS attempt_count,
                    mpa.last_error
               FROM mfa_pending_account_pool mpa
              WHERE mpa.id = ?
                AND mpa.is_active = 1
                AND (
                    mpa.status IN ('pending', 'failed')
                    OR (mpa.status = 'running' AND (mpa.locked_at IS NULL OR mpa.locked_at < TIMESTAMPADD(MINUTE, -45, CURRENT_TIMESTAMP)))
                )
              LIMIT 1
              FOR UPDATE`,
            [normalizedId],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            return null;
        }
        await runExecute(
            `UPDATE mfa_pending_account_pool
                SET status = 'running',
                    locked_by = ?,
                    locked_at = CURRENT_TIMESTAMP,
                    last_attempt_at = CURRENT_TIMESTAMP,
                    attempt_count = COALESCE(attempt_count, 0) + 1,
                    last_error = ''
              WHERE id = ?`,
            [owner, normalizedId],
            { connection }
        );
        return {
            id: row.id,
            sourcePoolEmailId: row.source_pool_email_id || null,
            email: row.email || '',
            codeUrl: row.code_url || '',
            sourceType: row.source_type || 'registered',
            password: row.password || '',
            mfaLink: row.mfa_link || '',
            usageLimitType: row.usage_limit_type || '',
            usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
            loginVerified: Number(row.login_verified || 0) === 1,
            flowStage: row.flow_stage || '',
            status: row.status || 'pending',
            attemptCount: Number(row.attempt_count || 0)
        };
    });
}

async function markMfaPendingAccountFailure(input = {}) {
    const id = Number(input.id || input.pendingId || 0);
    if (!Number.isInteger(id) || id <= 0) {
        return 0;
    }
    const message = String(input.error || input.message || '').replace(/\s+/g, ' ').trim().slice(0, 4000);
    const result = await runExecute(
        `UPDATE mfa_pending_account_pool
            SET status = 'failed',
                flow_stage = CASE
                    WHEN LENGTH(TRIM(COALESCE(password, ''))) = 0 THEN 'password_required'
                    WHEN LENGTH(TRIM(COALESCE(mfa_link, ''))) = 0 THEN 'mfa_required'
                    ELSE 'verify_required'
                END,
                last_error = ?,
                locked_by = '',
                locked_at = NULL,
                last_attempt_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
          WHERE id = ? AND is_active = 1`,
        [message, id]
    );
    return Number(result?.affectedRows || 0);
}

async function markMfaPendingAccountResult(input = {}) {
    const id = Number(input.id || input.pendingId || 0);
    if (!Number.isInteger(id) || id <= 0) {
        return 0;
    }
    const password = String(input.password || '').trim();
    const mfaLink = String(input.mfaLink || input.mfa_link || '').trim();
    const loginVerified = Boolean(input.loginVerified);
    const usageLimitType = String(input.usageLimitType || '').trim().toLowerCase();
    const usageLimitMarked = Boolean(input.usageLimitMarked);
    const sourcePoolEmailId = Number(input.sourcePoolEmailId || 0);
    if (sourcePoolEmailId > 0) {
        await markPoolEmailMotherBatchResult({
            id: sourcePoolEmailId,
            password,
            mfaLink,
            loginVerified,
            usageLimitType,
            usageLimitMarked
        });
    }
    const result = await runExecute(
        `UPDATE mfa_pending_account_pool
            SET password = CASE WHEN ? <> '' THEN LEFT(?, 255) ELSE password END,
                mfa_link = CASE WHEN ? <> '' THEN ? ELSE mfa_link END,
                login_verified = ?,
                usage_limit_type = ?,
                usage_limit_marked = ?,
                flow_stage = 'completed',
                status = 'success',
                last_error = '',
                locked_by = '',
                locked_at = NULL,
                is_active = 0,
                updated_at = CURRENT_TIMESTAMP
          WHERE id = ?`,
        [password, password, mfaLink, mfaLink, loginVerified ? 1 : 0, usageLimitType, usageLimitMarked ? 1 : 0, id]
    );
    return Number(result?.affectedRows || 0);
}

async function deleteMfaPendingAccounts(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return { deleted: 0, sourceDeactivated: 0 };
    }
    const rows = await runQuery(
        `SELECT id, source_pool_email_id
           FROM mfa_pending_account_pool
          WHERE is_active = 1
            AND id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    const update = await runExecute(
        `UPDATE mfa_pending_account_pool
            SET is_active = 0,
                status = 'deleted',
                locked_by = '',
                locked_at = NULL,
                updated_at = CURRENT_TIMESTAMP
          WHERE is_active = 1
            AND id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    const sourceIds = Array.from(new Set(rows.map((row) => Number(row.source_pool_email_id || 0)).filter((id) => id > 0)));
    let sourceDeactivated = 0;
    if (sourceIds.length) {
        const sourceResult = await runExecute(
            `UPDATE pool_emails
                SET is_active = 0,
                    in_use = 0,
                    locked_at = NULL,
                    locked_by = NULL
              WHERE is_active = 1
                AND id IN (${sourceIds.map(() => '?').join(', ')})`,
            sourceIds
        );
        sourceDeactivated = Number(sourceResult?.affectedRows || 0);
    }
    return { deleted: Number(update?.affectedRows || 0), sourceDeactivated };
}

async function syncWeeklyMotherAccountsToMotherPool(filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    const where = [
        'pe.is_active = 1',
        'COALESCE(pe.mother_registered, 0) = 1',
        'COALESCE(pe.mother_login_verified, 0) = 1',
        "(LOWER(TRIM(COALESCE(pe.codex_usage_limit_type, ''))) = 'weekly' OR COALESCE(pe.codex_usage_limit_marked, 0) = 1)",
        "LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0",
        `NOT EXISTS (
             SELECT 1
               FROM sub2_account_pool sub2_sync
              WHERE sub2_sync.is_active = 1
                AND (sub2_sync.source_pool_email_id = pe.id OR sub2_sync.email = pe.email)
              LIMIT 1
         )`
    ];
    const params = [];
    if (id > 0) {
        where.push('pe.id = ?');
        params.push(id);
    } else if (email) {
        where.push('LOWER(pe.email) = LOWER(?)');
        params.push(email);
    }

    const result = await runExecute(
        `INSERT INTO mother_account_pool (
             source_pool_email_id, email, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, is_active
         )
         SELECT pe.id,
                pe.email,
                LEFT(COALESCE(pe.mother_password, ''), 255),
                pe.mother_mfa_link,
                'weekly',
                1,
                COALESCE(pe.mother_login_verified, 0),
                pe.mother_registered_at,
                1
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             password = VALUES(password),
             mfa_link = VALUES(mfa_link),
             usage_limit_type = 'weekly',
             usage_limit_marked = 1,
             login_verified = VALUES(login_verified),
             source_registered_at = COALESCE(VALUES(source_registered_at), mother_account_pool.source_registered_at),
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        params
    );
    const affected = Number(result?.affectedRows || 0);
    if (affected > 0) {
        await deactivatePeerPoolsForSync('mother_account_pool', ['sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool'], { id, email });
    }
    return affected;
}

async function syncMonthlyMotherAccountsToSubPool(filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    const where = [
        'pe.is_active = 1',
        'COALESCE(pe.mother_registered, 0) = 1',
        'COALESCE(pe.mother_login_verified, 0) = 1',
        "(LOWER(TRIM(COALESCE(pe.codex_usage_limit_type, ''))) = 'monthly' OR (LOWER(TRIM(COALESCE(pe.codex_usage_limit_type, ''))) = '' AND COALESCE(pe.codex_usage_limit_marked, 0) = 0))",
        "LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0",
        `NOT EXISTS (
             SELECT 1
               FROM sub2_account_pool sub2_sync
              WHERE sub2_sync.is_active = 1
                AND (sub2_sync.source_pool_email_id = pe.id OR sub2_sync.email = pe.email)
              LIMIT 1
         )`
    ];
    const params = [];
    if (id > 0) {
        where.push('pe.id = ?');
        params.push(id);
    } else if (email) {
        where.push('LOWER(pe.email) = LOWER(?)');
        params.push(email);
    }

    const result = await runExecute(
        `INSERT INTO sub_account_pool (
             source_pool_email_id, email, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, session_fetched, session_fetched_at, is_active
         )
         SELECT pe.id,
                pe.email,
                LEFT(COALESCE(pe.mother_password, ''), 255),
                pe.mother_mfa_link,
                'monthly',
                COALESCE(pe.codex_usage_limit_marked, 0),
                COALESCE(pe.mother_login_verified, 0),
                pe.mother_registered_at,
                CASE WHEN EXISTS (
                    SELECT 1
                      FROM sub_account_session_pool sess_mark
                     WHERE sess_mark.is_active = 1
                       AND (sess_mark.source_pool_email_id = pe.id OR LOWER(sess_mark.email) = LOWER(pe.email))
                     LIMIT 1
                ) THEN 1 ELSE 0 END,
                (
                    SELECT MAX(sess_mark.fetched_at)
                      FROM sub_account_session_pool sess_mark
                     WHERE sess_mark.is_active = 1
                       AND (sess_mark.source_pool_email_id = pe.id OR LOWER(sess_mark.email) = LOWER(pe.email))
                ),
                1
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             password = VALUES(password),
             mfa_link = VALUES(mfa_link),
             usage_limit_type = 'monthly',
             usage_limit_marked = VALUES(usage_limit_marked),
             login_verified = VALUES(login_verified),
             source_registered_at = COALESCE(VALUES(source_registered_at), sub_account_pool.source_registered_at),
             session_fetched = GREATEST(COALESCE(sub_account_pool.session_fetched, 0), VALUES(session_fetched)),
             session_fetched_at = COALESCE(VALUES(session_fetched_at), sub_account_pool.session_fetched_at),
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        params
    );
    const affected = Number(result?.affectedRows || 0);
    if (affected > 0) {
        await deactivatePeerPoolsForSync('sub_account_pool', ['mother_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool'], { id, email });
    }
    return affected;
}

async function syncUnverifiedMotherAccountsToUnverifiedPool(filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    const where = [
        'pe.is_active = 1',
        'COALESCE(pe.mother_registered, 0) = 1',
        'COALESCE(pe.mother_login_verified, 0) = 0',
        "LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0",
        `NOT EXISTS (
             SELECT 1
               FROM sub2_account_pool sub2_sync
              WHERE sub2_sync.is_active = 1
                AND (sub2_sync.source_pool_email_id = pe.id OR sub2_sync.email = pe.email)
              LIMIT 1
         )`
    ];
    const params = [];
    if (id > 0) {
        where.push('pe.id = ?');
        params.push(id);
    } else if (email) {
        where.push('LOWER(pe.email) = LOWER(?)');
        params.push(email);
    }

    const result = await runExecute(
        `INSERT INTO unverified_account_pool (
             source_pool_email_id, email, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, is_active
         )
         SELECT pe.id,
                pe.email,
                LEFT(COALESCE(pe.mother_password, ''), 255),
                pe.mother_mfa_link,
                COALESCE(NULLIF(LOWER(TRIM(pe.codex_usage_limit_type)), ''), 'unverified'),
                COALESCE(pe.codex_usage_limit_marked, 0),
                0,
                pe.mother_registered_at,
                1
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             password = VALUES(password),
             mfa_link = VALUES(mfa_link),
             usage_limit_type = VALUES(usage_limit_type),
             usage_limit_marked = VALUES(usage_limit_marked),
             login_verified = 0,
             source_registered_at = COALESCE(VALUES(source_registered_at), unverified_account_pool.source_registered_at),
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        params
    );
    const affected = Number(result?.affectedRows || 0);
    if (affected > 0) {
        await deactivatePeerPoolsForSync('unverified_account_pool', ['mother_account_pool', 'sub_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool'], { id, email });
    }
    return affected;
}

async function syncUnknownMotherAccountsToUnknownPool(filter = {}) {
    const id = Number(filter.id || filter.poolEmailId || filter.sourcePoolEmailId || 0);
    const email = String(filter.email || '').trim();
    const where = [
        'pe.is_active = 1',
        'COALESCE(pe.mother_registered, 0) = 1',
        'COALESCE(pe.mother_login_verified, 0) = 1',
        "LOWER(TRIM(COALESCE(pe.codex_usage_limit_type, ''))) NOT IN ('', 'monthly', 'weekly')",
        'COALESCE(pe.codex_usage_limit_marked, 0) = 0',
        "LENGTH(TRIM(COALESCE(pe.mother_password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(pe.mother_mfa_link, ''))) > 0",
        `NOT EXISTS (
             SELECT 1
               FROM sub2_account_pool sub2_sync
              WHERE sub2_sync.is_active = 1
                AND (sub2_sync.source_pool_email_id = pe.id OR sub2_sync.email = pe.email)
              LIMIT 1
         )`
    ];
    const params = [];
    if (id > 0) {
        where.push('pe.id = ?');
        params.push(id);
    } else if (email) {
        where.push('LOWER(pe.email) = LOWER(?)');
        params.push(email);
    }

    const result = await runExecute(
        `INSERT INTO unknown_account_pool (
             source_pool_email_id, email, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, is_active
         )
         SELECT pe.id,
                pe.email,
                LEFT(COALESCE(pe.mother_password, ''), 255),
                pe.mother_mfa_link,
                COALESCE(NULLIF(LOWER(TRIM(pe.codex_usage_limit_type)), ''), 'unknown'),
                COALESCE(pe.codex_usage_limit_marked, 0),
                1,
                pe.mother_registered_at,
                1
           FROM pool_emails pe
          WHERE ${where.join(' AND ')}
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             password = VALUES(password),
             mfa_link = VALUES(mfa_link),
             usage_limit_type = VALUES(usage_limit_type),
             usage_limit_marked = VALUES(usage_limit_marked),
             login_verified = 1,
             source_registered_at = COALESCE(VALUES(source_registered_at), unknown_account_pool.source_registered_at),
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        params
    );
    const affected = Number(result?.affectedRows || 0);
    if (affected > 0) {
        await deactivatePeerPoolsForSync('unknown_account_pool', ['mother_account_pool', 'sub_account_pool', 'unverified_account_pool', 'mfa_pending_account_pool', 'register_only_account_pool'], { id, email });
    }
    return affected;
}


async function markPoolEmailUnknownAccountResult(input = {}) {
    const id = Number(input.id || input.poolEmailId || input.sourcePoolEmailId || 0);
    const email = String(input.email || '').trim();
    if (!id && !email) {
        return 0;
    }
    const passwordValue = String(input.password || input.motherPassword || '').slice(0, 255);
    const mfaLinkValue = String(input.mfaLink || input.mfa_link || '').trim();
    const reason = String(input.reason || 'unknown').replace(/\s+/g, ' ').trim().slice(0, 4000) || 'unknown';
    const lastError = String(input.error || input.lastError || input.message || reason).replace(/\s+/g, ' ').trim().slice(0, 4000);
    // pool_emails.mother_register_last_error 在旧库中通常是 VARCHAR(255)，这里只存摘要；
    // unknown_account_pool.last_error 是 TEXT，保留完整错误详情，避免 user_already_exists 等长 JSON 导致整批任务异常。
    const poolLastError = lastError.slice(0, 255);
    const storageStatePath = String(input.storageStatePath || input.storage_state_path || '').trim();
    const sessionArtifactPath = String(input.sessionArtifactPath || input.session_artifact_path || '').trim();
    const tracePath = String(input.tracePath || input.trace_path || '').trim();
    const rows = await runQuery(
        id
            ? `SELECT id, email, password, mother_password, mother_mfa_link, mother_registered_at, registered_at
                 FROM pool_emails
                WHERE id = ?
                LIMIT 1`
            : `SELECT id, email, password, mother_password, mother_mfa_link, mother_registered_at, registered_at
                 FROM pool_emails
                WHERE LOWER(email) = LOWER(?)
                LIMIT 1`,
        [id || email]
    );
    const row = rows[0] || {};
    const sourcePoolEmailId = Number(row.id || id || 0) || null;
    const targetEmail = String(row.email || email || '').trim();
    if (!targetEmail) {
        return 0;
    }
    const finalPassword = passwordValue || String(row.mother_password || '').slice(0, 255);
    const finalMfaLink = mfaLinkValue || String(row.mother_mfa_link || '').trim();
    const updateResult = await runExecute(
        sourcePoolEmailId
            ? `UPDATE pool_emails
                  SET registered = CASE WHEN COALESCE(registered, 0) = 1 OR COALESCE(mother_registered, 0) = 1 THEN 1 ELSE registered END,
                      registered_at = CASE WHEN COALESCE(registered, 0) = 1 OR COALESCE(mother_registered, 0) = 1 THEN COALESCE(registered_at, CURRENT_TIMESTAMP) ELSE registered_at END,
                      mother_registered = CASE WHEN ? <> '' OR ? <> '' THEN 1 ELSE mother_registered END,
                      mother_registered_at = CASE WHEN ? <> '' OR ? <> '' THEN COALESCE(mother_registered_at, CURRENT_TIMESTAMP) ELSE mother_registered_at END,
                      mother_password = CASE WHEN ? <> '' THEN ? ELSE mother_password END,
                      mother_mfa_link = CASE WHEN ? <> '' THEN ? ELSE mother_mfa_link END,
                      mother_login_verified = 0,
                      mother_login_verified_at = NULL,
                      codex_usage_limit_type = 'unknown',
                      codex_usage_limit_marked = 0,
                      mother_register_fail_count = 0,
                      mother_register_last_error = ?,
                      mother_register_failure_code = 'unknown_account',
                      mother_register_failure_en = 'Unknown account state',
                      mother_register_failure_zh = '未知账号状态',
                      mother_register_failed_at = CURRENT_TIMESTAMP,
                      mother_register_cooldown_until = NULL,
                      in_use = 0,
                      locked_at = NULL,
                      locked_by = NULL
                WHERE id = ?`
            : `UPDATE pool_emails
                  SET registered = CASE WHEN COALESCE(registered, 0) = 1 OR COALESCE(mother_registered, 0) = 1 THEN 1 ELSE registered END,
                      registered_at = CASE WHEN COALESCE(registered, 0) = 1 OR COALESCE(mother_registered, 0) = 1 THEN COALESCE(registered_at, CURRENT_TIMESTAMP) ELSE registered_at END,
                      mother_registered = CASE WHEN ? <> '' OR ? <> '' THEN 1 ELSE mother_registered END,
                      mother_registered_at = CASE WHEN ? <> '' OR ? <> '' THEN COALESCE(mother_registered_at, CURRENT_TIMESTAMP) ELSE mother_registered_at END,
                      mother_password = CASE WHEN ? <> '' THEN ? ELSE mother_password END,
                      mother_mfa_link = CASE WHEN ? <> '' THEN ? ELSE mother_mfa_link END,
                      mother_login_verified = 0,
                      mother_login_verified_at = NULL,
                      codex_usage_limit_type = 'unknown',
                      codex_usage_limit_marked = 0,
                      mother_register_fail_count = 0,
                      mother_register_last_error = ?,
                      mother_register_failure_code = 'unknown_account',
                      mother_register_failure_en = 'Unknown account state',
                      mother_register_failure_zh = '未知账号状态',
                      mother_register_failed_at = CURRENT_TIMESTAMP,
                      mother_register_cooldown_until = NULL,
                      in_use = 0,
                      locked_at = NULL,
                      locked_by = NULL
                WHERE LOWER(email) = LOWER(?)`,
        [finalPassword, finalMfaLink, finalPassword, finalMfaLink, finalPassword, finalPassword, finalMfaLink, finalMfaLink, poolLastError, sourcePoolEmailId || targetEmail]
    );
    const sourceRegisteredAt = row.mother_registered_at || row.registered_at || null;
    const insertResult = await runExecute(
        `INSERT INTO unknown_account_pool (
             source_pool_email_id, email, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, reason, last_error,
             storage_state_path, session_artifact_path, trace_path, is_active
         ) VALUES (?, ?, ?, ?, 'unknown', 0, 0,
                   COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, ?, 1)
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             password = CASE WHEN VALUES(password) <> '' THEN VALUES(password) ELSE unknown_account_pool.password END,
             mfa_link = CASE WHEN VALUES(mfa_link) <> '' THEN VALUES(mfa_link) ELSE unknown_account_pool.mfa_link END,
             usage_limit_type = 'unknown',
             usage_limit_marked = 0,
             login_verified = 0,
             source_registered_at = COALESCE(unknown_account_pool.source_registered_at, VALUES(source_registered_at)),
             reason = VALUES(reason),
             last_error = VALUES(last_error),
             storage_state_path = CASE WHEN VALUES(storage_state_path) <> '' THEN VALUES(storage_state_path) ELSE unknown_account_pool.storage_state_path END,
             session_artifact_path = CASE WHEN VALUES(session_artifact_path) <> '' THEN VALUES(session_artifact_path) ELSE unknown_account_pool.session_artifact_path END,
             trace_path = CASE WHEN VALUES(trace_path) <> '' THEN VALUES(trace_path) ELSE unknown_account_pool.trace_path END,
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        [
            sourcePoolEmailId,
            targetEmail,
            finalPassword,
            finalMfaLink,
            sourceRegisteredAt,
            reason,
            lastError,
            storageStatePath,
            sessionArtifactPath,
            tracePath
        ]
    );
    const affected = Number(updateResult?.affectedRows || 0) + Number(insertResult?.affectedRows || 0);
    if (affected > 0) {
        await releasePoolEmailCodeResourceLockForTarget({ id: sourcePoolEmailId || id, email: targetEmail }).catch(() => 0);
        await deactivatePeerPoolsForSync('unknown_account_pool', [
            'mother_account_pool',
            'sub_account_pool',
            'unverified_account_pool',
            'mfa_pending_account_pool',
            'register_only_account_pool'
        ], { id: sourcePoolEmailId || id, email: targetEmail }).catch(() => 0);
    }
    return affected;
}

async function listMotherAccounts() {
    await syncWeeklyMotherAccountsToMotherPool();
    const rows = await runQuery(
        `SELECT ma.id,
                ma.source_pool_email_id,
                ma.email,
                CASE WHEN LENGTH(TRIM(COALESCE(ma.password, ''))) > 0 THEN 1 ELSE 0 END AS has_password,
                CASE WHEN LENGTH(TRIM(COALESCE(ma.mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mfa,
                COALESCE(ma.usage_limit_type, '') AS usage_limit_type,
                COALESCE(ma.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(ma.login_verified, 0) AS login_verified,
                ma.source_registered_at,
                COALESCE(ma.exported, 0) AS exported,
                ma.exported_at,
                COALESCE(ma.is_active, 0) AS is_active,
                ma.created_at,
                ma.updated_at,
                pe.email AS source_email
           FROM mother_account_pool ma
           LEFT JOIN pool_emails pe ON pe.id = ma.source_pool_email_id
          WHERE ma.is_active = 1
          ORDER BY ma.id ASC`
    );
    return rows.map((row) => ({
        id: row.id,
        source_pool_email_id: row.source_pool_email_id || null,
        source_email: row.source_email || '',
        email: row.email || '',
        has_password: Number(row.has_password || 0) === 1,
        has_mfa: Number(row.has_mfa || 0) === 1,
        usage_limit_type: row.usage_limit_type || '',
        usage_limit_marked: Number(row.usage_limit_marked || 0) === 1,
        login_verified: Number(row.login_verified || 0) === 1,
        source_registered_at: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exported_at: row.exported_at,
        is_active: Number(row.is_active || 0) === 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    }));
}

async function listMotherAccountCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const where = [
        'is_active = 1',
        'COALESCE(login_verified, 0) = 1',
        "LENGTH(TRIM(COALESCE(password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(mfa_link, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, source_pool_email_id, email, password, mfa_link,
                usage_limit_type, usage_limit_marked, login_verified,
                source_registered_at, exported, exported_at
           FROM mother_account_pool
          WHERE ${where.join(' AND ')}
          ORDER BY id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at
    }));
}

async function markMotherAccountCredentialsExported(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE mother_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function deactivateAccountPoolRows(tableName, ids = []) {
    if (!['mother_account_pool', 'sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'register_only_account_pool'].includes(tableName)) {
        throw new Error('invalid account pool table');
    }
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return { requested: 0, matched: 0, deleted: 0, sourceDeactivated: 0, downflowDeactivated: 0 };
    }

    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT id, source_pool_email_id, email
               FROM ${tableName}
              WHERE is_active = 1
                AND id IN (${normalizedIds.map(() => '?').join(', ')})`,
            normalizedIds,
            { connection }
        );
        const rowIds = rows.map((row) => Number(row.id)).filter((id) => Number.isInteger(id) && id > 0);
        if (!rowIds.length) {
            return { requested: normalizedIds.length, matched: 0, deleted: 0, sourceDeactivated: 0, downflowDeactivated: 0 };
        }
        const sourceIds = Array.from(new Set(rows
            .map((row) => Number(row.source_pool_email_id || 0))
            .filter((id) => Number.isInteger(id) && id > 0)));
        const emails = Array.from(new Set(rows
            .map((row) => String(row.email || '').trim().toLowerCase())
            .filter(Boolean)));

        const deletedResult = await runExecute(
            `UPDATE ${tableName}
                SET is_active = 0,
                    updated_at = CURRENT_TIMESTAMP
              WHERE id IN (${rowIds.map(() => '?').join(', ')})`,
            rowIds,
            { connection }
        );

        let sourceDeactivated = 0;
        const sourceWhere = [];
        const sourceParams = [];
        if (sourceIds.length) {
            sourceWhere.push(`id IN (${sourceIds.map(() => '?').join(', ')})`);
            sourceParams.push(...sourceIds);
        }
        if (emails.length) {
            sourceWhere.push(`LOWER(email) IN (${emails.map(() => '?').join(', ')})`);
            sourceParams.push(...emails);
        }
        if (sourceWhere.length) {
            const sourceResult = await runExecute(
                `UPDATE pool_emails
                    SET is_active = 0,
                        in_use = 0,
                        locked_at = NULL,
                        locked_by = NULL
                  WHERE ${sourceWhere.join(' OR ')}`,
                sourceParams,
                { connection }
            );
            sourceDeactivated = Number(sourceResult?.affectedRows || 0);
        }

        let downflowDeactivated = 0;
        const downflowWhere = [];
        const downflowParams = [];
        if (sourceIds.length) {
            downflowWhere.push(`source_pool_email_id IN (${sourceIds.map(() => '?').join(', ')})`);
            downflowParams.push(...sourceIds);
        }
        if (emails.length) {
            downflowWhere.push(`LOWER(email) IN (${emails.map(() => '?').join(', ')})`);
            downflowParams.push(...emails);
        }
        if (downflowWhere.length) {
            for (const downflowTable of ['mother_account_pool', 'sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'register_only_account_pool']) {
                const downflowResult = await runExecute(
                    `UPDATE ${downflowTable}
                        SET is_active = 0,
                            updated_at = CURRENT_TIMESTAMP
                      WHERE is_active = 1
                        AND (${downflowWhere.join(' OR ')})`,
                    downflowParams,
                    { connection }
                );
                downflowDeactivated += Number(downflowResult?.affectedRows || 0);
            }
        }

        return {
            requested: normalizedIds.length,
            matched: rows.length,
            deleted: Number(deletedResult?.affectedRows || 0),
            sourceDeactivated,
            downflowDeactivated
        };
    });
}

async function deleteMotherAccounts(ids = []) {
    return deactivateAccountPoolRows('mother_account_pool', ids);
}

async function deleteSubAccounts(ids = []) {
    return deactivateAccountPoolRows('sub_account_pool', ids);
}

async function deleteUnverifiedAccounts(ids = []) {
    return deactivateAccountPoolRows('unverified_account_pool', ids);
}

async function deleteUnknownAccounts(ids = []) {
    return deactivateAccountPoolRows('unknown_account_pool', ids);
}

async function deleteRegisterOnlyAccounts(ids = []) {
    return deactivateAccountPoolRows('register_only_account_pool', ids);
}


function normalizeAccountPoolListOptions(options = {}) {
    const page = Math.max(1, Math.floor(Number(options.page || 1) || 1));
    const pageSize = Math.max(1, Math.min(500, Math.floor(Number(options.pageSize || options.limit || 50) || 50)));
    const keyword = String(options.keyword || options.search || '').trim().slice(0, 255);
    const status = String(options.status || options.filter || 'all').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_') || 'all';
    const sourceType = String(options.sourceType || options.source || 'all').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_') || 'all';
    const paginated = Boolean(options.paginated
        || Object.prototype.hasOwnProperty.call(options, 'page')
        || Object.prototype.hasOwnProperty.call(options, 'pageSize')
        || Object.prototype.hasOwnProperty.call(options, 'limit')
        || Object.prototype.hasOwnProperty.call(options, 'keyword')
        || Object.prototype.hasOwnProperty.call(options, 'search')
        || Object.prototype.hasOwnProperty.call(options, 'status')
        || Object.prototype.hasOwnProperty.call(options, 'filter')
        || Object.prototype.hasOwnProperty.call(options, 'source')
        || Object.prototype.hasOwnProperty.call(options, 'sourceType'));
    return { page, pageSize, keyword, status, sourceType, offset: (page - 1) * pageSize, paginated };
}

function normalizeAccountPoolIds(ids = []) {
    return Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
}

function buildAccountPoolListWhere(alias, options = {}) {
    const normalized = normalizeAccountPoolListOptions(options);
    const a = String(alias || 'ap').trim() || 'ap';
    const isSub2Pool = options.isSub2Pool === true;
    const hasSourceAccountId = options.hasSourceAccountId === true;
    const hasSourcePoolType = options.hasSourcePoolType === true;
    const hasSubmitColumns = options.hasSubmitColumns !== false;
    const hasVerifyColumns = options.hasVerifyColumns === true;
    const hasSessionFetchColumns = options.hasSessionFetchColumns === true;
    const where = [`${a}.is_active = 1`];
    const params = [];
    if (normalized.keyword) {
        const like = `%${escapeSqlLike(normalized.keyword)}%`;
        const parts = [`${a}.email LIKE ?`, `CAST(${a}.id AS CHAR) = ?`, `CAST(${a}.source_pool_email_id AS CHAR) = ?`, `COALESCE(${a}.sub2api_account_id, '') LIKE ?`];
        params.push(like, normalized.keyword, normalized.keyword, like);
        if (hasSourceAccountId) {
            parts.push(`CAST(${a}.source_account_id AS CHAR) = ?`);
            params.push(normalized.keyword);
        }
        where.push(`(${parts.join(' OR ')})`);
    }
    switch (normalized.status) {
        case 'exported':
            where.push(`COALESCE(${a}.exported, 0) = 1`);
            break;
        case 'unexported':
        case 'not_exported':
            where.push(`COALESCE(${a}.exported, 0) = 0`);
            break;
        case 'session_fetch_failed':
        case 'session_failed':
            where.push(hasSessionFetchColumns ? `LENGTH(TRIM(COALESCE(${a}.session_fetch_last_error, ''))) > 0` : '1 = 0');
            break;
        case 'session_fetched':
        case 'session_fetch_success':
        case 'session_ready':
            where.push(hasSessionFetchColumns ? `COALESCE(${a}.session_fetched, 0) = 1` : '1 = 0');
            break;
        case 'session_unfetched':
        case 'session_not_fetched':
            where.push(hasSessionFetchColumns ? `COALESCE(${a}.session_fetched, 0) = 0` : '1 = 0');
            break;
        case 'submit_failed':
        case 'failed':
            if (hasSubmitColumns && !isSub2Pool) {
                where.push(`LENGTH(TRIM(COALESCE(${a}.sub2api_last_error, ''))) > 0`);
                where.push(`COALESCE(${a}.sub2api_submitted, 0) = 0`);
            } else if (isSub2Pool) {
                where.push('1 = 0');
            }
            break;
        case 'submitted':
            if (isSub2Pool) {
                where.push(`${a}.sub2api_submitted_at IS NOT NULL`);
            } else if (hasSubmitColumns) {
                where.push(`COALESCE(${a}.sub2api_submitted, 0) = 1`);
            }
            break;
        case 'verify_running':
        case 'reverify_running':
            where.push(hasVerifyColumns ? `${a}.verify_status = 'running'` : '1 = 0');
            break;
        case 'verify_failed':
        case 'reverify_failed':
            where.push(hasVerifyColumns ? `${a}.verify_status = 'failed'` : '1 = 0');
            break;
        case 'verify_pending':
        case 'reverify_pending':
            where.push(hasVerifyColumns ? `COALESCE(${a}.verify_status, 'pending') IN ('pending', '')` : '1 = 0');
            break;
        case 'ready':
            where.push(`LENGTH(TRIM(COALESCE(${a}.password, ''))) > 0`);
            where.push(`LENGTH(TRIM(COALESCE(${a}.mfa_link, ''))) > 0`);
            break;
        case 'all':
        default:
            break;
    }
    if (hasSourcePoolType && ['sub', 'sub_account', 'sub_accounts'].includes(normalized.sourceType)) {
        where.push(`LOWER(COALESCE(${a}.source_pool_type, '')) = 'sub'`);
    } else if (hasSourcePoolType && ['unverified', 'unverified_account', 'unverified_accounts'].includes(normalized.sourceType)) {
        where.push(`LOWER(COALESCE(${a}.source_pool_type, '')) = 'unverified'`);
    } else if (hasSourcePoolType && ['unknown', 'unknown_account', 'unknown_accounts'].includes(normalized.sourceType)) {
        where.push(`LOWER(COALESCE(${a}.source_pool_type, '')) = 'unknown'`);
    }
    return { ...normalized, whereSql: where.join('\n           AND '), params };
}

function mapAccountPoolListRow(row = {}) {
    return {
        id: row.id,
        source_pool_type: row.source_pool_type || '',
        source_account_id: row.source_account_id || null,
        source_pool_email_id: row.source_pool_email_id || null,
        source_email: row.source_email || '',
        email: row.email || '',
        has_password: Number(row.has_password || 0) === 1,
        has_mfa: Number(row.has_mfa || 0) === 1,
        usage_limit_type: row.usage_limit_type || '',
        usage_limit_marked: Number(row.usage_limit_marked || 0) === 1,
        login_verified: Number(row.login_verified || 0) === 1,
        source_registered_at: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exported_at: row.exported_at,
        sub2api_submitted: Number(row.sub2api_submitted || 0) === 1,
        sub2api_submitted_at: row.sub2api_submitted_at,
        sub2api_account_id: row.sub2api_account_id || '',
        sub2api_last_error: row.sub2api_last_error || '',
        sub2api_last_attempt_at: row.sub2api_last_attempt_at,
        session_fetch_last_error: row.session_fetch_last_error || '',
        session_fetch_last_attempt_at: row.session_fetch_last_attempt_at,
        session_fetched: Number(row.session_fetched || 0) === 1,
        session_fetched_at: row.session_fetched_at,
        verify_status: row.verify_status || 'pending',
        verify_last_error: row.verify_last_error || '',
        verify_attempt_count: Number(row.verify_attempt_count || 0),
        verify_last_attempt_at: row.verify_last_attempt_at,
        verify_locked_at: row.verify_locked_at,
        reason: row.reason || '',
        sub2api_group_ids: row.sub2api_group_ids || '',
        sub2api_name: row.sub2api_name || '',
        sub2api_priority: Number(row.sub2api_priority || 0),
        sub2api_concurrency: Number(row.sub2api_concurrency || 0),
        oauth_mode: row.oauth_mode || '',
        phone_number: row.phone_number || '',
        proxy_source: row.proxy_source || '',
        proxy_reused: Number(row.proxy_reused || 0) === 1,
        fingerprint_id: row.fingerprint_id || '',
        is_active: Number(row.is_active || 0) === 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function listAccountPoolRows(tableName, alias, options = {}) {
    if (!['sub_account_pool', 'unverified_account_pool', 'unknown_account_pool', 'register_only_account_pool'].includes(tableName)) {
        throw new Error('invalid account pool table');
    }
    const hasVerifyColumns = tableName === 'unverified_account_pool';
    const hasSessionFetchColumns = tableName === 'sub_account_pool';
    const query = buildAccountPoolListWhere(alias, { ...options, hasSourceAccountId: false, hasSourcePoolType: false, hasSubmitColumns: true, hasVerifyColumns, hasSessionFetchColumns });
    const excludeSub2 = `(NOT EXISTS (
               SELECT 1
                 FROM sub2_account_pool sub2_filter_by_source
                WHERE sub2_filter_by_source.is_active = 1
                  AND sub2_filter_by_source.source_pool_email_id = ${alias}.source_pool_email_id
                LIMIT 1
           ) AND NOT EXISTS (
               SELECT 1
                 FROM sub2_account_pool sub2_filter_by_email
                WHERE sub2_filter_by_email.is_active = 1
                  AND sub2_filter_by_email.email = ${alias}.email
                LIMIT 1
           ))`;
    const sessionFetchedSelect = hasSessionFetchColumns ? `COALESCE(${alias}.session_fetched, 0)` : '0';
    const sessionFetchedAtSelect = hasSessionFetchColumns ? `${alias}.session_fetched_at` : 'NULL';
    const whereSql = `${query.whereSql}\n           AND ${excludeSub2}`;
    const rows = await runQuery(
        `SELECT ${alias}.id,
                '' AS source_pool_type,
                NULL AS source_account_id,
                ${alias}.source_pool_email_id,
                ${alias}.email,
                CASE WHEN LENGTH(TRIM(COALESCE(${alias}.password, ''))) > 0 THEN 1 ELSE 0 END AS has_password,
                CASE WHEN LENGTH(TRIM(COALESCE(${alias}.mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mfa,
                COALESCE(${alias}.usage_limit_type, '') AS usage_limit_type,
                COALESCE(${alias}.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(${alias}.login_verified, 0) AS login_verified,
                ${alias}.source_registered_at,
                COALESCE(${alias}.exported, 0) AS exported,
                ${alias}.exported_at,
                COALESCE(${alias}.sub2api_submitted, 0) AS sub2api_submitted,
                ${alias}.sub2api_submitted_at,
                COALESCE(${alias}.sub2api_account_id, '') AS sub2api_account_id,
                COALESCE(${alias}.sub2api_last_error, '') AS sub2api_last_error,
                ${alias}.sub2api_last_attempt_at,
                ${hasSessionFetchColumns ? `COALESCE(${alias}.session_fetch_last_error, '')` : `''`} AS session_fetch_last_error,
                ${hasSessionFetchColumns ? `${alias}.session_fetch_last_attempt_at` : `NULL`} AS session_fetch_last_attempt_at,
                ${sessionFetchedSelect} AS session_fetched,
                ${sessionFetchedAtSelect} AS session_fetched_at,
                ${hasVerifyColumns ? `COALESCE(${alias}.verify_status, 'pending')` : `'pending'`} AS verify_status,
                ${hasVerifyColumns ? `COALESCE(${alias}.verify_last_error, '')` : `''`} AS verify_last_error,
                ${hasVerifyColumns ? `COALESCE(${alias}.verify_attempt_count, 0)` : `0`} AS verify_attempt_count,
                ${hasVerifyColumns ? `${alias}.verify_last_attempt_at` : `NULL`} AS verify_last_attempt_at,
                ${hasVerifyColumns ? `${alias}.verify_locked_at` : `NULL`} AS verify_locked_at,
                ${tableName === 'register_only_account_pool' ? `COALESCE(${alias}.reason, '')` : `''`} AS reason,
                '' AS sub2api_group_ids,
                '' AS sub2api_name,
                0 AS sub2api_priority,
                0 AS sub2api_concurrency,
                '' AS oauth_mode,
                '' AS phone_number,
                '' AS proxy_source,
                0 AS proxy_reused,
                '' AS fingerprint_id,
                COALESCE(${alias}.is_active, 0) AS is_active,
                ${alias}.created_at,
                ${alias}.updated_at,
                pe.email AS source_email
           FROM ${tableName} ${alias}
           LEFT JOIN pool_emails pe ON pe.id = ${alias}.source_pool_email_id
          WHERE ${whereSql}
          ORDER BY ${alias}.id ASC
          LIMIT ? OFFSET ?`,
        [...query.params, query.pageSize, query.offset]
    );
    const countRows = await runQuery(
        `SELECT COUNT(*) AS total
           FROM ${tableName} ${alias}
          WHERE ${whereSql}`,
        query.params
    );
    const total = Number(countRows[0]?.total || 0);
    const items = rows.map(mapAccountPoolListRow);
    if (query.paginated) {
        return {
            items,
            page: query.page,
            pageSize: query.pageSize,
            total,
            totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
            status: query.status,
            keyword: query.keyword
        };
    }
    return items;
}

async function migrateExistingSub2apiSubmittedAccountsToSub2Pool() {
    const sources = [
        { table: 'sub_account_pool', type: 'sub' },
        { table: 'unverified_account_pool', type: 'unverified' },
        { table: 'unknown_account_pool', type: 'unknown' }
    ];
    let migrated = 0;
    let deactivated = 0;
    for (const source of sources) {
        const insertResult = await runExecute(
            `INSERT INTO sub2_account_pool (
                 source_pool_type, source_account_id, source_pool_email_id,
                 email, password, mfa_link, usage_limit_type, usage_limit_marked,
                 login_verified, source_registered_at, sub2api_account_id,
                 sub2api_submitted_at, sub2api_last_attempt_at,
                 exported, exported_at, is_active
             )
             SELECT ?, src.id, src.source_pool_email_id,
                    src.email, LEFT(COALESCE(src.password, ''), 255), src.mfa_link,
                    COALESCE(src.usage_limit_type, ''), COALESCE(src.usage_limit_marked, 0),
                    COALESCE(src.login_verified, 0), src.source_registered_at,
                    COALESCE(src.sub2api_account_id, ''),
                    COALESCE(src.sub2api_submitted_at, src.sub2api_last_attempt_at, CURRENT_TIMESTAMP),
                    COALESCE(src.sub2api_last_attempt_at, src.sub2api_submitted_at, CURRENT_TIMESTAMP),
                    COALESCE(src.exported, 0), src.exported_at, 1
               FROM ${source.table} src
              WHERE src.is_active = 1
                AND COALESCE(src.sub2api_submitted, 0) = 1
                AND LENGTH(TRIM(COALESCE(src.password, ''))) > 0
                AND LENGTH(TRIM(COALESCE(src.mfa_link, ''))) > 0
             ON DUPLICATE KEY UPDATE
                 source_pool_type = VALUES(source_pool_type),
                 source_account_id = VALUES(source_account_id),
                 source_pool_email_id = VALUES(source_pool_email_id),
                 password = VALUES(password),
                 mfa_link = VALUES(mfa_link),
                 usage_limit_type = VALUES(usage_limit_type),
                 usage_limit_marked = VALUES(usage_limit_marked),
                 login_verified = VALUES(login_verified),
                 source_registered_at = COALESCE(VALUES(source_registered_at), sub2_account_pool.source_registered_at),
                 sub2api_account_id = COALESCE(NULLIF(VALUES(sub2api_account_id), ''), sub2_account_pool.sub2api_account_id),
                 sub2api_submitted_at = COALESCE(VALUES(sub2api_submitted_at), sub2_account_pool.sub2api_submitted_at),
                 sub2api_last_attempt_at = COALESCE(VALUES(sub2api_last_attempt_at), sub2_account_pool.sub2api_last_attempt_at),
                 exported = GREATEST(COALESCE(sub2_account_pool.exported, 0), VALUES(exported)),
                 exported_at = COALESCE(sub2_account_pool.exported_at, VALUES(exported_at)),
                 is_active = 1,
                 updated_at = CURRENT_TIMESTAMP`,
            [source.type]
        );
        migrated += Number(insertResult?.affectedRows || 0);
        const updateResult = await runExecute(
            `UPDATE ${source.table} src
                JOIN sub2_account_pool dst
                  ON dst.is_active = 1
                 AND dst.email = src.email
               SET src.is_active = 0,
                   src.updated_at = CURRENT_TIMESTAMP
             WHERE src.is_active = 1
               AND COALESCE(src.sub2api_submitted, 0) = 1`
        );
        deactivated += Number(updateResult?.affectedRows || 0);
    }
    return { migrated, deactivated };
}

async function listSubAccounts(options = {}) {
    // 列表/切页是高频读操作，不能每次都扫描 pool_emails 做全量同步。
    // 注册完成、补验登、启动初始化等写路径已经会同步；需要手动补同步时显式传 sync=true。
    if (options.sync === true || String(options.sync || '').trim() === '1') {
        await syncMonthlyMotherAccountsToSubPool();
    }
    return listAccountPoolRows('sub_account_pool', 'sa', options);
}

async function listUnknownAccounts(options = {}) {
    await syncUnknownMotherAccountsToUnknownPool();
    return listAccountPoolRows('unknown_account_pool', 'uk', options);
}

async function listRegisterOnlyAccounts(options = {}) {
    return listAccountPoolRows('register_only_account_pool', 'ro', options);
}

async function listSubAccountCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const where = [
        'is_active = 1',
        'COALESCE(login_verified, 0) = 1',
        "LENGTH(TRIM(COALESCE(password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(mfa_link, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, source_pool_email_id, email, password, mfa_link,
                usage_limit_type, usage_limit_marked, login_verified,
                source_registered_at, exported, exported_at,
                sub2api_submitted, sub2api_submitted_at, sub2api_account_id
           FROM sub_account_pool
          WHERE ${where.join(' AND ')}
          ORDER BY id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: Number(row.sub2api_submitted || 0) === 1,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || ''
    }));
}

async function markSubAccountCredentialsExported(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE sub_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function markAccountPoolSub2apiFailure(tableName, id, result = {}) {
    if (!['sub_account_pool', 'unverified_account_pool', 'unknown_account_pool'].includes(tableName)) {
        throw new Error('invalid account pool table');
    }
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return 0;
    }
    const message = String(result.message || result.error || '').trim().slice(0, 4000);
    const updateResult = await runExecute(
        `UPDATE ${tableName}
            SET sub2api_submitted = 0,
                sub2api_last_error = ?,
                sub2api_last_attempt_at = CURRENT_TIMESTAMP
          WHERE id = ?`,
        [message, normalizedId]
    );
    return Number(updateResult?.affectedRows || 0);
}

async function markSubAccountSub2apiResult(id, result = {}) {
    if (!result?.success) {
        return markAccountPoolSub2apiFailure('sub_account_pool', id, result);
    }
    return moveSubAccountToSub2Pool(id, result);
}

async function listSub2apiSubmittedAccountExportRows(tableName, ids = [], options = {}) {
    if (!['sub_account_pool', 'unverified_account_pool', 'unknown_account_pool'].includes(tableName)) {
        throw new Error('invalid sub2api export account pool table');
    }
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length && !options.all) {
        return [];
    }
    const where = [
        'is_active = 1',
        'COALESCE(sub2api_submitted, 0) = 1',
        "LENGTH(TRIM(COALESCE(password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(mfa_link, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, email, password, mfa_link,
                usage_limit_type, usage_limit_marked, login_verified,
                source_registered_at, exported, exported_at,
                sub2api_submitted, sub2api_submitted_at, sub2api_account_id,
                sub2api_last_attempt_at
           FROM ${tableName}
          WHERE ${where.join(' AND ')}
          ORDER BY sub2api_submitted_at DESC, id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        email: row.email || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: Number(row.sub2api_submitted || 0) === 1,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || '',
        sub2apiLastAttemptAt: row.sub2api_last_attempt_at
    }));
}

async function listSubAccountSub2apiSubmittedExportRows(ids = [], options = {}) {
    return listSub2apiSubmittedAccountExportRows('sub_account_pool', ids, options);
}

async function listUnverifiedAccounts(options = {}) {
    await syncUnverifiedMotherAccountsToUnverifiedPool();
    return listAccountPoolRows('unverified_account_pool', 'ua', options);
}

async function listUnverifiedAccountCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const where = [
        'ua.is_active = 1',
        'COALESCE(ua.login_verified, 0) = 0',
        "LENGTH(TRIM(COALESCE(ua.password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(ua.mfa_link, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length) {
        where.push(`ua.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT ua.id, ua.source_pool_email_id, ua.email, ua.password, ua.mfa_link,
                ua.usage_limit_type, ua.usage_limit_marked, ua.login_verified,
                ua.source_registered_at, ua.exported, ua.exported_at,
                ua.sub2api_submitted, ua.sub2api_submitted_at, ua.sub2api_account_id,
                COALESCE(pe.password, (
                    SELECT pe2.password
                      FROM pool_emails pe2
                     WHERE LOWER(pe2.email) = LOWER(ua.email)
                     ORDER BY pe2.id DESC
                     LIMIT 1
                ), '') AS code_url
           FROM unverified_account_pool ua
           LEFT JOIN pool_emails pe ON pe.id = ua.source_pool_email_id
          WHERE ${where.join(' AND ')}
          ORDER BY ua.id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: Number(row.sub2api_submitted || 0) === 1,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || ''
    }));
}


function mapUnverifiedAccountVerifyCredentialRow(row = {}) {
    return {
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        verifyStatus: row.verify_status || 'pending',
        verifyLastError: row.verify_last_error || '',
        verifyAttemptCount: Number(row.verify_attempt_count || 0)
    };
}

async function getUnverifiedAccountVerifyCredentials(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return [];
    }
    await syncUnverifiedMotherAccountsToUnverifiedPool();
    const rows = await runQuery(
        `SELECT ua.id,
                ua.source_pool_email_id,
                ua.email,
                ua.password,
                ua.mfa_link,
                ua.usage_limit_type,
                ua.usage_limit_marked,
                ua.login_verified,
                ua.source_registered_at,
                COALESCE(ua.verify_status, 'pending') AS verify_status,
                COALESCE(ua.verify_last_error, '') AS verify_last_error,
                COALESCE(ua.verify_attempt_count, 0) AS verify_attempt_count,
                COALESCE(pe.password, (
                    SELECT pe2.password
                      FROM pool_emails pe2
                     WHERE LOWER(pe2.email) = LOWER(ua.email)
                     ORDER BY pe2.id DESC
                     LIMIT 1
                ), '') AS code_url
           FROM unverified_account_pool ua
           LEFT JOIN pool_emails pe ON pe.id = ua.source_pool_email_id
          WHERE ua.is_active = 1
            AND COALESCE(ua.login_verified, 0) = 0
            AND LENGTH(TRIM(COALESCE(ua.password, ''))) > 0
            AND LENGTH(TRIM(COALESCE(ua.mfa_link, ''))) > 0
            AND LENGTH(TRIM(COALESCE(pe.password, (
                SELECT pe3.password
                  FROM pool_emails pe3
                 WHERE LOWER(pe3.email) = LOWER(ua.email)
                 ORDER BY pe3.id DESC
                 LIMIT 1
            ), ''))) > 0
            AND ua.id IN (${normalizedIds.map(() => '?').join(', ')})
          ORDER BY ua.id ASC`,
        normalizedIds
    );
    return rows.map(mapUnverifiedAccountVerifyCredentialRow);
}

async function reserveUnverifiedAccountForVerify(id, ownerKey = '') {
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return null;
    }
    const owner = String(ownerKey || '').slice(0, 128);
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT ua.id,
                    ua.source_pool_email_id,
                    ua.email,
                    ua.password,
                    ua.mfa_link,
                    ua.usage_limit_type,
                    ua.usage_limit_marked,
                    ua.login_verified,
                    ua.source_registered_at,
                    COALESCE(ua.verify_status, 'pending') AS verify_status,
                    COALESCE(ua.verify_last_error, '') AS verify_last_error,
                    COALESCE(ua.verify_attempt_count, 0) AS verify_attempt_count,
                    COALESCE(pe.password, (
                        SELECT pe2.password
                          FROM pool_emails pe2
                         WHERE LOWER(pe2.email) = LOWER(ua.email)
                         ORDER BY pe2.id DESC
                         LIMIT 1
                    ), '') AS code_url
               FROM unverified_account_pool ua
               LEFT JOIN pool_emails pe ON pe.id = ua.source_pool_email_id
              WHERE ua.id = ?
                AND ua.is_active = 1
                AND COALESCE(ua.login_verified, 0) = 0
                AND LENGTH(TRIM(COALESCE(ua.password, ''))) > 0
                AND LENGTH(TRIM(COALESCE(ua.mfa_link, ''))) > 0
                AND LENGTH(TRIM(COALESCE(pe.password, (
                    SELECT pe3.password
                      FROM pool_emails pe3
                     WHERE LOWER(pe3.email) = LOWER(ua.email)
                     ORDER BY pe3.id DESC
                     LIMIT 1
                ), ''))) > 0
                AND (
                    COALESCE(ua.verify_status, 'pending') IN ('pending', 'failed', '')
                    OR (ua.verify_status = 'running' AND (ua.verify_locked_at IS NULL OR ua.verify_locked_at < TIMESTAMPADD(MINUTE, -45, CURRENT_TIMESTAMP)))
                )
              LIMIT 1
              FOR UPDATE`,
            [normalizedId],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            return null;
        }
        await runExecute(
            `UPDATE unverified_account_pool
                SET verify_status = 'running',
                    verify_locked_by = ?,
                    verify_locked_at = CURRENT_TIMESTAMP,
                    verify_last_attempt_at = CURRENT_TIMESTAMP,
                    verify_attempt_count = COALESCE(verify_attempt_count, 0) + 1,
                    verify_last_error = '',
                    updated_at = CURRENT_TIMESTAMP
              WHERE id = ?`,
            [owner, normalizedId],
            { connection }
        );
        return mapUnverifiedAccountVerifyCredentialRow(row);
    });
}

async function markUnverifiedAccountVerifyFailure(input = {}) {
    const id = Number(input.id || input.unverifiedId || 0);
    if (!Number.isInteger(id) || id <= 0) {
        return 0;
    }
    const message = String(input.error || input.message || '').replace(/\s+/g, ' ').trim().slice(0, 4000);
    const result = await runExecute(
        `UPDATE unverified_account_pool
            SET verify_status = 'failed',
                verify_last_error = ?,
                verify_locked_by = '',
                verify_locked_at = NULL,
                verify_last_attempt_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
          WHERE id = ? AND is_active = 1`,
        [message, id]
    );
    return Number(result?.affectedRows || 0);
}

async function moveUnverifiedAccountToSubPoolAfterVerify(input = {}) {
    const id = Number(input.id || input.unverifiedId || 0);
    if (!Number.isInteger(id) || id <= 0) {
        return 0;
    }
    const inputPassword = String(input.password || '').trim();
    const inputMfaLink = String(input.mfaLink || input.mfa_link || '').trim();
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT id, source_pool_email_id, email, password, mfa_link,
                    usage_limit_type, usage_limit_marked, source_registered_at, exported, exported_at
               FROM unverified_account_pool
              WHERE id = ?
                AND is_active = 1
              LIMIT 1
              FOR UPDATE`,
            [id],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            return 0;
        }
        const sourcePoolEmailId = Number(row.source_pool_email_id || input.sourcePoolEmailId || 0) || null;
        const email = String(row.email || input.email || '').trim();
        const password = String(inputPassword || row.password || '').trim().slice(0, 255);
        const mfaLink = String(inputMfaLink || row.mfa_link || '').trim();
        if (!email || !password || !mfaLink) {
            throw new Error('unverified_verify_missing_credentials');
        }
        const sourceWhere = [];
        const sourceParams = [];
        if (sourcePoolEmailId) {
            sourceWhere.push('id = ?');
            sourceParams.push(sourcePoolEmailId);
        }
        sourceWhere.push('LOWER(email) = LOWER(?)');
        sourceParams.push(email);
        await runExecute(
            `UPDATE pool_emails
                SET mother_registered = 1,
                    mother_registered_at = COALESCE(mother_registered_at, CURRENT_TIMESTAMP),
                    mother_password = ?,
                    mother_mfa_link = ?,
                    mother_exported = 0,
                    mother_exported_at = NULL,
                    mother_login_verified = 1,
                    mother_login_verified_at = CURRENT_TIMESTAMP,
                    codex_usage_limit_type = 'monthly',
                    codex_usage_limit_marked = 0,
                    codex_usage_limit_checked_at = CURRENT_TIMESTAMP,
                    mother_register_fail_count = 0,
                    mother_register_last_error = '',
                    mother_register_failure_code = '',
                    mother_register_failure_en = '',
                    mother_register_failure_zh = '',
                    mother_register_failed_at = NULL,
                    mother_register_cooldown_until = NULL,
                    registered = 1,
                    registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
                    in_use = 0,
                    locked_at = NULL,
                    locked_by = NULL,
                    updated_at = CURRENT_TIMESTAMP
              WHERE ${sourceWhere.join(' OR ')}`,
            [password, mfaLink, ...sourceParams],
            { connection }
        );
        await runExecute(
            `INSERT INTO sub_account_pool (
                 source_pool_email_id, email, password, mfa_link,
                 usage_limit_type, usage_limit_marked, login_verified,
                 source_registered_at, exported, exported_at, is_active
             ) VALUES (?, ?, ?, ?, 'monthly', 0, 1, ?, ?, ?, 1)
             ON DUPLICATE KEY UPDATE
                 source_pool_email_id = VALUES(source_pool_email_id),
                 password = VALUES(password),
                 mfa_link = VALUES(mfa_link),
                 usage_limit_type = 'monthly',
                 usage_limit_marked = 0,
                 login_verified = 1,
                 source_registered_at = COALESCE(VALUES(source_registered_at), sub_account_pool.source_registered_at),
                 exported = COALESCE(sub_account_pool.exported, VALUES(exported)),
                 exported_at = COALESCE(sub_account_pool.exported_at, VALUES(exported_at)),
                 is_active = 1,
                 updated_at = CURRENT_TIMESTAMP`,
            [
                sourcePoolEmailId,
                email,
                password,
                mfaLink,
                row.source_registered_at || null,
                Number(row.exported || 0) === 1 ? 1 : 0,
                row.exported_at || null
            ],
            { connection }
        );
        const updateResult = await runExecute(
            `UPDATE unverified_account_pool
                SET is_active = 0,
                    login_verified = 1,
                    usage_limit_type = 'monthly',
                    usage_limit_marked = 0,
                    verify_status = 'success',
                    verify_last_error = '',
                    verify_locked_by = '',
                    verify_locked_at = NULL,
                    verify_last_attempt_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
              WHERE id = ?`,
            [id],
            { connection }
        );
        const downflowWhere = [];
        const downflowParams = [];
        if (sourcePoolEmailId) {
            downflowWhere.push('source_pool_email_id = ?');
            downflowParams.push(sourcePoolEmailId);
        }
        downflowWhere.push('LOWER(email) = LOWER(?)');
        downflowParams.push(email);
        for (const table of ['mother_account_pool', 'unknown_account_pool', 'mfa_pending_account_pool']) {
            await runExecute(
                `UPDATE ${table}
                    SET is_active = 0,
                        updated_at = CURRENT_TIMESTAMP
                  WHERE is_active = 1
                    AND (${downflowWhere.join(' OR ')})`,
                downflowParams,
                { connection }
            );
        }
        return Number(updateResult?.affectedRows || 0);
    });
}

async function listUnknownAccountCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const where = [
        'is_active = 1',
        'COALESCE(login_verified, 0) = 1',
        "LENGTH(TRIM(COALESCE(password, ''))) > 0",
        "LENGTH(TRIM(COALESCE(mfa_link, ''))) > 0"
    ];
    const params = [];
    if (normalizedIds.length) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, email, password, mfa_link,
                usage_limit_type, usage_limit_marked, login_verified,
                source_registered_at, exported, exported_at,
                sub2api_submitted, sub2api_submitted_at, sub2api_account_id
           FROM unknown_account_pool
          WHERE ${where.join(' AND ')}
          ORDER BY id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        email: row.email || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || 'unknown',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: Number(row.sub2api_submitted || 0) === 1,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || ''
    }));
}

async function markUnverifiedAccountCredentialsExported(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE unverified_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function markUnknownAccountCredentialsExported(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE unknown_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function listRegisterOnlyAccountExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const where = ['is_active = 1'];
    const params = [];
    if (normalizedIds.length) {
        where.push(`id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT id, source_pool_email_id, email, code_url, source_registered_at,
                storage_state_path, session_artifact_path, trace_path, reason,
                exported, exported_at
           FROM register_only_account_pool
          WHERE ${where.join(' AND ')}
          ORDER BY id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        codeUrl: row.code_url || '',
        password: '',
        mfaLink: '',
        sourceRegisteredAt: row.source_registered_at,
        storageStatePath: row.storage_state_path || '',
        sessionArtifactPath: row.session_artifact_path || '',
        tracePath: row.trace_path || '',
        reason: row.reason || '',
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at
    }));
}

async function markRegisterOnlyAccountExported(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE register_only_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function markUnverifiedAccountSub2apiResult(id, result = {}) {
    if (!result?.success) {
        return markAccountPoolSub2apiFailure('unverified_account_pool', id, result);
    }
    return moveUnverifiedAccountToSub2Pool(id, result);
}

async function markUnknownAccountSub2apiResult(id, result = {}) {
    if (!result?.success) {
        return markAccountPoolSub2apiFailure('unknown_account_pool', id, result);
    }
    return moveUnknownAccountToSub2Pool(id, result);
}

async function listUnverifiedAccountSub2apiSubmittedExportRows(ids = [], options = {}) {
    return listSub2apiSubmittedAccountExportRows('unverified_account_pool', ids, options);
}

async function listUnknownAccountSub2apiSubmittedExportRows(ids = [], options = {}) {
    return listSub2apiSubmittedAccountExportRows('unknown_account_pool', ids, options);
}

function normalizeSub2AccountMoveMetadata(input = {}) {
    return {
        accountId: String(input.accountId || input.account_id || '').trim().slice(0, 128),
        groupIds: String(input.groupIds || input.group_ids || input.groupIdsText || input.group_ids_text || '').trim().slice(0, 255),
        name: String(input.name || input.sub2apiName || input.sub2api_name || '').trim().slice(0, 255),
        priority: Math.max(0, Math.min(1000000, Number(input.priority || input.sub2apiPriority || input.sub2api_priority || 0) || 0)),
        concurrency: Math.max(0, Math.min(1000000, Number(input.concurrency || input.sub2apiConcurrency || input.sub2api_concurrency || 0) || 0)),
        oauthMode: String(input.oauthMode || input.oauth_mode || '').trim().slice(0, 32),
        phoneNumber: String(input.phone || input.phoneNumber || input.phone_number || '').trim().slice(0, 64),
        proxySource: String(input.proxySource || input.proxy_source || '').trim().slice(0, 128),
        proxyReused: input.proxyReused === true || input.proxyReusedInBatch === true || input.proxy_reused === true ? 1 : 0,
        fingerprintId: String(input.fingerprintId || input.fingerprint_id || '').trim().slice(0, 128)
    };
}

async function moveAccountPoolRowToSub2Pool(tableName, sourceType, id, metadata = {}) {
    if (!['sub_account_pool', 'unverified_account_pool', 'unknown_account_pool'].includes(tableName)) {
        throw new Error('invalid account pool table');
    }
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return 0;
    }
    const meta = normalizeSub2AccountMoveMetadata(metadata);
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT id, source_pool_email_id, email, password, mfa_link,
                    usage_limit_type, usage_limit_marked, login_verified,
                    source_registered_at, exported, exported_at
               FROM ${tableName}
              WHERE id = ?
                AND is_active = 1
              LIMIT 1
              FOR UPDATE`,
            [normalizedId],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            return 0;
        }
        await runExecute(
            `INSERT INTO sub2_account_pool (
                 source_pool_type, source_account_id, source_pool_email_id,
                 email, password, mfa_link, usage_limit_type, usage_limit_marked,
                 login_verified, source_registered_at, sub2api_account_id,
                 sub2api_submitted_at, sub2api_last_attempt_at,
                 sub2api_group_ids, sub2api_name, sub2api_priority, sub2api_concurrency,
                 oauth_mode, phone_number, proxy_source, proxy_reused, fingerprint_id,
                 exported, exported_at, is_active
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
             ON DUPLICATE KEY UPDATE
                 source_pool_type = VALUES(source_pool_type),
                 source_account_id = VALUES(source_account_id),
                 source_pool_email_id = VALUES(source_pool_email_id),
                 password = VALUES(password),
                 mfa_link = VALUES(mfa_link),
                 usage_limit_type = VALUES(usage_limit_type),
                 usage_limit_marked = VALUES(usage_limit_marked),
                 login_verified = VALUES(login_verified),
                 source_registered_at = COALESCE(VALUES(source_registered_at), sub2_account_pool.source_registered_at),
                 sub2api_account_id = COALESCE(NULLIF(VALUES(sub2api_account_id), ''), sub2_account_pool.sub2api_account_id),
                 sub2api_submitted_at = CURRENT_TIMESTAMP,
                 sub2api_last_attempt_at = CURRENT_TIMESTAMP,
                 sub2api_group_ids = VALUES(sub2api_group_ids),
                 sub2api_name = VALUES(sub2api_name),
                 sub2api_priority = VALUES(sub2api_priority),
                 sub2api_concurrency = VALUES(sub2api_concurrency),
                 oauth_mode = VALUES(oauth_mode),
                 phone_number = VALUES(phone_number),
                 proxy_source = VALUES(proxy_source),
                 proxy_reused = VALUES(proxy_reused),
                 fingerprint_id = VALUES(fingerprint_id),
                 exported = COALESCE(sub2_account_pool.exported, VALUES(exported)),
                 exported_at = COALESCE(sub2_account_pool.exported_at, VALUES(exported_at)),
                 is_active = 1,
                 updated_at = CURRENT_TIMESTAMP`,
            [
                sourceType,
                row.id,
                row.source_pool_email_id || null,
                row.email || '',
                String(row.password || '').slice(0, 255),
                row.mfa_link || '',
                row.usage_limit_type || '',
                Number(row.usage_limit_marked || 0) === 1 ? 1 : 0,
                Number(row.login_verified || 0) === 1 ? 1 : 0,
                row.source_registered_at || null,
                meta.accountId,
                meta.groupIds,
                meta.name,
                meta.priority,
                meta.concurrency,
                meta.oauthMode,
                meta.phoneNumber,
                meta.proxySource,
                meta.proxyReused,
                meta.fingerprintId,
                Number(row.exported || 0) === 1 ? 1 : 0,
                row.exported_at || null
            ],
            { connection }
        );
        const updateResult = await runExecute(
            `UPDATE ${tableName}
                SET is_active = 0,
                    sub2api_submitted = 1,
                    sub2api_submitted_at = CURRENT_TIMESTAMP,
                    sub2api_account_id = ?,
                    sub2api_last_error = '',
                    sub2api_last_attempt_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
              WHERE id = ?`,
            [meta.accountId, normalizedId],
            { connection }
        );
        return Number(updateResult?.affectedRows || 0);
    });
}

async function moveSubAccountToSub2Pool(id, metadata = {}) {
    return moveAccountPoolRowToSub2Pool('sub_account_pool', 'sub', id, metadata);
}

async function moveUnverifiedAccountToSub2Pool(id, metadata = {}) {
    return moveAccountPoolRowToSub2Pool('unverified_account_pool', 'unverified', id, metadata);
}

async function moveUnknownAccountToSub2Pool(id, metadata = {}) {
    return moveAccountPoolRowToSub2Pool('unknown_account_pool', 'unknown', id, metadata);
}

async function markSub2AccountSub2apiResult(id, result = {}) {
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return 0;
    }
    if (!result?.success) {
        const updateResult = await runExecute(
            `UPDATE sub2_account_pool
                SET sub2api_last_attempt_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
              WHERE id = ?
                AND is_active = 1`,
            [normalizedId]
        );
        return Number(updateResult?.affectedRows || 0);
    }
    const meta = normalizeSub2AccountMoveMetadata(result);
    const updateResult = await runExecute(
        `UPDATE sub2_account_pool
            SET sub2api_account_id = COALESCE(NULLIF(?, ''), sub2api_account_id),
                sub2api_submitted_at = CURRENT_TIMESTAMP,
                sub2api_last_attempt_at = CURRENT_TIMESTAMP,
                sub2api_group_ids = ?,
                sub2api_name = ?,
                sub2api_priority = ?,
                sub2api_concurrency = ?,
                oauth_mode = ?,
                phone_number = ?,
                proxy_source = ?,
                proxy_reused = ?,
                fingerprint_id = ?,
                updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
            AND is_active = 1`,
        [
            meta.accountId,
            meta.groupIds,
            meta.name,
            meta.priority,
            meta.concurrency,
            meta.oauthMode,
            meta.phoneNumber,
            meta.proxySource,
            meta.proxyReused,
            meta.fingerprintId,
            normalizedId
        ]
    );
    return Number(updateResult?.affectedRows || 0);
}

async function listSub2Accounts(options = {}) {
    const query = buildAccountPoolListWhere('sap', { ...options, paginated: options.paginated !== false, isSub2Pool: true, hasSourceAccountId: true, hasSourcePoolType: true, hasSubmitColumns: false });
    const rows = await runQuery(
        `SELECT sap.id,
                sap.source_pool_type,
                sap.source_account_id,
                sap.source_pool_email_id,
                sap.email,
                CASE WHEN LENGTH(TRIM(COALESCE(sap.password, ''))) > 0 THEN 1 ELSE 0 END AS has_password,
                CASE WHEN LENGTH(TRIM(COALESCE(sap.mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mfa,
                COALESCE(sap.usage_limit_type, '') AS usage_limit_type,
                COALESCE(sap.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(sap.login_verified, 0) AS login_verified,
                sap.source_registered_at,
                COALESCE(sap.exported, 0) AS exported,
                sap.exported_at,
                1 AS sub2api_submitted,
                sap.sub2api_submitted_at,
                COALESCE(sap.sub2api_account_id, '') AS sub2api_account_id,
                '' AS sub2api_last_error,
                sap.sub2api_last_attempt_at,
                COALESCE(sap.sub2api_group_ids, '') AS sub2api_group_ids,
                COALESCE(sap.sub2api_name, '') AS sub2api_name,
                COALESCE(sap.sub2api_priority, 0) AS sub2api_priority,
                COALESCE(sap.sub2api_concurrency, 0) AS sub2api_concurrency,
                COALESCE(sap.oauth_mode, '') AS oauth_mode,
                COALESCE(sap.phone_number, '') AS phone_number,
                COALESCE(sap.proxy_source, '') AS proxy_source,
                COALESCE(sap.proxy_reused, 0) AS proxy_reused,
                COALESCE(sap.fingerprint_id, '') AS fingerprint_id,
                COALESCE(sap.is_active, 0) AS is_active,
                sap.created_at,
                sap.updated_at,
                pe.email AS source_email
           FROM sub2_account_pool sap
           LEFT JOIN pool_emails pe ON pe.id = sap.source_pool_email_id
          WHERE ${query.whereSql}
          ORDER BY sap.sub2api_submitted_at DESC, sap.id ASC
          LIMIT ? OFFSET ?`,
        [...query.params, query.pageSize, query.offset]
    );
    const countRows = await runQuery(
        `SELECT COUNT(*) AS total
           FROM sub2_account_pool sap
          WHERE ${query.whereSql}`,
        query.params
    );
    const total = Number(countRows[0]?.total || 0);
    const items = rows.map(mapAccountPoolListRow);
    return {
        items,
        page: query.page,
        pageSize: query.pageSize,
        total,
        totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
        status: query.status,
        keyword: query.keyword,
        source: query.sourceType
    };
}

async function listSub2AccountCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || !normalizedIds.length && options.allowEmptyAll === true;
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const query = buildAccountPoolListWhere('sap', {
        ...options,
        isSub2Pool: true,
        hasSourceAccountId: true,
        hasSourcePoolType: true,
        hasSubmitColumns: false,
        paginated: false,
        page: 1,
        pageSize: Math.max(1, Math.min(100000, Number(options.limit || 100000) || 100000))
    });
    const where = [query.whereSql, "LENGTH(TRIM(COALESCE(sap.password, ''))) > 0", "LENGTH(TRIM(COALESCE(sap.mfa_link, ''))) > 0"];
    const params = [...query.params];
    if (normalizedIds.length) {
        where.push(`sap.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    const rows = await runQuery(
        `SELECT sap.id, sap.email, sap.password, sap.mfa_link,
                sap.usage_limit_type, sap.usage_limit_marked, sap.login_verified,
                sap.source_registered_at, sap.exported, sap.exported_at,
                sap.sub2api_submitted_at, sap.sub2api_account_id,
                sap.sub2api_last_attempt_at, sap.source_pool_type
           FROM sub2_account_pool sap
          WHERE ${where.join(' AND ')}
          ORDER BY sap.sub2api_submitted_at DESC, sap.id ASC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        email: row.email || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: true,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || '',
        sub2apiLastAttemptAt: row.sub2api_last_attempt_at,
        sourcePoolType: row.source_pool_type || ''
    }));
}

async function markSub2AccountsExported(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const result = await runExecute(
        `UPDATE sub2_account_pool
            SET exported = 1,
                exported_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function deleteSub2Accounts(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return { requested: 0, matched: 0, deleted: 0 };
    }
    const rows = await runQuery(
        `SELECT id
           FROM sub2_account_pool
          WHERE is_active = 1
            AND id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    const rowIds = rows.map((row) => Number(row.id)).filter((id) => Number.isInteger(id) && id > 0);
    if (!rowIds.length) {
        return { requested: normalizedIds.length, matched: 0, deleted: 0 };
    }
    const result = await runExecute(
        `UPDATE sub2_account_pool
            SET is_active = 0,
                updated_at = CURRENT_TIMESTAMP
          WHERE id IN (${rowIds.map(() => '?').join(', ')})`,
        rowIds
    );
    return { requested: normalizedIds.length, matched: rowIds.length, deleted: Number(result?.affectedRows || 0) };
}


async function listSubAccountSessionFetchRows(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return [];
    }
    const rows = await runQuery(
        `SELECT sap.id, sap.source_pool_email_id, sap.email, sap.password, sap.mfa_link,
                sap.usage_limit_type, sap.usage_limit_marked, sap.login_verified,
                sap.source_registered_at, sap.exported, sap.exported_at,
                sap.sub2api_submitted, sap.sub2api_submitted_at, sap.sub2api_account_id,
                sap.session_fetch_last_error, sap.session_fetch_last_attempt_at,
                COALESCE(
                    (SELECT pe.password
                       FROM pool_emails pe
                      WHERE pe.id = sap.source_pool_email_id
                      LIMIT 1),
                    (SELECT pea.password
                       FROM pool_email_archive pea
                      WHERE pea.id = sap.source_pool_email_id
                      LIMIT 1),
                    (SELECT pe2.password
                       FROM pool_emails pe2
                      WHERE LOWER(pe2.email) = LOWER(sap.email)
                      ORDER BY pe2.id DESC
                      LIMIT 1),
                    (SELECT pea2.password
                       FROM pool_email_archive pea2
                      WHERE LOWER(pea2.email) = LOWER(sap.email)
                      ORDER BY pea2.id DESC
                      LIMIT 1),
                    ''
                ) AS code_url
           FROM sub_account_pool sap
          WHERE sap.is_active = 1
            AND COALESCE(sap.login_verified, 0) = 1
            AND LENGTH(TRIM(COALESCE(sap.password, ''))) > 0
            AND LENGTH(TRIM(COALESCE(sap.mfa_link, ''))) > 0
            AND sap.id IN (${normalizedIds.map(() => '?').join(', ')})
          ORDER BY FIELD(sap.id, ${normalizedIds.map(() => '?').join(', ')})`,
        [...normalizedIds, ...normalizedIds]
    );
    return rows.map((row) => ({
        id: row.id,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        password: row.password || '',
        codeUrl: row.code_url || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sourceRegisteredAt: row.source_registered_at,
        exported: Number(row.exported || 0) === 1,
        exportedAt: row.exported_at,
        sub2apiSubmitted: Number(row.sub2api_submitted || 0) === 1,
        sub2apiSubmittedAt: row.sub2api_submitted_at,
        sub2apiAccountId: row.sub2api_account_id || '',
        sessionFetchLastError: row.session_fetch_last_error || '',
        sessionFetchLastAttemptAt: row.session_fetch_last_attempt_at
    }));
}

function normalizeSubAccountSessionResult(input = {}) {
    const rawSession = input.sessionData ?? input.session_data ?? input.sessionJson ?? input.session_json ?? input.session ?? null;
    let sessionJson = '';
    if (typeof rawSession === 'string') {
        sessionJson = rawSession;
    } else if (rawSession && typeof rawSession === 'object') {
        try {
            sessionJson = JSON.stringify(rawSession);
        } catch (_) {
            sessionJson = '';
        }
    }
    const accessToken = String(input.accessToken || input.access_token || '').trim();
    const toDateOrNull = (value) => {
        if (value == null || value === '') return null;
        if (value instanceof Date && Number.isFinite(value.getTime())) return value;
        if (typeof value === 'number' && Number.isFinite(value)) return new Date(value > 20000000000 ? value : value * 1000);
        const n = Number(value);
        if (Number.isFinite(n) && n > 0) return new Date(n > 20000000000 ? n : n * 1000);
        const d = new Date(value);
        return Number.isFinite(d.getTime()) ? d : null;
    };
    return {
        sessionJson,
        accessToken,
        accessTokenIssuedAt: toDateOrNull(input.accessTokenIssuedAt ?? input.access_token_issued_at ?? input.iat),
        accessTokenExpiresAt: toDateOrNull(input.accessTokenExpiresAt ?? input.access_token_expires_at ?? input.exp),
        storageStatePath: String(input.storageStatePath || input.storage_state_path || '').trim(),
        sessionArtifactPath: String(input.sessionArtifactPath || input.session_artifact_path || '').trim(),
        proxySource: String(input.proxySource || input.proxy_source || '').trim().slice(0, 128),
        proxyReused: input.proxyReused === true || input.proxyReusedInBatch === true || input.proxy_reused === true ? 1 : 0,
        fingerprintId: String(input.fingerprintId || input.fingerprint_id || '').trim().slice(0, 128),
        status: String(input.status || 'active').trim().toLowerCase().slice(0, 16) || 'active',
        lastError: String(input.lastError || input.last_error || input.error || '').trim().slice(0, 4000)
    };
}

async function moveSubAccountToSessionPool(id, result = {}) {
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return 0;
    }
    const meta = normalizeSubAccountSessionResult(result);
    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT id, source_pool_email_id, email, password, mfa_link,
                    usage_limit_type, usage_limit_marked, login_verified,
                    source_registered_at, exported, exported_at
               FROM sub_account_pool
              WHERE id = ?
                AND is_active = 1
              LIMIT 1
              FOR UPDATE`,
            [normalizedId],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            return 0;
        }
        await runExecute(
            `INSERT INTO sub_account_session_pool (
                 source_account_id, source_pool_email_id, email, password, mfa_link,
                 usage_limit_type, usage_limit_marked, login_verified, session_json, access_token,
                 access_token_issued_at, access_token_expires_at, storage_state_path, session_artifact_path,
                 proxy_source, proxy_reused, fingerprint_id, status, last_error, fetched_at,
                 exported_session, exported_session_at, exported_at, exported_at_at, is_active
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 0, NULL, 0, NULL, 1)
             ON DUPLICATE KEY UPDATE
                 source_account_id = VALUES(source_account_id),
                 source_pool_email_id = VALUES(source_pool_email_id),
                 password = VALUES(password),
                 mfa_link = VALUES(mfa_link),
                 usage_limit_type = VALUES(usage_limit_type),
                 usage_limit_marked = VALUES(usage_limit_marked),
                 login_verified = VALUES(login_verified),
                 session_json = VALUES(session_json),
                 access_token = VALUES(access_token),
                 access_token_issued_at = VALUES(access_token_issued_at),
                 access_token_expires_at = VALUES(access_token_expires_at),
                 storage_state_path = VALUES(storage_state_path),
                 session_artifact_path = VALUES(session_artifact_path),
                 proxy_source = VALUES(proxy_source),
                 proxy_reused = VALUES(proxy_reused),
                 fingerprint_id = VALUES(fingerprint_id),
                 status = VALUES(status),
                 last_error = VALUES(last_error),
                 fetched_at = CURRENT_TIMESTAMP,
                 exported_session = 0,
                 exported_session_at = NULL,
                 exported_at = 0,
                 exported_at_at = NULL,
                 is_active = 1,
                 updated_at = CURRENT_TIMESTAMP`,
            [
                row.id,
                row.source_pool_email_id || null,
                row.email || '',
                String(row.password || '').slice(0, 255),
                row.mfa_link || '',
                row.usage_limit_type || 'monthly',
                Number(row.usage_limit_marked || 0) === 1 ? 1 : 0,
                Number(row.login_verified || 0) === 1 ? 1 : 0,
                meta.sessionJson,
                meta.accessToken,
                meta.accessTokenIssuedAt,
                meta.accessTokenExpiresAt,
                meta.storageStatePath,
                meta.sessionArtifactPath,
                meta.proxySource,
                meta.proxyReused,
                meta.fingerprintId,
                meta.status,
                meta.lastError
            ],
            { connection }
        );
        const updateResult = await runExecute(
            `UPDATE sub_account_pool
                SET session_fetched = 1,
                    session_fetched_at = CURRENT_TIMESTAMP,
                    session_fetch_last_error = '',
                    session_fetch_last_attempt_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
              WHERE id = ?`,
            [normalizedId],
            { connection }
        );
        return Number(updateResult?.affectedRows || 0);
    });
}

async function markSubAccountSessionFetchFailure(id, error) {
    const normalizedId = Number(id);
    if (!Number.isInteger(normalizedId) || normalizedId <= 0) {
        return 0;
    }
    const message = String(error?.message || error || '').trim().slice(0, 4000);
    const result = await runExecute(
        `UPDATE sub_account_pool
            SET session_fetch_last_error = ?,
                session_fetch_last_attempt_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
            AND is_active = 1`,
        [message, normalizedId]
    );
    return Number(result?.affectedRows || 0);
}

function mapSubAccountSessionPoolRow(row = {}) {
    return {
        id: row.id,
        source_account_id: row.source_account_id || null,
        source_pool_email_id: row.source_pool_email_id || null,
        source_email: row.source_email || '',
        email: row.email || '',
        has_password: Number(row.has_password || 0) === 1,
        has_mfa: Number(row.has_mfa || 0) === 1,
        usage_limit_type: row.usage_limit_type || '',
        usage_limit_marked: Number(row.usage_limit_marked || 0) === 1,
        login_verified: Number(row.login_verified || 0) === 1,
        has_session: Number(row.has_session || 0) === 1,
        session_length: Number(row.session_length || 0),
        has_access_token: Number(row.has_access_token || 0) === 1,
        access_token_length: Number(row.access_token_length || 0),
        access_token_issued_at: row.access_token_issued_at,
        access_token_expires_at: row.access_token_expires_at,
        storage_state_path: row.storage_state_path || '',
        session_artifact_path: row.session_artifact_path || '',
        proxy_source: row.proxy_source || '',
        proxy_reused: Number(row.proxy_reused || 0) === 1,
        fingerprint_id: row.fingerprint_id || '',
        status: row.status || 'active',
        last_error: row.last_error || '',
        fetched_at: row.fetched_at,
        exported_session: Number(row.exported_session || 0) === 1,
        exported_session_at: row.exported_session_at,
        exported_at: Number(row.exported_at || 0) === 1,
        exported_at_at: row.exported_at_at,
        is_active: Number(row.is_active || 0) === 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

function buildSubAccountSessionListWhere(alias, options = {}) {
    const normalized = normalizeAccountPoolListOptions(options);
    const a = String(alias || 'sess').trim() || 'sess';
    const where = [`${a}.is_active = 1`];
    const params = [];
    if (normalized.keyword) {
        const like = `%${escapeSqlLike(normalized.keyword)}%`;
        where.push(`(${a}.email LIKE ? OR CAST(${a}.id AS CHAR) = ? OR CAST(${a}.source_account_id AS CHAR) = ? OR CAST(${a}.source_pool_email_id AS CHAR) = ?)`);
        params.push(like, normalized.keyword, normalized.keyword, normalized.keyword);
    }
    switch (normalized.status) {
        case 'ready':
            where.push(`LENGTH(TRIM(COALESCE(${a}.session_json, ''))) > 0`);
            where.push(`LENGTH(TRIM(COALESCE(${a}.access_token, ''))) > 0`);
            break;
        case 'exported_session':
            where.push(`COALESCE(${a}.exported_session, 0) = 1`);
            break;
        case 'unexported_session':
            where.push(`COALESCE(${a}.exported_session, 0) = 0`);
            break;
        case 'exported_at':
            where.push(`COALESCE(${a}.exported_at, 0) = 1`);
            break;
        case 'unexported_at':
            where.push(`COALESCE(${a}.exported_at, 0) = 0`);
            break;
        case 'failed':
            where.push(`LENGTH(TRIM(COALESCE(${a}.last_error, ''))) > 0`);
            break;
        case 'all':
        default:
            break;
    }
    return { ...normalized, whereSql: where.join('\n           AND '), params };
}

async function listSubAccountSessions(options = {}) {
    const query = buildSubAccountSessionListWhere('sess', { ...options, paginated: options.paginated !== false });
    const rows = await runQuery(
        `SELECT sess.id,
                sess.source_account_id,
                sess.source_pool_email_id,
                sess.email,
                CASE WHEN LENGTH(TRIM(COALESCE(sess.password, ''))) > 0 THEN 1 ELSE 0 END AS has_password,
                CASE WHEN LENGTH(TRIM(COALESCE(sess.mfa_link, ''))) > 0 THEN 1 ELSE 0 END AS has_mfa,
                COALESCE(sess.usage_limit_type, '') AS usage_limit_type,
                COALESCE(sess.usage_limit_marked, 0) AS usage_limit_marked,
                COALESCE(sess.login_verified, 0) AS login_verified,
                CASE WHEN LENGTH(TRIM(COALESCE(sess.session_json, ''))) > 0 THEN 1 ELSE 0 END AS has_session,
                CHAR_LENGTH(COALESCE(sess.session_json, '')) AS session_length,
                CASE WHEN LENGTH(TRIM(COALESCE(sess.access_token, ''))) > 0 THEN 1 ELSE 0 END AS has_access_token,
                CHAR_LENGTH(COALESCE(sess.access_token, '')) AS access_token_length,
                sess.access_token_issued_at,
                sess.access_token_expires_at,
                COALESCE(sess.storage_state_path, '') AS storage_state_path,
                COALESCE(sess.session_artifact_path, '') AS session_artifact_path,
                COALESCE(sess.proxy_source, '') AS proxy_source,
                COALESCE(sess.proxy_reused, 0) AS proxy_reused,
                COALESCE(sess.fingerprint_id, '') AS fingerprint_id,
                COALESCE(sess.status, 'active') AS status,
                COALESCE(sess.last_error, '') AS last_error,
                sess.fetched_at,
                COALESCE(sess.exported_session, 0) AS exported_session,
                sess.exported_session_at,
                COALESCE(sess.exported_at, 0) AS exported_at,
                sess.exported_at_at,
                COALESCE(sess.is_active, 0) AS is_active,
                sess.created_at,
                sess.updated_at,
                pe.email AS source_email
           FROM sub_account_session_pool sess
           LEFT JOIN pool_emails pe ON pe.id = sess.source_pool_email_id
          WHERE ${query.whereSql}
          ORDER BY sess.fetched_at DESC, sess.id DESC
          LIMIT ? OFFSET ?`,
        [...query.params, query.pageSize, query.offset]
    );
    const countRows = await runQuery(
        `SELECT COUNT(*) AS total
           FROM sub_account_session_pool sess
          WHERE ${query.whereSql}`,
        query.params
    );
    const total = Number(countRows[0]?.total || 0);
    return {
        items: rows.map(mapSubAccountSessionPoolRow),
        page: query.page,
        pageSize: query.pageSize,
        total,
        totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
        status: query.status,
        keyword: query.keyword,
        source: query.sourceType
    };
}

async function listSubAccountSessionExportRows(ids = [], options = {}) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    const exportAll = options.all === true || options.scope === 'all' || (!normalizedIds.length && options.allowEmptyAll === true);
    if (!normalizedIds.length && !exportAll) {
        return [];
    }
    const exportType = String(options.exportType || options.export_type || 'session').trim().toLowerCase();
    const query = buildSubAccountSessionListWhere('sess', {
        ...options,
        paginated: false,
        page: 1,
        pageSize: Math.max(1, Math.min(100000, Number(options.limit || 100000) || 100000))
    });
    const where = [query.whereSql];
    const params = [...query.params];
    if (normalizedIds.length) {
        where.push(`sess.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    if (exportType === 'at' || exportType === 'email_at') {
        where.push("LENGTH(TRIM(COALESCE(sess.access_token, ''))) > 0");
    } else {
        where.push("LENGTH(TRIM(COALESCE(sess.session_json, ''))) > 0");
    }
    const rows = await runQuery(
        `SELECT sess.id, sess.source_account_id, sess.source_pool_email_id,
                sess.email, sess.password, sess.mfa_link,
                sess.usage_limit_type, sess.usage_limit_marked, sess.login_verified,
                sess.session_json, sess.access_token,
                sess.access_token_issued_at, sess.access_token_expires_at,
                sess.storage_state_path, sess.session_artifact_path,
                sess.proxy_source, sess.proxy_reused, sess.fingerprint_id,
                sess.status, sess.last_error, sess.fetched_at,
                sess.exported_session, sess.exported_session_at,
                sess.exported_at, sess.exported_at_at, sess.created_at, sess.updated_at
           FROM sub_account_session_pool sess
          WHERE ${where.join(' AND ')}
          ORDER BY sess.fetched_at DESC, sess.id DESC`,
        params
    );
    return rows.map((row) => ({
        id: row.id,
        sourceAccountId: row.source_account_id || null,
        sourcePoolEmailId: row.source_pool_email_id || null,
        email: row.email || '',
        password: row.password || '',
        mfaLink: row.mfa_link || '',
        usageLimitType: row.usage_limit_type || '',
        usageLimitMarked: Number(row.usage_limit_marked || 0) === 1,
        loginVerified: Number(row.login_verified || 0) === 1,
        sessionJson: row.session_json || '',
        accessToken: row.access_token || '',
        accessTokenIssuedAt: row.access_token_issued_at,
        accessTokenExpiresAt: row.access_token_expires_at,
        storageStatePath: row.storage_state_path || '',
        sessionArtifactPath: row.session_artifact_path || '',
        proxySource: row.proxy_source || '',
        proxyReused: Number(row.proxy_reused || 0) === 1,
        fingerprintId: row.fingerprint_id || '',
        status: row.status || 'active',
        lastError: row.last_error || '',
        fetchedAt: row.fetched_at,
        exportedSession: Number(row.exported_session || 0) === 1,
        exportedSessionAt: row.exported_session_at,
        exportedAt: Number(row.exported_at || 0) === 1,
        exportedAtAt: row.exported_at_at,
        createdAt: row.created_at,
        updatedAt: row.updated_at
    }));
}

async function markSubAccountSessionsExported(ids = [], exportType = 'session') {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return 0;
    }
    const type = String(exportType || 'session').trim().toLowerCase();
    const isAt = type === 'at' || type === 'email_at';
    const result = await runExecute(
        `UPDATE sub_account_session_pool
            SET ${isAt ? 'exported_at = 1, exported_at_at = CURRENT_TIMESTAMP' : 'exported_session = 1, exported_session_at = CURRENT_TIMESTAMP'},
                updated_at = CURRENT_TIMESTAMP
          WHERE id IN (${normalizedIds.map(() => '?').join(', ')})
            AND is_active = 1`,
        normalizedIds
    );
    return Number(result?.affectedRows || 0);
}

async function deleteSubAccountSessions(ids = []) {
    const normalizedIds = normalizeAccountPoolIds(ids);
    if (!normalizedIds.length) {
        return { requested: 0, matched: 0, deleted: 0 };
    }
    const rows = await runQuery(
        `SELECT id, source_account_id, source_pool_email_id, email
           FROM sub_account_session_pool
          WHERE is_active = 1
            AND id IN (${normalizedIds.map(() => '?').join(', ')})`,
        normalizedIds
    );
    const rowIds = rows.map((row) => Number(row.id)).filter((value) => Number.isInteger(value) && value > 0);
    if (!rowIds.length) {
        return { requested: normalizedIds.length, matched: 0, deleted: 0 };
    }
    const result = await runExecute(
        `UPDATE sub_account_session_pool
            SET is_active = 0,
                updated_at = CURRENT_TIMESTAMP
          WHERE id IN (${rowIds.map(() => '?').join(', ')})`,
        rowIds
    );
    const sourceIds = Array.from(new Set(rows.map((row) => Number(row.source_account_id || 0)).filter((value) => Number.isInteger(value) && value > 0)));
    const sourcePoolIds = Array.from(new Set(rows.map((row) => Number(row.source_pool_email_id || 0)).filter((value) => Number.isInteger(value) && value > 0)));
    const emails = Array.from(new Set(rows.map((row) => String(row.email || '').trim().toLowerCase()).filter((value) => value.includes('@'))));
    const sourceWhere = [];
    const sourceParams = [];
    if (sourceIds.length) {
        sourceWhere.push(`id IN (${sourceIds.map(() => '?').join(', ')})`);
        sourceParams.push(...sourceIds);
    }
    if (sourcePoolIds.length) {
        sourceWhere.push(`source_pool_email_id IN (${sourcePoolIds.map(() => '?').join(', ')})`);
        sourceParams.push(...sourcePoolIds);
    }
    if (emails.length) {
        sourceWhere.push(`LOWER(email) IN (${emails.map(() => '?').join(', ')})`);
        sourceParams.push(...emails);
    }
    if (sourceWhere.length) {
        await runExecute(
            `UPDATE sub_account_pool sap
                SET session_fetched = CASE
                        WHEN EXISTS (
                            SELECT 1
                              FROM sub_account_session_pool sess_left
                             WHERE sess_left.is_active = 1
                               AND (
                                    sess_left.source_account_id = sap.id
                                    OR sess_left.source_pool_email_id = sap.source_pool_email_id
                                    OR LOWER(sess_left.email) = LOWER(sap.email)
                               )
                             LIMIT 1
                        ) THEN 1 ELSE 0 END,
                    session_fetched_at = (
                        SELECT MAX(sess_left.fetched_at)
                          FROM sub_account_session_pool sess_left
                         WHERE sess_left.is_active = 1
                           AND (
                                sess_left.source_account_id = sap.id
                                OR sess_left.source_pool_email_id = sap.source_pool_email_id
                                OR LOWER(sess_left.email) = LOWER(sap.email)
                           )
                    ),
                    updated_at = CURRENT_TIMESTAMP
              WHERE ${sourceWhere.map((part) => `(${part})`).join(' OR ')}`,
            sourceParams
        );
    }
    return { requested: normalizedIds.length, matched: rowIds.length, deleted: Number(result?.affectedRows || 0) };
}

async function getLatestSubAccountSessionFetchTask({ runningOnly = false } = {}) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, raw_output, cdk_code, phone, card_last4, updated_at
         FROM task_logs
         WHERE (token_preview = 'SUB_ACCOUNT_SESSION_FETCH' OR cdk_code LIKE 'SUB_ACCOUNT_SESSION_FETCH:%')
           ${runningOnly ? "AND status = 'running'" : ''}
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );
    return rows[0] || null;
}


function normalizePoolEmailSource(value) {
    const source = String(value || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_').slice(0, 32);
    return source || '';
}

function normalizeSmsbowerTtlMinutes(value, fallback = 25) {
    const n = Math.floor(Number(value));
    if (!Number.isFinite(n) || n <= 0) {
        return Math.max(1, Math.floor(Number(fallback) || 25));
    }
    return Math.max(1, Math.min(24 * 60, n));
}

async function cleanupExpiredSmsbowerPoolEmails(options = {}) {
    const ids = Array.isArray(options.ids)
        ? Array.from(new Set(options.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    return withTransaction(async (connection) => {
        const where = [
            "LOWER(COALESCE(pool_email_source, '')) = 'smsbower'",
            'pool_email_expires_at IS NOT NULL',
            'pool_email_expires_at <= CURRENT_TIMESTAMP',
            'COALESCE(registered, 0) = 0',
            'COALESCE(mother_registered, 0) = 0',
            'COALESCE(product_success, 0) = 0',
            '(in_use = 0 OR in_use IS NULL)'
        ];
        const params = [];
        if (ids.length) {
            where.push(`id IN (${ids.map(() => '?').join(', ')})`);
            params.push(...ids);
        }
        const rows = await runQuery(
            `SELECT id, email, code_resource_key
               FROM pool_emails
              WHERE ${where.join(' AND ')}
              ORDER BY id ASC
              LIMIT 500`,
            params,
            { connection }
        );
        const deleteIds = rows.map((row) => Number(row.id)).filter((id) => Number.isInteger(id) && id > 0);
        if (!deleteIds.length) {
            return { deleted: 0, ids: [], emails: [] };
        }
        await archivePoolEmailsByIds(deleteIds, { connection });
        const resourceKeys = Array.from(new Set(rows.map((row) => String(row.code_resource_key || '').trim()).filter(Boolean)));
        const lockWhere = [`pool_email_id IN (${deleteIds.map(() => '?').join(', ')})`];
        const lockParams = [...deleteIds];
        if (resourceKeys.length) {
            lockWhere.push(`resource_key IN (${resourceKeys.map(() => '?').join(', ')})`);
            lockParams.push(...resourceKeys);
        }
        await runExecute(
            `DELETE FROM pool_email_code_resource_locks WHERE ${lockWhere.join(' OR ')}`,
            lockParams,
            { connection }
        ).catch(() => ({ affectedRows: 0 }));
        const result = await runExecute(
            `DELETE FROM pool_emails WHERE id IN (${deleteIds.map(() => '?').join(', ')})`,
            deleteIds,
            { connection }
        );
        return {
            deleted: Number(result?.affectedRows || 0),
            ids: deleteIds,
            emails: rows.map((row) => row.email || '').filter(Boolean)
        };
    });
}

async function importSmsbowerPoolEmails(activations = [], splitCountInput = 5, splitModeInput = 'standard', options = {}) {
    const rows = (Array.isArray(activations) ? activations : [])
        .map((item) => ({
            email: String(item?.email || item?.mail || '').trim().toLowerCase(),
            codeUrl: normalizePoolEmailApiUrlValue(item?.codeUrl || item?.code_url || item?.password || '')
        }))
        .filter((item) => item.email && item.email.includes('@') && /^https?:\/\//i.test(item.codeUrl));
    const splitCount = normalizePoolEmailSplitCount(splitCountInput, 5);
    const splitMode = normalizePoolEmailSplitMode(splitModeInput);
    const splitSuffix = normalizePoolEmailSplitSuffix(options.splitSuffix ?? options.split_suffix ?? DEFAULT_POOL_EMAIL_SPLIT_SUFFIX);
    const poolEmailSource = normalizePoolEmailSource(options.source || options.provider || '');
    const requestedAt = new Date();
    const expiresAt = poolEmailSource === 'smsbower'
        ? new Date(requestedAt.getTime() + normalizeSmsbowerTtlMinutes(options.ttlMinutes ?? options.ttl_minutes, 25) * 60 * 1000)
        : null;
    const result = {
        requested: rows.length,
        imported: 0,
        mothers: 0,
        childrenCreated: 0,
        childrenExisting: 0,
        skippedHistorical: 0,
        resetFailed: 0,
        splitCount,
        splitMode,
        splitSuffix,
        skippedInvalid: 0
    };
    if (!rows.length) {
        return result;
    }

    await withTransaction(async (connection) => {
        const reusableExistingSql = poolEmailDuplicateImportReusableSql('pool_emails');
        for (let i = 0; i < rows.length; i += 1) {
            const row = rows[i];
            const codeResourceKey = normalizePoolEmailCodeResourceKey(row.codeUrl);
            const [existingBaseRows] = await connection.query(
                `SELECT *
                   FROM pool_emails
                  WHERE LOWER(email) = LOWER(?)
                  LIMIT 1
                  FOR UPDATE`,
                [row.email]
            );
            const existingBase = existingBaseRows[0] || null;
            const baseResetFailed = poolEmailRowIsDuplicateImportResettableFailure(existingBase);
            await connection.execute(
                `INSERT INTO pool_emails (email, password, sort_order, is_active, split_mother, split_child,
                                           split_parent_id, split_parent_email, split_index, code_resource_key,
                                           pool_email_source, pool_email_requested_at, pool_email_expires_at)
                 VALUES (?, ?, ?, 1, 1, 0, NULL, NULL, 0, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    password = CASE WHEN ${reusableExistingSql} THEN VALUES(password) ELSE pool_emails.password END,
                    code_resource_key = CASE WHEN ${reusableExistingSql} THEN VALUES(code_resource_key) ELSE pool_emails.code_resource_key END,
                    pool_email_source = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_source) ELSE pool_emails.pool_email_source END,
                    pool_email_requested_at = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_requested_at) ELSE pool_emails.pool_email_requested_at END,
                    pool_email_expires_at = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_expires_at) ELSE pool_emails.pool_email_expires_at END,
                    split_mother = CASE WHEN ${reusableExistingSql} THEN CASE WHEN COALESCE(pool_emails.split_child, 0) = 1 THEN 0 ELSE 1 END ELSE pool_emails.split_mother END,
                    split_child = CASE WHEN ${reusableExistingSql} THEN COALESCE(pool_emails.split_child, 0) ELSE pool_emails.split_child END,
                    is_active = CASE WHEN ${reusableExistingSql} THEN 1 ELSE pool_emails.is_active END`,
                [row.email, row.codeUrl, i, codeResourceKey, poolEmailSource, requestedAt, expiresAt]
            );
            if (baseResetFailed && existingBase?.id) {
                const resetResult = await resetPoolEmailFailureStateForImport(connection, existingBase.id);
                if (Number(resetResult?.affectedRows || 0) > 0) {
                    result.resetFailed += 1;
                }
            }
            const [baseRows] = await connection.query(
                `SELECT id, email, password, client_id, refresh_token, code_resource_key,
                        pool_email_source, pool_email_requested_at, pool_email_expires_at,
                        CASE WHEN ${reusableExistingSql} THEN 1 ELSE 0 END AS fresh_registration_candidate
                   FROM pool_emails
                  WHERE LOWER(email) = LOWER(?)
                  LIMIT 1
                  FOR UPDATE`,
                [row.email]
            );
            const base = baseRows[0];
            if (!base) {
                result.skippedInvalid += 1;
                continue;
            }
            if (Number(base.fresh_registration_candidate || 0) !== 1) {
                result.skippedHistorical += 1;
                continue;
            }
            result.imported += 1;
            if (splitCount <= 0) {
                continue;
            }
            result.mothers += 1;

            const childEmails = [];
            for (let index = 1; index <= splitCount; index += 1) {
                const addresses = buildPoolEmailSplitChildAddresses(base.email, index, splitCount, splitMode, splitSuffix);
                for (const childEmail of addresses) {
                    if (childEmail) {
                        childEmails.push({ index, email: childEmail });
                    }
                }
            }
            if (childEmails.length < splitCount) {
                result.skippedInvalid += 1;
                continue;
            }

            const [existingRows] = await connection.query(
                `SELECT id,
                        LOWER(email) AS email,
                        CASE WHEN ${reusableExistingSql} THEN 1 ELSE 0 END AS fresh_registration_candidate,
                        CASE WHEN ${poolEmailDuplicateImportResettableFailureSql('pool_emails')} THEN 1 ELSE 0 END AS resettable_failed_candidate
                   FROM pool_emails
                  WHERE LOWER(email) IN (${childEmails.map(() => '?').join(', ')})
                  FOR UPDATE`,
                childEmails.map((item) => item.email.toLowerCase())
            );
            const existingFreshSet = new Set();
            const existingHistoricalSet = new Set();
            const existingResettableFailedIds = new Map();
            for (const item of existingRows) {
                const existingEmail = String(item.email || '').toLowerCase();
                if (!existingEmail) {
                    continue;
                }
                if (Number(item.fresh_registration_candidate || 0) === 1) {
                    existingFreshSet.add(existingEmail);
                    if (Number(item.resettable_failed_candidate || 0) === 1) {
                        existingResettableFailedIds.set(existingEmail, Number(item.id || 0));
                    }
                } else {
                    existingHistoricalSet.add(existingEmail);
                }
            }

            for (const child of childEmails) {
                const lowerChildEmail = child.email.toLowerCase();
                if (existingHistoricalSet.has(lowerChildEmail)) {
                    result.skippedHistorical += 1;
                    continue;
                }
                const existed = existingFreshSet.has(lowerChildEmail);
                await connection.execute(
                    `INSERT INTO pool_emails (
                         email, password, client_id, refresh_token, sort_order, is_active,
                         split_mother, split_child, split_parent_id, split_parent_email, split_index, split_created_at,
                         code_resource_key, pool_email_source, pool_email_requested_at, pool_email_expires_at
                     )
                     VALUES (?, ?, ?, ?, ?, 1, 0, 1, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        password = CASE WHEN ${reusableExistingSql} THEN VALUES(password) ELSE pool_emails.password END,
                        code_resource_key = CASE WHEN ${reusableExistingSql} THEN VALUES(code_resource_key) ELSE pool_emails.code_resource_key END,
                        pool_email_source = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_source) ELSE pool_emails.pool_email_source END,
                        pool_email_requested_at = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_requested_at) ELSE pool_emails.pool_email_requested_at END,
                        pool_email_expires_at = CASE WHEN ${reusableExistingSql} THEN VALUES(pool_email_expires_at) ELSE pool_emails.pool_email_expires_at END,
                        client_id = CASE WHEN ${reusableExistingSql} AND VALUES(client_id) <> '' THEN VALUES(client_id) ELSE pool_emails.client_id END,
                        refresh_token = CASE WHEN ${reusableExistingSql} AND VALUES(refresh_token) IS NOT NULL AND VALUES(refresh_token) <> ''
                                             THEN VALUES(refresh_token)
                                             ELSE pool_emails.refresh_token END,
                        split_mother = CASE WHEN ${reusableExistingSql} THEN 0 ELSE pool_emails.split_mother END,
                        split_child = CASE WHEN ${reusableExistingSql} THEN 1 ELSE pool_emails.split_child END,
                        split_parent_id = CASE WHEN ${reusableExistingSql} THEN VALUES(split_parent_id) ELSE pool_emails.split_parent_id END,
                        split_parent_email = CASE WHEN ${reusableExistingSql} THEN VALUES(split_parent_email) ELSE pool_emails.split_parent_email END,
                        split_index = CASE WHEN ${reusableExistingSql} THEN VALUES(split_index) ELSE pool_emails.split_index END,
                        split_created_at = CASE WHEN ${reusableExistingSql} THEN COALESCE(pool_emails.split_created_at, CURRENT_TIMESTAMP) ELSE pool_emails.split_created_at END,
                        is_active = CASE WHEN ${reusableExistingSql} THEN 1 ELSE pool_emails.is_active END`,
                    [
                        child.email,
                        base.password || row.codeUrl,
                        base.client_id || '',
                        base.refresh_token || null,
                        child.index,
                        base.id,
                        base.email,
                        child.index,
                        base.code_resource_key || codeResourceKey,
                        base.pool_email_source || poolEmailSource,
                        base.pool_email_requested_at || requestedAt,
                        base.pool_email_expires_at || expiresAt
                    ]
                );
                if (existed) {
                    result.childrenExisting += 1;
                    const resettableId = Number(existingResettableFailedIds.get(lowerChildEmail) || 0);
                    if (resettableId > 0) {
                        const resetResult = await resetPoolEmailFailureStateForImport(connection, resettableId);
                        if (Number(resetResult?.affectedRows || 0) > 0) {
                            result.resetFailed += 1;
                        }
                        existingResettableFailedIds.delete(lowerChildEmail);
                    }
                } else {
                    result.childrenCreated += 1;
                    existingFreshSet.add(lowerChildEmail);
                }
            }
        }
    });

    return result;
}

async function splitPoolEmails(ids = [], splitCountInput = 5, splitModeInput = 'standard', splitSuffixInput = DEFAULT_POOL_EMAIL_SPLIT_SUFFIX) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    const splitCount = normalizePoolEmailSplitCount(splitCountInput, 5);
    const splitMode = normalizePoolEmailSplitMode(splitModeInput);
    const splitSuffix = normalizePoolEmailSplitSuffix(splitSuffixInput);
    const result = {
        requested: normalizedIds.length,
        mothers: 0,
        created: 0,
        existing: 0,
        skippedChild: 0,
        skippedInvalid: 0,
        skippedMissing: 0,
        splitCount,
        splitMode,
        splitSuffix
    };
    if (!normalizedIds.length || splitCount <= 0) {
        return result;
    }

    await withTransaction(async (connection) => {
        const [rows] = await connection.query(
            `SELECT id, email, password, client_id, refresh_token, code_resource_key,
                    pool_email_source, pool_email_requested_at, pool_email_expires_at,
                    COALESCE(split_mother, 0) AS split_mother,
                    COALESCE(split_child, 0) AS split_child
             FROM pool_emails
             WHERE is_active = 1
               AND id IN (${normalizedIds.map(() => '?').join(', ')})
             FOR UPDATE`,
            normalizedIds
        );
        const rowsById = new Map(rows.map((row) => [Number(row.id), row]));
        result.skippedMissing = normalizedIds.filter((id) => !rowsById.has(id)).length;

        for (const id of normalizedIds) {
            const row = rowsById.get(id);
            if (!row) {
                continue;
            }
            if (Number(row.split_child || 0) === 1) {
                result.skippedChild += 1;
                continue;
            }
            const codeResourceKey = row.code_resource_key || normalizePoolEmailCodeResourceKey(row.password);

            const childEmails = [];
            for (let index = 1; index <= splitCount; index += 1) {
                const addresses = buildPoolEmailSplitChildAddresses(row.email, index, splitCount, splitMode, splitSuffix);
                for (const childEmail of addresses) {
                    if (childEmail) {
                        childEmails.push({ index, email: childEmail });
                    }
                }
            }
            if (childEmails.length < splitCount) {
                result.skippedInvalid += 1;
                continue;
            }

            result.mothers += 1;
            await connection.execute(
                `UPDATE pool_emails
                 SET split_mother = 1,
                     split_child = 0,
                     split_parent_id = NULL,
                     split_parent_email = NULL,
                     split_index = 0,
                     code_resource_key = ?
                 WHERE id = ?`,
                [codeResourceKey, id]
            );

            const [existingRows] = await connection.query(
                `SELECT LOWER(email) AS email
                 FROM pool_emails
                 WHERE LOWER(email) IN (${childEmails.map(() => '?').join(', ')})`,
                childEmails.map((item) => item.email.toLowerCase())
            );
            const existingSet = new Set(existingRows.map((item) => String(item.email || '').toLowerCase()));

            for (const child of childEmails) {
                const existed = existingSet.has(child.email.toLowerCase());
                await connection.execute(
                    `INSERT INTO pool_emails (
                         email, password, client_id, refresh_token, sort_order, is_active,
                         split_mother, split_child, split_parent_id, split_parent_email, split_index, split_created_at,
                         code_resource_key, pool_email_source, pool_email_requested_at, pool_email_expires_at
                     )
                     VALUES (?, ?, ?, ?, ?, 1, 0, 1, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        password = VALUES(password),
                        code_resource_key = VALUES(code_resource_key),
                        pool_email_source = VALUES(pool_email_source),
                        pool_email_requested_at = VALUES(pool_email_requested_at),
                        pool_email_expires_at = VALUES(pool_email_expires_at),
                        client_id = CASE WHEN VALUES(client_id) <> '' THEN VALUES(client_id) ELSE pool_emails.client_id END,
                        refresh_token = CASE WHEN VALUES(refresh_token) IS NOT NULL AND VALUES(refresh_token) <> ''
                                             THEN VALUES(refresh_token)
                                             ELSE pool_emails.refresh_token END,
                        split_mother = 0,
                        split_child = 1,
                        split_parent_id = VALUES(split_parent_id),
                        split_parent_email = VALUES(split_parent_email),
                        split_index = VALUES(split_index),
                        split_created_at = COALESCE(pool_emails.split_created_at, CURRENT_TIMESTAMP),
                        is_active = 1`,
                    [
                        child.email,
                        row.password || '',
                        row.client_id || '',
                        row.refresh_token || null,
                        child.index,
                        id,
                        row.email,
                        child.index,
                        codeResourceKey,
                        row.pool_email_source || '',
                        row.pool_email_requested_at || null,
                        row.pool_email_expires_at || null
                    ]
                );
                if (existed) {
                    result.existing += 1;
                } else {
                    result.created += 1;
                    existingSet.add(child.email.toLowerCase());
                }
            }
        }
    });

    return result;
}

async function archivePoolEmailsByIds(ids = [], options = {}) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return { requested: 0, archived: 0 };
    }

    const placeholders = normalizedIds.map(() => '?').join(', ');
    const columnList = POOL_EMAIL_ARCHIVE_COLUMNS.map((column) => `\`${column}\``).join(', ');
    const selectList = POOL_EMAIL_ARCHIVE_COLUMNS.map((column) => `pe.\`${column}\``).join(', ');
    const result = await runExecute(
        `REPLACE INTO pool_email_archive (${columnList})
         SELECT ${selectList}
           FROM pool_emails pe
          WHERE pe.id IN (${placeholders})`,
        normalizedIds,
        { connection: options.connection }
    );
    return {
        requested: normalizedIds.length,
        // REPLACE 命中旧记录时 affectedRows 可能按 delete+insert 计 2；这里单独用 requested 表示目标数量。
        archived: Number(result?.affectedRows || 0)
    };
}

async function deletePoolEmail(id) {
    const result = await hardDeletePoolEmails([Number(id)]);
    return Number(result.deleted || 0);
}

async function deactivatePoolEmails(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return { requested: 0, deactivated: 0, locksReleased: 0 };
    }

    return withTransaction(async (connection) => {
        const placeholders = normalizedIds.map(() => '?').join(', ');
        const [lockResult] = await connection.execute(
            `DELETE FROM pool_email_code_resource_locks
              WHERE pool_email_id IN (${placeholders})`,
            normalizedIds
        );
        const [updateResult] = await connection.execute(
            `UPDATE pool_emails
                SET is_active = 0,
                    in_use = 0,
                    locked_at = NULL,
                    locked_by = NULL
              WHERE id IN (${placeholders})`,
            normalizedIds
        );
        return {
            requested: normalizedIds.length,
            deactivated: Number(updateResult?.affectedRows || 0),
            locksReleased: Number(lockResult?.affectedRows || 0)
        };
    });
}

async function hardDeletePoolEmails(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return { requested: 0, deleted: 0, locksReleased: 0, archived: 0 };
    }

    return withTransaction(async (connection) => {
        const placeholders = normalizedIds.map(() => '?').join(', ');
        const archiveResult = await archivePoolEmailsByIds(normalizedIds, { connection });
        const [lockResult] = await connection.execute(
            `DELETE FROM pool_email_code_resource_locks
              WHERE pool_email_id IN (${placeholders})`,
            normalizedIds
        );
        const [deleteResult] = await connection.execute(
            `DELETE FROM pool_emails
              WHERE id IN (${placeholders})`,
            normalizedIds
        );
        return {
            requested: normalizedIds.length,
            deleted: Number(deleteResult?.affectedRows || 0),
            locksReleased: Number(lockResult?.affectedRows || 0),
            archived: Number(archiveResult?.archived || 0)
        };
    });
}

async function clearPoolEmails() {
    const rows = await runQuery(`SELECT id FROM pool_emails`);
    const ids = rows.map((row) => Number(row.id)).filter((id) => Number.isInteger(id) && id > 0);
    if (!ids.length) {
        return 0;
    }
    let deleted = 0;
    for (const chunk of chunkList(ids, 500)) {
        const result = await hardDeletePoolEmails(chunk);
        deleted += Number(result.deleted || 0);
    }
    return deleted;
}

async function clearPoolEmailMotherCooldown(ids = []) {
    const normalizedIds = Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    if (!normalizedIds.length) {
        return { requested: 0, cleared: 0, locksReleased: 0 };
    }

    return withTransaction(async (connection) => {
        const idPlaceholders = normalizedIds.map(() => '?').join(', ');
        const resourceRows = await runQuery(
            `SELECT DISTINCT code_resource_key
               FROM pool_emails
              WHERE id IN (${idPlaceholders})
                AND COALESCE(code_resource_key, '') <> ''`,
            normalizedIds,
            { connection }
        );
        const resourceKeys = resourceRows
            .map((row) => String(row.code_resource_key || '').trim())
            .filter(Boolean);

        const updateResult = await runExecute(
            `UPDATE pool_emails
                SET mother_register_fail_count = 0,
                    mother_register_last_error = '',
                    mother_register_failure_code = '',
                    mother_register_failure_en = '',
                    mother_register_failure_zh = '',
                    mother_register_failed_at = NULL,
                    mother_register_cooldown_until = NULL,
                    in_use = 0,
                    locked_at = NULL,
                    locked_by = NULL
              WHERE id IN (${idPlaceholders})`,
            normalizedIds,
            { connection }
        );

        const lockWhere = [`pool_email_id IN (${idPlaceholders})`];
        const lockParams = [...normalizedIds];
        if (resourceKeys.length) {
            lockWhere.push(`resource_key IN (${resourceKeys.map(() => '?').join(', ')})`);
            lockParams.push(...resourceKeys);
        }
        const lockResult = await runExecute(
            `DELETE FROM pool_email_code_resource_locks
              WHERE ${lockWhere.join(' OR ')}`,
            lockParams,
            { connection }
        );

        return {
            requested: normalizedIds.length,
            cleared: Number(updateResult?.affectedRows || 0),
            locksReleased: Number(lockResult?.affectedRows || 0)
        };
    });
}

function normalizePoolEmailExcludedIds(excludedIds = []) {
    return [...new Set(
        (Array.isArray(excludedIds) ? excludedIds : [...(excludedIds || [])])
            .map((id) => Number(id))
            .filter((id) => Number.isInteger(id) && id > 0)
    )];
}

async function releaseStalePoolEmailCodeResourceLocks() {
    const staleThreshold = new Date(Date.now() - POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS);
    const result = await runExecute(
        `DELETE FROM pool_email_code_resource_locks
         WHERE locked_at IS NULL OR locked_at < ?`,
        [staleThreshold]
    );
    return Number(result?.affectedRows || 0);
}

async function releasePoolEmailCodeResourceLockForTarget(input = {}) {
    const id = Number(input.id || input.poolEmailId || 0);
    const email = String(input.email || '').trim();
    if (!id && !email) {
        return 0;
    }
    const where = [];
    const params = [];
    if (id > 0) {
        where.push('crl.pool_email_id = ?');
        params.push(id);
    }
    if (email) {
        where.push('LOWER(pe.email) = LOWER(?)');
        params.push(email);
    }
    const result = await runExecute(
        `DELETE crl
           FROM pool_email_code_resource_locks crl
           LEFT JOIN pool_emails pe ON pe.id = crl.pool_email_id
          WHERE ${where.join(' OR ')}`,
        params
    );
    return Number(result?.affectedRows || 0);
}

async function getPoolEmailUsedCountsByCodeResourceKeys(resourceKeys = [], options = {}) {
    const keys = [...new Set(
        (Array.isArray(resourceKeys) ? resourceKeys : [])
            .map((key) => String(key || '').trim())
            .filter(Boolean)
    )];
    const counts = new Map();
    if (!keys.length) {
        return counts;
    }
    for (const chunk of chunkList(keys, 500)) {
        const rows = await runQuery(
            `SELECT code_resource_key,
                    COUNT(*) AS used_count
              FROM pool_emails
              WHERE code_resource_key IN (${chunk.map(() => '?').join(', ')})
                AND is_active = 1
                AND no_promo = 0
                AND (
                    mother_registered = 1
                    OR mother_register_fail_count > 0
                )
              GROUP BY code_resource_key`,
            chunk,
            { connection: options.connection }
        );
        for (const row of rows) {
            const key = String(row.code_resource_key || '').trim();
            if (key) {
                counts.set(key, Number(row.used_count || 0));
            }
        }
    }
    return counts;
}

async function getPoolEmailReservationDiagnostics(excludedIds = []) {
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const excludedPoolEmailIds = normalizePoolEmailExcludedIds(excludedIds);
    const excludedSql = excludedPoolEmailIds.length > 0
        ? ` AND pe.id NOT IN (${excludedPoolEmailIds.map(() => '?').join(', ')})`
        : '';
    const freshRegistrationSql = poolEmailFreshRegistrationSql('pe');
    const registrationFailedSql = poolEmailRegistrationFailedSql('pe');
    const visiblePoolEmailSql = 'sap_diag.id IS NULL AND mapool_diag.id IS NULL AND uap_diag.id IS NULL AND ukp_diag.id IS NULL AND mpa_diag.id IS NULL AND ro_diag.id IS NULL AND sub2_diag.id IS NULL';
    const params = [
        staleThreshold,
        ...excludedPoolEmailIds,
        ...excludedPoolEmailIds,
        ...excludedPoolEmailIds,
        staleThreshold,
        ...excludedPoolEmailIds,
        staleThreshold,
        ...excludedPoolEmailIds,
        staleThreshold,
        ...excludedPoolEmailIds
    ];
    const rows = await runQuery(
        `SELECT
            COUNT(*) AS total,
            COALESCE(SUM(pe.is_active = 1), 0) AS active,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql}), 0) AS visible,
            COALESCE(SUM(pe.is_active = 1 AND NOT (${visiblePoolEmailSql})), 0) AS downstream_hidden,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql} AND pe.registered = 0), 0) AS unregistered,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql} AND pe.registered = 1), 0) AS registered,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql} AND pe.product_success = 1), 0) AS product_success,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql} AND COALESCE(pe.no_promo, 0) = 1), 0) AS no_promo,
            COALESCE(SUM(pe.is_active = 1 AND ${visiblePoolEmailSql} AND ${registrationFailedSql}), 0) AS registration_failed,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND pe.in_use = 1
                AND pe.locked_at IS NOT NULL
                AND pe.locked_at >= ?
                ${excludedSql}
            ), 0) AS locked,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND EXISTS (
                    SELECT 1
                    FROM product_assets p
                    WHERE LOWER(p.email) = LOWER(pe.email)
                    LIMIT 1
                )
                ${excludedSql}
            ), 0) AS product_asset_blocked,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND EXISTS (
                    SELECT 1
                    FROM product_account_candidates pac
                    WHERE (
                        pac.pool_email_id = pe.id
                        OR LOWER(pac.email) = LOWER(pe.email)
                        OR LOWER(pac.pool_email) = LOWER(pe.email)
                      )
                      AND pac.status IN ('prepared', 'reserved')
                    LIMIT 1
                )
                ${excludedSql}
            ), 0) AS candidate_blocked,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND ${freshRegistrationSql}
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_assets p
                    WHERE LOWER(p.email) = LOWER(pe.email)
                    LIMIT 1
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_account_candidates pac
                    WHERE (
                        pac.pool_email_id = pe.id
                        OR LOWER(pac.email) = LOWER(pe.email)
                        OR LOWER(pac.pool_email) = LOWER(pe.email)
                      )
                      AND pac.status IN ('prepared', 'reserved')
                    LIMIT 1
                )
                ${excludedSql}
            ), 0) AS eligible,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND ${freshRegistrationSql}
                AND pe.registered = 0
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_assets p
                    WHERE LOWER(p.email) = LOWER(pe.email)
                    LIMIT 1
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_account_candidates pac
                    WHERE (
                        pac.pool_email_id = pe.id
                        OR LOWER(pac.email) = LOWER(pe.email)
                        OR LOWER(pac.pool_email) = LOWER(pe.email)
                      )
                      AND pac.status IN ('prepared', 'reserved')
                    LIMIT 1
                )
                ${excludedSql}
            ), 0) AS eligible_unregistered,
            COALESCE(SUM(
                pe.is_active = 1
                AND ${visiblePoolEmailSql}
                AND ${freshRegistrationSql}
                AND pe.product_success = 0
                AND COALESCE(pe.no_promo, 0) = 0
                AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_assets p
                    WHERE LOWER(p.email) = LOWER(pe.email)
                    LIMIT 1
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM product_account_candidates pac
                    WHERE (
                        pac.pool_email_id = pe.id
                        OR LOWER(pac.email) = LOWER(pe.email)
                        OR LOWER(pac.pool_email) = LOWER(pe.email)
                      )
                      AND pac.status IN ('prepared', 'reserved')
                    LIMIT 1
                )
                AND COALESCE(pe.password, '') REGEXP '^https?://'
                ${excludedSql}
            ), 0) AS eligible_api_url
         FROM pool_emails pe
         LEFT JOIN sub_account_pool sap_diag
           ON sap_diag.is_active = 1
          AND (sap_diag.source_pool_email_id = pe.id OR LOWER(sap_diag.email) = LOWER(pe.email))
         LEFT JOIN mother_account_pool mapool_diag
           ON mapool_diag.is_active = 1
          AND (mapool_diag.source_pool_email_id = pe.id OR LOWER(mapool_diag.email) = LOWER(pe.email))
         LEFT JOIN unverified_account_pool uap_diag
           ON uap_diag.is_active = 1
          AND (uap_diag.source_pool_email_id = pe.id OR LOWER(uap_diag.email) = LOWER(pe.email))
         LEFT JOIN unknown_account_pool ukp_diag
           ON ukp_diag.is_active = 1
          AND (ukp_diag.source_pool_email_id = pe.id OR LOWER(ukp_diag.email) = LOWER(pe.email))
         LEFT JOIN mfa_pending_account_pool mpa_diag
           ON mpa_diag.is_active = 1
          AND (mpa_diag.source_pool_email_id = pe.id OR LOWER(mpa_diag.email) = LOWER(pe.email))
         LEFT JOIN register_only_account_pool ro_diag
           ON ro_diag.is_active = 1
          AND (ro_diag.source_pool_email_id = pe.id OR LOWER(ro_diag.email) = LOWER(pe.email))
         LEFT JOIN sub2_account_pool sub2_diag
           ON sub2_diag.is_active = 1
          AND (sub2_diag.source_pool_email_id = pe.id OR LOWER(sub2_diag.email) = LOWER(pe.email))`,
        params
    );
    const row = rows[0] || {};
    return {
        total: Number(row.total || 0),
        active: Number(row.active || 0),
        visible: Number(row.visible || 0),
        downstreamHidden: Number(row.downstream_hidden || 0),
        unregistered: Number(row.unregistered || 0),
        registered: Number(row.registered || 0),
        productSuccess: Number(row.product_success || 0),
        noPromo: Number(row.no_promo || 0),
        registrationFailed: Number(row.registration_failed || 0),
        locked: Number(row.locked || 0),
        productAssetBlocked: Number(row.product_asset_blocked || 0),
        candidateBlocked: Number(row.candidate_blocked || 0),
        eligible: Number(row.eligible || 0),
        eligibleUnregistered: Number(row.eligible_unregistered || 0),
        eligibleApiUrl: Number(row.eligible_api_url || 0),
        excluded: excludedPoolEmailIds.length
    };
}

async function reservePoolEmail(ownerKey = '', excludedIds = []) {
    await cleanupExpiredSmsbowerPoolEmails().catch(() => ({ deleted: 0 }));
    return withTransaction(async (connection) => {
        const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
        const excludedPoolEmailIds = normalizePoolEmailExcludedIds(excludedIds);
        const excludedSql = excludedPoolEmailIds.length > 0
            ? ` AND pe.id NOT IN (${excludedPoolEmailIds.map(() => '?').join(', ')})`
            : '';
        const freshRegistrationSql = poolEmailFreshRegistrationSql('pe');
        const [masterImapRows] = await connection.query(
            `SELECT config_key, config_value
             FROM app_config
             WHERE config_key IN ('pool_email_master_imap_enabled', 'pool_email_master_imap_user')`
        );
        const masterImapConfig = Object.fromEntries(masterImapRows.map((row) => [row.config_key, row.config_value]));
        const masterImapDomain = String(masterImapConfig.pool_email_master_imap_enabled || '0') === '1'
            ? String(masterImapConfig.pool_email_master_imap_user || '').trim().toLowerCase().split('@').pop()
            : '';
        const [rows] = await connection.query(
            `SELECT pe.id, pe.email, pe.password, pe.client_id, pe.refresh_token, pe.registered
             FROM pool_emails pe
             LEFT JOIN product_assets p
               ON LOWER(p.email) = LOWER(pe.email)
             LEFT JOIN product_account_candidates pac
               ON (
                    pac.pool_email_id = pe.id
                    OR LOWER(pac.email) = LOWER(pe.email)
                    OR LOWER(pac.pool_email) = LOWER(pe.email)
                  )
              AND pac.status IN ('prepared', 'reserved')
             WHERE pe.is_active = 1
               AND ${freshRegistrationSql}
               AND pe.product_success = 0
               AND COALESCE(pe.no_promo, 0) = 0
               AND p.id IS NULL
               AND pac.id IS NULL
               AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
               ${excludedSql}
             ORDER BY
               CASE
                 WHEN ? <> '' AND LOWER(SUBSTRING_INDEX(pe.email, '@', -1)) = ? THEN 0
                 ELSE 1
               END,
               pe.id ASC
             LIMIT 1
             FOR UPDATE SKIP LOCKED`,
            [staleThreshold, ...excludedPoolEmailIds, masterImapDomain, masterImapDomain]
        );

        if (!rows.length) {
            return null;
        }

        const row = rows[0];
        await connection.query(
            `UPDATE pool_emails
             SET in_use = 1, locked_at = CURRENT_TIMESTAMP, locked_by = ?
             WHERE id = ?`,
            [String(ownerKey || '').slice(0, 64) || null, row.id]
        );

        return {
            id: row.id,
            email: row.email,
            password: row.password || '',
            clientId: row.client_id || '',
            refreshToken: row.refresh_token || '',
            registered: Number(row.registered || 0) === 1
        };
    });
}

async function listMotherBatchRegisterAvailablePoolEmailIds(limit = 10000) {
    await cleanupExpiredSmsbowerPoolEmails().catch(() => ({ deleted: 0 }));
    await releaseStalePoolEmailCodeResourceLocks().catch(() => 0);
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const lockStaleThreshold = new Date(Date.now() - POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS);
    const maxRows = Math.max(1, Math.min(100000, Math.floor(Number(limit) || 10000)));
    const freshRegistrationSql = poolEmailFreshRegistrationSql('pe');
    const queryLimit = Math.min(
        100000,
        Math.max(maxRows, maxRows * (MOTHER_BATCH_REGISTER_MAX_PER_CODE_RESOURCE + 2))
    );
    const rows = await runQuery(
        `SELECT pe.id,
                pe.code_resource_key
           FROM pool_emails pe
           LEFT JOIN pool_email_code_resource_locks crl
             ON crl.resource_key = pe.code_resource_key
            AND crl.locked_at >= ?
          WHERE pe.is_active = 1
            AND ${freshRegistrationSql}
            AND pe.code_resource_key <> ''
            AND (pe.password LIKE 'http://%' OR pe.password LIKE 'https://%')
            AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
            AND crl.resource_key IS NULL
          ORDER BY pe.id ASC
          LIMIT ${queryLimit}`,
        [lockStaleThreshold, staleThreshold]
    );
    const usedCountsByResource = await getPoolEmailUsedCountsByCodeResourceKeys(
        rows.map((row) => row.code_resource_key)
    );
    const remainingByResource = new Map();
    const ids = [];
    for (const row of rows) {
        const id = Number(row.id);
        if (!Number.isInteger(id) || id <= 0) {
            continue;
        }
        const resourceKey = String(row.code_resource_key || '').trim() || `pool-email:${id}`;
        if (!remainingByResource.has(resourceKey)) {
            const usedCount = Math.max(0, Math.floor(Number(usedCountsByResource.get(resourceKey) || 0) || 0));
            remainingByResource.set(
                resourceKey,
                Math.max(0, MOTHER_BATCH_REGISTER_MAX_PER_CODE_RESOURCE - usedCount)
            );
        }
        const remaining = Number(remainingByResource.get(resourceKey) || 0);
        if (remaining <= 0) {
            continue;
        }
        ids.push(id);
        remainingByResource.set(resourceKey, remaining - 1);
        if (ids.length >= maxRows) {
            break;
        }
    }
    return ids;
}

async function reserveMotherBatchPoolEmail(ownerKey = '', excludedIds = [], options = {}) {
    await cleanupExpiredSmsbowerPoolEmails().catch(() => ({ deleted: 0 }));
    const staleThreshold = new Date(Date.now() - ASSET_LOCK_STALE_MS);
    const excludedPoolEmailIds = normalizePoolEmailExcludedIds(excludedIds);
    const allowedPoolEmailIds = normalizePoolEmailExcludedIds(options?.allowedIds || options?.ids || []);
    const onlyAllowed = Boolean(options?.onlyAllowed);
    if (onlyAllowed && allowedPoolEmailIds.length <= 0) {
        return null;
    }
    const allowedSql = allowedPoolEmailIds.length > 0
        ? ` AND pe.id IN (${allowedPoolEmailIds.map(() => '?').join(', ')})`
        : '';
    const excludedSql = excludedPoolEmailIds.length > 0
        ? ` AND pe.id NOT IN (${excludedPoolEmailIds.map(() => '?').join(', ')})`
        : '';
    const ownerPrefix = String(ownerKey || 'mother-batch').trim() || 'mother-batch';
    const reservationOwner = `${ownerPrefix}:${Date.now().toString(36)}:${crypto.randomBytes(3).toString('hex')}`.slice(0, 64);
    const lockStaleThreshold = new Date(Date.now() - POOL_EMAIL_CODE_RESOURCE_LOCK_STALE_MS);
    const freshRegistrationSql = poolEmailFreshRegistrationSql('pe');

    await releaseStalePoolEmailCodeResourceLocks().catch(() => 0);

    for (let attempt = 0; attempt < 20; attempt += 1) {
        const candidates = await runQuery(
            `SELECT pe.id, pe.email, pe.password, pe.registered,
                    COALESCE(pe.mother_password, '') AS mother_password,
                    COALESCE(pe.mother_mfa_link, '') AS mother_mfa_link,
                    COALESCE(pe.mother_login_verified, 0) AS mother_login_verified,
                    pe.code_resource_key
               FROM pool_emails pe
               LEFT JOIN pool_email_code_resource_locks crl
                 ON crl.resource_key = pe.code_resource_key
                AND crl.locked_at >= ?
              WHERE pe.is_active = 1
                AND ${freshRegistrationSql}
                AND pe.code_resource_key <> ''
                AND (pe.password LIKE 'http://%' OR pe.password LIKE 'https://%')
                AND (pe.in_use = 0 OR pe.locked_at IS NULL OR pe.locked_at < ?)
                AND crl.resource_key IS NULL
                ${allowedSql}
                ${excludedSql}
              ORDER BY pe.id ASC
              LIMIT 500`,
            [lockStaleThreshold, staleThreshold, ...allowedPoolEmailIds, ...excludedPoolEmailIds]
        );
        const usedCountsByResource = await getPoolEmailUsedCountsByCodeResourceKeys(
            candidates.map((row) => row.code_resource_key)
        );
        const candidate = candidates.find((row) => {
            const codeResourceKey = String(row.code_resource_key || '').trim();
            return codeResourceKey
                && Number(usedCountsByResource.get(codeResourceKey) || 0) < MOTHER_BATCH_REGISTER_MAX_PER_CODE_RESOURCE;
        });
        if (!candidate) {
            if (candidates.length > 0) {
                for (const row of candidates) {
                    const id = Number(row.id);
                    if (Number.isInteger(id) && id > 0) {
                        excludedPoolEmailIds.push(id);
                    }
                }
                continue;
            }
            return null;
        }
        const codeResourceKey = String(candidate.code_resource_key || normalizePoolEmailCodeResourceKey(candidate.password)).trim();
        if (!codeResourceKey) {
            excludedPoolEmailIds.push(Number(candidate.id));
            continue;
        }

        try {
            await runExecute(
                `INSERT INTO pool_email_code_resource_locks (resource_key, pool_email_id, locked_by, locked_at)
                 VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
                [codeResourceKey, candidate.id, reservationOwner]
            );
        } catch (_) {
            continue;
        }

        const updateResult = await runExecute(
            `UPDATE pool_emails
                SET in_use = 1,
                    locked_at = CURRENT_TIMESTAMP,
                    locked_by = ?,
                    code_resource_key = ?
              WHERE id = ?
                AND is_active = 1
                AND ${freshRegistrationSql.replaceAll('pe.', '')}
                AND COALESCE(mother_registered, 0) = 0
                AND COALESCE(no_promo, 0) = 0
                AND (in_use = 0 OR locked_at IS NULL OR locked_at < ?)
                AND mother_register_cooldown_until IS NULL`,
            [reservationOwner, codeResourceKey, candidate.id, staleThreshold]
        );

        if (Number(updateResult?.affectedRows || 0) <= 0) {
            await runExecute(
                `DELETE FROM pool_email_code_resource_locks
                  WHERE resource_key = ? AND locked_by = ?`,
                [codeResourceKey, reservationOwner]
            ).catch(() => { });
            continue;
        }

        return {
            id: candidate.id,
            email: candidate.email,
            password: candidate.password || '',
            registered: Number(candidate.registered || 0) === 1,
            motherPassword: candidate.mother_password || '',
            motherMfaLink: candidate.mother_mfa_link || '',
            motherLoginVerified: Number(candidate.mother_login_verified || 0) === 1,
            codeResourceKey
        };
    }

    return null;
}

function getMotherBatchFailureCooldownMinutes(errorText = '') {
    const text = String(errorText || '').toLowerCase();
    if (text.includes('passwordless_not_available') || text.includes('passwordless_login')) {
        return 24 * 60;
    }
    if (text.includes('rate_limit') || text.includes('too many requests') || text.includes('429')) {
        return 60;
    }
    // Security 设置弹窗/按钮没打开通常是 ChatGPT 前端路由或弹窗加载的瞬时问题；
    // 邮箱已经收过注册码、账号也可能已注册成功，不应按通用 add_password 冻结 120 分钟。
    if (text.includes('add_password_button_not_found')) {
        return 15;
    }
    if (text.includes('add_password') || text.includes('mfa') || text.includes('fresh_mfa_login_failed')) {
        return 120;
    }
    if (text.includes('otp') || text.includes('验证码') || text.includes('verification code')) {
        return 30;
    }
    return 15;
}

async function markPoolEmailMotherBatchFailure(input = {}) {
    const id = Number(input.id || input.poolEmailId || 0);
    if (!id) {
        return { affectedRows: 0, cooldownMinutes: 0 };
    }
    const rawError = String(input.error || input.message || '').replace(/\s+/g, ' ').trim();
    const errorText = rawError.slice(0, 255);
    const failureReason = classifyPoolEmailFailureReason({ error: rawError });
    const permanentFailure = Boolean(
        input.permanent
        || input.noCooldown
        || input.no_cooldown
        || String(failureReason?.code || '') === 'EMAIL_ALREADY_REGISTERED'
    );
    const cooldownMinutes = Math.max(
        1,
        Math.min(24 * 60, Math.floor(Number(input.cooldownMinutes) || getMotherBatchFailureCooldownMinutes(rawError)))
    );
    const result = await runExecute(
        `UPDATE pool_emails
         SET mother_register_fail_count = COALESCE(mother_register_fail_count, 0) + 1,
             mother_register_last_error = ?,
             mother_register_failure_code = ?,
             mother_register_failure_en = ?,
             mother_register_failure_zh = ?,
             mother_register_failed_at = CURRENT_TIMESTAMP,
             mother_register_cooldown_until = ${permanentFailure ? 'NULL' : 'TIMESTAMPADD(MINUTE, ?, CURRENT_TIMESTAMP)'},
             in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE id = ?`,
        [
            errorText,
            String(failureReason?.code || '').slice(0, 64),
            String(failureReason?.en || '').slice(0, 128),
            String(failureReason?.zh || '').slice(0, 128),
            ...(permanentFailure ? [] : [cooldownMinutes]),
            id
        ]
    );
    await releasePoolEmailCodeResourceLockForTarget({ id }).catch(() => 0);
    const expiredCleanup = permanentFailure
        ? { deleted: 0 }
        : await cleanupExpiredSmsbowerPoolEmails({ ids: [id] }).catch(() => ({ deleted: 0 }));
    return {
        affectedRows: Number(result?.affectedRows || 0),
        cooldownMinutes: permanentFailure ? 0 : cooldownMinutes,
        permanent: permanentFailure,
        expiredDeleted: Number(expiredCleanup?.deleted || 0) > 0
    };
}

async function markPoolEmailRegistrationFailure(input = {}) {
    return markPoolEmailMotherBatchFailure(input);
}

async function releasePoolEmailReservation(id) {
    if (!id) {
        return;
    }
    await releasePoolEmailCodeResourceLockForTarget({ id }).catch(() => 0);

    await runExecute(
        `UPDATE pool_emails
         SET in_use = 0, locked_at = NULL, locked_by = NULL
         WHERE id = ?`,
        [Number(id)]
    );
}

async function touchPoolEmailReservation(id, ownerKey = '') {
    if (!id) {
        return;
    }

    await runExecute(
        `UPDATE pool_emails
         SET in_use = 1,
             locked_at = CURRENT_TIMESTAMP,
             locked_by = ?
         WHERE id = ?
           AND product_success = 0`,
        [String(ownerKey || '').slice(0, 64) || null, Number(id)]
    );
}

async function markPoolEmailRegistered(id) {
    if (!id) {
        return;
    }

    await runExecute(
        `UPDATE pool_emails
         SET registered = 1,
             registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
             locked_at = CASE
                 WHEN in_use = 1 THEN CURRENT_TIMESTAMP
                 ELSE locked_at
             END
         WHERE id = ?`,
        [Number(id)]
    );
}

async function markPoolEmailMotherBatchCheckpoint(input = {}) {
    const id = Number(input.id || input.poolEmailId || 0);
    const email = String(input.email || '').trim();
    if (!id && !email) {
        return 0;
    }

    const password = String(input.password || '').trim();
    const mfaLink = String(input.mfaLink || input.mfa_link || '').trim();
    const registered = Boolean(input.registered || password || mfaLink || input.loginVerified);
    const loginVerified = Boolean(input.loginVerified);
    const usageLimitType = String(input.usageLimitType || '').trim().toLowerCase().slice(0, 16);
    const hasUsageLimitType = usageLimitType.length > 0;
    const hasUsageLimitMarked = Object.prototype.hasOwnProperty.call(input, 'usageLimitMarked');

    const sets = [];
    const params = [];
    if (registered) {
        sets.push('registered = 1');
        sets.push('registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP)');
    }
    if (password) {
        sets.push('mother_password = ?');
        params.push(password.slice(0, 255));
    }
    if (mfaLink) {
        sets.push('mother_mfa_link = ?');
        params.push(mfaLink);
    }
    if (loginVerified) {
        sets.push('mother_login_verified = 1');
        sets.push('mother_login_verified_at = COALESCE(mother_login_verified_at, CURRENT_TIMESTAMP)');
    }
    if (hasUsageLimitType) {
        sets.push('codex_usage_limit_type = ?');
        params.push(usageLimitType);
        sets.push('codex_usage_limit_checked_at = CURRENT_TIMESTAMP');
    }
    if (hasUsageLimitMarked) {
        sets.push('codex_usage_limit_marked = ?');
        params.push(input.usageLimitMarked ? 1 : 0);
        if (!hasUsageLimitType) {
            sets.push('codex_usage_limit_checked_at = CURRENT_TIMESTAMP');
        }
    }

    if (sets.length <= 0) {
        return 0;
    }

    const result = await runExecute(
        id
            ? `UPDATE pool_emails SET ${sets.join(', ')} WHERE id = ?`
            : `UPDATE pool_emails SET ${sets.join(', ')} WHERE LOWER(email) = LOWER(?)`,
        [...params, id || email]
    );
    return Number(result?.affectedRows || 0);
}

async function markPoolEmailMotherBatchResult(input = {}) {
    const id = Number(input.id || input.poolEmailId || 0);
    const email = String(input.email || '').trim();
    if (!id && !email) {
        return 0;
    }
    const passwordValue = String(input.password || '').slice(0, 255);
    const mfaLinkValue = String(input.mfaLink || '');
    const rawLimitType = String(input.usageLimitType || '').trim().toLowerCase().slice(0, 16);
    const marked = input.usageLimitMarked ? 1 : 0;
    const loginVerified = input.loginVerified ? 1 : 0;
    // 当前默认会跳过 Codex analytics 用量判断；这种情况下已完成
    // 随机密码 + MFA + 全新登录验证的账号应进入子号号池，按 monthly 处理。
    const limitType = rawLimitType || (
        loginVerified === 1
        && marked !== 1
        && passwordValue
        && mfaLinkValue
            ? 'monthly'
            : ''
    );
    const params = [
        passwordValue,
        mfaLinkValue,
        loginVerified,
        loginVerified,
        limitType,
        marked,
        id || email
    ];
    const result = await runExecute(
        id
            ? `UPDATE pool_emails
                 SET mother_registered = 1,
                     mother_registered_at = COALESCE(mother_registered_at, CURRENT_TIMESTAMP),
                     mother_password = ?,
                     mother_mfa_link = ?,
                     mother_exported = 0,
                     mother_exported_at = NULL,
                     mother_login_verified = ?,
                     mother_login_verified_at = CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END,
                     codex_usage_limit_type = ?,
                     codex_usage_limit_marked = ?,
                     codex_usage_limit_checked_at = CURRENT_TIMESTAMP,
                     mother_register_fail_count = 0,
                     mother_register_last_error = '',
                     mother_register_failure_code = '',
                     mother_register_failure_en = '',
                     mother_register_failure_zh = '',
                     mother_register_failed_at = NULL,
                     mother_register_cooldown_until = NULL,
                     registered = 1,
                     registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
                     in_use = 0,
                     locked_at = NULL,
                     locked_by = NULL
               WHERE id = ?`
            : `UPDATE pool_emails
                 SET mother_registered = 1,
                     mother_registered_at = COALESCE(mother_registered_at, CURRENT_TIMESTAMP),
                     mother_password = ?,
                     mother_mfa_link = ?,
                     mother_exported = 0,
                     mother_exported_at = NULL,
                     mother_login_verified = ?,
                     mother_login_verified_at = CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END,
                     codex_usage_limit_type = ?,
                     codex_usage_limit_marked = ?,
                     codex_usage_limit_checked_at = CURRENT_TIMESTAMP,
                     mother_register_fail_count = 0,
                     mother_register_last_error = '',
                     mother_register_failure_code = '',
                     mother_register_failure_en = '',
                     mother_register_failure_zh = '',
                     mother_register_failed_at = NULL,
                     mother_register_cooldown_until = NULL,
                     registered = 1,
                     registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
                     in_use = 0,
                     locked_at = NULL,
                     locked_by = NULL
               WHERE LOWER(email) = LOWER(?)`,
        params
    );
    const affected = Number(result?.affectedRows || 0);
    if (affected > 0) {
        await releasePoolEmailCodeResourceLockForTarget({ id, email }).catch(() => 0);
    }
    if (affected > 0 && limitType === 'monthly' && loginVerified === 1) {
        await syncMonthlyMotherAccountsToSubPool({ id, email });
    } else if (affected > 0 && loginVerified === 1 && (limitType === 'weekly' || marked === 1)) {
        await syncWeeklyMotherAccountsToMotherPool({ id, email });
    } else if (affected > 0 && loginVerified === 1 && passwordValue && mfaLinkValue) {
        await syncUnknownMotherAccountsToUnknownPool({ id, email });
    } else if (affected > 0 && loginVerified === 0 && passwordValue && mfaLinkValue) {
        await syncUnverifiedMotherAccountsToUnverifiedPool({ id, email });
    }
    return affected;
}

async function markPoolEmailRegisterOnlyResult(input = {}) {
    const id = Number(input.id || input.poolEmailId || input.sourcePoolEmailId || 0);
    const email = String(input.email || '').trim();
    if (!id && !email) {
        return 0;
    }
    const codeUrl = normalizePoolEmailApiUrlValue(input.codeUrl || input.code_url || '');
    const storageStatePath = String(input.storageStatePath || input.storage_state_path || '').trim();
    const sessionArtifactPath = String(input.sessionArtifactPath || input.session_artifact_path || '').trim();
    const tracePath = String(input.tracePath || input.trace_path || '').trim();
    const reason = String(input.reason || input.registerOnlyReason || '').replace(/\s+/g, ' ').trim().slice(0, 128);
    const rows = await runQuery(
        id
            ? `SELECT id, email, password, registered_at FROM pool_emails WHERE id = ? LIMIT 1`
            : `SELECT id, email, password, registered_at FROM pool_emails WHERE LOWER(email) = LOWER(?) LIMIT 1`,
        [id || email]
    );
    const row = rows[0] || {};
    const sourcePoolEmailId = Number(row.id || id || 0) || null;
    const targetEmail = String(row.email || email || '').trim();
    if (!targetEmail) {
        return 0;
    }
    const finalCodeUrl = codeUrl || normalizePoolEmailApiUrlValue(row.password || '');
    const updateResult = await runExecute(
        sourcePoolEmailId
            ? `UPDATE pool_emails
                  SET registered = 1,
                      registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
                      mother_registered = 0,
                      mother_password = '',
                      mother_mfa_link = NULL,
                      mother_login_verified = 0,
                      mother_login_verified_at = NULL,
                      codex_usage_limit_type = '',
                      codex_usage_limit_marked = 0,
                      mother_register_fail_count = 0,
                      mother_register_last_error = '',
                      mother_register_failure_code = '',
                      mother_register_failure_en = '',
                      mother_register_failure_zh = '',
                      mother_register_failed_at = NULL,
                      mother_register_cooldown_until = NULL,
                      register_stage = 'registered_only',
                      register_last_stage = 'otp_only',
                      in_use = 0,
                      locked_at = NULL,
                      locked_by = NULL
                WHERE id = ?`
            : `UPDATE pool_emails
                  SET registered = 1,
                      registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
                      mother_registered = 0,
                      mother_password = '',
                      mother_mfa_link = NULL,
                      mother_login_verified = 0,
                      mother_login_verified_at = NULL,
                      codex_usage_limit_type = '',
                      codex_usage_limit_marked = 0,
                      mother_register_fail_count = 0,
                      mother_register_last_error = '',
                      mother_register_failure_code = '',
                      mother_register_failure_en = '',
                      mother_register_failure_zh = '',
                      mother_register_failed_at = NULL,
                      mother_register_cooldown_until = NULL,
                      register_stage = 'registered_only',
                      register_last_stage = 'otp_only',
                      in_use = 0,
                      locked_at = NULL,
                      locked_by = NULL
                WHERE LOWER(email) = LOWER(?)`,
        [sourcePoolEmailId || targetEmail]
    );
    const sourceRegisteredAt = row.registered_at || null;
    const insertResult = await runExecute(
        `INSERT INTO register_only_account_pool (
             source_pool_email_id, email, code_url, password, mfa_link,
             usage_limit_type, usage_limit_marked, login_verified,
             source_registered_at, storage_state_path, session_artifact_path,
             trace_path, reason, is_active
         ) VALUES (?, ?, ?, '', NULL, 'register_only', 0, 0,
                   COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, 1)
         ON DUPLICATE KEY UPDATE
             source_pool_email_id = VALUES(source_pool_email_id),
             code_url = VALUES(code_url),
             password = '',
             mfa_link = NULL,
             usage_limit_type = 'register_only',
             usage_limit_marked = 0,
             login_verified = 0,
             source_registered_at = COALESCE(register_only_account_pool.source_registered_at, VALUES(source_registered_at)),
             storage_state_path = VALUES(storage_state_path),
             session_artifact_path = VALUES(session_artifact_path),
             trace_path = VALUES(trace_path),
             reason = VALUES(reason),
             is_active = 1,
             updated_at = CURRENT_TIMESTAMP`,
        [
            sourcePoolEmailId,
            targetEmail,
            finalCodeUrl,
            sourceRegisteredAt,
            storageStatePath,
            sessionArtifactPath,
            tracePath,
            reason
        ]
    );
    const affected = Number(updateResult?.affectedRows || 0) + Number(insertResult?.affectedRows || 0);
    if (affected > 0) {
        await releasePoolEmailCodeResourceLockForTarget({ id: sourcePoolEmailId || id, email: targetEmail }).catch(() => 0);
        await deactivatePeerPoolsForSync('register_only_account_pool', [
            'mother_account_pool',
            'sub_account_pool',
            'unverified_account_pool',
            'unknown_account_pool',
            'mfa_pending_account_pool'
        ], { id: sourcePoolEmailId || id, email: targetEmail }).catch(() => 0);
    }
    return affected;
}

async function markPoolEmailProductSuccessByEmail(email) {
    const targetEmail = String(email || '').trim();
    if (!targetEmail) {
        return 0;
    }

    const result = await runExecute(
        `UPDATE pool_emails
         SET product_success = 1,
             product_success_at = COALESCE(product_success_at, CURRENT_TIMESTAMP),
             registered = 1,
             registered_at = COALESCE(registered_at, CURRENT_TIMESTAMP),
             no_promo = 0,
             no_promo_at = NULL,
             in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE LOWER(email) = LOWER(?)`,
        [targetEmail]
    );
    return Number(result?.affectedRows || 0);
}

async function markPoolEmailNoPromo(emailOrId) {
    if (emailOrId == null || emailOrId === '') {
        return 0;
    }
    const numeric = Number(emailOrId);
    const isId = Number.isFinite(numeric) && numeric > 0;
    const failureReason = classifyPoolEmailFailureReason({ noPromo: true });
    const result = await runExecute(
        isId
            ? `UPDATE pool_emails
                 SET no_promo = 1,
                     no_promo_at = CURRENT_TIMESTAMP,
                     mother_register_failure_code = CASE WHEN COALESCE(mother_register_failure_code, '') = '' THEN ? ELSE mother_register_failure_code END,
                     mother_register_failure_en = CASE WHEN COALESCE(mother_register_failure_en, '') = '' THEN ? ELSE mother_register_failure_en END,
                     mother_register_failure_zh = CASE WHEN COALESCE(mother_register_failure_zh, '') = '' THEN ? ELSE mother_register_failure_zh END
               WHERE id = ?`
            : `UPDATE pool_emails
                 SET no_promo = 1,
                     no_promo_at = CURRENT_TIMESTAMP,
                     mother_register_failure_code = CASE WHEN COALESCE(mother_register_failure_code, '') = '' THEN ? ELSE mother_register_failure_code END,
                     mother_register_failure_en = CASE WHEN COALESCE(mother_register_failure_en, '') = '' THEN ? ELSE mother_register_failure_en END,
                     mother_register_failure_zh = CASE WHEN COALESCE(mother_register_failure_zh, '') = '' THEN ? ELSE mother_register_failure_zh END
               WHERE LOWER(email) = LOWER(?)`,
        [
            String(failureReason?.code || '').slice(0, 64),
            String(failureReason?.en || '').slice(0, 128),
            String(failureReason?.zh || '').slice(0, 128),
            isId ? numeric : String(emailOrId).trim()
        ]
    );
    return Number(result?.affectedRows || 0);
}

async function deactivatePoolEmail(id) {
    if (!id) {
        return 0;
    }

    const result = await runExecute(
        `UPDATE pool_emails
         SET is_active = 0,
             in_use = 0,
             locked_at = NULL,
             locked_by = NULL
         WHERE id = ?`,
        [Number(id)]
    );
    return Number(result?.affectedRows || 0);
}

// 把 {session} 占位符替换成随机字符串，便于 Kookeey/Brightdata 等住宅代理走 sticky session
function substituteProxySession(rawProxy) {
    if (!rawProxy) {
        return rawProxy;
    }
    if (!/\{session\}/i.test(rawProxy)) {
        return rawProxy;
    }
    const sid = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    return rawProxy.replace(/\{session\}/gi, sid);
}

// 只取代理，不占用手机/卡资产；适合注册/协议提取这种只用代理的子流程
// 支持 {session} 占位符；每次调用替换为新的随机 sticky session ID
async function getActiveProxy(configKey = 'proxy') {
    const key = String(configKey || 'proxy');
    const rows = await runQuery(
        `SELECT config_value FROM app_config WHERE config_key = ? LIMIT 1`,
        [key]
    );
    const rawValue = String(rows[0]?.config_value || '');
    if (isDirectProxyValue(rawValue)) {
        return '';
    }

    const proxyList = rawValue
        .split(/\r?\n/)
        .map(p => p.trim())
        .filter(p => p.length > 0 && !isDirectProxyValue(p));
    if (!proxyList.length) {
        return '';
    }
    const picked = proxyList[Math.floor(Math.random() * proxyList.length)];
    return substituteProxySession(picked);
}

// 兼容旧调用：仅返回代理 + 资源快照，不再锁定（防止误用阻塞资产池）
async function getRuntimeAssets() {
    const [phoneRows, cardRows, proxy] = await Promise.all([
        runQuery(
            `SELECT phone, sms_api_key, usage_count
             FROM phone_assets
             WHERE is_active = 1
             ORDER BY usage_count ASC, COALESCE(last_reserved_at, '1970-01-01') ASC, sort_order ASC, id ASC
             LIMIT 1`
        ),
        runQuery(
            `SELECT card_number, card_expiry, card_cvc,
                    card_holder_name, billing_address, billing_city, billing_state, billing_zip, billing_country,
                    usage_count
             FROM card_assets
             WHERE is_active = 1
             ORDER BY usage_count ASC, COALESCE(last_reserved_at, '1970-01-01') ASC, sort_order ASC, id ASC
             LIMIT 1`
        ),
        getActiveProxy()
    ]);

    const phoneRow = phoneRows[0];
    const cardRow = cardRows[0];
    return {
        phone: phoneRow
            ? { phone: phoneRow.phone, key: phoneRow.sms_api_key, usage_count: Number(phoneRow.usage_count || 0) }
            : { phone: '未配置', key: '', usage_count: 0 },
        card: cardRow
            ? {
                number: cardRow.card_number,
                expiry: cardRow.card_expiry,
                cvc: cardRow.card_cvc,
                name: cardRow.card_holder_name || '',
                address: cardRow.billing_address || '',
                city: cardRow.billing_city || '',
                state: cardRow.billing_state || '',
                zip: cardRow.billing_zip || '',
                country: cardRow.billing_country || '',
                usage_count: Number(cardRow.usage_count || 0)
            }
            : { number: '', expiry: '', cvc: '', name: '', address: '', city: '', state: '', zip: '', country: '', usage_count: 0 },
        proxy
    };
}

async function incrementAssetSuccessCount({ phoneAssetId, cardAssetId, phone, cardNumber }) {
    const tasks = [];

    if (phoneAssetId) {
        tasks.push(
            runExecute(
                `UPDATE phone_assets
                 SET success_count = success_count + 1,
                     sms_no_code_count = 0,
                     paypal_rejected_count = 0
                 WHERE id = ?`,
                [Number(phoneAssetId)]
            )
        );
    } else if (phone) {
        tasks.push(
            runExecute(
                `UPDATE phone_assets
                 SET success_count = success_count + 1,
                     sms_no_code_count = 0,
                     paypal_rejected_count = 0
                 WHERE phone = ? AND is_active = 1`,
                [String(phone)]
            )
        );
    }

    if (cardAssetId) {
        tasks.push(
            runExecute(
                `UPDATE card_assets
                 SET success_count = success_count + 1
                 WHERE id = ?`,
                [Number(cardAssetId)]
            )
        );
    } else if (cardNumber) {
        tasks.push(
            runExecute(
                `UPDATE card_assets
                 SET success_count = success_count + 1
                 WHERE card_number = ? AND is_active = 1`,
                [String(cardNumber)]
            )
        );
    }

    if (tasks.length > 0) {
        await Promise.all(tasks);
    }
}

async function getAppConfigValue(configKey, fallbackValue = '') {
    const rows = await runQuery(
        `SELECT config_value
         FROM app_config
         WHERE config_key = ?
         LIMIT 1`,
        [String(configKey)]
    );
    return rows[0]?.config_value ?? fallbackValue;
}

async function setAppConfigValue(configKey, configValue) {
    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?)
         ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
        [String(configKey), String(configValue ?? '')]
    );
}

async function getMaxConcurrentActivations() {
    const config = await getAdminData();
    return config.config.max_concurrent_activations;
}

async function getMaxBackgroundConcurrent() {
    const config = await getAdminData();
    return config.config.max_background_concurrent;
}

async function getMaintenanceModeState() {
    const rows = await runQuery(
        `SELECT config_key, config_value
         FROM app_config
         WHERE config_key IN (?, ?)`,
        ['maintenance_mode', 'maintenance_mode_drain']
    );
    const configMap = Object.fromEntries(rows.map((row) => [row.config_key, row.config_value]));
    return {
        enabled: String(configMap.maintenance_mode || '0') === '1',
        drain: String(configMap.maintenance_mode_drain || '0') === '1'
    };
}

async function setMaintenanceModeState(enabled, drain = false) {
    await runExecute(
        `INSERT INTO app_config (config_key, config_value)
         VALUES (?, ?), (?, ?)
         ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
        [
            'maintenance_mode', enabled ? '1' : '0',
            'maintenance_mode_drain', drain ? '1' : '0'
        ]
    );
}

async function getAdminAuthConfig() {
    const rows = await runQuery(
        `SELECT config_key, config_value
         FROM app_config
         WHERE config_key IN (?, ?)`,
        ['admin_password_hash', 'admin_password_version']
    );

    const map = Object.fromEntries(rows.map((item) => [item.config_key, item.config_value]));

    return {
        passwordHash: String(map.admin_password_hash || ''),
        passwordVersion: Math.max(1, Number(map.admin_password_version || 1))
    };
}

async function updateAdminPassword(password) {
    const nextHash = createPasswordHash(password);
    const authConfig = await getAdminAuthConfig();
    const nextVersion = Math.max(1, Number(authConfig.passwordVersion || 1)) + 1;

    await withTransaction(async (connection) => {
        await runExecute(
            `INSERT INTO app_config (config_key, config_value)
             VALUES (?, ?), (?, ?)
             ON DUPLICATE KEY UPDATE config_value = VALUES(config_value)`,
            [
                'admin_password_hash', nextHash,
                'admin_password_version', String(nextVersion)
            ],
            { connection }
        );
    });

    return {
        passwordHash: nextHash,
        passwordVersion: nextVersion
    };
}

async function createTaskLog({ tokenPreview, cdkCode, phone, cardLast4, status, progress = 0 }) {
    const now = new Date();
    const displayTime = now.toLocaleString('zh-CN', { hour12: false });
    const jobKey = `${now.getTime()}-${Math.random().toString(36).slice(2, 10)}`;
    const message = normalizeTaskLogMessage(String(status) === 'running' ? '正在开通中' : null);

    await runExecute(
        `INSERT INTO task_logs (job_key, token_preview, cdk_code, phone, card_last4, status, message, progress, display_time, raw_output)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        [
            jobKey,
            String(tokenPreview),
            cdkCode || null,
            phone || null,
            cardLast4 || null,
            String(status),
            message,
            Number(progress || 0),
            displayTime
        ]
    );

    return { jobKey, displayTime };
}

async function getTaskStatus(jobKey) {
    const rows = await runQuery(
        `SELECT status, message, progress, raw_output, cdk_code, phone, card_last4
         FROM task_logs
         WHERE job_key = ?
         LIMIT 1`,
        [String(jobKey)]
    );
    return rows[0] || null;
}

async function getLatestMotherBatchRegisterTask({ runningOnly = false } = {}) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, raw_output, cdk_code, phone, card_last4, updated_at
         FROM task_logs
         WHERE (token_preview = 'MOTHER_BATCH_REGISTER' OR cdk_code LIKE 'MOTHER_BATCH_REGISTER:%')
           ${runningOnly ? "AND status = 'running'" : ''}
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );
    return rows[0] || null;
}

async function getLatestMfaPendingCompletionTask({ runningOnly = false } = {}) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, raw_output, cdk_code, phone, card_last4, updated_at
         FROM task_logs
         WHERE (token_preview = 'MFA_PENDING_COMPLETE' OR cdk_code LIKE 'MFA_PENDING_COMPLETE:%')
           ${runningOnly ? "AND status = 'running'" : ''}
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );
    return rows[0] || null;
}


async function getLatestUnverifiedReverifyTask({ runningOnly = false } = {}) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, raw_output, cdk_code, phone, card_last4, updated_at
         FROM task_logs
         WHERE (token_preview = 'UNVERIFIED_REVERIFY' OR cdk_code LIKE 'UNVERIFIED_REVERIFY:%')
           ${runningOnly ? "AND status = 'running'" : ''}
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );
    return rows[0] || null;
}

async function getLatestSub2ApiSubmitTask({ runningOnly = false } = {}) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, raw_output, cdk_code, phone, card_last4, updated_at
         FROM task_logs
         WHERE (token_preview = 'SUB2API_SUBMIT' OR cdk_code LIKE 'SUB2API_SUBMIT:%')
           ${runningOnly ? "AND status = 'running'" : ''}
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`
    );
    return rows[0] || null;
}

async function listUpdateBlockingTasks(limit = 20) {
    const safeLimit = Math.max(1, Math.min(100, Number(limit) || 20));
    const rows = await runQuery(
        `SELECT job_key, cdk_code, status, message, progress, display_time, updated_at
         FROM task_logs
         WHERE status = 'running'
         ORDER BY updated_at DESC, id DESC
         LIMIT ${safeLimit}`
    );
    return rows.map((row) => ({
        jobKey: row.job_key,
        cdkCode: row.cdk_code || '',
        status: row.status || '',
        message: row.message || '',
        progress: Number(row.progress || 0),
        displayTime: row.display_time || '',
        updatedAt: row.updated_at || ''
    }));
}

async function mutateTaskLogRawOutput(jobKey, mutator) {
    const key = String(jobKey || '').trim();
    if (!key) {
        throw new Error('mutateTaskLogRawOutput requires jobKey');
    }
    if (typeof mutator !== 'function') {
        throw new Error('mutateTaskLogRawOutput requires mutator');
    }

    return withTransaction(async (connection) => {
        const rows = await runQuery(
            `SELECT status, message, progress, raw_output, cdk_code, phone, card_last4
             FROM task_logs
             WHERE job_key = ?
             LIMIT 1
             FOR UPDATE`,
            [key],
            { connection }
        );
        const row = rows[0] || null;
        if (!row) {
            throw new Error(`任务不存在: ${key}`);
        }

        let payload = {};
        if (row.raw_output) {
            try {
                payload = JSON.parse(row.raw_output);
            } catch (_) {
                payload = {};
            }
        }

        const next = await mutator({
            row,
            payload: { ...payload }
        });
        const nextPayload = next?.payload == null ? payload : next.payload;
        const nextRawOutput = next?.rawOutput == null
            ? JSON.stringify(nextPayload)
            : String(next.rawOutput);
        const nextStatus = next?.status == null ? row.status : String(next.status);
        const nextMessage = next?.message === undefined ? row.message : normalizeTaskLogMessage(next.message);
        const nextProgress = next?.progress == null
            ? Number(row.progress || 0)
            : Math.max(0, Math.min(100, Number(next.progress) || 0));
        const nextCdkCode = next?.cdkCode === undefined ? row.cdk_code : next.cdkCode;
        const nextPhone = next?.phone === undefined ? row.phone : next.phone;
        const nextCardLast4 = next?.cardLast4 === undefined ? row.card_last4 : next.cardLast4;

        await runExecute(
            `UPDATE task_logs
             SET status = ?,
                 message = ?,
                 raw_output = ?,
                 progress = ?,
                 cdk_code = COALESCE(?, cdk_code),
                 phone = COALESCE(?, phone),
                 card_last4 = COALESCE(?, card_last4)
             WHERE job_key = ?`,
            [
                nextStatus,
                nextMessage,
                nextRawOutput,
                nextProgress,
                nextCdkCode || null,
                nextPhone || null,
                nextCardLast4 || null,
                key
            ],
            { connection }
        );

        return {
            status: nextStatus,
            message: nextMessage,
            progress: nextProgress,
            rawOutput: nextRawOutput,
            payload: nextPayload,
            result: next?.result
        };
    });
}

async function getRunningTaskByCdk(cdk) {
    const rows = await runQuery(
        `SELECT job_key, status, message, progress, updated_at
         FROM task_logs
         WHERE cdk_code = ?
           AND status = 'running'
         ORDER BY updated_at DESC, id DESC
         LIMIT 1`,
        [String(cdk)]
    );
    return rows[0] || null;
}

async function deleteTaskLogByJobKey(jobKey) {
    const key = String(jobKey || '').trim();
    if (!key) {
        return { deleted: 0 };
    }
    return withTransaction(async (connection) => {
        const result = await runExecute('DELETE FROM task_logs WHERE job_key = ? LIMIT 1', [key], { connection });
        const deleted = Number(result.affectedRows || 0);
        if (deleted > 0) {
            await runExecute('DELETE FROM task_event_logs WHERE job_key = ?', [key], { connection });
        }
        return { deleted };
    });
}

async function listTaskEventLogs(jobKey, options = {}) {
    const key = String(jobKey || '').trim();
    if (!key) {
        return { entries: [], hasMore: false, nextAfter: 0 };
    }

    const limit = Math.max(1, Math.min(5000, Number(options.limit || 2000) || 2000));
    const afterId = Math.max(0, Number(options.afterId || 0) || 0);
    const tail = Boolean(options.tail);
    const params = [key];
    let where = 'job_key = ?';
    let orderBy = 'id ASC';

    if (afterId > 0) {
        where += ' AND id > ?';
        params.push(afterId);
    } else if (tail) {
        orderBy = 'id DESC';
    }

    params.push(limit + 1);
    const rows = await runQuery(
        `SELECT id, job_key, level, source, message, created_at
         FROM task_event_logs
         WHERE ${where}
         ORDER BY ${orderBy}
         LIMIT ?`,
        params
    );

    const hasMore = rows.length > limit;
    const sliced = rows.slice(0, limit);
    const entries = tail && afterId <= 0 ? sliced.reverse() : sliced;
    const nextAfter = entries.length ? Number(entries[entries.length - 1].id || 0) : afterId;
    return { entries, hasMore, nextAfter };
}

async function updateTaskLog(jobKey, { status, message, rawOutput, cdkCode, phone, cardLast4, progress }) {
    const nextProgress = progress == null ? null : Number(progress);
    const nextMessage = normalizeTaskLogMessage(message);
    const normalizedCdkCode = String(cdkCode || '');
    const allowProgressDecrease = (
        normalizedCdkCode.startsWith('ADMIN_PRODUCT_GEN:')
        || normalizedCdkCode.startsWith('PRODUCT_CANDIDATE_PREP:')
        || normalizedCdkCode.startsWith('PRODUCT_STOCK_CTL:')
        || normalizedCdkCode.startsWith('PRODUCT_PROTOCOL:')
        || normalizedCdkCode.startsWith('PRODUCT_PROTOCOL_AUTO:')
        || normalizedCdkCode.startsWith('SUB2API_SUBMIT:')
        || normalizedCdkCode.startsWith('SUB_ACCOUNT_SESSION_FETCH:')
    ) ? 1 : 0;
    await runExecute(
        `UPDATE task_logs
         SET status = ?,
             message = COALESCE(?, message),
             raw_output = COALESCE(?, raw_output),
             progress = CASE
                 WHEN ? = 1 THEN COALESCE(?, progress)
                 ELSE GREATEST(progress, COALESCE(?, progress))
             END,
             cdk_code = COALESCE(?, cdk_code),
             phone = COALESCE(?, phone),
             card_last4 = COALESCE(?, card_last4)
          WHERE job_key = ?`,
        [
            String(status),
            nextMessage,
            rawOutput || null,
            allowProgressDecrease,
            nextProgress,
            nextProgress,
            cdkCode || null,
            phone || null,
            cardLast4 || null,
            String(jobKey)
        ]
    );
}

async function listProducts() {
    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.imap_key,
                COALESCE(
                    p.claimed_cdk,
                    (
                        SELECT l.cdk_code
                        FROM task_logs l
                        WHERE l.status = 'success'
                          AND l.cdk_code IS NOT NULL
                          AND l.cdk_code <> ''
                          AND l.message LIKE CONCAT('%', p.email, '%')
                        ORDER BY l.created_at DESC, l.id DESC
                        LIMIT 1
                    )
                ) AS claimed_cdk,
                p.file_path,
                p.status,
                p.plus_confirmed,
                p.shipped,
                p.created_at,
                CASE
                    WHEN COALESCE(p.plus_confirmed, 0) = 1
                     AND p.status = '正常'
                     AND COALESCE(TRIM(p.file_path), '') <> ''
                     AND COALESCE(p.is_active, 1) = 1
                     AND COALESCE(p.shipped, 0) = 0
                    THEN 1 ELSE 0
                END AS deliverable_ready,
                CASE
                    WHEN COALESCE(p.plus_confirmed, 0) = 1
                     AND p.status = '待协议'
                     AND COALESCE(p.is_active, 1) = 1
                     AND COALESCE(p.shipped, 0) = 0
                    THEN 1 ELSE 0
                END AS pending_protocol_ready
         FROM product_assets p
         ORDER BY p.id DESC`
    );
    return rows.map(row => ({
        ...row,
        plus_confirmed: Number(row.plus_confirmed || 0) === 1,
        deliverable_ready: Number(row.deliverable_ready || 0) === 1,
        pending_protocol_ready: Number(row.pending_protocol_ready || 0) === 1,
        shipped: Number(row.shipped || 0) === 1,
        time: new Date(row.created_at).toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-')
    }));
}

async function listProductEmailApiExportRows(ids = []) {
    const normalizedIds = [...new Set(
        (Array.isArray(ids) ? ids : [])
            .map((item) => Number(item))
            .filter((item) => Number.isFinite(item) && item > 0)
    )];

    if (normalizedIds.length === 0) {
        return [];
    }

    const placeholders = normalizedIds.map(() => '?').join(', ');
    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.imap_key,
                CASE
                    WHEN LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'http://%'
                      OR LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'https://%'
                    THEN TRIM(pe.password)
                    ELSE ''
                END AS email_api_url,
                CASE WHEN pe.id IS NULL THEN 0 ELSE 1 END AS is_pool_email
         FROM product_assets p
         LEFT JOIN pool_emails pe
           ON LOWER(pe.email) = LOWER(p.email)
          AND pe.is_active = 1
         WHERE p.id IN (${placeholders})
         ORDER BY p.id DESC`,
        normalizedIds
    );

    const orderMap = new Map(normalizedIds.map((id, index) => [String(id), index]));
    return rows
        .map((row) => ({
            id: row.id,
            email: row.email,
            imapKey: row.imap_key || '',
            emailApiUrl: String(row.email_api_url || '').trim()
        }))
        .sort((a, b) => (orderMap.get(String(a.id)) ?? 999999) - (orderMap.get(String(b.id)) ?? 999999));
}

async function listProductProtocolRepairTargets(ids = []) {
    const normalizedIds = [...new Set(
        (Array.isArray(ids) ? ids : [])
            .map((item) => Number(item))
            .filter((item) => Number.isFinite(item) && item > 0)
    )];

    const whereClause = normalizedIds.length > 0
        ? `p.id IN (${normalizedIds.map(() => '?').join(', ')})`
        : `(p.status = '待协议' OR (p.status = '正常' AND COALESCE(TRIM(p.file_path), '') = ''))`;
    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.password,
                p.status,
                p.file_path,
                p.imap_key,
                p.refresh_token,
                p.session_token,
                p.session_file_path,
                CASE
                    WHEN LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'http://%'
                      OR LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'https://%'
                    THEN TRIM(pe.password)
                    ELSE ''
                END AS email_api_url,
                CASE WHEN pe.id IS NULL THEN 0 ELSE 1 END AS is_pool_email
         FROM product_assets p
         LEFT JOIN pool_emails pe
            ON LOWER(pe.email) = LOWER(p.email)
          AND pe.is_active = 1
         WHERE ${whereClause}
         ORDER BY p.id DESC`,
        normalizedIds
    );

    const orderMap = new Map(normalizedIds.map((id, index) => [String(id), index]));
    return rows
        .map((row) => ({
            id: row.id,
            email: row.email,
            status: row.status,
            filePath: row.file_path || '',
            password: row.password || '',
            imapKey: row.imap_key || '',
            refreshToken: row.refresh_token || '',
            refresh_token: row.refresh_token || '',
            sessionToken: row.session_token || '',
            session_token: row.session_token || '',
            sessionFilePath: row.session_file_path || '',
            session_file_path: row.session_file_path || '',
            emailApiUrl: String(row.email_api_url || '').trim(),
            isPoolEmail: Number(row.is_pool_email || 0) === 1
        }))
        .sort((a, b) => {
            if (normalizedIds.length === 0) return 0;
            return (orderMap.get(String(a.id)) ?? 999999) - (orderMap.get(String(b.id)) ?? 999999);
        });
}

async function listProductCredentialExportRows(ids = [], options = {}) {
    const normalizedIds = [...new Set(
        (Array.isArray(ids) ? ids : [])
            .map((item) => Number(item))
            .filter((item) => Number.isFinite(item) && item > 0)
    )];
    const targetStatus = String(options?.status || '').trim();

    const conditions = [];
    const params = [];
    if (normalizedIds.length > 0) {
        conditions.push(`p.id IN (${normalizedIds.map(() => '?').join(', ')})`);
        params.push(...normalizedIds);
    }
    if (targetStatus) {
        conditions.push('p.status = ?');
        params.push(targetStatus);
    }
    if (!conditions.length) {
        return [];
    }

    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.status,
                p.file_path,
                p.imap_key,
                p.token,
                p.refresh_token,
                p.session_token,
                p.account_id,
                p.token_issued_at,
                p.token_expires_at,
                p.session_file_path,
                p.shipped,
                p.created_at,
                CASE
                    WHEN LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'http://%'
                      OR LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'https://%'
                    THEN TRIM(pe.password)
                    ELSE ''
                END AS email_api_url
         FROM product_assets p
         LEFT JOIN pool_emails pe
           ON LOWER(pe.email) = LOWER(p.email)
          AND pe.is_active = 1
         WHERE ${conditions.join(' AND ')}
         ORDER BY p.id DESC`,
        params
    );

    const orderMap = new Map(normalizedIds.map((id, index) => [String(id), index]));
    return rows
        .map((row) => ({
            id: row.id,
            email: row.email,
            status: row.status,
            filePath: row.file_path || '',
            file_path: row.file_path || '',
            imapKey: row.imap_key || '',
            emailApiUrl: String(row.email_api_url || '').trim(),
            token: row.token || '',
            refreshToken: row.refresh_token || '',
            refresh_token: row.refresh_token || '',
            sessionToken: row.session_token || '',
            session_token: row.session_token || '',
            accountId: row.account_id || '',
            account_id: row.account_id || '',
            tokenIssuedAt: row.token_issued_at || null,
            token_issued_at: row.token_issued_at || null,
            tokenExpiresAt: row.token_expires_at || null,
            token_expires_at: row.token_expires_at || null,
            sessionFilePath: row.session_file_path || '',
            session_file_path: row.session_file_path || '',
            shipped: Boolean(row.shipped),
            createdAt: row.created_at
        }))
        .sort((a, b) => {
            if (normalizedIds.length === 0) return 0;
            return (orderMap.get(String(a.id)) ?? 999999) - (orderMap.get(String(b.id)) ?? 999999);
        });
}

async function getProductById(id) {
    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.status,
                p.file_path,
                p.imap_key,
                p.token,
                p.refresh_token,
                p.session_token,
                p.account_id,
                p.token_issued_at,
                p.token_expires_at,
                p.session_file_path,
                p.shipped,
                p.created_at,
                CASE
                    WHEN LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'http://%'
                      OR LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'https://%'
                    THEN TRIM(pe.password)
                    ELSE ''
                END AS email_api_url
         FROM product_assets p
         LEFT JOIN pool_emails pe
           ON LOWER(pe.email) = LOWER(p.email)
          AND pe.is_active = 1
         WHERE p.id = ?
         LIMIT 1`,
        [Number(id)]
    );
    const row = rows[0] || null;
    if (!row) return null;
    return {
        ...row,
        filePath: row.file_path || '',
        emailApiUrl: String(row.email_api_url || '').trim(),
        refreshToken: row.refresh_token || '',
        sessionToken: row.session_token || '',
        accountId: row.account_id || '',
        tokenIssuedAt: row.token_issued_at || null,
        tokenExpiresAt: row.token_expires_at || null,
        sessionFilePath: row.session_file_path || '',
        shipped: Boolean(row.shipped)
    };
}

async function getProductByEmail(email) {
    const targetEmail = String(email || '').trim();
    if (!targetEmail) {
        return null;
    }

    const rows = await runQuery(
        `SELECT p.id,
                p.email,
                p.status,
                p.file_path,
                p.imap_key,
                p.token,
                p.refresh_token,
                p.session_token,
                p.account_id,
                p.token_issued_at,
                p.token_expires_at,
                p.session_file_path,
                p.shipped,
                p.created_at,
                CASE
                    WHEN LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'http://%'
                      OR LOWER(TRIM(COALESCE(pe.password, ''))) LIKE 'https://%'
                    THEN TRIM(pe.password)
                    ELSE ''
                END AS email_api_url
         FROM product_assets p
         LEFT JOIN pool_emails pe
           ON LOWER(pe.email) = LOWER(p.email)
          AND pe.is_active = 1
         WHERE p.email = ?
         LIMIT 1`,
        [targetEmail]
    );
    const row = rows[0] || null;
    if (!row) return null;
    return {
        ...row,
        filePath: row.file_path || '',
        emailApiUrl: String(row.email_api_url || '').trim(),
        refreshToken: row.refresh_token || '',
        sessionToken: row.session_token || '',
        accountId: row.account_id || '',
        tokenIssuedAt: row.token_issued_at || null,
        tokenExpiresAt: row.token_expires_at || null,
        sessionFilePath: row.session_file_path || '',
        shipped: Boolean(row.shipped)
    };
}

async function addProduct(email, filePath, password = null, token = null, imapKey = null, options = {}) {
    const normalizedFilePath = String(filePath || '');
    const plusConfirmed = options?.plusConfirmed || options?.plus_confirmed ? 1 : 0;
    await runExecute(
        `INSERT INTO product_assets (email, file_path, password, token, imap_key, status, plus_confirmed)
         VALUES (?, ?, ?, ?, ?, CASE WHEN ? <> '' THEN '正常' ELSE '待协议' END, ?)
         ON DUPLICATE KEY UPDATE
             file_path = CASE WHEN COALESCE(VALUES(file_path), '') <> '' THEN VALUES(file_path) ELSE file_path END,
             password = COALESCE(VALUES(password), password),
             token = COALESCE(VALUES(token), token),
             imap_key = COALESCE(VALUES(imap_key), imap_key),
             status = CASE WHEN COALESCE(VALUES(file_path), '') <> '' THEN '正常' ELSE status END,
             plus_confirmed = GREATEST(COALESCE(plus_confirmed, 0), VALUES(plus_confirmed))`,
        [email, normalizedFilePath, password, token, imapKey, normalizedFilePath, plusConfirmed]
    );
    if (plusConfirmed) {
        await markPoolEmailProductSuccessByEmail(email);
    }
}

function cleanOptionalString(value) {
    const text = String(value || '').trim();
    return text ? text : null;
}

function cleanOptionalInteger(value) {
    const number = Number(value || 0);
    return Number.isFinite(number) && number > 0 ? Math.floor(number) : null;
}

function normalizeProductSessionCredentials(accessToken = null, credentials = {}) {
    const token = cleanOptionalString(
        credentials.accessToken
        || credentials.access_token
        || accessToken
    );
    const sessionToken = cleanOptionalString(
        credentials.sessionToken
        || credentials.session_token
        || credentials.chatgptSessionToken
        || credentials.chatgpt_session_token
    );
    const explicitRefreshToken = cleanOptionalString(
        credentials.refreshToken
        || credentials.refresh_token
    );
    const refreshToken = explicitRefreshToken || sessionToken || token;

    return {
        accessToken: token,
        refreshToken,
        sessionToken,
        accountId: cleanOptionalString(credentials.accountId || credentials.account_id),
        tokenIssuedAt: cleanOptionalInteger(credentials.tokenIssuedAt || credentials.token_issued_at),
        tokenExpiresAt: cleanOptionalInteger(credentials.tokenExpiresAt || credentials.token_expires_at),
        sessionFilePath: cleanOptionalString(credentials.sessionFilePath || credentials.session_file_path)
    };
}

// 支付成功立即入库（占位）：file_path 留空，status='待协议'
// 后续 oauth_login 拿到 RT 后再调用 markProductReadyByEmail() 升级为 '正常'
async function upsertPendingProduct(email, accessToken = null, credentials = {}) {
    if (!email) return;
    const normalized = normalizeProductSessionCredentials(accessToken, credentials);
    // 密码是 HTTP 协议提取（Python http_auth_tool）的必需参数，必须落库
    const password = String(credentials?.password || '').trim() || null;
    await runExecute(
        `INSERT INTO product_assets (
             email,
             password,
             token,
             refresh_token,
             session_token,
             account_id,
             token_issued_at,
             token_expires_at,
             session_file_path,
             plus_confirmed,
             status
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '待协议')
         ON DUPLICATE KEY UPDATE
             password = COALESCE(VALUES(password), password),
             token = COALESCE(VALUES(token), token),
             refresh_token = CASE
                 WHEN VALUES(session_token) IS NOT NULL AND LENGTH(TRIM(VALUES(session_token))) > 0 THEN VALUES(refresh_token)
                 WHEN refresh_token IS NULL OR LENGTH(TRIM(refresh_token)) = 0 THEN VALUES(refresh_token)
                 ELSE refresh_token
             END,
             session_token = COALESCE(VALUES(session_token), session_token),
             account_id = COALESCE(VALUES(account_id), account_id),
             token_issued_at = COALESCE(VALUES(token_issued_at), token_issued_at),
             token_expires_at = COALESCE(VALUES(token_expires_at), token_expires_at),
             session_file_path = COALESCE(VALUES(session_file_path), session_file_path),
             plus_confirmed = 1`,
        [
            String(email),
            password,
            normalized.accessToken,
            normalized.refreshToken,
            normalized.sessionToken,
            normalized.accountId,
            normalized.tokenIssuedAt,
            normalized.tokenExpiresAt,
            normalized.sessionFilePath
        ]
    );
    await markPoolEmailProductSuccessByEmail(email);
}

// 协议提取成功后调用：补 file_path / imap_key，并把状态翻成 '正常'，使其可被 CDK 兑换
async function markProductReadyByEmail(email, filePath = '', imapKey = null) {
    if (!email) return;
    const normalizedFilePath = String(filePath || '').trim();
    if (!normalizedFilePath) {
        throw new Error('Cannot mark product ready without protocol file path');
    }
    await runExecute(
        `UPDATE product_assets
         SET file_path = CASE WHEN ? <> '' THEN ? ELSE file_path END,
             imap_key = COALESCE(?, imap_key),
             status = '正常'
         WHERE email = ?`,
        [normalizedFilePath, normalizedFilePath, imapKey ? String(imapKey) : null, String(email)]
    );
}

async function updateProductImapKeyByEmail(email, imapKey) {
    await runExecute(
        `UPDATE product_assets SET imap_key = ? WHERE email = ?`,
        [imapKey ? String(imapKey) : null, String(email)]
    );
}

async function updateProductClaimedCdkByEmail(email, claimedCdk) {
    await runExecute(
        `UPDATE product_assets SET claimed_cdk = ? WHERE email = ?`,
        [claimedCdk ? String(claimedCdk) : null, String(email)]
    );
}

async function deleteProduct(id) {
    await runExecute(`DELETE FROM product_assets WHERE id = ?`, [id]);
}

async function updateProductStatus(id, status) {
    await runExecute(`UPDATE product_assets SET status = ? WHERE id = ?`, [status, id]);
}

async function claimProductAccount(cdk) {
    return withTransaction(async (connection) => {
        // 1. 验证 CDK
        const [cdkRows] = await connection.query(
            `SELECT * FROM cdk_codes WHERE cdk_code = ? AND is_active = 1 AND used_at IS NULL AND type = '成品' FOR UPDATE`,
            [cdk]
        );
        const cdkData = cdkRows[0];
        if (!cdkData) {
            throw new Error('CDK 无效、已使用或非成品激活码');
        }

        // 2. 查找可用成品账号
        const [productRows] = await connection.query(
            `SELECT * FROM product_assets
             WHERE shipped = 0
               AND status = '正常'
               AND COALESCE(plus_confirmed, 0) = 1
               AND COALESCE(TRIM(file_path), '') <> ''
             ORDER BY id ASC
             LIMIT 1
             FOR UPDATE`
        );
        const product = productRows[0];
        if (!product) {
            throw new Error('当前成品号库暂时缺货，请联系客服补充');
        }

        // 3. 标记 CDK 已使用
        await connection.query(
            `UPDATE cdk_codes SET used_at = CURRENT_TIMESTAMP WHERE id = ?`,
            [cdkData.id]
        );

        // 4. 标记成品号已出库
        await connection.query(
            `UPDATE product_assets SET shipped = 1, claimed_cdk = ? WHERE id = ?`,
            [String(cdk), product.id]
        );

        // 5. 创建成功日志
        const jobKey = `PROD-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        await connection.query(
            `INSERT INTO task_logs (job_key, token_preview, cdk_code, status, message, progress, display_time)
             VALUES (?, ?, ?, 'success', ?, 100, ?)`,
            [
                jobKey,
                'PRODUCT_CLAIM',
                cdk,
                normalizeTaskLogMessage(`成品号兑换成功: ${product.email}`),
                new Date().toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-')
            ]
        );

        return {
            email: product.email,
            password: product.password,
            token: product.token,
            imapKey: product.imap_key || '',
            jobKey
        };
    });
}

async function updateProductStatusByEmail(email, status) {
    await runExecute(`UPDATE product_assets SET status = ? WHERE email = ?`, [status, email]);
}

async function updateProductStatusByEmails(emails, status) {
    const normalizedEmails = [...new Set(
        (Array.isArray(emails) ? emails : [])
            .map((item) => String(item || '').trim().toLowerCase())
            .filter(Boolean)
    )];

    if (normalizedEmails.length === 0) {
        return 0;
    }

    const placeholders = normalizedEmails.map(() => '?').join(', ');
    const result = await runExecute(
        `UPDATE product_assets SET status = ? WHERE LOWER(email) IN (${placeholders})`,
        [status, ...normalizedEmails]
    );
    return Number(result?.affectedRows || 0);
}

async function markProductShipped(id, shipped = 1) {
    await runExecute(`UPDATE product_assets SET shipped = ? WHERE id = ?`, [shipped, id]);
}

async function markProductShippedByEmail(email, shipped = 1) {
    await runExecute(`UPDATE product_assets SET shipped = ? WHERE email = ?`, [shipped, email]);
}

async function getClaimedProductDownloadInfo(cdk) {
    const logRows = await runQuery(
        `SELECT message, raw_output
         FROM task_logs
         WHERE cdk_code = ?
           AND status = 'success'
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [String(cdk)]
    );

    const logRow = logRows[0] || null;
    if (!logRow) {
        return null;
    }

    const message = String(logRow.message || '');
    let email = '';
    let filePath = '';
    let imapKey = '';

    const messageMatch = message.match(/成品号(?:兑换|创建)成功:\s*(.+)$/);
    if (messageMatch) {
        email = String(messageMatch[1] || '').trim();
    }

    try {
        const parsed = logRow.raw_output ? JSON.parse(logRow.raw_output) : null;
        if (!email) {
            email = String(parsed?.email || '').trim();
        }
        filePath = String(parsed?.sub2apiPath || parsed?.filePath || '').trim();
        imapKey = String(parsed?.imapKey || '').trim();
    } catch (_) { }

    if (filePath && imapKey) {
        return {
            email,
            filePath,
            imapKey
        };
    }

    if (!email) {
        const claimedRows = await runQuery(
            `SELECT email, imap_key, file_path
             FROM product_assets
             WHERE claimed_cdk = ?
             ORDER BY id DESC
             LIMIT 1`,
            [String(cdk)]
        );
        const claimedProduct = claimedRows[0];
        if (!claimedProduct || !claimedProduct.file_path) {
            return null;
        }
        return {
            email: claimedProduct.email,
            filePath: filePath || claimedProduct.file_path,
            imapKey: imapKey || claimedProduct.imap_key || ''
        };
    }

    const productRows = await runQuery(
        `SELECT email, imap_key, file_path, status, shipped
         FROM product_assets
         WHERE email = ?
         ORDER BY id DESC
         LIMIT 1`,
        [email]
    );
    const product = productRows[0];
    if (!product || !product.file_path) {
        return null;
    }

    return {
        email: product.email,
        filePath: filePath || product.file_path,
        imapKey: imapKey || product.imap_key || ''
    };
}

module.exports = {
    normalizeProductStockCountingMode,
    normalizePoolEmailSplitSuffix,
    ensureReady,
    getAdminData,
    getResumableAdminProductGeneration,
    saveConfig,
    getAdminAuthConfig,
    updateAdminPassword,
    listCdks,
    markCdkShipped,
    insertCdks,
    deleteCdk,
    verifyCdk,
    verifyCdkDetails,
    markCdkUsed,
    markCdkUnused,
    recordCdkFailure,
    resetCdkFailure,
    getActivationAttemptLimit,
    recordActivationAttemptFailure,
    resetActivationAttemptFailure,
    importPhoneAssets,
    deletePhoneAsset,
    recordPhoneSmsNoCodeFailure,
    recordPhonePaypalRejectedFailure,
    resetPhoneSmsNoCodeFailures,
    updatePhoneAssetStatus,
    deleteCardAsset,
    bulkImportPoolEmails,
    classifyPoolEmailText,
    classifyPoolEmailList,
    importSmsbowerPoolEmails,
    cleanupExpiredSmsbowerPoolEmails,
    listPoolEmails,
    getPoolEmailCredentials,
    listFailedPoolEmailCodeLinkExportRows,
    listPasswordlessRegisteredCandidateExportRows,
    listMotherBatchCredentialExportRows,
    markMotherBatchCredentialsExported,
    syncWeeklyMotherAccountsToMotherPool,
    listMotherAccounts,
    listMotherAccountCredentialExportRows,
    markMotherAccountCredentialsExported,
    deleteMotherAccounts,
    syncMonthlyMotherAccountsToSubPool,
    listSubAccounts,
    listSubAccountCredentialExportRows,
    listSubAccountSessionFetchRows,
    moveSubAccountToSessionPool,
    markSubAccountSessionFetchFailure,
    listSubAccountSessions,
    listSubAccountSessionExportRows,
    markSubAccountSessionsExported,
    deleteSubAccountSessions,
    markSubAccountCredentialsExported,
    markSubAccountSub2apiResult,
    listSubAccountSub2apiSubmittedExportRows,
    moveSubAccountToSub2Pool,
    deleteSubAccounts,
    syncUnverifiedMotherAccountsToUnverifiedPool,
    listUnverifiedAccounts,
    listUnverifiedAccountCredentialExportRows,
    getUnverifiedAccountVerifyCredentials,
    reserveUnverifiedAccountForVerify,
    markUnverifiedAccountVerifyFailure,
    moveUnverifiedAccountToSubPoolAfterVerify,
    markUnverifiedAccountCredentialsExported,
    markUnverifiedAccountSub2apiResult,
    listUnverifiedAccountSub2apiSubmittedExportRows,
    moveUnverifiedAccountToSub2Pool,
    syncUnknownMotherAccountsToUnknownPool,
    markPoolEmailUnknownAccountResult,
    listUnknownAccounts,
    listRegisterOnlyAccounts,
    listUnknownAccountCredentialExportRows,
    markUnknownAccountCredentialsExported,
    listRegisterOnlyAccountExportRows,
    markRegisterOnlyAccountExported,
    markUnknownAccountSub2apiResult,
    listUnknownAccountSub2apiSubmittedExportRows,
    moveUnknownAccountToSub2Pool,
    syncMfaPendingAccountsToPendingPool,
    listMfaPendingAccounts,
    getMfaPendingAccountCredentials,
    reserveMfaPendingAccount,
    markMfaPendingAccountFailure,
    markMfaPendingAccountResult,
    deleteMfaPendingAccounts,
    listSub2Accounts,
    listSub2AccountCredentialExportRows,
    markSub2AccountSub2apiResult,
    markSub2AccountsExported,
    deleteSub2Accounts,
    deleteUnverifiedAccounts,
    deleteUnknownAccounts,
    deleteRegisterOnlyAccounts,
    splitPoolEmails,
    deletePoolEmail,
    deactivatePoolEmails,
    archivePoolEmailsByIds,
    hardDeletePoolEmails,
    clearPoolEmails,
    clearPoolEmailMotherCooldown,
    getPoolEmailReservationDiagnostics,
    reservePoolEmail,
    listMotherBatchRegisterAvailablePoolEmailIds,
    reserveMotherBatchPoolEmail,
    markPoolEmailMotherBatchFailure,
    markPoolEmailRegistrationFailure,
    releasePoolEmailReservation,
    touchPoolEmailReservation,
    markPoolEmailRegistered,
    markPoolEmailMotherBatchCheckpoint,
    markPoolEmailMotherBatchResult,
    markPoolEmailRegisterOnlyResult,
    markPoolEmailProductSuccessByEmail,
    markPoolEmailNoPromo,
    deactivatePoolEmail,
    upsertProductAccountCandidate,
    reserveProductAccountCandidate,
    markProductAccountCandidateUsed,
    releaseProductAccountCandidate,
    recordRuntimeResourceOutcome,
    getRuntimeResourceCooldown,
    getProductAccountCandidateStats,
    getProductStockStats,
    getRuntimeAssets,
    getRuntimeAssetAvailability,
    reservePhoneAsset,
    reserveRuntimeAssets,
    releaseRuntimeAssets,
    releaseStaleAssetLocks,
    failRunningTasksAfterRestart,
    resetAllAssetLocks,
    getActiveProxy,
    reserveActiveProxy,
    releaseActiveProxy,
    incrementAssetSuccessCount,
    getAppConfigValue,
    setAppConfigValue,
    getMaxConcurrentActivations,
    getMaxBackgroundConcurrent,
    getMaintenanceModeState,
    setMaintenanceModeState,
    createTaskLog,
    deleteTaskLogByJobKey,
    enqueueTaskEventLog,
    flushTaskEventLogs,
    getTaskStatus,
    getLatestMotherBatchRegisterTask,
    getLatestMfaPendingCompletionTask,
    getLatestUnverifiedReverifyTask,
    getLatestSub2ApiSubmitTask,
    getLatestSubAccountSessionFetchTask,
    listUpdateBlockingTasks,
    mutateTaskLogRawOutput,
    getRunningTaskByCdk,
    listTaskEventLogs,
    updateTaskLog,
    listProducts,
    listProductEmailApiExportRows,
    listProductProtocolRepairTargets,
    listProductCredentialExportRows,
    getProductById,
    getProductByEmail,
    addProduct,
    upsertPendingProduct,
    markProductReadyByEmail,
    updateProductImapKeyByEmail,
    updateProductClaimedCdkByEmail,
    deleteProduct,
    updateProductStatus,
    updateProductStatusByEmail,
    updateProductStatusByEmails,
    markProductShipped,
    markProductShippedByEmail,
    claimProductAccount,
    getClaimedProductDownloadInfo,
    connectionInfo: {
        host: DB_HOST,
        port: DB_PORT,
        database: DB_NAME,
        user: DB_USER
    }
};
