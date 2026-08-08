const { runFullProtocolFlow } = require('./oauth_login');
const { fork, execFile } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const axios = require('axios');
const store = require('./mysql-store');
const runtimeLog = require('./runtime-log');
const { getImapAuthHeaders, forceRefreshImapToken } = require('./imap-auth');
const { buildBillingFromProxy } = require('./us-billing-generator');
const { generateSafeAccountPassword } = require('./password-generator');
const { normalizePaymentNetworkMode } = require('./payment-network');
const {
    RECOVERY_ACTIONS,
    describeRecoveryAction,
    getPayPalRecoveryDiagnostics,
    shouldRebuildCheckoutSession
} = require('./paypal-recovery');
const {
    generateUniquePaypalSignupEmail,
    normalizePaypalSignupEmailStrategy
} = require('./paypal-signup-email');
const {
    ERROR_CODES,
    getPrimaryActivationErrorEvent,
    isPaymentEnvironmentErrorCode
} = require('./activation-error-codes');

const CONFIG = {
    MAX_ACCOUNT_RETRIES: 15,
    MAX_ACT_RETRIES_PER_ACCOUNT: 10,
    MAX_PREBUILT_ACTIVATION_ATTEMPTS: 3,
    MAX_POOL_EMAIL_REGISTRATION_RETRIES: Math.max(1, Number(process.env.MAX_POOL_EMAIL_REGISTRATION_RETRIES || 8) || 8),
    MAX_PROTOCOL_RETRIES: 2,
    MAX_TOPUP_FAILURES_BEFORE_STOP: 10,
    SMS_NO_CODE_FAILURES_BEFORE_BAN: 2,
    RETRY_DELAY_MS: 5000,
    FAST_RETRY_DELAY_MS: Math.max(500, Number(process.env.FAST_RETRY_DELAY_MS || 1000) || 1000),
    FAST_RETRY_BACKOFF_CAP_MS: Math.max(1000, Number(process.env.FAST_RETRY_BACKOFF_CAP_MS || 3000) || 3000),
    RETRY_BACKOFF_CAP_MS: Math.max(5000, Number(process.env.RETRY_BACKOFF_CAP_MS || 30000) || 30000),
    RETRY_BACKOFF_JITTER: (() => {
        const value = Number(process.env.RETRY_BACKOFF_JITTER ?? 0.15);
        return Number.isFinite(value) && value >= 0 && value <= 0.5 ? value : 0.15;
    })(),
    CHILD_IDLE_TIMEOUT_MS: Math.max(60 * 1000, Number(process.env.CHILD_IDLE_TIMEOUT_MS || 180 * 1000) || 180 * 1000),
    ASSET_RESERVE_RETRY_MS: Math.max(1000, Number(process.env.ASSET_RESERVE_RETRY_MS || 2000) || 2000),
    MAX_PAYPAL_FORM_RENDER_FAILURES_PER_ACCOUNT: Math.max(1, Number(process.env.MAX_PAYPAL_FORM_RENDER_FAILURES_PER_ACCOUNT || 2) || 2),
    RESOURCE_SCORE_PROXY_COOLDOWN_MS: (() => {
        const fallback = 5 * 60 * 1000;
        const value = Number(process.env.RESOURCE_SCORE_PROXY_COOLDOWN_MS ?? fallback);
        return Number.isFinite(value) && value >= 0 ? value : fallback;
    })(),
    RESOURCE_SCORE_PHONE_COOLDOWN_MS: (() => {
        const fallback = 10 * 60 * 1000;
        const value = Number(process.env.RESOURCE_SCORE_PHONE_COOLDOWN_MS ?? fallback);
        return Number.isFinite(value) && value >= 0 ? value : fallback;
    })(),
    RESOURCE_SCORE_CARD_COOLDOWN_MS: (() => {
        const fallback = 60 * 60 * 1000;
        const value = Number(process.env.RESOURCE_SCORE_CARD_COOLDOWN_MS ?? fallback);
        return Number.isFinite(value) && value >= 0 ? value : fallback;
    })()
};

const IMAP_ADMIN_EMAIL_API = 'https://imap.chiyiyi.cloud/api/admin/emails';
const OAUTH_ADD_PHONE_ERROR = '当前账号触发手机号验证';
const PAYPAL_ACCOUNT_BLOCKED_MARKER = 'PAYPAL_ACCOUNT_BLOCKED';
const activeChildrenByJobKey = new Map();
const stoppedRuntimeJobKeys = new Set();

// 进程级 inbox 域名黑名单：被 API 拒绝过的域名，本进程内不再传给子进程
// 重启 server 后会清空（管理员若改过 API 配置就会重试）
const INBOX_DOMAIN_BLACKLIST = new Set();

function sanitizeRuntimePathSegment(value) {
    return String(value || '')
        .trim()
        .replace(/[^a-zA-Z0-9._-]+/g, '_')
        .slice(0, 80) || 'default';
}

function ensureDirSync(dirPath) {
    fs.mkdirSync(dirPath, { recursive: true });
    return dirPath;
}

function computeBackoffMs(attempt, options = {}) {
    const base = Math.max(0, Number(options.baseMs ?? CONFIG.RETRY_DELAY_MS) || 0);
    const cap = Math.max(base, Number(options.capMs ?? CONFIG.RETRY_BACKOFF_CAP_MS) || base);
    const jitter = Math.max(0, Math.min(0.5, Number(options.jitter ?? CONFIG.RETRY_BACKOFF_JITTER) || 0));
    const normalizedAttempt = Math.max(1, Math.floor(Number(attempt) || 1));
    const exponential = Math.min(cap, base * Math.pow(2, normalizedAttempt - 1));
    if (jitter <= 0) {
        return Math.round(exponential);
    }
    const spread = exponential * jitter;
    const delta = (Math.random() * 2 - 1) * spread;
    return Math.max(0, Math.round(exponential + delta));
}

function logProductStageTiming(runtimeJobKey, stage, startedAt, details = {}) {
    const elapsedMs = Math.max(0, Date.now() - Number(startedAt || Date.now()));
    const safeDetails = {};
    for (const [key, value] of Object.entries(details || {})) {
        if (value == null || value === '') {
            continue;
        }
        safeDetails[key] = value;
    }
    const detailText = Object.entries(safeDetails)
        .map(([key, value]) => `${key}=${String(value).replace(/\s+/g, '_').slice(0, 160)}`)
        .join(' ');
    const text = `⏱️ [性能] stage=${stage} durationMs=${elapsedMs}${detailText ? ` ${detailText}` : ''}`;
    console.log(text);
    runtimeLog.push({
        jobKey: String(runtimeJobKey || ''),
        level: 'perf',
        source: 'product',
        text
    });
    return elapsedMs;
}

function formatPoolEmailReservationDiagnostics(stats = {}) {
    const entries = [
        ['total', stats.total],
        ['active', stats.active],
        ['visible', stats.visible],
        ['downstreamHidden', stats.downstreamHidden],
        ['eligible', stats.eligible],
        ['eligibleUnregistered', stats.eligibleUnregistered],
        ['eligibleApiUrl', stats.eligibleApiUrl],
        ['locked', stats.locked],
        ['candidateBlocked', stats.candidateBlocked],
        ['productAssetBlocked', stats.productAssetBlocked],
        ['registered', stats.registered],
        ['registrationFailed', stats.registrationFailed],
        ['noPromo', stats.noPromo],
        ['productSuccess', stats.productSuccess],
        ['excluded', stats.excluded]
    ];
    return entries
        .filter(([, value]) => value !== undefined && value !== null)
        .map(([key, value]) => `${key}=${Number(value) || 0}`)
        .join(' ');
}

async function getPoolEmailReservationDiagnosticText(excludedPoolEmailIds = []) {
    if (typeof store.getPoolEmailReservationDiagnostics !== 'function') {
        return '';
    }
    try {
        return formatPoolEmailReservationDiagnostics(
            await store.getPoolEmailReservationDiagnostics(excludedPoolEmailIds)
        );
    } catch (error) {
        return `diagnosticsError=${String(error?.message || error || '').replace(/\s+/g, '_').slice(0, 120)}`;
    }
}

function firstNonEmptyString(...values) {
    for (const value of values) {
        const text = String(value || '').trim();
        if (text) {
            return text;
        }
    }
    return '';
}

function toPositiveInteger(value) {
    const number = Number(value || 0);
    return Number.isFinite(number) && number > 0 ? Math.floor(number) : 0;
}

function decodeJwtPayload(token) {
    const parts = String(token || '').trim().split('.');
    if (parts.length < 2 || !parts[1]) {
        return {};
    }
    try {
        const normalized = parts[1]
            .replace(/-/g, '+')
            .replace(/_/g, '/')
            .padEnd(Math.ceil(parts[1].length / 4) * 4, '=');
        return JSON.parse(Buffer.from(normalized, 'base64').toString('utf8'));
    } catch (_) {
        return {};
    }
}

function findTokenFieldRecursive(value, keys) {
    if (!value || typeof value !== 'object') {
        return '';
    }
    if (Array.isArray(value)) {
        for (const child of value) {
            const token = findTokenFieldRecursive(child, keys);
            if (token) return token;
        }
        return '';
    }
    for (const key of keys) {
        const token = value[key];
        if (typeof token === 'string' && token.trim()) {
            return token.trim();
        }
    }
    for (const child of Object.values(value)) {
        const token = findTokenFieldRecursive(child, keys);
        if (token) return token;
    }
    return '';
}

// 给本机 chain URL（http://127.0.0.1:18997）注入任务级 user 作为 sticky session 标识
// chain.js 内部用 incoming proxy-authorization 头的 username 替换 cliproxy upstream URL 里的 {session}
// 让每个浏览器任务拿到独立 cliproxy session ID，互不干扰；cliproxy 真出口 IP 也跟着区分
function decorateProxyWithSession(proxyUrl, sessionId) {
    const raw = String(proxyUrl || '').trim();
    const sid = String(sessionId || '').trim();
    if (!raw || !sid) return raw;
    try {
        const parsed = new URL(raw);
        // 仅对本机 chain 端点注入；外部代理不动
        const host = String(parsed.hostname || '').toLowerCase();
        if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') return raw;
        // chain.normalizeSession 限定 [a-zA-Z0-9_-] 且 48 字符；这里先清理一下
        const cleaned = sid.replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 48) || 'task';
        parsed.username = encodeURIComponent(cleaned);
        parsed.password = 'x';
        return parsed.toString();
    } catch (_) {
        return raw;
    }
}

function hashRuntimeResourceValue(value) {
    return crypto.createHash('sha256')
        .update(String(value || ''))
        .digest('hex')
        .slice(0, 16);
}

function describeProxyResource(proxyUrl) {
    const raw = String(proxyUrl || '').trim();
    if (!raw) {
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

function describeDirectPaymentEnvironmentResource() {
    return {
        key: 'direct:payment_browser',
        label: 'direct:payment_browser'
    };
}

function buildRuntimeResourceRefs(runtimeAssets = {}, activePaymentProxy = '') {
    const phoneAssetId = Number(runtimeAssets.phoneAssetId || 0);
    const cardAssetId = Number(runtimeAssets.cardAssetId || 0);
    const phone = String(runtimeAssets?.phone?.phone || '').trim();
    const cardNumber = String(runtimeAssets?.card?.number || '').trim();
    const cardLast4 = cardNumber.slice(-4);
    const proxy = describeProxyResource(activePaymentProxy);
    const directPayment = describeDirectPaymentEnvironmentResource();

    return {
        phone: {
            type: 'phone',
            key: phoneAssetId ? `phone_asset:${phoneAssetId}` : (phone ? `phone:${phone}` : ''),
            label: phone
        },
        card: {
            type: 'card',
            key: cardAssetId ? `card_asset:${cardAssetId}` : (cardLast4 ? `card_last4:${cardLast4}` : ''),
            label: cardLast4 ? `card_last4:${cardLast4}` : ''
        },
        proxy: {
            type: 'payment_proxy',
            key: String(runtimeAssets.proxyResourceKey || '').trim() || proxy.key || directPayment.key,
            label: String(runtimeAssets.proxyResourceLabel || '').trim() || proxy.label || directPayment.label
        }
    };
}

function getActivationResourceFailureReason(analysis = {}) {
    const message = String(analysis.message || '');
    if (analysis.code === ERROR_CODES.PAYPAL_DATADOME_CHALLENGE) {
        return 'paypal_datadome_challenge';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_APPROVE_STUCK) {
        return 'paypal_approve_stuck';
    }
    if (analysis.code === ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE) {
        return 'stripe_paypal_method_unavailable';
    }
    if (analysis.code === ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT) {
        return 'stripe_paypal_trigger_timeout';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL) {
        return 'phone_sms_provider_fatal';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED) {
        return 'phone_sms_code_rejected';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED) {
        return 'phone_sms_resend_required';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK) {
        return 'phone_sms_modal_stuck';
    }
    if (analysis.code === ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED) {
        return 'phone_sms_inline_switch_exhausted';
    }
    if (analysis.paypalFormRenderFailure && message.includes('passive challenge')) {
        return 'paypal_passive_challenge_timeout';
    }
    if (analysis.paypalFormRenderFailure) {
        return 'paypal_form_render_timeout';
    }
    if (analysis.proxySessionFailure) {
        return 'payment_proxy_session_failure';
    }
    if (analysis.phoneSmsNoCodeFailure) {
        return 'phone_sms_no_code';
    }
    if (analysis.deletePhone) {
        return 'phone_rejected';
    }
    if (analysis.skipPhoneForAccount) {
        return 'phone_skipped_for_account';
    }
    if (analysis.deleteCard) {
        return 'card_declined';
    }
    if (analysis.skipCardForAccount) {
        return 'card_skipped_for_account';
    }
    if (analysis.amountValidationFailure) {
        return 'amount_validation_failed';
    }
    if (message.includes('最终确认')) {
        return 'paypal_final_confirm_timeout';
    }
    return 'activation_failed';
}

async function recordActivationResourceOutcomes({ runtimeAssets, activePaymentProxy, analysis, success, runtimeJobKey }) {
    const refs = buildRuntimeResourceRefs(runtimeAssets, activePaymentProxy);
    const records = [];
    if (success) {
        for (const ref of [refs.phone, refs.card, refs.proxy]) {
            if (ref.key) {
                records.push({
                    resourceType: ref.type,
                    resourceKey: ref.key,
                    resourceLabel: ref.label,
                    outcome: 'success',
                    reason: 'activation_success'
                });
            }
        }
    } else {
        const reason = getActivationResourceFailureReason(analysis);
        if ((analysis?.proxySessionFailure || analysis?.paymentEnvironmentFailure) && refs.proxy.key) {
            records.push({
                resourceType: refs.proxy.type,
                resourceKey: refs.proxy.key,
                resourceLabel: refs.proxy.label,
                outcome: 'failure',
                reason,
                cooldownMs: CONFIG.RESOURCE_SCORE_PROXY_COOLDOWN_MS
            });
        }
        if ((analysis?.phoneSmsNoCodeFailure
            || analysis?.phoneSmsProviderFatalFailure
            || analysis?.phoneSmsRejectedFailure
            || analysis?.phoneSmsModalStuckFailure
            || analysis?.phoneSmsInlineSwitchExhausted
            || analysis?.deletePhone
            || analysis?.skipPhoneForAccount) && refs.phone.key) {
            records.push({
                resourceType: refs.phone.type,
                resourceKey: refs.phone.key,
                resourceLabel: refs.phone.label,
                outcome: 'failure',
                reason,
                cooldownMs: CONFIG.RESOURCE_SCORE_PHONE_COOLDOWN_MS
            });
        }
        if ((analysis?.deleteCard || analysis?.skipCardForAccount) && refs.card.key) {
            records.push({
                resourceType: refs.card.type,
                resourceKey: refs.card.key,
                resourceLabel: refs.card.label,
                outcome: 'failure',
                reason,
                cooldownMs: CONFIG.RESOURCE_SCORE_CARD_COOLDOWN_MS
            });
        }
    }

    if (!records.length) {
        return;
    }

    await Promise.all(records.map((record) => store.recordRuntimeResourceOutcome(record)));
    runtimeLog.push({
        jobKey: String(runtimeJobKey || ''),
        level: 'perf',
        source: 'product',
        text: `📊 [资源评分] recorded=${records.length} outcome=${success ? 'success' : 'failure'}`
    });
}

function buildProductSessionCredentialsForDb(regResult = {}) {
    const sessionData = regResult?.sessionData && typeof regResult.sessionData === 'object'
        ? regResult.sessionData
        : {};
    const accessToken = firstNonEmptyString(
        sessionData.accessToken,
        sessionData.access_token,
        findTokenFieldRecursive(sessionData, ['accessToken', 'access_token']),
        regResult.accessToken
    );
    const sessionToken = firstNonEmptyString(
        sessionData.sessionToken,
        sessionData.session_token,
        sessionData['__Secure-next-auth.session-token'],
        findTokenFieldRecursive(sessionData, ['sessionToken', 'session_token', '__Secure-next-auth.session-token'])
    );
    const payload = decodeJwtPayload(accessToken);
    const authInfo = payload?.['https://api.openai.com/auth'] || {};
    const accountInfo = sessionData?.account && typeof sessionData.account === 'object' ? sessionData.account : {};

    return {
        accessToken,
        refreshToken: sessionToken || accessToken,
        sessionToken,
        accountId: firstNonEmptyString(
            authInfo.chatgpt_account_id,
            payload.chatgpt_account_id,
            sessionData.account_id,
            accountInfo.id,
            accountInfo.account_id,
            accountInfo.accountId
        ),
        tokenIssuedAt: toPositiveInteger(payload.iat),
        tokenExpiresAt: toPositiveInteger(payload.exp),
        sessionFilePath: firstNonEmptyString(regResult.sessionArtifactPath),
        // 注册时生成的账号密码，落库给后续 HTTP 协议提取（spawn Python 工具）用
        password: firstNonEmptyString(
            regResult.password,
            regResult.accountPassword,
            sessionData.password
        )
    };
}

function buildProtocolWorkerIsolationEnv(runtimeJobKey = '', options = {}) {
    const workerIndex = Math.max(1, Number(options.workerIndex || 1));
    const workerName = sanitizeRuntimePathSegment(options.workerName || `protocol-${workerIndex}`);
    const isolationKey = sanitizeRuntimePathSegment(options.isolationKey || `${runtimeJobKey || 'manual'}-${workerName}`);
    const rootDir = ensureDirSync(path.join(os.tmpdir(), 'pplus-protocol-workers', isolationKey));
    const tempDir = ensureDirSync(path.join(rootDir, 'tmp'));
    const curlHome = ensureDirSync(path.join(rootDir, 'curl'));
    const xdgCache = ensureDirSync(path.join(rootDir, 'xdg-cache'));

    return {
        PPLUS_PROTOCOL_WORKER_INDEX: String(workerIndex),
        PPLUS_PROTOCOL_WORKER_NAME: workerName,
        PPLUS_PROTOCOL_ISOLATION_DIR: rootDir,
        PROTOCOL_WORKER_INDEX: String(workerIndex),
        PROTOCOL_WORKER_NAME: workerName,
        TMP: tempDir,
        TEMP: tempDir,
        TMPDIR: tempDir,
        CURL_HOME: curlHome,
        CURL_COOKIE_JAR: path.join(curlHome, 'cookies.txt'),
        XDG_CACHE_HOME: xdgCache
    };
}

const REGISTRATION_PROGRESS_MARKERS = [
    ['[HTTP注册] 已选择纯 HTTP 注册模式', 3, '正在启动 HTTP 注册流程...'],
    ['[HTTP注册] 已选择纯 HTTP 模式', 3, '正在启动 HTTP 账号流程...'],
    ['邮箱已标记为已注册，改用密码登录', 8, '正在通过密码登录已注册账号...'],
    ['starting pure HTTP password login', 10, '正在通过 HTTP 密码登录账号...'],
    ['starting pure HTTP passwordless login', 10, '正在通过 HTTP 验证码登录账号...'],
    ['ChatGPT HTTP 登录', 10, 'HTTP 登录进行中...'],
    ['HTTP 登录】使用邮箱验证码登录', 14, '正在发送登录验证码...'],
    ['HTTP 登录】登录成功', 20, 'HTTP 登录完成，准备进入激活阶段...'],
    ['[HTTP注册] 使用邮箱池 API 邮箱', 5, '正在准备 HTTP 注册邮箱...'],
    ['[HTTP注册] Inbox 临时邮箱已创建', 5, '正在准备 HTTP 注册邮箱...'],
    ['[HTTP注册] starting pure HTTP register', 8, '正在通过 HTTP 注册账号...'],
    ['ChatGPT HTTP 注册', 10, 'HTTP 注册进行中...'],
    ['[HTTP注册][邮箱API] code received', 16, 'HTTP 注册验证码已获取...'],
    ['[HTTP注册][Inbox] code received', 16, 'HTTP 注册验证码已获取...'],
    ['[HTTP注册] full session saved', 20, 'HTTP 注册 Session 已保存...'],
    ['[HTTP注册] project pay URL precreated', 20, 'HTTP 注册支付链接已预生成...'],
    ['[HTTP注册] 注册流程全部完成', 20, 'HTTP 注册完成，准备进入激活阶段...'],
    ['[Step 0] 启动 Stealth 浏览器环境', 3, '正在启动注册浏览器环境...'],
    ['注册从后端获取代理', 7, '正在加载注册代理...'],
    ['[Step 1] 正在访问 OpenAI', 9, '正在访问 OpenAI 注册页...'],
    ['[Info] 正在输入邮箱', 11, '正在填写注册邮箱...'],
    ['[等待] 正在检测下一步流程', 12, '正在等待注册下一步流程...'],
    ['[Step 4.5] 检测到创建密码页面', 14, '正在设置账号密码...'],
    ['[Step 5] 正在从邮箱获取验证码', 16, '正在获取注册验证码...'],
    ['[IMAP] 成功获取验证码', 17, '注册验证码已获取，准备提交...'],
    ['[Step 6] 正在完善个人资料', 18, '正在完善账号资料...'],
    ['[Wait] 正在等待聊天对话框出现', 19, '正在确认账号注册成功...'],
    ['[Step 7] 正在获取 Session 信息', 20, '正在获取 Access Token...'],
    ['成功获取 Access Token', 20, '已获取 Access Token...'],
    ['[Success] 注册流程全部完成', 20, '账号注册完成，准备进入激活阶段...']
];

const ACTIVATION_PROGRESS_MARKERS = [
    ['正在初始化浏览器', 24, '正在初始化激活浏览器...'],
    ['正在检查代理连通性', 26, '正在检查激活代理连通性...'],
    ['支付浏览器直连出口检测成功', 28, '支付浏览器直连出口已确认，准备创建订单...'],
    ['代理连接成功! 代理公网 IP', 28, '代理连通成功，准备创建订单...'],
    ['正在检测 PayPal 支付代理连通性', 29, '正在检测 PayPal 支付代理...'],
    ['正在检测 PayPal 支付直连连通性', 29, '正在检测 PayPal 支付直连...'],
    ['PayPal 支付代理预检通过', 30, 'PayPal 支付代理可用，准备打开支付页...'],
    ['PayPal 支付直连预检通过', 30, 'PayPal 支付直连可用，准备打开支付页...'],
    ['[1] 创建订单', 30, '正在创建 Plus 订单...'],
    ['已创建支付页面，启动无活动监控', 33, '支付页面已创建，准备进入结账流程...'],
    ['[6] PayPal 自动化流程开始', 36, '已进入 PayPal 自动化流程...'],
    ['正在打开 Stripe Hosted Checkout 页面', 38, '正在打开 Stripe Checkout...'],
    ['Checkout 页面已打开，开始检查金额', 40, '正在校验订单金额...'],
    ['当前页面金额', 42, '正在确认订单金额...'],
    ['金额校验通过，确认是 0 元订单', 44, '订单金额校验通过...'],
    ['正在定位 PayPal 支付选项', 46, '正在定位 PayPal 支付选项...'],
    ['PayPal 支付选项已展开', 48, 'PayPal 支付选项已展开...'],
    ['正在填写 Stripe 账单基础信息', 50, '正在填写 Stripe 账单信息...'],
    ['正在填写 Stripe 账单姓名', 51, '正在填写 Stripe 账单姓名...'],
    ['Stripe 账单姓名填写完成', 52, 'Stripe 姓名填写完成...'],
    ['正在填写 Stripe 街道地址', 53, '正在填写 Stripe 街道地址...'],
    ['街道地址填写完成', 54, 'Stripe 街道地址填写完成...'],
    ['地址已由下拉自动填充', 55, '地址补全已完成...'],
    ['正在填写 Stripe 邮编与城市', 56, '正在填写邮编和城市...'],
    ['邮编与城市填写完成', 57, '邮编与城市填写完成...'],
    ['Stripe 账单基础信息填写完成', 58, 'Stripe 账单信息已完成...'],
    ['协议勾选完成', 59, '正在准备提交 Stripe Checkout...'],
    ['正在准备提交 Stripe Checkout', 60, '正在准备提交 Stripe Checkout...'],
    ['正在检查 Stripe 表单完整性', 61, '正在检查 Stripe 表单完整性...'],
    ['Stripe Checkout 已提交，等待 PayPal 页面响应', 63, '已提交 Stripe，等待 PayPal 响应...'],
    ['Stripe Checkout 已提交，等待 PayPal 跳转', 63, '已提交 Stripe，等待 PayPal 跳转...'],
    ['等待跳转到 PayPal 页面', 65, '正在跳转到 PayPal 页面...'],
    ['正在等待 PayPal 创建账户按钮出现', 67, '正在等待 PayPal 创建账户入口...'],
    ['正在填写 PayPal 登录邮箱', 69, '正在填写 PayPal 登录邮箱...'],
    ['已点击 PayPal 邮箱继续按钮', 71, '已提交邮箱，准备填写支付资料...'],
    ['PayPal 支付信息表单已渲染', 72, 'PayPal 支付表单已渲染...'],
    ['等待支付表单渲染', 72, '正在等待 PayPal 支付表单...'],
    ['正在以拟人方式填写详细账单信息', 73, '正在填写银行卡和身份信息...'],
    ['正在快速填写账单信息', 73, '正在填写银行卡和身份信息...'],
    ['正在进行提交前数据完整性校验', 75, '正在校验 PayPal 表单内容...'],
    ['[效验通过] 银行卡号', 76, '银行卡号校验通过...'],
    ['[效验通过] 有效期', 77, '银行卡有效期校验通过...'],
    ['[效验通过] 安全码', 78, '银行卡安全码校验通过...'],
    ['[效验通过] 名字', 79, '名字校验通过...'],
    ['[效验通过] 姓氏', 80, '姓氏校验通过...'],
    ['[效验通过] 邮箱', 81, '邮箱校验通过...'],
    ['[效验通过] 手机号', 82, '手机号校验通过...'],
    ['银行卡与身份信息填写完成', 83, '银行卡与身份信息填写完成...'],
    ['正在输入地址并处理联想', 84, '正在填写账单地址...'],
    ['地址联想已选择', 84, '账单地址已确认...'],
    ['PayPal 兜底填 城市', 84, '正在补填 PayPal 城市...'],
    ['PayPal 城市 已为目标值', 84, 'PayPal 城市已确认...'],
    ['PayPal 兜底选 State', 84, '正在补选 PayPal 州...'],
    ['PayPal State 已为目标值', 84, 'PayPal 州已确认...'],
    ['PayPal 兜底填 ZIP', 84, '正在补填 PayPal 邮编...'],
    ['PayPal ZIP 已为目标值', 84, 'PayPal 邮编已确认...'],
    ['正在填写 PayPal 账户密码', 84, '正在填写 PayPal 密码...'],
    ['正在逐字填写 PayPal 账户密码', 84, '正在填写 PayPal 密码...'],
    ['PayPal 账户密码填写完成', 84, 'PayPal 密码填写完成...'],
    ['创建账户协议已提交', 84, '已提交创建账户协议...'],
    ['正在检查是否触发短信验证', 84, '正在检查是否需要短信验证...'],
    ['已进入短信验证页面', 84, '已进入短信验证页面...'],
    ['等待短信验证码', 84, '正在等待短信验证码...'],
    ['验证码提取成功', 85, '短信验证码已获取...'],
    ['短信验证码已输入', 85, '短信验证码已输入...'],
    ['当前未触发短信验证，继续后续流程', 85, '未触发短信验证，继续支付确认...'],
    ['正在等待最终确认按钮', 85, '正在等待最终确认按钮...'],
    ['发现最终确认按钮，正在点击', 85, '正在点击最终确认按钮...'],
    ['最终确认已提交，等待支付结果落地', 85, '已提交最终确认，等待支付结果...'],
    ['已提交，监测支付结果', 86, '已提交支付确认，正在监测结果...'],
    ['支付回调成功，正在确认 Plus 是否真正激活', 88, '支付回调成功，正在确认 Plus 状态...'],
    ['PLUS_ACTIVATION_CONFIRMED', 100, 'Plus 已确认激活...'],
    ['PAYMENT_SUCCESS', 100, 'Plus 已确认激活...']
];

const PROTOCOL_PROGRESS_MARKERS = [
    ['[代理检查] 正在验证代理可用性', 86, '正在检查协议提取代理...'],
    ['[代理检查] 代理可用', 88, '协议提取代理可用...'],
    ['[Step 1] 正在处理授权登录', 90, '正在处理协议授权登录...'],
    ['[IMAP] 正在为', 92, '正在获取协议验证码...'],
    ['[IMAP] 成功获取验证码', 94, '协议验证码已获取...'],
    ['[Step 2] 正在确认授权', 96, '正在确认协议授权...'],
    ['[Wait] 正在等待回调跳转', 98, '正在等待授权回调...'],
    ['[Step 3] 正在通过协议换取 Token Bundle', 99, '正在换取协议 Token Bundle...'],
    ['协议数据已按标准格式导出至', 100, '协议文件已导出，准备完成交付...']
];

function normalizeRuntimeJobKey(jobKey) {
    return String(jobKey || '').trim();
}

function isRuntimeJobStopped(jobKey) {
    const normalized = normalizeRuntimeJobKey(jobKey);
    return Boolean(normalized && stoppedRuntimeJobKeys.has(normalized));
}

function throwIfRuntimeJobStopped(jobKey) {
    if (isRuntimeJobStopped(jobKey)) {
        throw new Error('任务已停止');
    }
}

function registerRuntimeChild(jobKey, child) {
    const normalized = normalizeRuntimeJobKey(jobKey);
    if (!normalized || !child) {
        return () => { };
    }

    let children = activeChildrenByJobKey.get(normalized);
    if (!children) {
        children = new Set();
        activeChildrenByJobKey.set(normalized, children);
    }
    children.add(child);

    return () => {
        const current = activeChildrenByJobKey.get(normalized);
        if (!current) {
            return;
        }
        current.delete(child);
        if (current.size === 0) {
            activeChildrenByJobKey.delete(normalized);
        }
    };
}

function terminateChildTree(child) {
    if (!child || !child.pid) {
        return false;
    }

    if (process.platform === 'win32') {
        try {
            execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () => { });
            return true;
        } catch (_) {
            try {
                child.kill('SIGKILL');
                return true;
            } catch (e) {
                return false;
            }
        }
    }

    try {
        child.kill('SIGTERM');
        setTimeout(() => {
            try {
                if (!child.killed) {
                    child.kill('SIGKILL');
                }
            } catch (_) { }
        }, 2000).unref?.();
        return true;
    } catch (_) {
        return false;
    }
}

function stopProductCreation(jobKey) {
    const normalized = normalizeRuntimeJobKey(jobKey);
    if (!normalized) {
        return 0;
    }

    stoppedRuntimeJobKeys.add(normalized);
    const children = Array.from(activeChildrenByJobKey.get(normalized) || []);
    let killed = 0;

    for (const child of children) {
        const label = child._activationChildLabel || `pid=${child.pid}`;
        runtimeLog.push({
            jobKey: normalized,
            level: 'stop',
            source: 'product',
            text: `🛑 [停止] 正在终止当前子进程  ${label}`
        });
        if (terminateChildTree(child)) {
            killed += 1;
        }
    }

    return killed;
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function generatePaypalPassword(length = 14) {
    return generateSafeAccountPassword(Math.max(16, Number(length) || 16));
}

function getPaypalPasswordForRun() {
    return String(process.env.PAYPAL_PASSWORD || '').trim() || generatePaypalPassword();
}

async function getOrderProxy() {
    return store.getActiveProxy('order_proxy').catch(() => '');
}

async function getOrderProxyExpectedCountry() {
    const fallback = process.env.REQUIRE_ORDER_PROXY_COUNTRY || process.env.ORDER_PROXY_EXPECT_COUNTRY || 'JP';
    const configured = await store.getAppConfigValue(
        'order_proxy_expected_country',
        fallback
    ).catch(() => fallback);
    const normalized = String(configured == null ? fallback : configured).trim().toUpperCase();
    if (!normalized || ['0', 'OFF', 'FALSE', 'ANY', '*'].includes(normalized)) {
        return '';
    }
    return normalized.slice(0, 2);
}

async function getPrebuildCheckoutLinkInRegister() {
    const configured = await store.getAppConfigValue(
        'prebuild_checkout_link_in_register',
        process.env.PREBUILD_CHECKOUT_LINK_IN_REGISTER || '1'
    ).catch(() => process.env.PREBUILD_CHECKOUT_LINK_IN_REGISTER || '1');
    return String(configured || '').trim() !== '0';
}

async function getProductCandidatePoolEnabled() {
    const configured = await store.getAppConfigValue(
        'product_candidate_pool_enabled',
        process.env.PRODUCT_CANDIDATE_POOL_ENABLED || '0'
    ).catch(() => process.env.PRODUCT_CANDIDATE_POOL_ENABLED || '0');
    return String(configured || '').trim() === '1';
}

async function getProductCandidateAmountPrecheckEnabled() {
    const configured = await store.getAppConfigValue(
        'product_candidate_amount_precheck_enabled',
        process.env.PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED || '1'
    ).catch(() => process.env.PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED || '1');
    return String(configured || '').trim() !== '0';
}

async function getProductActivationRunnerMode() {
    const configured = await store.getAppConfigValue(
        'product_activation_runner_mode',
        process.env.PRODUCT_ACTIVATION_RUNNER_MODE || 'fork'
    ).catch(() => process.env.PRODUCT_ACTIVATION_RUNNER_MODE || 'fork');
    const normalized = String(configured || 'fork').trim().toLowerCase();
    return ['fork', 'worker'].includes(normalized) ? normalized : 'fork';
}

async function runCandidateAmountPrecheck(regResult, progressCallback, runtimeJobKey = '') {
    const prebuiltPayPalUrl = String(regResult?.prebuiltPayPalUrl || '').trim();
    if (!prebuiltPayPalUrl) {
        throw new Error('候选账号缺少预生成支付链接，无法做 0 元预筛');
    }

    const precheckStartedAt = Date.now();
    const paymentProxy = await store.getActiveProxy().catch(() => '');
    const paymentNetworkMode = await getPaymentNetworkMode(paymentProxy);
    const activePaymentProxy = paymentNetworkMode === 'proxy' ? paymentProxy : '';
    const billing = await buildBillingFromProxy({
        name: process.env.BILLING_NAME,
        country: 'US'
    }, activePaymentProxy);
    const checkoutBilling = await getCheckoutBillingConfig(billing.country);
    const checkoutLinkKind = await getCheckoutLinkKind();
    const browserHeadful = await getBrowserHeadfulEnv();
    const orderProxy = await getOrderProxy();
    const orderProxyExpectedCountry = await getOrderProxyExpectedCountry();
    const paypalSignupEmailStrategy = await getPaypalSignupEmailStrategy();
    const paypalSignupEmail = generateUniquePaypalSignupEmail(paypalSignupEmailStrategy);
    const paymentProxyWithSession = paymentNetworkMode === 'proxy'
        ? decorateProxyWithSession(activePaymentProxy, `candidate-${runtimeJobKey || 'prep'}-${Date.now()}`)
        : '';

    progressCallback({
        progress: 55,
        message: `候选账号 ${regResult.email} 正在预筛 Stripe 0 元资格...`
    });

    const result = await runPaymentActivationRunner(
        {
            ...process.env,
            HEADFUL: browserHeadful,
            CHATGPT_TOKEN: regResult.accessToken,
            PREBUILT_PAYPAL_URL: prebuiltPayPalUrl,
            REQUIRE_PREBUILT_PAYPAL_URL: '1',
            STRIPE_AMOUNT_PRECHECK_ONLY: '1',
            CDK_CODE: '',
            SMS_API_KEY: '',
            BILLING_PHONE: '',
            PAYMENT_NETWORK_MODE: paymentNetworkMode,
            REQUIRE_PAYMENT_PROXY_COUNTRY: 'US',
            PROXY: paymentProxyWithSession,
            ORDER_PROXY: orderProxy || '',
            REQUIRE_ORDER_PROXY_COUNTRY: orderProxyExpectedCountry,
            ORDER_PROXY_EXPECT_COUNTRY: orderProxyExpectedCountry,
            PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
            PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
            PAYPAL_PASSWORD: getPaypalPasswordForRun(),
            BILLING_EMAIL: paypalSignupEmail,
            CARD_NUMBER: '',
            CARD_EXPIRY: '',
            CARD_CVC: '',
            BILLING_NAME: billing.name,
            BILLING_ADDRESS: billing.address,
            BILLING_CITY: billing.city,
            BILLING_STATE: billing.state,
            BILLING_ZIP: billing.zip,
            BILLING_COUNTRY: billing.country,
            BILLING_CURRENCY: checkoutBilling.currency || currencyForCountry(billing.country),
            CHECKOUT_BILLING_COUNTRY: checkoutBilling.country,
            CHECKOUT_BILLING_CURRENCY: checkoutBilling.currency,
            CHECKOUT_LINK_KIND: checkoutLinkKind,
            IS_PRODUCT_FLOW: 'true'
        },
        undefined,
        { runtimeJobKey: String(runtimeJobKey || '') }
    );

    const passed = String(result?.output || '').includes('STRIPE_AMOUNT_PRECHECK_PASSED');
    logProductStageTiming(runtimeJobKey, 'candidate_amount_precheck', precheckStartedAt, {
        status: passed ? 'success' : (result?.analysis?.status || 'failed'),
        email: regResult.email,
        code: result?.analysis?.code || '',
        reason: passed ? '' : String(result?.analysis?.message || result?.error || '').slice(0, 120)
    });

    if (!passed) {
        const error = new Error(result?.analysis?.message || result?.error || '候选账号 0 元预筛失败');
        if (result?.analysis?.amountValidationFailure) {
            error.code = 'AMOUNT_VALIDATION_FAILED';
            error.email = regResult.email;
            error.poolEmailId = Number(regResult.poolEmailId || 0) || 0;
        }
        throw error;
    }

    progressCallback({
        progress: 72,
        message: `候选账号 ${regResult.email} 已通过 0 元预筛，正在写入候选池...`
    });
    return true;
}

async function prepareProductAccountCandidate(progressCallback = () => { }, options = {}) {
    const runtimeJobKey = String(options.jobKey || '');
    const skippedPoolEmailIds = options.excludedPoolEmailIds instanceof Set
        ? options.excludedPoolEmailIds
        : new Set(Array.isArray(options.excludedPoolEmailIds) ? options.excludedPoolEmailIds : []);
    const amountPrecheckEnabled = options.amountPrecheck == null
        ? await getProductCandidateAmountPrecheckEnabled()
        : Boolean(options.amountPrecheck);
    let regResult = null;

    try {
        progressCallback({ progress: 5, message: '正在准备候选账号 HTTP 注册...' });
        regResult = await runRegistrationProcess((payload) => {
            progressCallback(payload);
        }, runtimeJobKey, skippedPoolEmailIds, 1, {
            requirePrebuiltPayPalUrl: true
        });

        if (!String(regResult?.prebuiltPayPalUrl || '').trim()) {
            throw new Error('候选账号注册成功但缺少预生成支付链接');
        }

        if (amountPrecheckEnabled) {
            await runCandidateAmountPrecheck(regResult, progressCallback, runtimeJobKey);
        }

        const candidate = await store.upsertProductAccountCandidate(regResult);
        if (regResult.poolEmailId) {
            await store.releasePoolEmailReservation(regResult.poolEmailId).catch(() => { });
        }
        progressCallback({
            progress: 100,
            message: amountPrecheckEnabled
                ? `候选账号已准备并通过 0 元预筛: ${candidate.email}`
                : `候选账号已准备: ${candidate.email}`
        });
        return {
            success: true,
            candidate,
            email: candidate.email,
            amountPrechecked: amountPrecheckEnabled
        };
    } catch (error) {
        if (error?.code === 'AMOUNT_VALIDATION_FAILED') {
            const noPromoTarget = Number(error.poolEmailId || regResult?.poolEmailId || 0) || String(error.email || regResult?.email || '').trim();
            if (noPromoTarget) {
                await store.markPoolEmailNoPromo(noPromoTarget).catch((markError) => {
                    console.warn(`[ProductCandidate] mark no-promo failed: ${markError.message}`);
                });
            }
        }
        if (regResult?.poolEmailId) {
            await store.releasePoolEmailReservation(regResult.poolEmailId).catch(() => { });
        }
        throw error;
    }
}

async function getPaymentNetworkMode(paymentProxy = '') {
    const configured = await store.getAppConfigValue(
        'payment_network_mode',
        process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || ''
    ).catch(() => process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || '');
    return normalizePaymentNetworkMode(configured, paymentProxy);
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

async function getCheckoutBillingConfig(fallbackCountry = 'US') {
    const fallback = String(fallbackCountry || 'US').trim().toUpperCase() || 'US';
    const [configuredCountry, configuredCurrency] = await Promise.all([
        store.getAppConfigValue('checkout_billing_country', fallback).catch(() => fallback),
        store.getAppConfigValue('checkout_billing_currency', '').catch(() => '')
    ]);
    const country = String(configuredCountry || fallback).trim().toUpperCase().replace(/[^A-Z]/g, '').slice(0, 2) || fallback;
    const currency = String(configuredCurrency || '').trim().toUpperCase().replace(/[^A-Z]/g, '').slice(0, 3)
        || currencyForCountry(country);
    return { country, currency };
}

function normalizeCheckoutLinkKind(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (!raw || ['default', 'legacy', 'pay_openai', 'pay-openai', 'stripe', 'stripe_fragment', 'stripe-fragment'].includes(raw)) {
        return '';
    }
    return raw.replace(/[^a-z0-9_-]+/g, '').slice(0, 64);
}

async function getCheckoutLinkKind() {
    const configured = await store.getAppConfigValue(
        'checkout_link_kind',
        process.env.CHECKOUT_LINK_KIND || process.env.PPLUS_CHECKOUT_LINK_KIND || ''
    ).catch(() => process.env.CHECKOUT_LINK_KIND || process.env.PPLUS_CHECKOUT_LINK_KIND || '');
    return normalizeCheckoutLinkKind(configured);
}

async function getPaypalSignupEmailStrategy() {
    const configured = await store.getAppConfigValue(
        'paypal_signup_email_strategy',
        process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY || 'gmail'
    ).catch(() => process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY || 'gmail');
    return normalizePaypalSignupEmailStrategy(configured);
}

async function getBrowserHeadfulEnv() {
    const configured = await store.getAppConfigValue('browser_headful', process.env.HEADFUL || '0')
        .catch(() => process.env.HEADFUL || '0');
    return String(configured || '').trim() === '1' ? '1' : '0';
}

async function generateImapKey(email) {
    const normalizedEmail = String(email || '').trim();
    if (!normalizedEmail) {
        throw new Error('生成 IMAP Key 失败：缺少邮箱');
    }

    let response;
    try {
        response = await axios.post(
            IMAP_ADMIN_EMAIL_API,
            { email: normalizedEmail },
            {
                headers: {
                    ...(await getImapAuthHeaders()),
                    'Content-Type': 'application/json'
                },
                timeout: 30000
            }
        );
    } catch (error) {
        if (error.response && error.response.status === 401) {
            console.error('[IMAP] 生成 Key 鉴权失败 (401)，正在自动刷新 Token 后重试...');
            await forceRefreshImapToken();
            response = await axios.post(
                IMAP_ADMIN_EMAIL_API,
                { email: normalizedEmail },
                {
                    headers: {
                        ...(await getImapAuthHeaders()),
                        'Content-Type': 'application/json'
                    },
                    timeout: 30000
                }
            );
        } else {
            throw error;
        }
    }

    const generatedKey = String(response?.data?.generatedKey || '').trim();
    if (!generatedKey) {
        throw new Error('生成 IMAP Key 失败：接口未返回 generatedKey');
    }

    return generatedKey;
}

async function shouldGenerateAdminImapKey(email, inboxBundle = {}) {
    const source = String(inboxBundle?.emailSource || '').trim().toLowerCase();
    const hasExternalPoolApi = /^https?:\/\//i.test(String(inboxBundle?.poolEmailApiUrl || '').trim());
    if (source === 'inbox' || source === 'cloudmail' || hasExternalPoolApi) {
        return false;
    }

    const domain = String(email || '').split('@').pop().trim().toLowerCase();
    if (!domain) {
        return false;
    }

    let configuredDomain = 'chiyiyi.cloud';
    try {
        configuredDomain = String(await store.getAppConfigValue('random_email_domain', 'chiyiyi.cloud'))
            .trim()
            .replace(/^@/, '')
            .toLowerCase() || 'chiyiyi.cloud';
    } catch (_) {
        configuredDomain = 'chiyiyi.cloud';
    }

    return domain === configuredDomain || domain === 'chiyiyi.cloud';
}

async function injectCloudmailEnvFromConfig(targetEnv, { forceEnabled = false } = {}) {
    const enabled = forceEnabled
        || String(await store.getAppConfigValue('cloudmail_enabled', '0').catch(() => '0')) === '1';
    targetEnv.CLOUDMAIL_ENABLED = enabled ? '1' : '0';
    targetEnv.CLOUDMAIL_BASE_URL = String(await store.getAppConfigValue('cloudmail_base_url', '').catch(() => ''))
        .trim()
        .replace(/\/+$/, '');
    targetEnv.CLOUDMAIL_PUBLIC_TOKEN = String(await store.getAppConfigValue('cloudmail_public_token', '').catch(() => '')).trim();
    targetEnv.CLOUDMAIL_ADMIN_EMAIL = String(await store.getAppConfigValue('cloudmail_admin_email', '').catch(() => '')).trim();
    targetEnv.CLOUDMAIL_ADMIN_PASSWORD = String(await store.getAppConfigValue('cloudmail_admin_password', '').catch(() => ''));
    targetEnv.CLOUDMAIL_DOMAIN = String(await store.getAppConfigValue('cloudmail_domain', '').catch(() => ''))
        .trim()
        .replace(/^@+/, '')
        .toLowerCase();
    targetEnv.CLOUDMAIL_SUBDOMAIN = String(await store.getAppConfigValue('cloudmail_subdomain', '').catch(() => ''))
        .trim()
        .replace(/^@+/, '')
        .toLowerCase();
    return enabled;
}

async function injectPoolMasterImapEnvFromConfig(targetEnv, { forceEnabled = false } = {}) {
    targetEnv.POOL_EMAIL_API_ENABLED = String(await store.getAppConfigValue('pool_email_api_enabled', '1').catch(() => '1')) === '0'
        ? '0'
        : '1';
    targetEnv.PPLUS_EMAIL_API_ROUTER = '1';
    targetEnv.MAIL_ROUTER_FALLBACK_IMAP = '0';
    const enabled = forceEnabled
        || String(await store.getAppConfigValue('pool_email_master_imap_enabled', '0').catch(() => '0')) === '1';
    targetEnv.POOL_EMAIL_MASTER_IMAP_ENABLED = enabled ? '1' : '0';
    targetEnv.POOL_EMAIL_MASTER_IMAP_HOST = String(await store.getAppConfigValue('pool_email_master_imap_host', 'imap.mail.me.com').catch(() => 'imap.mail.me.com'))
        .trim() || 'imap.mail.me.com';
    targetEnv.POOL_EMAIL_MASTER_IMAP_PORT = String(await store.getAppConfigValue('pool_email_master_imap_port', '993').catch(() => '993'))
        .trim() || '993';
    targetEnv.POOL_EMAIL_MASTER_IMAP_USER = String(await store.getAppConfigValue('pool_email_master_imap_user', '').catch(() => ''))
        .trim();
    targetEnv.POOL_EMAIL_MASTER_IMAP_PASSWORD = String(await store.getAppConfigValue('pool_email_master_imap_password', '').catch(() => ''));
    targetEnv.POOL_EMAIL_MASTER_IMAP_FOLDER = String(await store.getAppConfigValue('pool_email_master_imap_folder', 'INBOX').catch(() => 'INBOX'))
        .trim() || 'INBOX';
    targetEnv.POOL_EMAIL_MASTER_IMAP_LATEST_N = String(await store.getAppConfigValue('pool_email_master_imap_latest_n', '120').catch(() => '120'))
        .trim() || '120';
    return enabled && Boolean(targetEnv.POOL_EMAIL_MASTER_IMAP_USER && targetEnv.POOL_EMAIL_MASTER_IMAP_PASSWORD);
}

function injectMailRouterEnv(targetEnv) {
    const port = String(process.env.PORT || '3000').trim() || '3000';
    targetEnv.MAIL_ROUTER_URL = String(process.env.MAIL_ROUTER_URL || `http://127.0.0.1:${port}/internal/mail-router/otp`).trim();
}

function normalizeConfigDomain(raw) {
    return String(raw || '')
        .trim()
        .replace(/^@+/, '')
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/\s+/g, '')
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '');
}

function emailMatchesCloudmailConfig(email, env = process.env) {
    const emailDomain = normalizeConfigDomain(String(email || '').split('@').pop() || '');
    const rootDomain = normalizeConfigDomain(env.CLOUDMAIL_DOMAIN || env.RANDOM_EMAIL_DOMAIN || '');
    let subdomain = normalizeConfigDomain(env.CLOUDMAIL_SUBDOMAIN || '');
    if (rootDomain && subdomain.endsWith(`.${rootDomain}`)) {
        subdomain = subdomain.slice(0, -rootDomain.length - 1);
    }
    const expectedDomain = subdomain && rootDomain ? `${subdomain}.${rootDomain}` : rootDomain;
    return Boolean(emailDomain && expectedDomain && emailDomain === expectedDomain);
}

function getStageProgress(markers, text, fallbackProgress = 0, fallbackMessage = '') {
    const normalized = String(text || '');
    let progress = fallbackProgress;
    let message = fallbackMessage;

    for (const [marker, value, label] of markers) {
        if (normalized.includes(marker) && value >= progress) {
            progress = value;
            message = label || message;
        }
    }

    return { progress, message };
}

function createLineEmitter(handler) {
    let buffer = '';

    return (chunk) => {
        const text = String(chunk || '');
        if (!text) {
            return;
        }

        buffer += text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
            const trimmed = line.trim();
            if (trimmed) {
                handler(trimmed);
            }
        }
    };
}

function isPoolEmailAccountDeactivatedError(error) {
    const text = String(error?.message || error || '').toLowerCase();
    return text.includes('account_deactivated')
        || text.includes('accessdeactivated')
        || text.includes('account deactivated');
}

function isTransientHttpRegistrationNetworkError(error) {
    const text = String(error?.message || error || '');
    return /curl:\s*\(35\)|Recv failure|Connection reset by peer|ECONNRESET|socket hang up|ETIMEDOUT|Operation timed out/i.test(text)
        && /HTTP\s+(注册|登录)|ChatGPT HTTP|Failed to perform|http_register/i.test(text);
}

function isOrderProxyConfigurationError(error) {
    const text = String(error?.message || error || '');
    return text.includes('长链代理地址未配置')
        || text.includes('长链代理地址无效')
        || text.includes('长链代理检查失败')
        || text.includes('长链代理出口国家不是')
        || text.includes('长链代理出口国家无法确认');
}

function withPayPalRecoveryDetails(analysis, diagnostics = {}) {
    const terminalState = diagnostics.terminalState || {};
    const paymentContext = diagnostics.paymentContext || {};
    const recoveryAction = diagnostics.recoveryAction?.action || analysis.recoveryAction || '';
    const actionLabel = describeRecoveryAction(recoveryAction);
    const result = {
        ...analysis,
        paypalTerminalState: terminalState.kind || '',
        paypalTerminalReason: terminalState.reason || '',
        paypalTerminalErrorCode: terminalState.errorCode || '',
        paymentEgressCountry: paymentContext.paymentEgressCountry || '',
        billingCountry: paymentContext.billingCountry || '',
        checkoutBillingCountry: paymentContext.checkoutBillingCountry || '',
        recoveryAction,
        rebuildCheckoutSession: recoveryAction === RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION
            || Boolean(analysis.rebuildCheckoutSession)
    };

    if (actionLabel && !String(result.message || '').includes(actionLabel)) {
        result.message = `${result.message}，下一步${actionLabel}`;
    }

    return result;
}

function analyzeProcessOutput(output, timedOut) {
    const normalized = String(output || '');
    const primaryErrorEvent = getPrimaryActivationErrorEvent(normalized);
    const primaryErrorCode = primaryErrorEvent?.code || '';
    const paypalDiagnostics = getPayPalRecoveryDiagnostics(normalized);
    const reachedPaypal = normalized.includes('[步骤] 正在填写 PayPal 登录邮箱')
        || normalized.includes('正在填写 PayPal 登录邮箱');
    const plusNotActivated = normalized.includes('Plus 未激活')
        || normalized.includes('订阅状态未生效')
        || normalized.includes('未检测到 Plus')
        || normalized.includes('timeout_waiting_paid_subscription')
        || normalized.includes('no_paid_subscription_signal');

    if (primaryErrorCode === ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING) {
        return {
            status: 'retry',
            code: ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING,
            message: 'Checkout 已到终态但 Plus 状态暂未生效，准备重建 checkout session 后复核重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            paymentEnvironmentFailure: true,
            rebuildCheckoutSession: true,
            fastRetry: true
        };
    }

    if (plusNotActivated) {
        return {
            status: 'failed',
            message: '支付回调成功但 Plus 未激活，未计入成功',
            reachedPaypal: true,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (primaryErrorCode === ERROR_CODES.USER_STOPPED) {
        return {
            status: 'failed',
            code: ERROR_CODES.USER_STOPPED,
            message: '任务已停止',
            reachedPaypal,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false,
            userStopped: true
        };
    }

    if (primaryErrorCode === ERROR_CODES.CHECKOUT_NO_ORGANIZATION) {
        return {
            status: 'failed',
            code: ERROR_CODES.CHECKOUT_NO_ORGANIZATION,
            message: 'HTTP 注册账号缺少 OpenAI organization，无法生成支付长链，准备更换账号',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false,
            skipPoolEmailForBatch: true
        };
    }

    if (primaryErrorCode === ERROR_CODES.CHECKOUT_EMPTY_URL) {
        return {
            status: 'retry',
            code: ERROR_CODES.CHECKOUT_EMPTY_URL,
            message: '支付长链生成未返回 URL，准备更换账号/重建 checkout session 重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            rebuildCheckoutSession: true,
            fastRetry: true
        };
    }

    if (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL) {
        return {
            status: 'retry',
            code: ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL,
            message: '短信取码服务返回致命错误，当前手机号本轮跳过并换号重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsProviderFatalFailure: true,
            fastRetry: true
        };
    }

    if (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED) {
        return {
            status: 'retry',
            code: primaryErrorCode,
            message: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
                ? 'PayPal 拒绝当前短信验证码，当前手机号本轮跳过并换号重试'
                : (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
                    ? 'PayPal 要求重新发送短信验证码但页内恢复未完成，当前手机号本轮跳过并换号重试'
                    : (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
                        ? 'PayPal 短信验证码输入后仍停留弹窗，当前手机号本轮跳过并换号重试'
                        : 'PayPal 短信页内换号耗尽，准备重新打开支付会话并换号重试')),
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsRejectedFailure: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED,
            phoneSmsResendRequired: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED,
            phoneSmsModalStuckFailure: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK,
            phoneSmsInlineSwitchExhausted: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED,
            fastRetry: true
        };
    }

    if (primaryErrorCode !== ERROR_CODES.PAYPAL_PROXY_SESSION_BAD
        && isPaymentEnvironmentErrorCode(primaryErrorCode)) {
        const isPayPalBlocked = primaryErrorCode === ERROR_CODES.PAYPAL_DATADOME_CHALLENGE
            || primaryErrorCode === ERROR_CODES.PAYPAL_APPROVE_STUCK
            || primaryErrorCode === ERROR_CODES.PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT
            || primaryErrorCode === ERROR_CODES.PAYPAL_CARD_FORM_TIMEOUT
            || primaryErrorCode === ERROR_CODES.PAYPAL_EMAIL_SUBMISSION_STUCK;
        return {
            status: 'retry',
            code: primaryErrorCode,
            message: primaryErrorCode === ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE
                ? 'Stripe 0 元页未提供 PayPal 支付方式，已快速切换付款环境重试'
                : (primaryErrorCode === ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT
                    ? 'Stripe PayPal 支付方式未成功跳转，已快速切换付款环境重试'
                    : (primaryErrorCode === ERROR_CODES.PAYPAL_DATADOME_CHALLENGE
                        ? 'PayPal DataDome challenge 命中，已快速切换付款环境重试'
                        : 'PayPal 审批/表单阶段卡住，已快速切换付款环境重试')),
            reachedPaypal: reachedPaypal || isPayPalBlocked,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            paypalFormRenderFailure: isPayPalBlocked,
            paymentEnvironmentFailure: true,
            rebuildCheckoutSession: true,
            fastRetry: true
        };
    }

    const success = normalized.includes('PLUS_ACTIVATION_CONFIRMED')
        || normalized.includes('✅ Plus 激活成功');

    if (success) {
        return {
            status: 'success',
            message: '激活成功',
            reachedPaypal: true,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('STRIPE_AMOUNT_PRECHECK_PASSED')) {
        return {
            status: 'success',
            message: 'Stripe 0 元预筛通过',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('注册阶段未拿到预生成支付链接')) {
        return {
            status: 'retry',
            code: ERROR_CODES.CHECKOUT_EMPTY_URL,
            message: '注册阶段未拿到预生成支付链接，准备更换账号重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            fastRetry: true
        };
    }

    if (normalized.includes('长链代理地址未配置')
        || normalized.includes('长链代理地址无效')
        || normalized.includes('长链代理检查失败')
        || normalized.includes('长链代理出口国家不是')
        || normalized.includes('长链代理出口国家无法确认')) {
        return {
            status: 'maintenance',
            message: '长链代理不可用或出口国家不符合要求，请检查长链代理配置',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('金额元素加载超时')
        || normalized.includes('Stripe 页面金额未渲染完成')) {
        return {
            status: 'retry',
            message: 'Stripe 金额元素加载超时，页面未完全渲染，已换支付代理 session 重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('金额校验失败')) {
        return {
            status: 'retry',
            code: 'AMOUNT_VALIDATION_FAILED',
            message: 'Stripe 未确认 0 元订单（长链/优惠券可能失效），将不消耗激活配额并重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            amountValidationFailure: true,
            fastRetry: true
        };
    }

    const noPermissionKeywords = [
        '该账号无激活权限'
    ];
    const isNoPermission = noPermissionKeywords.some((keyword) => normalized.includes(keyword));

    if (isNoPermission) {
        return {
            status: 'failed',
            message: '该账号无激活权限,请更换账号重试',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    const paymentProxyKeywords = [
        'PAYPAL_PROXY_SESSION_BAD',
        'PayPal 支付代理预检失败',
        '浏览器网络/TLS错误',
        'chrome-error://chromewebdata',
        'ERR_SSL_PROTOCOL_ERROR',
        'ERR_TUNNEL_CONNECTION_FAILED',
        'ERR_PROXY_CONNECTION_FAILED',
        'ERR_CONNECTION_CLOSED',
        'ERR_ABORTED',
        'ECONNRESET',
        'socket hang up',
        'apiRequestContext.get',
        '读取 SOCKS 响应超时',
        'SOCKS5 上游握手失败',
        'SOCKS5 上游认证失败',
        'SOCKS5 上游 CONNECT 失败',
        'CONNECT tunnel failed',
        'Received invalid Socks5 initial handshake',
        'invalid socks version',
        'Proxy connection timed out',
        'Array buffer allocation failed',
        'sent an invalid response',
        "This site can't provide a secure connection",
        'This site can’t provide a secure connection',
        'This site cannot provide a secure connection',
        '无法访问此网站',
        '无法提供安全连接',
        '此网站无法提供安全连接',
        '意外终止了连接',
        'This site can’t be reached',
        "This site can't be reached",
        'This site cannot be reached'
    ];
    const isPaymentProxyFailure = paymentProxyKeywords.some((keyword) => normalized.includes(keyword));
    if (isPaymentProxyFailure && (
        normalized.includes('PAYPAL_PROXY_SESSION_BAD')
        || normalized.includes('paypal.com')
        || normalized.includes('paypalobjects.com')
        || normalized.includes('pay.openai.com')
        || normalized.includes('Stripe')
        || normalized.includes('Checkout')
        || normalized.includes('代理')
        || normalized.includes('PROXY')
        || normalized.includes('SOCKS')
        || normalized.includes('CONNECT')
        || normalized.includes('apiRequestContext.get')
    )) {
        return {
            status: 'retry',
            message: '支付代理 session 不稳定，已换新 session 重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('代理认证失败') || normalized.includes('代理响应异常') || normalized.includes('账号余额')) {
        return {
            status: 'failed',
            message: '系统维护中,请联系管理员修复',
            reachedPaypal,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('代理连接失败')) {
        return {
            status: 'maintenance',
            message: '系统维护中,请联系管理员修复',
            reachedPaypal,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    // 注册阶段代理超时（Operation timed out 重复 / 浏览器连接被代理多次关闭）
    // → 当前代理质量差或被该 IP ban，立刻换代理 + 换账号重试
    if (normalized.includes('代理或网络持续超时')
        || normalized.includes('浏览器连接被代理多次关闭')) {
        return {
            status: 'retry',
            message: '当前代理超时严重，已切换代理重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('HTTP 注册未完成')
        || normalized.includes('requires_identity_verification')
        || normalized.includes('missing_chatgpt_session')
        || normalized.includes('HTTP 注册成功但未返回 accessToken')
        || normalized.includes('HTTP register finished but accessToken was not captured')) {
        return {
            status: 'failed',
            message: 'HTTP注册未拿到有效登录态，无法生成支付长链',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('OpenAI 临时错误页恢复超过')) {
        return {
            status: 'failed',
            message: 'OpenAI 临时错误页连续失败，准备更换下一个账号',
            reachedPaypal: false,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    // OpenAI 鉴权服务异常 (auth/error?error=undefined) → 出口 IP 被 OpenAI 风控
    // 立即换 sticky session ID（每次 fork 自动换）+ 换账号重试，不要再傻刷新
    if (normalized.includes('OpenAI 鉴权服务异常')
        || normalized.includes('/auth/error?error=undefined')
        || normalized.includes('chatgpt.com/auth/error')) {
        return {
            status: 'retry',
            message: 'OpenAI 鉴权风控 (auth/error)，换代理 IP 重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('OpenAI 触发摄像头')
        || normalized.includes('Continue on another device')
        || normalized.includes('二维码身份验证')) {
        return {
            status: 'retry',
            message: 'OpenAI 触发摄像头/二维码身份验证，换注册出口重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    // 邮箱池里的邮箱已经被注册过 → 直接换下一个邮箱，不要白等也不要标记为账号失败
    if (normalized.includes('user_already_exists')
        || normalized.includes('该邮箱已被注册')) {
        return {
            status: 'retry',
            message: '邮箱已被注册，自动换下一个邮箱重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    // /about-you 资料校验失败（例如生日格式被前端拒）→ 立即换号重试
    if (normalized.includes('个人资料表单校验失败')
        || normalized.includes("doesn't look right")) {
        return {
            status: 'retry',
            message: '注册资料被前端拒绝，立即换号重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('监测到致命拦截文字')
        || normalized.includes('监测到致命拦截')
        || normalized.includes('You have been blocked')) {
        return {
            status: 'retry',
            message: '监测到致命拦截文字，准备重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('PAYPAL_PHONE_SESSION_REJECTED')) {
        return {
            status: 'retry',
            message: 'PayPal 当前会话连续拒绝多个手机号，已换支付代理 session 重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('PAYPAL_SMS_PROVIDER_FATAL')
        || normalized.includes('查询码错误')
        || normalized.includes('查询码无效')
        || normalized.includes('订单不存在')) {
        return {
            status: 'retry',
            code: ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL,
            message: '短信取码服务返回致命错误，当前手机号本轮跳过并换号重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsProviderFatalFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('PAYPAL_SMS_CODE_REJECTED')
        || normalized.includes('PAYPAL_SMS_RESEND_REQUIRED')
        || normalized.includes('PAYPAL_SMS_MODAL_STUCK')
        || normalized.includes('PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED')) {
        const code = normalized.includes('PAYPAL_SMS_CODE_REJECTED')
            ? ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
            : (normalized.includes('PAYPAL_SMS_RESEND_REQUIRED')
                ? ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
                : (normalized.includes('PAYPAL_SMS_MODAL_STUCK')
                    ? ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
                    : ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED));
        return {
            status: 'retry',
            code,
            message: code === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
                ? 'PayPal 拒绝当前短信验证码，当前手机号本轮跳过并换号重试'
                : (code === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
                    ? 'PayPal 要求重新发送短信验证码但页内恢复未完成，当前手机号本轮跳过并换号重试'
                    : (code === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
                        ? 'PayPal 短信验证码输入后仍停留弹窗，当前手机号本轮跳过并换号重试'
                        : 'PayPal 短信页内换号耗尽，准备重新打开支付会话并换号重试')),
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsRejectedFailure: code === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED,
            phoneSmsResendRequired: code === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED,
            phoneSmsModalStuckFailure: code === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK,
            phoneSmsInlineSwitchExhausted: code === ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED,
            fastRetry: true
        };
    }

    if (normalized.includes('手机号被拒绝或系统拦截')) {
        return {
            status: 'retry',
            message: 'PayPal 拒绝当前手机号，本账号本轮跳过，准备轮询下一个手机号',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            deleteCard: false
        };
    }

    if (normalized.includes('短信API连接失败')) {
        return {
            status: 'retry',
            message: '短信取码 API 连续连接失败，已判定该手机号资源异常，准备报废并换号重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: true,
            deleteCard: false
        };
    }

    if (normalized.includes('PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT')
        || normalized.includes('PayPal hCaptcha invisible/passive 长时间未放行')) {
        return {
            status: 'retry',
            message: 'PayPal passive challenge 未放行，已快速切换付款环境重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            paypalFormRenderFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('PAYPAL_CARD_FORM_TIMEOUT')
        || (
            normalized.includes("locator('#cardNumber')")
            && normalized.includes('Timeout 5000ms exceeded')
        )) {
        return {
            status: 'retry',
            message: 'PayPal 支付表单未渲染，已快速切换付款环境重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            paypalFormRenderFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('PayPal最终确认超时')) {
        return {
            status: 'retry',
            message: 'PayPal 最终确认按钮超时：验证码已输入，本轮不计入接码失败，准备切换付款环境重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true,
            paymentEnvironmentFailure: true,
            rebuildCheckoutSession: true,
            fastRetry: true
        };
    }

    if (normalized.includes('短信验证码超时')
        || normalized.includes('该手机号无验证码')
        || normalized.includes('长时间未收到验证码')) {
        return {
            status: 'retry',
            message: '短信验证码未到：本轮跳过该手机号，暂不作废，准备换号重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsNoCodeFailure: true,
            deleteCard: false
        };
    }

    if (normalized.includes(PAYPAL_ACCOUNT_BLOCKED_MARKER)
        || /Your account is limited/i.test(normalized)) {
        return withPayPalRecoveryDetails({
            status: 'retry',
            message: 'PayPal 账号/会话受限，准备换 PayPal 邮箱并重建 checkout session 后重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            paypalEmailFailure: true,
            rebuildCheckoutSession: true,
            recoveryAction: RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION
        }, paypalDiagnostics);
    }

    if (normalized.includes('银行卡被拒绝')) {
        return withPayPalRecoveryDetails({
            status: 'retry',
            message: '银行卡异常，准备重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: reachedPaypal
        }, paypalDiagnostics);
    }

    if (normalized.includes('支付结果检测失败')) {
        return withPayPalRecoveryDetails({
            status: 'retry',
            message: '支付检测失败，准备重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        }, paypalDiagnostics);
    }

    if (normalized.includes('支付失败 (paypal_generic_error)')) {
        const isCardSpecificPayPalError = normalized.includes('reason=CARD_GENERIC_ERROR')
            || normalized.includes('CARD_GENERIC_ERROR')
            || normalized.includes('Card declined');
        const rebuildCheckoutSession = shouldRebuildCheckoutSession(normalized)
            || !isCardSpecificPayPalError;
        if (normalized.includes(PAYPAL_ACCOUNT_BLOCKED_MARKER)
            || /Your account is limited/i.test(normalized)
            || rebuildCheckoutSession) {
            return withPayPalRecoveryDetails({
                status: 'retry',
                message: 'PayPal 最终审批失败，准备换 PayPal 邮箱并重建 checkout session 后重试',
                reachedPaypal: true,
                shouldRetry: true,
                deletePhone: false,
                deleteCard: false,
                paypalEmailFailure: true,
                rebuildCheckoutSession: true,
                recoveryAction: RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION
            }, paypalDiagnostics);
        }
        return withPayPalRecoveryDetails({
            status: 'retry',
            message: 'PayPal 最终审批失败，当前银行卡已拒绝，准备换银行卡重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: true
        }, paypalDiagnostics);
    }

    if (normalized.includes('支付失败 (stripe_redirect_failed)')
        || normalized.includes('支付失败 (stripe_redirect_canceled)')
        || normalized.includes('支付失败 (paypal_blocked)')) {
        return {
            status: 'retry',
            message: 'PayPal/Stripe 端驳回支付，准备换号重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('PayPal 未渲染创建账户表单')) {
        return {
            status: 'retry',
            message: 'PayPal 仅渲染欢迎页，已多次刷新仍无表单，准备同号重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (!reachedPaypal) {
        // 已进入结账/PayPal 相关流程但未命中「填写 PayPal 登录邮箱」日志时，多为页面慢、iframe、偶发中断——同账号重试往往比直接换号更有效
        const deepCheckoutFlow =
            normalized.includes('Stripe')
            || normalized.includes('pay.openai.com')
            || normalized.includes('Checkout')
            || normalized.includes('[6] PayPal')
            || normalized.includes('PayPal 自动化流程')
            || normalized.includes('触发 PayPal');
        if (deepCheckoutFlow) {
            return {
                status: 'retry',
                message: '已进入支付流程但未检测到 PayPal 登录步骤，准备同账号重试',
                reachedPaypal: false,
                shouldRetry: true,
                deletePhone: false,
                deleteCard: false
            };
        }
        return {
            status: 'failed',
            message: '该账号无激活权限,请更换账号重试',
            reachedPaypal,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (timedOut || normalized.includes('运行时错误')) {
        return {
            status: 'failed',
            message: '激活失败 (超时或运行时错误)',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    return {
        status: 'retry',
        message: '激活失败 (未知原因)，准备重试',
        reachedPaypal,
        shouldRetry: true,
        deletePhone: false,
        deleteCard: false
    };
}

function isOauthAddPhoneError(result) {
    const combinedText = [
        result?.error,
        result?.output,
        result?.analysis?.message
    ].filter(Boolean).join('\n');

    return combinedText.includes(OAUTH_ADD_PHONE_ERROR)
        || combinedText.includes('/add-phone')
        || combinedText.includes('add-phone');
}

function isTransientCandidateActivationError(errorText) {
    const text = String(errorText || '');
    const event = getPrimaryActivationErrorEvent(text);
    if (event?.code && isPaymentEnvironmentErrorCode(event.code)) {
        return true;
    }
    return text.includes('代理 session 连续')
        || text.includes('支付代理 session')
        || text.includes('支付长链生成未返回 URL')
        || text.includes('Stripe PayPal 支付方式未成功跳转')
        || text.includes('Stripe 0 元页未提供 PayPal 支付方式')
        || text.includes('PayPal DataDome challenge')
        || text.includes('PayPal 审批/表单阶段卡住')
        || text.includes('PAYPAL_SMS_PROVIDER_FATAL')
        || text.includes('PAYPAL_SMS_CODE_REJECTED')
        || text.includes('PAYPAL_SMS_RESEND_REQUIRED')
        || text.includes('PAYPAL_SMS_MODAL_STUCK')
        || text.includes('PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED')
        || text.includes('短信验证码未到')
        || text.includes('短信取码服务返回致命错误')
        || text.includes('PayPal 拒绝当前短信验证码');
}

async function runActivationProcess(accessToken, cdk, runtimeAssets, runtimeJobKey = '') {
    const orderProxy = await getOrderProxy();
    const orderProxyExpectedCountry = await getOrderProxyExpectedCountry();
    const paypalPassword = getPaypalPasswordForRun();
    const paypalSignupEmailStrategy = await getPaypalSignupEmailStrategy();
    const paypalSignupEmail = generateUniquePaypalSignupEmail(paypalSignupEmailStrategy);
    const paymentNetworkMode = await getPaymentNetworkMode(runtimeAssets?.proxy || '');
    const activePaymentProxy = paymentNetworkMode === 'proxy' ? runtimeAssets?.proxy || '' : '';
    // Billing address must come from the internal US tax-free whitelist.
    // Card assets may contain dirty address fragments, so only the payer name is reused.
    const billing = await buildBillingFromProxy({
        name: runtimeAssets?.card?.name || process.env.BILLING_NAME,
        country: 'US'
    }, activePaymentProxy);
    const checkoutBilling = await getCheckoutBillingConfig(billing.country);
    const checkoutLinkKind = await getCheckoutLinkKind();
    const browserHeadful = await getBrowserHeadfulEnv();
    // 给 chain 注入任务级 sid，让每个浏览器子进程拿到独立 cliproxy session
    const proxyWithSession = decorateProxyWithSession(
        activePaymentProxy,
        `cdk-${String(cdk || '').slice(0, 16)}-${runtimeJobKey || 'manual'}`
    );
    return runPaymentActivationRunner(
        {
            ...process.env,
            HEADFUL: browserHeadful,
            CHATGPT_TOKEN: accessToken,
            PREBUILT_PAYPAL_URL: runtimeAssets?.prebuiltPayPalUrl || '',
            CDK_CODE: cdk,
            SMS_API_KEY: runtimeAssets?.phone?.key || '',
            BILLING_PHONE: runtimeAssets?.phone?.phone || '',
            PAYMENT_NETWORK_MODE: paymentNetworkMode,
            PROXY: proxyWithSession,
            ORDER_PROXY: orderProxy || '',
            REQUIRE_ORDER_PROXY_COUNTRY: orderProxyExpectedCountry,
            ORDER_PROXY_EXPECT_COUNTRY: orderProxyExpectedCountry,
            PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
            PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
            PAYPAL_PASSWORD: paypalPassword,
            BILLING_EMAIL: paypalSignupEmail,
            CARD_NUMBER: runtimeAssets?.card?.number || '',
            CARD_EXPIRY: runtimeAssets?.card?.expiry || '',
            CARD_CVC: runtimeAssets?.card?.cvc || '',
            BILLING_NAME: billing.name,
            BILLING_ADDRESS: billing.address,
            BILLING_CITY: billing.city,
            BILLING_STATE: billing.state,
            BILLING_ZIP: billing.zip,
            BILLING_COUNTRY: billing.country,
            BILLING_CURRENCY: checkoutBilling.currency || currencyForCountry(billing.country),
            CHECKOUT_BILLING_COUNTRY: checkoutBilling.country,
            CHECKOUT_BILLING_CURRENCY: checkoutBilling.currency,
            CHECKOUT_LINK_KIND: checkoutLinkKind,
            IS_PRODUCT_FLOW: 'true'
        },
        undefined,
        { runtimeJobKey: String(runtimeJobKey || '') }
    );
}

async function runPaymentActivationRunner(env, onLine, options = {}) {
    const mode = await getProductActivationRunnerMode();
    const runtimeJobKey = String(options.runtimeJobKey || '');
    if (mode !== 'fork') {
        runtimeLog.push({
            jobKey: runtimeJobKey,
            level: 'perf',
            source: 'product',
            text: `⏱️ [性能] activation_runner mode=${mode} fallback=fork reason=persistent_worker_not_enabled`
        });
    }
    return runActivationChild(
        path.join(__dirname, 'index.js'),
        [],
        env,
        onLine,
        options
    );
}

async function runActivationChild(scriptPath, args, env, onLine, options = {}) {
    return new Promise((resolve, reject) => {
        const runtimeJobKey = String(options.runtimeJobKey || '');
        const scriptTag = path.basename(scriptPath);
        const stageLabel = (() => {
            if (/register/i.test(scriptTag)) return '注册';
            if (/oauth/i.test(scriptTag)) return '协议';
            if (/index\.js/i.test(scriptTag)) return '结账';
            return '子进程';
        })();
        const child = fork(scriptPath, args, {
            env,
            stdio: ['inherit', 'pipe', 'pipe', 'ipc']
        });
        const childLabel = `${scriptTag}#${child.pid}`;
        const childStartedAt = Date.now();
        child._activationChildLabel = childLabel;
        const unregisterRuntimeChild = registerRuntimeChild(runtimeJobKey, child);
        console.log(`[${stageLabel} Child] Spawned ${childLabel}`);
        runtimeLog.push({
            jobKey: runtimeJobKey,
            level: 'fork',
            source: 'product',
            text: `🚀 [子进程] 启动  ${childLabel}`
        });

        let combinedOutput = '';
        let settled = false;
        let resultPayload = null;
        let childError = null;
        let closeFallbackTimer = null;
        let idleTimer = null;
        let timedOut = false;
        let childExited = false;
        const idleTimeoutMs = Math.max(0, Number(options.idleTimeoutMs) || 0);
        const timeoutErrorMessage = String(options.timeoutErrorMessage || '子进程执行超时');

        const resolveOnce = (value) => {
            if (settled) {
                return;
            }
            settled = true;
            if (closeFallbackTimer) {
                clearTimeout(closeFallbackTimer);
                closeFallbackTimer = null;
            }
            if (idleTimer) {
                clearTimeout(idleTimer);
                idleTimer = null;
            }
            unregisterRuntimeChild();
            resolve(value);
        };

        const rejectOnce = (error) => {
            if (settled) {
                return;
            }
            settled = true;
            if (closeFallbackTimer) {
                clearTimeout(closeFallbackTimer);
                closeFallbackTimer = null;
            }
            if (idleTimer) {
                clearTimeout(idleTimer);
                idleTimer = null;
            }
            unregisterRuntimeChild();
            reject(error);
        };

        const resetIdleTimer = () => {
            if (!idleTimeoutMs || settled) {
                return;
            }
            if (idleTimer) {
                clearTimeout(idleTimer);
            }
            idleTimer = setTimeout(() => {
                if (settled) {
                    return;
                }
                timedOut = true;
                childError = timeoutErrorMessage;
                combinedOutput += `\n[TIMEOUT] ${timeoutErrorMessage}\n`;
                console.warn(`[${stageLabel} Child] ${childLabel} idle timeout, killing child`);
                try {
                    child.kill('SIGKILL');
                } catch (_) { }
            }, idleTimeoutMs);
        };

        const emitStdoutLines = createLineEmitter((line) => {
            runtimeLog.push({
                jobKey: runtimeJobKey,
                level: 'stdout',
                source: `fork/${childLabel}`,
                text: line
            });
            if (onLine) {
                onLine(line, 'stdout');
            }
        });
        const emitStderrLines = createLineEmitter((line) => {
            runtimeLog.push({
                jobKey: runtimeJobKey,
                level: 'stderr',
                source: `fork/${childLabel}`,
                text: line
            });
            if (onLine) {
                onLine(line, 'stderr');
            }
        });

        child.stdout.on('data', (data) => {
            const msg = data.toString();
            combinedOutput += msg;
            console.log(`[${stageLabel}] ${msg}`);
            emitStdoutLines(msg);
            resetIdleTimer();
        });

        child.stderr.on('data', (data) => {
            const msg = data.toString();
            combinedOutput += msg;
            console.error(`[${stageLabel} Error] ${msg}`);
            emitStderrLines(msg);
            resetIdleTimer();
        });

        child.on('message', (msg) => {
            if (!msg || typeof msg !== 'object') {
                return;
            }
            if (msg.type === 'status' && msg.message && process.send) {
                process.send(msg);
            }
            if (msg.type === 'result') {
                resultPayload = msg.result;
                if (closeFallbackTimer) {
                    clearTimeout(closeFallbackTimer);
                }
                closeFallbackTimer = setTimeout(() => {
                    if (childExited || settled) {
                        return;
                    }
                    console.warn(`[${stageLabel} Child] ${childLabel} reported success but did not exit in time, forcing kill`);
                    try {
                        child.kill('SIGKILL');
                    } catch (_) { }
                }, 3000);
            }
            if (msg.type === 'error') {
                childError = msg.message || '子进程执行失败';
            }
            resetIdleTimer();
        });

        child.on('error', (error) => {
            console.error(`[${stageLabel} Child] ${childLabel} process error: ${error.message}`);
            rejectOnce(isRuntimeJobStopped(runtimeJobKey) ? new Error('任务已停止') : error);
        });

        resetIdleTimer();

        child.on('close', (code, signal) => {
            childExited = true;
            const elapsedMs = Date.now() - childStartedAt;
            console.log(`[${stageLabel} Child] Closed ${childLabel} code=${code} signal=${signal || 'none'}`);
            runtimeLog.push({
                jobKey: runtimeJobKey,
                level: 'fork',
                source: 'product',
                text: `🏁 [子进程] 结束  ${childLabel}  code=${code}  signal=${signal || 'none'}  duration=${Math.round(elapsedMs / 1000)}s`
            });
            if (settled) {
                return;
            }
            if (isRuntimeJobStopped(runtimeJobKey)) {
                rejectOnce(new Error('任务已停止'));
                return;
            }
            if (resultPayload) {
                resolveOnce({
                    success: true,
                    analysis: {
                        status: 'success',
                        message: '子进程执行成功',
                        reachedPaypal: false,
                        shouldRetry: false,
                        deletePhone: false,
                        deleteCard: false
                    },
                    output: combinedOutput,
                    result: resultPayload,
                    error: null,
                    timedOut: false
                });
                return;
            }
            const analysis = analyzeProcessOutput(combinedOutput, false);
            resolveOnce({
                success: !timedOut && analysis.status === 'success',
                analysis,
                output: combinedOutput,
                result: resultPayload,
                error: childError,
                timedOut
            });
        });
    });
}

async function runRegistrationProcess(onProgress, runtimeJobKey = '', excludedPoolEmailIds = new Set(), poolRetryAttempt = 1, options = {}) {
    const registrationStartedAt = Date.now();
    let registrationTimingLogged = false;
    let registrationModeForTiming = '';
    let registrationEmailForTiming = '';
    const finishRegistrationTiming = (status, details = {}) => {
        if (registrationTimingLogged) {
            return;
        }
        registrationTimingLogged = true;
        logProductStageTiming(runtimeJobKey, 'registration', registrationStartedAt, {
            status,
            mode: registrationModeForTiming,
            email: registrationEmailForTiming,
            attempt: poolRetryAttempt,
            ...details
        });
    };
    let lastProgress = 5;
    let lastMessage = '正在准备注册账号...';

    let poolSlot = null;
    let poolReservationError = null;
    let poolSlotRejectedReason = '';
    const ownerKey = `reg:${String(runtimeJobKey || '').trim() || `${Date.now()}-${Math.random().toString(36).slice(2, 12)}`}`;

    let emailSource = 'random';
    try {
        emailSource = String(await store.getAppConfigValue('email_source', '')).toLowerCase();
        if (!['random', 'pool', 'inbox', 'cloudmail'].includes(emailSource)) {
            const legacy = String(await store.getAppConfigValue('pool_email_enabled', '0')) === '1';
            emailSource = legacy ? 'pool' : 'random';
        }
    } catch (_) { /* 用默认 */ }

    try {
        if (emailSource === 'pool') {
            poolSlot = await store.reservePoolEmail(ownerKey, excludedPoolEmailIds);
        }
    } catch (err) {
        poolReservationError = err;
        console.warn(`[Registration] 邮箱池预留失败: ${err.message}`);
    }

    const sessionAddonEnabled = String(await store.getAppConfigValue('register_session_addon_mode', '0').catch(() => '0')) === '1';
    const requirePrebuiltPayPalUrl = Boolean(options.requirePrebuiltPayPalUrl);
    const prebuildCheckoutLinkInRegister = requirePrebuiltPayPalUrl
        ? true
        : await getPrebuildCheckoutLinkInRegister();
    const orderProxyExpectedCountry = await getOrderProxyExpectedCountry();
    const registrationMode = String(await store.getAppConfigValue('registration_mode', 'browser').catch(() => 'browser')).toLowerCase() === 'http'
        ? 'http'
        : 'browser';
    registrationModeForTiming = registrationMode;
    const checkoutBilling = await getCheckoutBillingConfig(process.env.BILLING_COUNTRY || 'US');
    const checkoutLinkKind = await getCheckoutLinkKind();
    const paypalSignupEmailStrategy = await getPaypalSignupEmailStrategy();
    const browserHeadful = await getBrowserHeadfulEnv();

    const childEnv = {
        ...process.env,
        HEADFUL: browserHeadful,
        PRECREATE_PAYPAL_URL: prebuildCheckoutLinkInRegister ? '1' : '0',
        REQUIRE_PRECREATE_PAYPAL_URL: requirePrebuiltPayPalUrl ? '1' : '0',
        REGISTER_SESSION_ADDON_MODE: sessionAddonEnabled ? '1' : '0',
        REGISTRATION_MODE: registrationMode,
        REQUIRE_ORDER_PROXY_COUNTRY: orderProxyExpectedCountry,
        ORDER_PROXY_EXPECT_COUNTRY: orderProxyExpectedCountry,
        CHECKOUT_BILLING_COUNTRY: checkoutBilling.country,
        CHECKOUT_BILLING_CURRENCY: checkoutBilling.currency,
        CHECKOUT_LINK_KIND: checkoutLinkKind,
        PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
        PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
        BILLING_COUNTRY: checkoutBilling.country,
        BILLING_CURRENCY: checkoutBilling.currency
    };

    // 邮箱来源标记
    childEnv.EMAIL_SOURCE = emailSource;

    // 自定义随机邮箱域名（注册流程不论是否走 pool 都把它带上，方便子进程后续兼容）
    const randomDomainCfg = String(await store.getAppConfigValue('random_email_domain', 'chiyiyi.cloud'))
        .trim().replace(/^@/, '').toLowerCase() || 'chiyiyi.cloud';
    childEnv.RANDOM_EMAIL_DOMAIN = randomDomainCfg;
    await injectCloudmailEnvFromConfig(childEnv, { forceEnabled: emailSource === 'cloudmail' });
    const poolMasterImapReady = await injectPoolMasterImapEnvFromConfig(childEnv);
    injectMailRouterEnv(childEnv);

    // Inbox 临时邮箱配置（仅 inbox 模式下生效，提前注入避免子进程再查 DB）
    if (emailSource === 'inbox') {
        childEnv.INBOX_API_BASE = String(await store.getAppConfigValue('inbox_api_base', 'https://temp-email-api.jzqkwl.com'))
            .trim().replace(/\/+$/, '') || 'https://temp-email-api.jzqkwl.com';
        childEnv.INBOX_EMAIL_DOMAIN = String(await store.getAppConfigValue('inbox_email_domain', ''))
            .trim().replace(/^@/, '');
        // 多域名：一行一个 / 逗号 / 分号 / 空格分隔，子进程会随机挑一个
        // 过滤掉本进程已知被 API 拒绝的无效域名，避免每次 fork 重复试错
        const inboxDomainsRaw = String(await store.getAppConfigValue('inbox_email_domains', '')).trim();
        if (inboxDomainsRaw) {
            const all = inboxDomainsRaw.split(/[\n,;\s]+/).map((d) => d.trim().replace(/^@/, '').toLowerCase()).filter(Boolean);
            const valid = all.filter((d) => !INBOX_DOMAIN_BLACKLIST.has(d));
            if (valid.length > 0) {
                childEnv.INBOX_EMAIL_DOMAINS = valid.join('\n');
                if (valid.length < all.length) {
                    const skipped = all.filter((d) => INBOX_DOMAIN_BLACKLIST.has(d));
                    console.log(`📨 [Inbox] 跳过已黑名单域名: ${skipped.join(', ')}（剩余 ${valid.length} 个）`);
                }
            }
            // 全黑了就不传 INBOX_EMAIL_DOMAINS，子进程会退到单域名 / API 默认
        }
    }

    const poolSlotPassword = String(poolSlot?.password || '').trim();
    const poolSlotHasApiUrl = /^https?:\/\//i.test(poolSlotPassword);
    const poolEmailApiReady = childEnv.POOL_EMAIL_API_ENABLED !== '0' && poolSlotHasApiUrl;
    const poolSlotHasDirectCredential = Boolean(poolSlotPassword && !poolSlotHasApiUrl);
    const poolMasterRouterReady = poolMasterImapReady && Boolean(childEnv.MAIL_ROUTER_URL);
    const poolSlotExistingPasswordMfaReady = Boolean(
        poolSlot?.registered
        && String(poolSlot?.motherPassword || '').trim()
        && String(poolSlot?.motherMfaLink || '').trim()
    );
    const poolSlotUsableForRegistration = registrationMode === 'http'
        ? (poolEmailApiReady || poolMasterRouterReady || poolSlotExistingPasswordMfaReady)
        : (poolMasterRouterReady || poolEmailApiReady || Boolean(poolSlot?.refreshToken) || poolSlotHasDirectCredential);

    if (poolSlot && poolSlot.email && poolSlotUsableForRegistration) {
        childEnv.POOL_EMAIL_ID = String(poolSlot.id);
        childEnv.POOL_EMAIL = poolSlot.email;
        childEnv.POOL_EMAIL_PASSWORD = poolSlot.password || '';
        childEnv.POOL_EMAIL_CLIENT_ID = poolSlot.clientId || '';
        childEnv.POOL_EMAIL_REFRESH_TOKEN = poolSlot.refreshToken || '';
        childEnv.POOL_EMAIL_REGISTERED = poolSlot.registered ? '1' : '0';
        childEnv.POOL_EMAIL_MOTHER_PASSWORD = poolSlot.motherPassword || '';
        childEnv.POOL_EMAIL_MOTHER_MFA_LINK = poolSlot.motherMfaLink || '';
        childEnv.OPENAI_ACCOUNT_PASSWORD = poolSlot.motherPassword || '';
        childEnv.OPENAI_ACCOUNT_MFA_LINK = poolSlot.motherMfaLink || '';
        childEnv.POOL_EMAIL_IMAP_HOST = String(await store.getAppConfigValue('pool_email_imap_host', 'outlook.office365.com')).trim() || 'outlook.office365.com';
        childEnv.POOL_EMAIL_INCLUDE_JUNK = String(await store.getAppConfigValue('pool_email_include_junk', '1')) === '1' ? '1' : '0';
    } else if (poolSlot?.id) {
        poolSlotRejectedReason = registrationMode === 'http'
            ? 'HTTP 注册邮箱池需要邮箱 API URL，或开启主邮箱 IMAP + mail-router；已注册登录则需要 mother_password + mother_mfa_link'
            : '邮箱池账号缺少可用收信凭证';
        await store.releasePoolEmailReservation(poolSlot.id).catch(() => { });
        poolSlot = null;
    }

    try {
        if (emailSource === 'pool' && (!childEnv.POOL_EMAIL_ID || !childEnv.POOL_EMAIL)) {
            const diagnostics = await getPoolEmailReservationDiagnosticText(excludedPoolEmailIds);
            const baseMessage = poolReservationError
                ? `邮箱池预留失败：${poolReservationError.message || poolReservationError}`
                : (poolSlotRejectedReason || '邮箱池没有可预留邮箱（按生产过滤条件）');
            const message = diagnostics ? `${baseMessage}；${diagnostics}` : baseMessage;
            console.warn(`[Registration] ${message}`);
            onProgress({ progress: 5, message: baseMessage });
            throw new Error(message);
        }

        const registerScript = registrationMode === 'http' ? 'register_http_openai.js' : 'register_openai.js';
        if (registrationMode === 'http') {
            console.log('[Registration] 已选择 HTTP 注册模式，本轮不会启动注册浏览器。');
        }
        const result = await runActivationChild(path.join(__dirname, registerScript), [], childEnv, (line) => {
            // 捕获子进程打印的"被服务端拒绝，跳过"日志，把无效域名加入进程级黑名单
            // 这样下次 fork 直接不传它，避免每次 fork 重复试错
            const m = String(line || '').match(/\[Inbox\] 域名 @([^\s]+) 被服务端拒绝/);
            if (m && m[1]) {
                const dead = m[1].trim().toLowerCase();
                if (dead && !INBOX_DOMAIN_BLACKLIST.has(dead)) {
                    INBOX_DOMAIN_BLACKLIST.add(dead);
                    console.warn(`🚫 [Inbox] 域名 ${dead} 已加入进程级黑名单，后续 fork 不再尝试`);
                }
            }
            const parsed = getStageProgress(REGISTRATION_PROGRESS_MARKERS, line, lastProgress, lastMessage);
            if (parsed.progress > lastProgress || parsed.message !== lastMessage) {
                lastProgress = parsed.progress;
                lastMessage = parsed.message;
                onProgress({ progress: lastProgress, message: lastMessage });
            }
        }, {
            idleTimeoutMs: CONFIG.CHILD_IDLE_TIMEOUT_MS,
            timeoutErrorMessage: '注册阶段超过 60 秒无打印，已终止并准备重试',
            runtimeJobKey: String(runtimeJobKey || '')
        });

        if (!result.result || !result.result.email || !result.result.accessToken) {
            throw new Error(result.error || '注册流程未返回有效账号信息');
        }
        registrationEmailForTiming = result.result.email;

        if ((childEnv.PRECREATE_PAYPAL_URL === '1' || childEnv.REQUIRE_PRECREATE_PAYPAL_URL === '1')
            && !String(result.result.prebuiltPayPalUrl || '').trim()) {
            throw new Error('注册阶段未拿到预生成支付链接，已停止本账号激活并准备重新注册');
        }

        onProgress({
            progress: 20,
            message: result.result.prebuiltPayPalUrl
                ? `账号注册成功: ${result.result.email}，支付链接已预生成，准备开始激活...`
                : `账号注册成功: ${result.result.email}，准备开始激活...`
        });
        finishRegistrationTiming('success', {
            prebuiltPayUrl: result.result.prebuiltPayPalUrl ? 'yes' : 'no',
            poolEmailId: poolSlot?.id || result.result.poolEmailId || 0
        });
        return {
            ...result.result,
            poolEmailId: poolSlot?.id || result.result.poolEmailId || 0,
            poolEmail: poolSlot?.email || result.result.poolEmail || '',
            poolEmailRegistered: Boolean(poolSlot?.registered)
        };
    } catch (error) {
        finishRegistrationTiming('failed', {
            reason: String(error?.message || error || '').slice(0, 120)
        });
        const poolEmailDeactivated = isPoolEmailAccountDeactivatedError(error);
        const transientRegisterNetworkError = isTransientHttpRegistrationNetworkError(error);
        const registrationErrorCode = getPrimaryActivationErrorEvent(error?.message || error)?.code || '';
        if (poolSlot?.id) {
            if (poolEmailDeactivated) {
                excludedPoolEmailIds.add(Number(poolSlot.id));
                await store.deactivatePoolEmail(poolSlot.id).catch((deactivateError) => {
                    console.warn(`[Registration] 禁用停用邮箱失败 id=${poolSlot.id}: ${deactivateError.message}`);
                });
                console.warn(`[Registration] 邮箱池账号已被 OpenAI 停用，已禁用 id=${poolSlot.id} email=${poolSlot.email}`);
                onProgress({
                    progress: 6,
                    message: `邮箱 ${poolSlot.email} 已被 OpenAI 停用，已从邮箱池禁用，准备换下一个邮箱...`
                });
            } else if (transientRegisterNetworkError || registrationErrorCode === ERROR_CODES.CHECKOUT_EMPTY_URL) {
                console.warn(`[Registration] HTTP 登录/注册网络瞬断，保留邮箱池 id=${poolSlot.id} email=${poolSlot.email}，将重试同一邮箱`);
                await store.releasePoolEmailReservation(poolSlot.id).catch(() => { });
            } else if (isOrderProxyConfigurationError(error)) {
                console.warn(`[Registration] 长链代理配置错误，保留邮箱池 id=${poolSlot.id} email=${poolSlot.email}，请修复长链代理后重试`);
                await store.releasePoolEmailReservation(poolSlot.id).catch(() => { });
            } else {
                excludedPoolEmailIds.add(Number(poolSlot.id));
                const failureText = String(error?.message || error || '').slice(0, 255);
                console.warn(`[Registration] 本轮邮箱池注册失败，已记录失败并跳过 id=${poolSlot.id} email=${poolSlot.email}: ${failureText}`);
                await store.markPoolEmailRegistrationFailure({
                    id: poolSlot.id,
                    error: failureText
                }).catch(async (markError) => {
                    console.warn(`[Registration] 记录邮箱池注册失败失败 id=${poolSlot.id}: ${markError.message}`);
                    await store.releasePoolEmailReservation(poolSlot.id).catch(() => { });
                });
            }
        }

        if (emailSource === 'pool'
            && (poolEmailDeactivated || transientRegisterNetworkError)
            && poolRetryAttempt < CONFIG.MAX_POOL_EMAIL_REGISTRATION_RETRIES) {
            const reasonMessage = poolEmailDeactivated
                ? '邮箱账号已停用'
                : 'HTTP 登录/注册网络瞬断，保留当前邮箱重试';
            console.warn(`[Registration] ${reasonMessage} (${poolRetryAttempt + 1}/${CONFIG.MAX_POOL_EMAIL_REGISTRATION_RETRIES})`);
            onProgress({
                progress: 6,
                message: `${reasonMessage} (${poolRetryAttempt + 1}/${CONFIG.MAX_POOL_EMAIL_REGISTRATION_RETRIES})...`
            });
            await sleep(transientRegisterNetworkError ? 1500 : 500);
            throwIfRuntimeJobStopped(runtimeJobKey);
            return runRegistrationProcess(onProgress, runtimeJobKey, excludedPoolEmailIds, poolRetryAttempt + 1, options);
        }
        throw error;
    }
}

async function runProtocolProcess(email, onProgress, runtimeJobKey = '', inboxBundle = {}, options = {}) {
    const protocolStartedAt = Date.now();
    let lastError = '';

    let randomDomainCfg = 'chiyiyi.cloud';
    try {
        randomDomainCfg = String(await store.getAppConfigValue('random_email_domain', 'chiyiyi.cloud'))
            .trim().replace(/^@/, '').toLowerCase() || 'chiyiyi.cloud';
    } catch (_) { /* 忽略，使用默认 */ }
    const protocolEnv = {
        ...process.env,
        HEADFUL: await getBrowserHeadfulEnv(),
        ...buildProtocolWorkerIsolationEnv(runtimeJobKey, options),
        RANDOM_EMAIL_DOMAIN: randomDomainCfg
    };
    await injectCloudmailEnvFromConfig(protocolEnv, {
        forceEnabled: String(inboxBundle?.emailSource || '').toLowerCase() === 'cloudmail'
    });
    if (await injectPoolMasterImapEnvFromConfig(protocolEnv)) {
        injectMailRouterEnv(protocolEnv);
    }
    if (!inboxBundle.emailSource && protocolEnv.CLOUDMAIL_ENABLED === '1' && emailMatchesCloudmailConfig(email, protocolEnv)) {
        protocolEnv.EMAIL_SOURCE = 'cloudmail';
    }
    // 把注册阶段的邮箱后端凭证透传给 oauth_login，让它用同一个 API 拿 OAuth 验证码
    if (inboxBundle.emailSource) {
        protocolEnv.EMAIL_SOURCE = inboxBundle.emailSource;
    }
    if (inboxBundle.inboxJwt) {
        protocolEnv.INBOX_JWT = inboxBundle.inboxJwt;
    }
    if (inboxBundle.inboxApiBase) {
        protocolEnv.INBOX_API_BASE = inboxBundle.inboxApiBase;
    }
    if (inboxBundle.poolEmailApiUrl) {
        protocolEnv.POOL_EMAIL_API_URL = inboxBundle.poolEmailApiUrl;
    }

    for (let attempt = 1; attempt <= CONFIG.MAX_PROTOCOL_RETRIES; attempt += 1) {
        throwIfRuntimeJobStopped(runtimeJobKey);
        const protocolAttemptStartedAt = Date.now();
        let lastProgress = 85;
        let lastMessage = attempt === 1
            ? 'Plus 开通成功，准备提取协议...'
            : `协议提取第 ${attempt} 次重试中...`;

        onProgress({
            progress: 85,
            message: attempt === 1 ? lastMessage : `协议提取超时或失败，正在进行第 ${attempt} 次尝试...`
        });

        const result = await runActivationChild(path.join(__dirname, 'oauth_login.js'), [email], protocolEnv, (line) => {
            const parsed = getStageProgress(PROTOCOL_PROGRESS_MARKERS, line, lastProgress, lastMessage);
            if (parsed.progress > lastProgress || parsed.message !== lastMessage) {
                lastProgress = parsed.progress;
                lastMessage = parsed.message;
                onProgress({ progress: lastProgress, message: lastMessage });
            }
        }, {
            idleTimeoutMs: CONFIG.CHILD_IDLE_TIMEOUT_MS,
            timeoutErrorMessage: '协议提取阶段超过 60 秒无打印，已终止并准备重试',
            runtimeJobKey: String(runtimeJobKey || '')
        });
        throwIfRuntimeJobStopped(runtimeJobKey);

        if (result.result) {
            const fileName = result.result.fileName || result.result.sub2apiFile || '';
            const filePath = result.result.filePath || result.result.sub2apiPath || '';
            if (fileName && filePath) {
                logProductStageTiming(runtimeJobKey, 'protocol', protocolStartedAt, {
                    status: 'success',
                    email,
                    attempt,
                    attemptMs: Date.now() - protocolAttemptStartedAt
                });
                return {
                    ...result.result,
                    fileName,
                    filePath,
                    sub2apiFile: result.result.sub2apiFile || fileName,
                    sub2apiPath: result.result.sub2apiPath || filePath
                };
            }
        }

        lastError = result.error || '协议提取未返回有效结果';
        if (isOauthAddPhoneError(result)) {
            logProductStageTiming(runtimeJobKey, 'protocol', protocolStartedAt, {
                status: 'failed',
                email,
                attempt,
                reason: OAUTH_ADD_PHONE_ERROR
            });
            throw new Error(`${OAUTH_ADD_PHONE_ERROR}，需要重新注册账号`);
        }

        if (attempt < CONFIG.MAX_PROTOCOL_RETRIES) {
            onProgress({
                progress: 85,
                message: `协议提取失败，正在重试 (${attempt}/${CONFIG.MAX_PROTOCOL_RETRIES})...`
            });
            await sleep(computeBackoffMs(attempt));
            throwIfRuntimeJobStopped(runtimeJobKey);
        }
    }

    logProductStageTiming(runtimeJobKey, 'protocol', protocolStartedAt, {
        status: 'failed',
        email,
        attempts: CONFIG.MAX_PROTOCOL_RETRIES,
        reason: String(lastError || '').slice(0, 120)
    });
    throw new Error(lastError || `协议提取失败，已超过 ${CONFIG.MAX_PROTOCOL_RETRIES} 次重试`);
}

async function startProductCreation(cdk, progressCallback, options = {}) {
    let accountAttempt = 0;
    let lastAccountError = '';
    let topupFailureCount = 0;
    const skippedPoolEmailIds = options.excludedPoolEmailIds instanceof Set
        ? options.excludedPoolEmailIds
        : new Set(Array.isArray(options.excludedPoolEmailIds) ? options.excludedPoolEmailIds : []);
    const transientCandidateExcludedIds = new Set();
    const runtimeJobKey = String(options.jobKey || '');
    const maxAccountRetries = Math.max(1, Number(options.maxAccountRetries || CONFIG.MAX_ACCOUNT_RETRIES));
    const maxActivationRetriesPerAccount = Math.max(1, Number(options.maxActivationRetriesPerAccount || CONFIG.MAX_ACT_RETRIES_PER_ACCOUNT));
    if (runtimeJobKey) {
        stoppedRuntimeJobKeys.delete(runtimeJobKey);
    }
    const ownerKey = `prod:${cdk || 'admin'}:${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    runtimeLog.push({
        jobKey: runtimeJobKey,
        level: 'product',
        source: 'product',
        text: `🎬 [成品流程] 开始  CDK = ${cdk || '(后台批量)'}`
    });

    while (accountAttempt < maxAccountRetries) {
        throwIfRuntimeJobStopped(runtimeJobKey);
        accountAttempt += 1;
        progressCallback({
            progress: 5,
            message: `正在尝试注册第 ${accountAttempt} 个账号...`
        });

        let activePoolEmailId = 0;
        let poolEmailFinalized = false;
        let activeCandidateId = 0;
        let candidateFinalized = false;
        let currentAccountFromCandidate = false;
        let lastPoolEmailTouchAt = 0;
        const touchActivePoolEmailReservation = (force = false) => {
            if (!activePoolEmailId) {
                return Promise.resolve();
            }
            const now = Date.now();
            if (!force && now - lastPoolEmailTouchAt < 60 * 1000) {
                return Promise.resolve();
            }
            lastPoolEmailTouchAt = now;
            return store.touchPoolEmailReservation(activePoolEmailId, `${ownerKey}:pool-email`)
                .catch((error) => {
                    console.warn(`[Product] refresh pool email lock failed id=${activePoolEmailId}: ${error.message}`);
                });
        };

        try {
            console.log(`[Product] Attempt ${accountAttempt}: Registering...`);
            let regResult = null;
            if (await getProductCandidatePoolEnabled()) {
                const candidate = await store.reserveProductAccountCandidate(`${ownerKey}:candidate:${accountAttempt}`, {
                    excludedCandidateIds: [...transientCandidateExcludedIds]
                }).catch((error) => {
                    console.warn(`[Product] reserve product account candidate failed: ${error.message}`);
                    return null;
                });
                if (candidate?.email && candidate.accessToken) {
                    activeCandidateId = Number(candidate.id || 0);
                    currentAccountFromCandidate = true;
                    let candidateSessionData = {};
                    if (candidate.sessionJson) {
                        try {
                            candidateSessionData = JSON.parse(candidate.sessionJson);
                        } catch (_) {
                            candidateSessionData = {};
                        }
                    }
                    regResult = {
                        email: candidate.email,
                        password: candidate.password || '',
                        accessToken: candidate.accessToken,
                        sessionData: candidateSessionData,
                        sessionArtifactPath: candidate.sessionArtifactPath || '',
                        prebuiltPayPalUrl: candidate.prebuiltPayPalUrl,
                        emailSource: candidate.emailSource,
                        inboxJwt: candidate.inboxJwt,
                        inboxApiBase: candidate.inboxApiBase,
                        poolEmailApiUrl: candidate.poolEmailApiUrl,
                        cloudmailEnabled: candidate.cloudmailEnabled,
                        poolEmailId: candidate.poolEmailId,
                        poolEmail: candidate.poolEmail,
                        poolEmailRegistered: true
                    };
                    logProductStageTiming(runtimeJobKey, 'candidate_reserve', Date.now(), {
                        status: 'hit',
                        email: candidate.email,
                        candidateId: activeCandidateId
                    });
                    progressCallback({
                        progress: 20,
                        message: `已使用预备候选账号: ${candidate.email}，准备开始激活...`
                    });
                }
            }
            if (!regResult) {
                regResult = await runRegistrationProcess((payload) => {
                    progressCallback(payload);
                }, runtimeJobKey, skippedPoolEmailIds);
            }
            throwIfRuntimeJobStopped(runtimeJobKey);
            const { email, accessToken } = regResult;
            activePoolEmailId = currentAccountFromCandidate ? 0 : Number(regResult.poolEmailId || 0);
            await touchActivePoolEmailReservation(true);
            let currentPrebuiltPayPalUrl = String(regResult.prebuiltPayPalUrl || '').trim();
            let checkoutSessionRebuildCount = 0;
            const skipCurrentPoolEmailForBatch = (reason) => {
                if (currentAccountFromCandidate || !regResult.poolEmailId) {
                    return;
                }
                skippedPoolEmailIds.add(Number(regResult.poolEmailId));
                console.warn(
                    `[Product] Account ${email}: ${reason}，本批任务内跳过邮箱池 id=${regResult.poolEmailId}`
                );
            };
            const activationAttemptLimit = Math.min(
                maxActivationRetriesPerAccount,
                CONFIG.MAX_PREBUILT_ACTIVATION_ATTEMPTS
            );
            // 注册阶段建立的邮箱后端凭证，要带给 oauth_login 用同一套 API 取 OAuth 验证码
            const inboxBundle = {
                emailSource: regResult.emailSource || '',
                inboxJwt: regResult.inboxJwt || '',
                inboxApiBase: regResult.inboxApiBase || '',
                poolEmailApiUrl: regResult.poolEmailApiUrl || '',
                cloudmailEnabled: Boolean(regResult.cloudmailEnabled)
            };

            let activationAttempt = 0;
            // 代理 session 失败软上限：避免代理一直挂时无限重试烧资源
            // 不消耗 activationAttempt 配额，但累计超过阈值后抛弃账号
            let proxySessionFailureCount = 0;
            const MAX_PROXY_SESSION_FAILURES_PER_ACCOUNT = 8;
            let amountValidationFailureCount = 0;
            const MAX_AMOUNT_VALIDATION_FAILURES_PER_ACCOUNT = Math.max(
                2,
                Number(process.env.MAX_AMOUNT_VALIDATION_FAILURES_PER_ACCOUNT || 2) || 2
            );
            const excludedPhoneAssetIds = new Set();
            const excludedCardAssetIds = new Set();

            while (activationAttempt < activationAttemptLimit) {
                throwIfRuntimeJobStopped(runtimeJobKey);
                activationAttempt += 1;
                await touchActivePoolEmailReservation(true);
                // 排队等待真正可用的资产，最多等 5 分钟。
                let runtimeAssets = null;
                const reserveDeadline = Date.now() + 5 * 60 * 1000;
                while (Date.now() < reserveDeadline) {
                    throwIfRuntimeJobStopped(runtimeJobKey);
                    runtimeAssets = await store.reserveRuntimeAssets(`${ownerKey}:${email}:${activationAttempt}`, {
                        excludedPhoneAssetIds: [...excludedPhoneAssetIds],
                        excludedCardAssetIds: [...excludedCardAssetIds]
                    });
                    const reservedPaymentNetworkMode = await getPaymentNetworkMode(runtimeAssets.proxy || '');
                    const paymentProxyReady = reservedPaymentNetworkMode !== 'proxy' || Boolean(runtimeAssets.proxy);
                    if (runtimeAssets.available
                        && runtimeAssets.phone.phone
                        && runtimeAssets.phone.phone !== '未配置'
                        && runtimeAssets.card.number
                        && paymentProxyReady) {
                        break;
                    }
                    // 没抢到就先把已抢到的退掉，然后等
                    await store.releaseRuntimeAssets({
                        phoneAssetId: runtimeAssets.phoneAssetId,
                        cardAssetId: runtimeAssets.cardAssetId
                    });
                    runtimeAssets = null;
                    progressCallback({
                        progress: 30,
                        message: paymentProxyReady
                            ? '资产池暂时被占用，正在排队等待空闲手机号/银行卡...'
                            : '支付代理均处于冷却期，正在等待可用付款环境...'
                    });
                    await sleep(CONFIG.ASSET_RESERVE_RETRY_MS);
                    throwIfRuntimeJobStopped(runtimeJobKey);
                }

                if (!runtimeAssets) {
                    // 不是真的"系统维护"，是手机号/银行卡资产被同时占满
                    throw new Error('资产池枯竭：等待 5 分钟仍无空闲手机号/银行卡，请扩容资产池或降低并发');
                }

                const cardNumber = String(runtimeAssets.card.number || '').trim();
                const cardLast4 = cardNumber.slice(-4);
                const cardExpiry = runtimeAssets.card.expiry || '';
                const paypalSignupEmailStrategy = await getPaypalSignupEmailStrategy();
                const paypalSignupEmail = generateUniquePaypalSignupEmail(paypalSignupEmailStrategy);
                const paymentNetworkMode = await getPaymentNetworkMode(runtimeAssets.proxy || '');
                const activePaymentProxy = paymentNetworkMode === 'proxy' ? runtimeAssets.proxy || '' : '';
                console.log(`[Product] Account ${email} - Activation Attempt ${activationAttempt}/${activationAttemptLimit}...`);
                console.log(
                    `[Product] Account ${email} - Using phone=${runtimeAssets.phone.phone} cardNumber=${cardNumber} paypalEmail=${paypalSignupEmail} paymentNetwork=${paymentNetworkMode} proxy=${activePaymentProxy ? 'yes' : 'no'}`
                );

                progressCallback({
                    progress: 34,
                    message: `正在激活账号，手机号 ${runtimeAssets.phone.phone}，银行卡号 ${cardNumber}...`,
                    phone: runtimeAssets.phone.phone,
                    cardNumber,
                    cardLast4,
                    cardExpiry,
                    accountAttempt,
                    activationAttempt,
                    activationAttemptLimit
                });

                let activationResult;
                let analysis;
                const paymentActivationStartedAt = Date.now();
                try {
                    throwIfRuntimeJobStopped(runtimeJobKey);
                    const orderProxy = await getOrderProxy();
                    const orderProxyExpectedCountry = await getOrderProxyExpectedCountry();
                    const prebuildCheckoutLinkInRegister = await getPrebuildCheckoutLinkInRegister();
                    const paypalPassword = getPaypalPasswordForRun();
                    // Billing address must come from the internal US tax-free whitelist.
                    // Card assets may contain dirty address fragments, so only the payer name is reused.
                    const billing = await buildBillingFromProxy({
                        name: runtimeAssets?.card?.name || process.env.BILLING_NAME,
                        country: 'US'
                    }, activePaymentProxy);
                    const checkoutBilling = await getCheckoutBillingConfig(billing.country);
                    const checkoutLinkKind = await getCheckoutLinkKind();
                    const browserHeadful = await getBrowserHeadfulEnv();
                    const requireCurrentPrebuiltPayPalUrl = prebuildCheckoutLinkInRegister && Boolean(currentPrebuiltPayPalUrl);
                    let activationProgress = 34;
                    let activationMessage = `正在激活账号，手机号 ${runtimeAssets.phone.phone}，银行卡号 ${cardNumber}...`;
                    const paymentProxySessionId = `${email}_${activationAttempt}_${proxySessionFailureCount}`;
                    activationResult = await runPaymentActivationRunner(
                        {
                            ...process.env,
                            HEADFUL: browserHeadful,
                            CHATGPT_TOKEN: accessToken,
                            PREBUILT_PAYPAL_URL: currentPrebuiltPayPalUrl,
                            REQUIRE_PREBUILT_PAYPAL_URL: requireCurrentPrebuiltPayPalUrl ? '1' : '0',
                            CDK_CODE: cdk,
                            SMS_API_KEY: runtimeAssets?.phone?.key || '',
                            BILLING_PHONE: runtimeAssets?.phone?.phone || '',
                            PHONE_ASSET_ID: String(runtimeAssets?.phoneAssetId || ''),
                            PHONE_EXCLUDED_ASSET_IDS: [...excludedPhoneAssetIds].join(','),
                            PHONE_SWITCH_OWNER_KEY: `${ownerKey}:${email}:phone-swap`,
                            RUNTIME_JOB_KEY: runtimeJobKey,
                            PAYMENT_NETWORK_MODE: paymentNetworkMode,
                            REQUIRE_PAYMENT_PROXY_COUNTRY: 'US',
                            PAYPAL_INLINE_PHONE_SWITCH_LIMIT: String(Math.max(1, Number(process.env.PAYPAL_INLINE_PHONE_SWITCH_LIMIT || 20) || 20)),
                            PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD: String(Math.max(1, Number(process.env.PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD || 10) || 10)),
                            // 支付阶段必须和 JP 长链阶段分离：每次 PayPal 会话风控重试都换新的 sticky session。
                            PROXY: paymentNetworkMode === 'proxy'
                                ? decorateProxyWithSession(activePaymentProxy, paymentProxySessionId)
                                : '',
                            ORDER_PROXY: orderProxy || '',
                            REQUIRE_ORDER_PROXY_COUNTRY: orderProxyExpectedCountry,
                            ORDER_PROXY_EXPECT_COUNTRY: orderProxyExpectedCountry,
                            PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
                            PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
                            PAYPAL_PASSWORD: paypalPassword,
                            BILLING_EMAIL: paypalSignupEmail,
                            CARD_NUMBER: runtimeAssets?.card?.number || '',
                            CARD_EXPIRY: runtimeAssets?.card?.expiry || '',
                            CARD_CVC: runtimeAssets?.card?.cvc || '',
                            BILLING_NAME: billing.name,
                            BILLING_ADDRESS: billing.address,
                            BILLING_CITY: billing.city,
                            BILLING_STATE: billing.state,
                            BILLING_ZIP: billing.zip,
                            BILLING_COUNTRY: billing.country,
                            BILLING_CURRENCY: checkoutBilling.currency || currencyForCountry(billing.country),
                            CHECKOUT_BILLING_COUNTRY: checkoutBilling.country,
                            CHECKOUT_BILLING_CURRENCY: checkoutBilling.currency,
                            CHECKOUT_LINK_KIND: checkoutLinkKind,
                            IS_PRODUCT_FLOW: 'true'
                        },
                        (line) => {
                            touchActivePoolEmailReservation(false);
                            const phoneSwitchMatch = String(line || '').match(/PHONE_ASSET_SWITCHED\s+phone=(.*?)\s+phoneAssetId=(\d+)(?:\s+reason=([^\s]+))?/);
                            if (phoneSwitchMatch) {
                                const previousPhoneAssetId = runtimeAssets.phoneAssetId;
                                if (previousPhoneAssetId) {
                                    excludedPhoneAssetIds.add(Number(previousPhoneAssetId));
                                }
                                runtimeAssets.phoneAssetId = Number(phoneSwitchMatch[2]);
                                runtimeAssets.phone.phone = String(phoneSwitchMatch[1] || '').trim();
                                progressCallback({
                                    progress: activationProgress,
                                    message: `PayPal 当前页面已切换手机号 ${runtimeAssets.phone.phone}...`,
                                    phone: runtimeAssets.phone.phone,
                                    cardNumber,
                                    cardLast4,
                                    cardExpiry,
                                    accountAttempt,
                                    activationAttempt,
                                    activationAttemptLimit
                                });
                            }
                            const parsed = getStageProgress(ACTIVATION_PROGRESS_MARKERS, line, activationProgress, activationMessage);
                            if (parsed.progress > activationProgress || parsed.message !== activationMessage) {
                                activationProgress = parsed.progress;
                                activationMessage = parsed.message;
                                progressCallback({
                                    progress: activationProgress,
                                    message: activationMessage,
                                    phone: runtimeAssets.phone.phone,
                                    cardNumber,
                                    cardLast4,
                                    cardExpiry,
                                    accountAttempt,
                                    activationAttempt,
                                    activationAttemptLimit
                                });
                            }
                        },
                        { runtimeJobKey }
                    );
                    throwIfRuntimeJobStopped(runtimeJobKey);
                    analysis = activationResult.analysis;
                    logProductStageTiming(runtimeJobKey, 'payment_activation', paymentActivationStartedAt, {
                        status: activationResult.success ? 'success' : (analysis?.status || 'failed'),
                        email,
                        accountAttempt,
                        activationAttempt,
                        phoneAssetId: runtimeAssets.phoneAssetId || '',
                        cardLast4,
                        code: analysis?.code || '',
                        reason: activationResult.success ? '' : String(analysis?.message || activationResult.error || '').slice(0, 120)
                    });
                } catch (activationError) {
                    logProductStageTiming(runtimeJobKey, 'payment_activation', paymentActivationStartedAt, {
                        status: 'failed',
                        email,
                        accountAttempt,
                        activationAttempt,
                        phoneAssetId: runtimeAssets.phoneAssetId || '',
                        cardLast4,
                        reason: String(activationError?.message || activationError || '').slice(0, 120)
                    });
                    throw activationError;
                } finally {
                    // 无论成功失败都先释放资产，避免占用残留
                    await store.releaseRuntimeAssets({
                        phoneAssetId: runtimeAssets.phoneAssetId,
                        cardAssetId: runtimeAssets.cardAssetId
                    }).catch((err) => console.warn(`[Product] release runtime assets failed: ${err.message}`));
                }

                console.log(`[Product] Account ${email} - Analysis: ${analysis.message}${analysis.code ? ` [code=${analysis.code}]` : ''}`);
                if (!activationResult.success && analysis.message) {
                    lastAccountError = String(analysis.message || '').trim();
                }
                if (analysis.paypalTerminalState || analysis.recoveryAction) {
                    console.warn(
                        `[Product] Account ${email} - PayPal recovery context: `
                        + `paymentEgressCountry=${analysis.paymentEgressCountry || 'unknown'} `
                        + `billingCountry=${analysis.billingCountry || 'unknown'} `
                        + `checkoutBillingCountry=${analysis.checkoutBillingCountry || 'unknown'} `
                        + `terminalState=${analysis.paypalTerminalState || 'unknown'} `
                        + `reason=${analysis.paypalTerminalReason || 'unknown'} `
                        + `errorCode=${analysis.paypalTerminalErrorCode || 'unknown'} `
                        + `nextAction=${analysis.recoveryAction || 'unknown'}`
                    );
                }
                if (!activationResult.success && analysis.paymentEnvironmentFailure) {
                    progressCallback({
                        progress: 50,
                        message: analysis.message || '支付环境失败，准备切换付款环境重试',
                        paymentEnvironmentFailure: true,
                        activationErrorCode: analysis.code || '',
                        accountAttempt,
                        activationAttempt,
                        activationAttemptLimit
                    });
                }

                if (activationResult.success) {
                    // Plus 已确认激活后立即占位入库（status='待协议'），即使后续协议凭证失败也保留可见记录
                    try {
                        const sessionCredentials = buildProductSessionCredentialsForDb(regResult);
                        await store.upsertPendingProduct(email, accessToken, sessionCredentials);
                        console.log(`[Product] 💾 Account ${email}: 支付成功已占位入库（status=待协议，session凭证已记录）`);
                    } catch (insertErr) {
                        console.warn(`[Product] 占位入库失败（不阻塞流程）: ${insertErr.message}`);
                    }

                    await store.incrementAssetSuccessCount({
                        phoneAssetId: runtimeAssets.phoneAssetId,
                        cardAssetId: runtimeAssets.cardAssetId,
                        phone: runtimeAssets.phone.phone,
                        cardNumber: runtimeAssets.card.number
                    }).then(() => {
                        console.log(
                            `[Product] ✅ 资产成功次数已更新 phone=${runtimeAssets.phone.phone} cardLast4=${runtimeAssets.card.number.slice(-4)}`
                        );
                    }).catch((err) => console.warn(`[Product] 更新资产成功次数失败: ${err.message}`));

                    await recordActivationResourceOutcomes({
                        runtimeAssets,
                        activePaymentProxy,
                        analysis,
                        success: true,
                        runtimeJobKey
                    }).catch((err) => console.warn(`[Product] record resource success score failed: ${err.message}`));

                    // 主流程到此结束：Plus 确认激活 + 占位入库（status='待协议'）
                    // 协议提取（拿 refresh_token）改成 admin 后台手动触发，不再在主流程里自动跑
                    // 这样网络抖动 / oauth 风控不会让整单作废，账号已经开通成功就直接交付
                    progressCallback({
                        progress: 100,
                        message: 'Plus 开通成功！已入库（待协议），可在后台手动补 RT。',
                        phone: runtimeAssets.phone.phone,
                        cardNumber,
                        cardLast4,
                        cardExpiry,
                        result: {
                            email,
                            imapKey: '',
                            sub2apiFile: '',
                            sub2apiPath: '',
                            cpaFile: '',
                            cpaPath: '',
                            phone: runtimeAssets.phone.phone,
                            cardNumber,
                            cardLast4,
                            cardExpiry,
                            accountAttempt,
                            activationAttempt,
                            activationAttemptLimit,
                            pendingProtocol: true
                        }
                    });

                    poolEmailFinalized = true;
                    if (activeCandidateId) {
                        await store.markProductAccountCandidateUsed(activeCandidateId).catch((error) => {
                            console.warn(`[Product] mark candidate used failed id=${activeCandidateId}: ${error.message}`);
                        });
                        candidateFinalized = true;
                    }
                    return {
                        success: true,
                        email,
                        imapKey: '',
                        sub2apiFile: '',
                        sub2apiPath: '',
                        cpaFile: '',
                        cpaPath: '',
                        phoneAssetId: runtimeAssets.phoneAssetId,
                        cardAssetId: runtimeAssets.cardAssetId,
                        phone: runtimeAssets.phone.phone,
                        cardNumber,
                        cardLast4,
                        cardExpiry,
                        pendingProtocol: true
                    };
                }

                await recordActivationResourceOutcomes({
                    runtimeAssets,
                    activePaymentProxy,
                    analysis,
                    success: false,
                    runtimeJobKey
                }).catch((err) => console.warn(`[Product] record resource failure score failed: ${err.message}`));

                if (!analysis.proxySessionFailure && !analysis.amountValidationFailure) {
                    topupFailureCount += 1;
                    console.warn(
                        `[Product] Account ${email}: 上号失败累计 ${topupFailureCount}/${CONFIG.MAX_TOPUP_FAILURES_BEFORE_STOP}`
                    );
                } else if (analysis.proxySessionFailure) {
                    // 代理 session 失败不消耗 activationAttempt 配额：退回顶部循环里的 +1
                    // 让代理问题不被算成"账号失败"，避免连续 3 次代理抖就烧账号
                    proxySessionFailureCount += 1;
                    activationAttempt -= 1;
                    const maxProxySessionFailuresForAccount = analysis.paypalFormRenderFailure
                        ? CONFIG.MAX_PAYPAL_FORM_RENDER_FAILURES_PER_ACCOUNT
                        : MAX_PROXY_SESSION_FAILURES_PER_ACCOUNT;
                    console.warn(
                        `[Product] Account ${email}: 支付代理 session 异常 ${proxySessionFailureCount}/${maxProxySessionFailuresForAccount}（不消耗激活配额）`
                    );
                    if (proxySessionFailureCount >= maxProxySessionFailuresForAccount) {
                        throw new Error(`代理 session 连续 ${proxySessionFailureCount} 次失败，抛弃当前账号并换号重试`);
                    }
                } else {
                    amountValidationFailureCount += 1;
                    activationAttempt -= 1;
                    console.warn(
                        `[Product] Account ${email}: Stripe 金额校验失败 ${amountValidationFailureCount}/${MAX_AMOUNT_VALIDATION_FAILURES_PER_ACCOUNT}（不消耗激活配额，长链/优惠券可能失效）`
                    );
                    if (amountValidationFailureCount >= MAX_AMOUNT_VALIDATION_FAILURES_PER_ACCOUNT) {
                        const amountError = new Error(`Stripe 金额校验连续 ${amountValidationFailureCount} 次失败（长链/优惠券失效或账号无 0 元资格），抛弃当前账号并换号重试`);
                        amountError.code = 'AMOUNT_VALIDATION_FAILED';
                        amountError.email = email;
                        amountError.poolEmailId = currentAccountFromCandidate ? 0 : (Number(regResult.poolEmailId || 0) || 0);
                        throw amountError;
                    }
                }

                if (topupFailureCount > CONFIG.MAX_TOPUP_FAILURES_BEFORE_STOP) {
                    throw new Error('系统原因导致上号失败次数过多,请稍后重试');
                }

                if (analysis.status === 'maintenance' || analysis.message.includes('系统维护中')) {
                    throw new Error('系统维护中,请联系管理员修复');
                }

                if (analysis.message.includes('无激活权限')) {
                    skipCurrentPoolEmailForBatch('账号无激活权限');
                    console.warn(`[Product] Account ${email}: No activation permission. Switching to new account...`);
                    progressCallback({
                        progress: Math.min(20 + accountAttempt * 5, 55),
                        message: '该账号无激活权限，准备更换下一个账号...'
                    });
                    break;
                }

                    if (analysis.shouldRetry || analysis.status === 'retry') {
                        if (analysis.deletePhone) {
                            const phoneToBan = runtimeAssets.phone.phone;
                            await store.deletePhoneAsset(phoneToBan);
                            const banMsg = `🚫 [资产] 手机号 ${phoneToBan} 异常/被 PayPal 拒绝，已永久禁用 (status='已报废', is_active=0)`;
                            console.warn(banMsg);
                            // 把禁用事件推到前端 runtime log 让用户能看见
                            progressCallback({
                                progress: Math.min(20 + accountAttempt * 5, 60),
                                message: `手机号 ${phoneToBan} 异常/被拒，已禁用，准备换号重试...`,
                                phone: phoneToBan,
                                cardNumber,
                                cardLast4,
                                cardExpiry,
                                accountAttempt,
                                activationAttempt,
                                activationAttemptLimit
                            });
                        }
                        if (analysis.skipPhoneForAccount && runtimeAssets.phoneAssetId) {
                            excludedPhoneAssetIds.add(Number(runtimeAssets.phoneAssetId));
                            let phoneSkipMessage = `手机号 ${runtimeAssets.phone.phone} 本账号本轮暂时跳过，不作废，准备换号重试...`;
                            if (analysis.phoneSmsNoCodeFailure) {
                                const noCodeState = await store.recordPhoneSmsNoCodeFailure(
                                    runtimeAssets.phone.phone,
                                    CONFIG.SMS_NO_CODE_FAILURES_BEFORE_BAN
                                );
                                if (noCodeState.deactivated) {
                                    phoneSkipMessage = `手机号 ${runtimeAssets.phone.phone} 连续 ${noCodeState.count}/${noCodeState.threshold} 次接不到码，已自动报废，准备换号重试...`;
                                    console.warn(`🚫 [资产] 手机号 ${runtimeAssets.phone.phone} 连续 ${noCodeState.count}/${noCodeState.threshold} 次接不到码，已永久禁用 (status='已报废', is_active=0)`);
                                } else {
                                    phoneSkipMessage = `手机号 ${runtimeAssets.phone.phone} 接不到码 ${noCodeState.count}/${noCodeState.threshold}，本轮跳过，准备换号重试...`;
                                }
                            }
                            progressCallback({
                                progress: Math.min(20 + accountAttempt * 5, 60),
                                message: phoneSkipMessage,
                                phone: runtimeAssets.phone.phone,
                                cardNumber,
                                cardLast4,
                                cardExpiry,
                                accountAttempt,
                                activationAttempt,
                                activationAttemptLimit
                            });
                        }
                        if (analysis.skipCardForAccount && runtimeAssets.cardAssetId) {
                            excludedCardAssetIds.add(Number(runtimeAssets.cardAssetId));
                        }
                        if (analysis.deleteCard) {
                            const cardToBan = runtimeAssets.card.number;
                            if (runtimeAssets.cardAssetId) {
                                excludedCardAssetIds.add(Number(runtimeAssets.cardAssetId));
                            }
                            await store.deleteCardAsset(cardToBan);
                            const banMsg = `🚫 [资产] 银行卡号 ${cardToBan} 被 PayPal 最终审批拒绝，已永久禁用 (status='已报废', is_active=0)，准备换银行卡重试`;
                            console.warn(banMsg);
                            progressCallback({
                                progress: Math.min(20 + accountAttempt * 5, 60),
                                message: banMsg,
                                phone: runtimeAssets.phone.phone,
                                cardNumber,
                                cardLast4,
                                cardExpiry,
                                accountAttempt,
                                activationAttempt,
                                activationAttemptLimit
                            });
                    }
                    const retryMessage = analysis.message || '开通任务异常，正在重试';
                    const retryMode = analysis.deleteCard
                        ? '换银行卡'
                        : analysis.paypalEmailFailure
                            ? '换 PayPal 邮箱'
                            : (describeRecoveryAction(analysis.recoveryAction) || '');
                    if (analysis.rebuildCheckoutSession) {
                        currentPrebuiltPayPalUrl = '';
                        checkoutSessionRebuildCount += 1;
                        const actionLabel = describeRecoveryAction(analysis.recoveryAction) || '重建 checkout session';
                        console.warn(
                            `[Product] Account ${email}: ${actionLabel}，后续激活尝试将重新生成支付长链`
                            + ` (count=${checkoutSessionRebuildCount})`
                        );
                    }
                    console.warn(`[Product] Account ${email}: ${retryMessage}. Retrying same account...`);
                    const retryActivationAttempt = Math.max(1, activationAttempt);
                    progressCallback({
                        progress: Math.min(20 + accountAttempt * 5, 60),
                        message: `${retryMessage}，正在同账号${retryMode}重试 (第 ${retryActivationAttempt}/${activationAttemptLimit} 次)...`,
                        phone: runtimeAssets.phone.phone,
                        cardNumber,
                        cardLast4,
                        cardExpiry,
                        accountAttempt,
                        activationAttempt: retryActivationAttempt,
                        activationAttemptLimit
                    });
                    const retryDelayMs = analysis.fastRetry
                        ? computeBackoffMs(retryActivationAttempt, {
                            baseMs: CONFIG.FAST_RETRY_DELAY_MS,
                            capMs: CONFIG.FAST_RETRY_BACKOFF_CAP_MS,
                            jitter: 0.1
                        })
                        : computeBackoffMs(retryActivationAttempt);
                    await sleep(retryDelayMs);
                    throwIfRuntimeJobStopped(runtimeJobKey);
                    continue;
                }

                if (analysis.skipPoolEmailForBatch) {
                    skipCurrentPoolEmailForBatch(analysis.message || '账号不符合当前成品生产条件');
                }
                throw new Error(analysis.message || 'Plus 开通任务异常退出');
            }

            skipCurrentPoolEmailForBatch(`本账号连续 ${activationAttemptLimit} 次激活失败`);
            throw new Error(`本账号连续 ${activationAttemptLimit} 次激活失败，抛弃当前账号并重新注册${lastAccountError ? `，最后原因：${lastAccountError}` : ''}`);
        } catch (error) {
            console.error(`[Product] Error in attempt ${accountAttempt}:`, error.message);
            lastAccountError = String(error?.message || error || '').trim();

            if (isRuntimeJobStopped(runtimeJobKey) || error.message === '任务已停止') {
                throw new Error('任务已停止');
            }

            if (error?.code === 'AMOUNT_VALIDATION_FAILED' || String(error?.message || '').includes('AMOUNT_VALIDATION_FAILED')) {
                throw error;
            }

            const isFatal = error.message.includes('系统维护中')
                || error.message.includes('系统原因导致上号失败次数过多')
                || error.message.includes('余额不足')
                || error.message.includes('无法获取有效的 Access Token')
                || error.message.includes('页面仍无法正常显示')
                || isOrderProxyConfigurationError(error);

            // 🆕 支付已成功但 oauth 协议提取失败：不再注册新账号（避免再扣费 + 浪费手机/卡）
            //   pending 记录已经在 DB 里（status='待协议'），管理员可后续手动触发"补 RT"
            const isPaidButOauthFailed = error.message.includes('支付已成功并占位入库')
                || error.message.includes('协议提取失败');

            if (isPaidButOauthFailed) {
                console.error(`[Product] ⛔ 支付已成功但协议提取失败（${error.message}）→ 终止任务，避免重复扣费。pending 记录已写入 DB，可后台手动补 RT。`);
                throw new Error(`支付已成功但协议提取失败，已占位入库（status=待协议），请到后台查看并补 RT。原因: ${error.message}`);
            }

            if (isFatal) {
                if (error.message.includes('系统原因导致上号失败次数过多')) {
                    throw new Error('系统原因导致上号失败次数过多,请稍后重试');
                }
                throw new Error('系统维护中,请联系管理员修复');
            }

            if (error.message.includes(OAUTH_ADD_PHONE_ERROR)) {
                progressCallback({
                    progress: Math.min(20 + accountAttempt * 5, 60),
                    message: '当前账号在 OAuth 阶段触发手机号验证，准备重新注册下一个账号...'
                });
            }

            if (accountAttempt >= maxAccountRetries) {
                break;
            }

            await sleep(computeBackoffMs(accountAttempt));
            throwIfRuntimeJobStopped(runtimeJobKey);
        } finally {
            if (activeCandidateId && !candidateFinalized) {
                const transientCandidateFailure = isTransientCandidateActivationError(lastAccountError);
                await store.releaseProductAccountCandidate(activeCandidateId, {
                    failed: !transientCandidateFailure,
                    error: lastAccountError || 'account attempt ended before success',
                    failureCode: transientCandidateFailure ? 'payment-transient' : ''
                }).catch((releaseError) => {
                    console.warn(`[Product] release product account candidate failed id=${activeCandidateId}: ${releaseError.message}`);
                });
                if (transientCandidateFailure) {
                    transientCandidateExcludedIds.add(Number(activeCandidateId));
                    console.warn(`[Product] Candidate ${activeCandidateId} released back to prepared after transient payment environment failure`);
                }
            }
            if (activePoolEmailId && !poolEmailFinalized) {
                await store.releasePoolEmailReservation(activePoolEmailId)
                    .catch((releaseError) => {
                        console.warn(`[Product] release pool email reservation failed id=${activePoolEmailId}: ${releaseError.message}`);
                    });
            }
        }
    }

    throw new Error(lastAccountError || '该账号无激活权限,请更换账号重试');
}

if (require.main === module) {
    const cdk = process.argv[2];
    startProductCreation(cdk, console.log).catch(console.error);
}

module.exports = {
    startProductCreation,
    stopProductCreation,
    runProtocolProcess,
    prepareProductAccountCandidate,
    decorateProxyWithSession
};
