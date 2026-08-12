const express = require('express');
const { spawn, fork, execFileSync } = require('child_process');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const net = require('net');
const zlib = require('zlib');
const WebSocket = require('ws');
const axios = require('axios');
const store = require('./mysql-store');
const { listRecentEmailsForAdmin } = require('./pool-email-imap');
const { MailRouter, buildExcludedCodeSet: buildMailRouterExcludedCodeSet } = require('./mail-router');
const runtimeLog = require('./runtime-log');
const { isImapAuthConfigured, initializeImapAuth, getImapAuthHeaders } = require('./imap-auth');
const { buildBillingFromProxy } = require('./us-billing-generator');
const { generateSafeAccountPassword } = require('./password-generator');
const { isDirectProxyValue, normalizePaymentNetworkMode } = require('./payment-network');
const {
    DEFAULT_TIGER_SMS_BASE_URL,
    createTigerSmsClient,
    normalizeTigerSmsBaseUrl,
    normalizeTigerSmsPhoneForPool,
    redactTigerSmsSecret
} = require('./tiger-sms-client');
const {
    DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
    createSub2ApiClient,
    createCodex2ApiClient,
    normalizeSub2ApiBaseUrl,
    normalizeCodex2ApiBaseUrl,
    normalizeSub2ApiAdminAuthType,
    normalizeCodex2ApiAdminAuthType,
    normalizeSub2ApiAdminToken,
    normalizeCodex2ApiAdminSecret,
    normalizeSub2ApiRedirectUri,
    normalizeCodex2ApiRedirectUri,
    parseSub2ApiGroupIds,
    normalizeOptionalInteger,
    redactSub2ApiSecret
} = require('./sub2api-client');
const productGenerationQueue = require('./product_generation_queue');
const {
    RECOVERY_ACTIONS,
    describeRecoveryAction,
    getPayPalRecoveryDiagnostics,
    shouldRebuildCheckoutSession
} = require('./paypal-recovery');
const { normalizePaypalSignupEmailStrategy } = require('./paypal-signup-email');
const {
    ERROR_CODES,
    getPrimaryActivationErrorEvent,
    isPaymentEnvironmentErrorCode
} = require('./activation-error-codes');

runtimeLog.setPersistSink((entry) => store.enqueueTaskEventLog(entry));

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.get('/healthz', (req, res) => {
    res.json({
        ok: true,
        service: 'plus-papay',
        uptime: Math.floor(process.uptime())
    });
});

const ADMIN_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const ADMIN_REFRESH_AFTER_MS = 60 * 60 * 1000;
const PROCESS_IDLE_TIMEOUT_MS = 60 * 1000;
const MAX_PROCESS_ATTEMPTS = 10;
const SMS_NO_CODE_FAILURES_BEFORE_BAN = 2;
const PAYPAL_ACCOUNT_BLOCKED_MARKER = 'PAYPAL_ACCOUNT_BLOCKED';
const ADMIN_PRODUCT_GENERATION_MAX_COUNT = Math.max(1, Number(process.env.ADMIN_PRODUCT_GENERATION_MAX_COUNT || 999));
const ADMIN_PRODUCT_ITEM_MAX_ATTEMPTS = Math.max(1, Number(process.env.ADMIN_PRODUCT_ITEM_MAX_ATTEMPTS || 3) || 3);
const ADMIN_PRODUCT_ACCOUNT_RETRIES_PER_ITEM = Math.max(1, Number(process.env.ADMIN_PRODUCT_ACCOUNT_RETRIES_PER_ITEM || 3) || 3);
const ADMIN_PRODUCT_AMOUNT_SWAP_LIMIT = Math.max(1, Number(process.env.ADMIN_PRODUCT_AMOUNT_SWAP_LIMIT || 10) || 10);
const ADMIN_PRODUCT_RETRY_DELAY_MS = Math.max(500, Number(process.env.ADMIN_PRODUCT_RETRY_DELAY_MS || 1000) || 1000);
const ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN = Math.max(2, Number(process.env.ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN || 3) || 3);
const ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS = Math.max(5000, Number(process.env.ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS || 60000) || 60000);
const ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY = Math.max(1, Number(process.env.ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY || 1) || 1);
const ASSET_RESERVE_RETRY_MS = Math.max(1000, Number(process.env.ASSET_RESERVE_RETRY_MS || 2000) || 2000);
const PRODUCT_STOCK_CONTROLLER_INTERVAL_MS = Math.max(5000, Number(process.env.PRODUCT_STOCK_CONTROLLER_INTERVAL_MS || 15000) || 15000);
const PRODUCT_STOCK_CONTROLLER_MAX_CYCLES = Math.max(1, Number(process.env.PRODUCT_STOCK_CONTROLLER_MAX_CYCLES || 20) || 20);
const WS_HEARTBEAT_PING_TYPE = 'ping';
const WS_HEARTBEAT_PONG_TYPE = 'pong';
const ACCESS_DEACTIVATED_MESSAGES_URL = 'https://imap.chiyiyi.cloud/api/admin/access-deactivated-messages';
const ACCESS_DEACTIVATED_SYNC_KEY = 'access_deactivated_messages_last_since';
const ACCESS_DEACTIVATED_SYNC_COOLDOWN_MS = 30 * 1000;
const DEBUG_SCREENSHOT_DIR = path.join(__dirname, 'debug_screenshots');
const PPLUS_UPDATER_URL = String(process.env.PPLUS_UPDATER_URL || '').trim().replace(/\/+$/, '');
const PPLUS_UPDATER_TOKEN = String(process.env.PPLUS_UPDATER_TOKEN || '').trim();
const PPLUS_UPDATER_TIMEOUT_MS = Math.max(1000, Number(process.env.PPLUS_UPDATER_TIMEOUT_MS || 5000) || 5000);
const ADMIN_TOKEN_SECRET = (() => {
    const provided = String(process.env.ADMIN_TOKEN_SECRET || '').trim();
    const isProd = /^(prod|production)$/.test(String(process.env.PPLUS_ENV || process.env.NODE_ENV || '').toLowerCase());
    const minLength = 32;
    if (provided && provided.length >= minLength) {
        return provided;
    }
    if (isProd) {
        const detail = provided
            ? `长度 ${provided.length} 不足，至少需要 ${minLength} 字符`
            : '环境变量未设置';
        throw new Error(
            `[启动失败] 生产环境必须显式配置 ADMIN_TOKEN_SECRET（${detail}）。`
            + `请在 docker-compose.yml / .env 中提供至少 ${minLength} 字符的强随机密钥（建议 openssl rand -hex 32）。`
        );
    }
    const reason = provided ? `配置长度 ${provided.length} < ${minLength}` : '未配置 ADMIN_TOKEN_SECRET';
    console.warn(`⚠️  [安全] ${reason}，已为本进程生成临时密钥（重启后旧 admin token 失效）。生产环境务必显式配置！`);
    return crypto.randomBytes(48).toString('hex');
})();

// 追踪活跃的子进程，防止产生僵尸进程
const activeProcesses = new Set();
const mailRouter = new MailRouter({
    store,
    log: (message) => console.log(message)
});
let cliproxyChainProcess = null;
let cliproxyRestartTimer = null;
let cliproxyWatchdogTimer = null;
let shuttingDown = false;
function cleanupProcesses() {
    shuttingDown = true;
    if (cliproxyRestartTimer) {
        clearTimeout(cliproxyRestartTimer);
        cliproxyRestartTimer = null;
    }
    if (cliproxyWatchdogTimer) {
        clearInterval(cliproxyWatchdogTimer);
        cliproxyWatchdogTimer = null;
    }
    if (activeProcesses.size > 0) {
        console.log(`清理 ${activeProcesses.size} 个活跃子进程...`);
        for (const child of activeProcesses) {
            try { child.kill('SIGKILL'); } catch (e) { }
        }
        activeProcesses.clear();
    }
    mailRouter.stop().catch(() => { });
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

function isPortOpen(host, port, timeoutMs = 800) {
    return new Promise((resolve) => {
        const socket = new net.Socket();
        let settled = false;
        const done = (ok) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            resolve(ok);
        };
        socket.setTimeout(timeoutMs);
        socket.once('connect', () => done(true));
        socket.once('timeout', () => done(false));
        socket.once('error', () => done(false));
        socket.connect(port, host);
    });
}

const CLIPROXY_PROXY_FIELDS = [
    { key: 'proxy', label: '支付代理地址' },
    { key: 'order_proxy', label: '长链代理地址' },
    { key: 'register_proxy', label: '注册代理地址' }
];

function parseLocalCliproxyEndpoint(proxyValue, field) {
    const lines = String(proxyValue || '')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);

    for (const line of lines) {
        try {
            const parsed = new URL(line);
            const host = String(parsed.hostname || '').toLowerCase();
            if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(host)) {
                continue;
            }
            return {
                ...field,
                proxyValue: line,
                hostname: host === '[::1]' ? '::1' : host,
                port: Number(parsed.port || 18997) || 18997
            };
        } catch (_) { }
    }

    return null;
}

async function getLocalCliproxyEndpoint() {
    const rows = await Promise.all(CLIPROXY_PROXY_FIELDS.map(async (field) => ({
        ...field,
        value: await store.getAppConfigValue(field.key, '').catch(() => '')
    })));
    const endpoints = rows
        .map((row) => parseLocalCliproxyEndpoint(row.value, row))
        .filter(Boolean);

    if (endpoints.length > 1) {
        const uniqueEndpoints = [...new Set(endpoints.map((item) => `${item.hostname}:${item.port}`))];
        if (uniqueEndpoints.length > 1) {
            console.warn(`[Cliproxy] 多个代理配置指向不同本地链式端口，将优先启动 ${endpoints[0].label}: ${uniqueEndpoints[0]}`);
        }
    }

    return endpoints[0] || null;
}

function scheduleCliproxyChainRestart(reason) {
    if (shuttingDown || cliproxyRestartTimer) {
        return;
    }
    cliproxyRestartTimer = setTimeout(() => {
        cliproxyRestartTimer = null;
        ensureCliproxyChainProxy().catch((error) => {
            console.warn(`[Cliproxy] 账密链式代理自动重启失败 (${reason}): ${error.message}`);
            scheduleCliproxyChainRestart('restart_failed');
        });
    }, 1500);
}

async function ensureCliproxyChainProxy(options = {}) {
    const quiet = Boolean(options?.quiet);
    const endpoint = await getLocalCliproxyEndpoint();
    if (!endpoint) {
        return;
    }

    const chainPort = endpoint.port;
    const upstream = String(
        await store.getAppConfigValue('cliproxy_upstream_proxy', '').catch(() => '')
        || process.env.CLIPROXY_UPSTREAM_PROXY
        || ''
    ).trim();
    if (!upstream) {
        if (!quiet) {
            console.warn(`[Cliproxy] ${endpoint.label} 指向本地链式端口，但未配置 cliproxy_upstream_proxy`);
        }
        return;
    }

    if (await isPortOpen(endpoint.hostname, chainPort)) {
        if (!quiet) {
            console.log(`[Cliproxy] 账密链式代理已在运行: ${endpoint.label} ${endpoint.proxyValue}`);
        }
        return;
    }

    const child = spawn(process.execPath, ['cliproxy-chain.js'], {
        cwd: __dirname,
        env: {
            ...process.env,
            CLIPROXY_UPSTREAM_PROXY: upstream,
            CLIPROXY_PRE_PROXY_URL: process.env.CLIPROXY_PRE_PROXY_URL || '',
            CLIPROXY_PRE_PROXY_HOST: process.env.CLIPROXY_PRE_PROXY_HOST || '127.0.0.1',
            CLIPROXY_PRE_PROXY_PORT: process.env.CLIPROXY_PRE_PROXY_PORT || '7897',
            CLIPROXY_CHAIN_HOST: endpoint.hostname,
            CLIPROXY_CHAIN_PORT: String(chainPort)
        },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
    });
    cliproxyChainProcess = child;
    activeProcesses.add(child);
    child.stdout.on('data', (data) => {
        String(data || '').split(/\r?\n/).filter(Boolean).forEach((line) => console.log(line));
    });
    child.stderr.on('data', (data) => {
        String(data || '').split(/\r?\n/).filter(Boolean).forEach((line) => console.warn(`[Cliproxy] ${line}`));
    });
    child.on('error', (error) => {
        if (cliproxyChainProcess === child) {
            cliproxyChainProcess = null;
        }
        console.warn(`[Cliproxy] 账密链式代理进程异常: ${error.message}`);
        scheduleCliproxyChainRestart('process_error');
    });
    child.on('close', (code, signal) => {
        activeProcesses.delete(child);
        if (cliproxyChainProcess === child) {
            cliproxyChainProcess = null;
        }
        if (code !== 0 && signal !== 'SIGTERM') {
            console.warn(`[Cliproxy] 账密链式代理退出 code=${code} signal=${signal || 'none'}`);
        }
        if (!shuttingDown && signal !== 'SIGTERM') {
            scheduleCliproxyChainRestart(`close_${code ?? 'null'}_${signal || 'none'}`);
        }
    });

    await new Promise((resolve) => setTimeout(resolve, 1200));
    if (await isPortOpen(endpoint.hostname, chainPort)) {
        console.log(`[Cliproxy] 账密链式代理已启动: ${endpoint.label} ${endpoint.proxyValue}`);
    } else {
        console.warn(`[Cliproxy] 账密链式代理启动后未检测到端口: ${endpoint.label} ${endpoint.proxyValue}`);
    }
}

function startCliproxyWatchdog() {
    if (cliproxyWatchdogTimer) {
        return;
    }
    const intervalMs = Math.max(5000, Number(process.env.CLIPROXY_WATCHDOG_MS || 15000));
    cliproxyWatchdogTimer = setInterval(() => {
        ensureCliproxyChainProxy({ quiet: true }).catch((error) => {
            console.warn(`[Cliproxy] 账密链式代理看门狗检查失败: ${error.message}`);
        });
    }, intervalMs);
    if (typeof cliproxyWatchdogTimer.unref === 'function') {
        cliproxyWatchdogTimer.unref();
    }
}

// WebSocket 客户端映射: jobKey -> Set<WebSocket>
const taskClients = new Map();
const TERMINAL_TASK_STATUSES = new Set(['success', 'failed', 'maintenance']);
const activeForegroundJobs = new Set();
const activeBackgroundJobs = new Set();
const PRODUCT_STATUS_ADD_PHONE = '待补手机号';

/** 后台成品批量生产：job_key -> 停止回调（将批次 aborted 置 true） */
const adminGenerationStopHandlers = new Map();
let activeProductProtocolRepairJob = null;
let activeProductStockControllerJob = null;
let activeMotherBatchRegisterJob = null;
let activeMfaPendingCompletionJob = null;
let activeUnverifiedReverifyJob = null;
let activeSub2ApiSubmitJob = null;
let activeSubAccountSessionFetchJob = null;
const autoProductProtocolRepairQueue = new Map();
let autoProductProtocolRepairTimer = null;
let autoProductProtocolRepairDraining = false;
const AUTO_PRODUCT_PROTOCOL_REPAIR_RETRY_MS = 5000;
const AUTO_PRODUCT_PROTOCOL_REPAIR_BATCH_SIZE = 20;

function registerAdminGenerationStop(jobKey, fn) {
    adminGenerationStopHandlers.set(String(jobKey), fn);
}

function unregisterAdminGenerationStop(jobKey) {
    adminGenerationStopHandlers.delete(String(jobKey));
}

function requestAdminGenerationStop(jobKey) {
    const fn = adminGenerationStopHandlers.get(String(jobKey));
    if (typeof fn !== 'function') {
        return false;
    }
    try {
        fn();
    } catch (_) {
        /* ignore */
    }
    return true;
}

let systemMetricsCache = {
    ts: 0,
    data: null,
    promise: null
};
let accessDeactivatedSyncPromise = null;
let accessDeactivatedLastSyncAt = 0;
let accessDeactivatedSyncTimer = null;

function isAccessDeactivatedSyncEnabled() {
    return String(process.env.ACCESS_DEACTIVATED_SYNC_ENABLED || '0') === '1' && isImapAuthConfigured();
}

function reserveForegroundSlot(slotKey) {
    activeForegroundJobs.add(String(slotKey));
}

function releaseForegroundSlot(slotKey) {
    activeForegroundJobs.delete(String(slotKey));
}

function replaceForegroundSlot(oldSlotKey, nextSlotKey) {
    if (oldSlotKey) {
        activeForegroundJobs.delete(String(oldSlotKey));
    }
    activeForegroundJobs.add(String(nextSlotKey));
}

function reserveBackgroundSlot(slotKey) {
    activeBackgroundJobs.add(String(slotKey));
}

function releaseBackgroundSlot(slotKey) {
    activeBackgroundJobs.delete(String(slotKey));
}

function releaseBackgroundSlotsForJobKey(jobKey) {
    const prefix = `${String(jobKey || '').trim()}:`;
    if (!prefix || prefix === ':') {
        return 0;
    }

    let released = 0;
    for (const slotKey of [...activeBackgroundJobs]) {
        if (String(slotKey).startsWith(prefix)) {
            activeBackgroundJobs.delete(slotKey);
            released += 1;
        }
    }
    return released;
}

function getTotalActiveJobs() {
    return activeForegroundJobs.size + activeBackgroundJobs.size;
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForTaskLogTerminalStatus(jobKey, shouldAbort = null, pollMs = 1000) {
    const key = String(jobKey || '').trim();
    if (!key) {
        throw new Error('缺少子任务 jobKey');
    }
    while (true) {
        if (typeof shouldAbort === 'function' && shouldAbort()) {
            requestAdminGenerationStop(key);
            throw new Error('任务已停止');
        }
        const taskStatus = await store.getTaskStatus(key).catch(() => null);
        if (!taskStatus) {
            throw new Error(`子任务不存在: ${key}`);
        }
        if (TERMINAL_TASK_STATUSES.has(taskStatus.status)) {
            return taskStatus;
        }
        await sleep(Math.max(250, Number(pollMs) || 1000));
    }
}

function getClientIp(req) {
    const forwarded = String(req.headers['x-forwarded-for'] || '').trim();
    const rawIp = forwarded ? forwarded.split(',')[0].trim() : (req.ip || req.socket?.remoteAddress || '');
    return String(rawIp || '')
        .replace(/^::ffff:/, '')
        .replace(/^::1$/, '127.0.0.1')
        .trim();
}

function getRemainingCooldownMinutes(cooldownUntil) {
    if (!cooldownUntil) {
        return 0;
    }
    const cooldownDate = new Date(cooldownUntil);
    if (!(cooldownDate instanceof Date) || Number.isNaN(cooldownDate.getTime()) || cooldownDate <= new Date()) {
        return 0;
    }
    return Math.ceil((cooldownDate - new Date()) / 60000);
}

function isNoActivationEligibilityMessage(message) {
    return String(message || '').includes('无激活权限');
}

function parseFlexibleTimestamp(value) {
    if (value == null || value === '') {
        return null;
    }

    if (value instanceof Date) {
        const time = value.getTime();
        return Number.isFinite(time) ? time : null;
    }

    if (typeof value === 'number' && Number.isFinite(value)) {
        if (value > 1e12) {
            return Math.trunc(value);
        }
        if (value > 1e9) {
            return Math.trunc(value * 1000);
        }
        return null;
    }

    const normalized = String(value).trim();
    if (!normalized) {
        return null;
    }

    if (/^\d{13}$/.test(normalized)) {
        return Number(normalized);
    }
    if (/^\d{10}$/.test(normalized)) {
        return Number(normalized) * 1000;
    }

    const candidate = normalized.includes('T')
        ? normalized
        : normalized.replace(' ', 'T');
    const parsed = Date.parse(candidate);
    if (Number.isFinite(parsed)) {
        return parsed;
    }

    return null;
}

function collectMessageEmails(message) {
    const emails = new Set();

    const addEmail = (value) => {
        const normalized = String(value || '').trim().toLowerCase();
        if (normalized && normalized.includes('@')) {
            emails.add(normalized);
        }
    };

    addEmail(message?.targetRecipient);

    const recipientList = String(message?.recipientList || '');
    const matches = recipientList.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/ig) || [];
    for (const email of matches) {
        addEmail(email);
    }

    return [...emails];
}

async function syncAccessDeactivatedProductStatuses(force = false) {
    if (!isAccessDeactivatedSyncEnabled()) {
        return { skipped: true, reason: 'disabled' };
    }

    const now = Date.now();
    if (!force && accessDeactivatedSyncPromise) {
        return accessDeactivatedSyncPromise;
    }
    if (!force && (now - accessDeactivatedLastSyncAt) < ACCESS_DEACTIVATED_SYNC_COOLDOWN_MS) {
        return { skipped: true, reason: 'cooldown' };
    }

    accessDeactivatedSyncPromise = (async () => {
        const previousSinceValue = await store.getAppConfigValue(ACCESS_DEACTIVATED_SYNC_KEY, '');
        const previousSinceTs = parseFlexibleTimestamp(previousSinceValue);
        const params = {};
        if (previousSinceTs) {
            params.since = String(previousSinceTs);
        }

        try {
            const response = await axios.get(ACCESS_DEACTIVATED_MESSAGES_URL, {
                headers: await getImapAuthHeaders(),
                params,
                timeout: 30000
            });

            const messages = Array.isArray(response?.data?.messages) ? response.data.messages : [];
            const emailSet = new Set();
            let latestMessageTs = previousSinceTs;

            for (const message of messages) {
                for (const email of collectMessageEmails(message)) {
                    emailSet.add(email);
                }
                const messageTs = parseFlexibleTimestamp(message?.date);
                if (messageTs && (!latestMessageTs || messageTs > latestMessageTs)) {
                    latestMessageTs = messageTs;
                }
            }

            const affectedRows = await store.updateProductStatusByEmails([...emailSet], '封禁');
            const nextSinceTs = latestMessageTs || now;
            await store.setAppConfigValue(ACCESS_DEACTIVATED_SYNC_KEY, String(nextSinceTs));
            accessDeactivatedLastSyncAt = Date.now();

            if (messages.length > 0 || affectedRows > 0) {
                console.log(`[AccessDeactivated] synced messages=${messages.length} matchedEmails=${emailSet.size} updatedProducts=${affectedRows} since=${previousSinceTs || 'all'} nextSince=${nextSinceTs}`);
            }

            return {
                messagesCount: messages.length,
                matchedEmails: emailSet.size,
                updatedProducts: affectedRows,
                previousSinceTs,
                nextSinceTs
            };
        } catch (error) {
            const isUnauthorized = Number(error?.response?.status || 0) === 401;
            if (isUnauthorized) {
                try {
                    const retryResponse = await axios.get(ACCESS_DEACTIVATED_MESSAGES_URL, {
                        headers: await getImapAuthHeaders(true),
                        params,
                        timeout: 30000
                    });

                    const retryMessages = Array.isArray(retryResponse?.data?.messages) ? retryResponse.data.messages : [];
                    const retryEmailSet = new Set();
                    let latestMessageTs = previousSinceTs;

                    for (const message of retryMessages) {
                        for (const email of collectMessageEmails(message)) {
                            retryEmailSet.add(email);
                        }
                        const messageTs = parseFlexibleTimestamp(message?.date);
                        if (messageTs && (!latestMessageTs || messageTs > latestMessageTs)) {
                            latestMessageTs = messageTs;
                        }
                    }

                    const affectedRows = await store.updateProductStatusByEmails([...retryEmailSet], '封禁');
                    const nextSinceTs = latestMessageTs || now;
                    await store.setAppConfigValue(ACCESS_DEACTIVATED_SYNC_KEY, String(nextSinceTs));
                    accessDeactivatedLastSyncAt = Date.now();

                    if (retryMessages.length > 0 || affectedRows > 0) {
                        console.log(`[AccessDeactivated] synced after token refresh messages=${retryMessages.length} matchedEmails=${retryEmailSet.size} updatedProducts=${affectedRows} since=${previousSinceTs || 'all'} nextSince=${nextSinceTs}`);
                    }

                    return {
                        messagesCount: retryMessages.length,
                        matchedEmails: retryEmailSet.size,
                        updatedProducts: affectedRows,
                        previousSinceTs,
                        nextSinceTs
                    };
                } catch (retryError) {
                    console.error(`[AccessDeactivated] sync failed after token refresh: ${retryError.message}`);
                    throw retryError;
                }
            }

            console.error(`[AccessDeactivated] sync failed: ${error.message}`);
            throw error;
        } finally {
            accessDeactivatedSyncPromise = null;
        }
    })();

    return accessDeactivatedSyncPromise;
}

function scheduleAccessDeactivatedSync(delayMs = ACCESS_DEACTIVATED_SYNC_COOLDOWN_MS) {
    if (!isAccessDeactivatedSyncEnabled()) {
        if (accessDeactivatedSyncTimer) {
            clearTimeout(accessDeactivatedSyncTimer);
            accessDeactivatedSyncTimer = null;
        }
        return;
    }

    if (accessDeactivatedSyncTimer) {
        clearTimeout(accessDeactivatedSyncTimer);
        accessDeactivatedSyncTimer = null;
    }

    accessDeactivatedSyncTimer = setTimeout(async () => {
        try {
            await ensureStoreReady();
            await syncAccessDeactivatedProductStatuses(true);
        } catch (error) {
            console.error(`[AccessDeactivated] scheduled sync failed: ${error.message}`);
        } finally {
            if (isAccessDeactivatedSyncEnabled()) {
                scheduleAccessDeactivatedSync(ACCESS_DEACTIVATED_SYNC_COOLDOWN_MS);
            }
        }
    }, Math.max(1000, Number(delayMs) || ACCESS_DEACTIVATED_SYNC_COOLDOWN_MS));
}

async function waitForAvailableActivationSlot(jobSet, maxConcurrentActivations, excludedSlotKeys = [], shouldAbort = null) {
    const excluded = new Set((excludedSlotKeys || []).map((item) => String(item)));
    while (true) {
        if (typeof shouldAbort === 'function' && shouldAbort()) {
            throw new Error('任务已停止');
        }
        let occupied = 0;
        for (const slot of jobSet) {
            if (!excluded.has(String(slot))) {
                occupied += 1;
            }
        }
        if (occupied < Math.max(1, Number(maxConcurrentActivations) || 1)) {
            return;
        }
        await sleep(1000);
    }
}

function formatRuntimeAssetAvailability(availability = {}) {
    return `手机号空闲 ${Number(availability.phoneAvailable || 0)}/${Number(availability.phoneActive || 0)}，银行卡空闲 ${Number(availability.cardAvailable || 0)}/${Number(availability.cardActive || 0)}`;
}

async function getRuntimeAssetLaunchCapacity(maxConfiguredConcurrent) {
    const configuredLimit = Math.max(1, Number(maxConfiguredConcurrent) || 1);
    const availability = await store.getRuntimeAssetAvailability();
    const totalPairs = Math.max(0, Number(availability.totalPairs || 0));
    const availablePairs = Math.max(0, Number(availability.availablePairs || 0));
    const activeJobs = getTotalActiveJobs();
    const effectiveTotalLimit = Math.min(configuredLimit, totalPairs);
    const openSlots = Math.max(0, Math.min(availablePairs, effectiveTotalLimit - activeJobs));

    return {
        configuredLimit,
        availability,
        totalPairs,
        availablePairs,
        activeJobs,
        effectiveTotalLimit,
        openSlots,
        canStart: openSlots > 0
    };
}

function buildRuntimeAssetBusyMessage(capacity) {
    if (!capacity || capacity.totalPairs <= 0) {
        return '手机号或银行卡资产未配置完整，请先在后台补充可用手机号和银行卡';
    }
    return `当前手机号/银行卡资源已被占满，请稍后再试（${formatRuntimeAssetAvailability(capacity.availability)}，运行中任务 ${capacity.activeJobs}/${capacity.effectiveTotalLimit}）`;
}

function tryReserveForegroundLaunchSlot(capacity) {
    if (!capacity?.canStart) {
        return null;
    }
    if (activeForegroundJobs.size >= capacity.configuredLimit) {
        return null;
    }
    if (getTotalActiveJobs() >= capacity.effectiveTotalLimit) {
        return null;
    }
    const slotKey = `launch:${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    reserveForegroundSlot(slotKey);
    return slotKey;
}

function isFatalProductGenerationError(error) {
    const message = String(error?.message || error || '');

    // 这些是「换代理 / 换号能解决」的临时性问题，绝对不算致命，要让父进程重试
    const transientRetry =
        message.includes('OpenAI 鉴权服务异常')
        || message.includes('代理或网络持续超时')
        || message.includes('浏览器连接被代理多次关闭')
        || message.includes('PAYPAL_PROXY_SESSION_BAD')
        || message.includes('STRIPE_PAYPAL_METHOD_UNAVAILABLE')
        || message.includes('STRIPE_PAYPAL_TRIGGER_TIMEOUT')
        || message.includes('PAYPAL_DATADOME_CHALLENGE')
        || message.includes('PAYPAL_APPROVE_STUCK')
        || message.includes('CHECKOUT_EMPTY_URL')
        || message.includes('Stripe PayPal 支付方式未成功跳转')
        || message.includes('Stripe 0 元页未提供 PayPal 支付方式')
        || message.includes('PayPal DataDome challenge')
        || message.includes('支付代理 session 不稳定')
        || message.includes('user_already_exists')
        || message.includes('该邮箱已被注册')
        || message.includes('个人资料表单校验失败');
    if (transientRetry) {
        return false;
    }

    const proxyFatal =
        message.includes('代理连接失败')
        || message.includes('代理认证失败')
        || message.includes('代理响应异常')
        || message.includes('代理不可用')
        || message.includes('账号余额');
    return message.includes('系统维护中')
        || message.includes('余额不足')
        || message.includes('资产池枯竭')
        || proxyFatal
        || message.includes('无法获取有效的 Access Token')
        || message.includes('页面仍无法正常显示')
        // 支付已成功但协议提取失败：当前条停止重试，管理员后台手动补 RT 即可
        || message.includes('支付已成功但协议提取失败')
        || message.includes('支付已成功并占位入库');
}

function isPaidButProtocolFailedProductGenerationError(error) {
    const message = String(error?.message || error || '');
    return message.includes('支付已成功但协议提取失败')
        || message.includes('支付已成功并占位入库');
}

function isAmountValidationFailureError(error) {
    const message = String(error?.message || error || '');
    return error?.code === 'AMOUNT_VALIDATION_FAILED'
        || message.includes('Stripe 金额校验连续')
        || message.includes('AMOUNT_VALIDATION_FAILED');
}

function isPaymentEnvironmentGenerationError(error) {
    const message = String(error?.message || error || '');
    const event = getPrimaryActivationErrorEvent(message);
    if (event?.code && isPaymentEnvironmentErrorCode(event.code)) {
        return true;
    }
    return message.includes('支付代理 session')
        || message.includes('代理 session 连续')
        || message.includes('Stripe PayPal 支付方式未成功跳转')
        || message.includes('Stripe 0 元页未提供 PayPal 支付方式')
        || message.includes('PayPal DataDome challenge')
        || message.includes('PayPal 审批/表单阶段卡住');
}

function shouldAbortAdminProductGeneration(error) {
    const abortPaidProtocolFailure = String(process.env.PRODUCT_GENERATION_ABORT_ON_PAID_PROTOCOL_FAILURE || '0').trim() === '1';
    if (abortPaidProtocolFailure && isPaidButProtocolFailedProductGenerationError(error)) {
        return true;
    }

    const strictFatalStop = String(process.env.PRODUCT_GENERATION_ABORT_ON_FATAL || '0').trim() === '1';
    return strictFatalStop && isFatalProductGenerationError(error);
}

function shouldSkipAdminProductGenerationItem(error) {
    return isFatalProductGenerationError(error) || isPaidButProtocolFailedProductGenerationError(error);
}

function formatGigabytes(bytes) {
    return `${(Math.max(0, Number(bytes) || 0) / (1024 ** 3)).toFixed(1)}G`;
}

function generatePaypalPassword(length = 14) {
    return generateSafeAccountPassword(Math.max(16, Number(length) || 16));
}

function getPaypalPasswordForRun() {
    return String(process.env.PAYPAL_PASSWORD || '').trim() || generatePaypalPassword();
}

function formatDuration(ms) {
    const totalSeconds = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
    const days = Math.floor(totalSeconds / 86400);
    const hours = Math.floor((totalSeconds % 86400) / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;

    if (days > 0) {
        return `${days}天 ${hours}时 ${minutes}分`;
    }
    if (hours > 0) {
        return `${hours}时 ${minutes}分 ${seconds}秒`;
    }
    if (minutes > 0) {
        return `${minutes}分 ${seconds}秒`;
    }
    return `${seconds}秒`;
}

function getCpuTimesSnapshot() {
    return os.cpus().map((cpu) => {
        const times = cpu.times || {};
        const idle = Number(times.idle || 0);
        const total = Object.values(times).reduce((sum, value) => sum + Number(value || 0), 0);
        return { idle, total };
    });
}

async function getCpuUsagePercent(sampleMs = 200) {
    const start = getCpuTimesSnapshot();
    await sleep(sampleMs);
    const end = getCpuTimesSnapshot();

    let idleDiff = 0;
    let totalDiff = 0;
    for (let index = 0; index < Math.min(start.length, end.length); index += 1) {
        idleDiff += Math.max(0, end[index].idle - start[index].idle);
        totalDiff += Math.max(0, end[index].total - start[index].total);
    }

    if (totalDiff <= 0) {
        return 0;
    }

    return Math.max(0, Math.min(100, Math.round((1 - (idleDiff / totalDiff)) * 100)));
}

function getDiskMetrics() {
    const cwdRootWithSlash = path.parse(process.cwd()).root || 'C:\\';
    const driveLetter = cwdRootWithSlash.replace(/[\\\/]+$/, '') || 'C:';
    const buildDiskMetrics = (totalBytes, freeBytes) => {
        const safeTotalBytes = Math.max(0, Number(totalBytes) || 0);
        const safeFreeBytes = Math.max(0, Number(freeBytes) || 0);
        const usedBytes = Math.max(0, safeTotalBytes - safeFreeBytes);
        const percent = safeTotalBytes > 0
            ? Math.max(0, Math.min(100, Math.round((usedBytes / safeTotalBytes) * 100)))
            : 0;

        return {
            drive: driveLetter,
            usedBytes,
            totalBytes: safeTotalBytes,
            percent,
            usedText: formatGigabytes(usedBytes),
            totalText: formatGigabytes(safeTotalBytes)
        };
    };

    try {
        if (typeof fs.statfsSync === 'function') {
            const stats = fs.statfsSync(cwdRootWithSlash);
            const blockSize = Math.max(0, Number(stats.bsize) || 0);
            const totalBlocks = Math.max(0, Number(stats.blocks) || 0);
            const freeBlocks = Math.max(0, Number(stats.bfree ?? stats.bavail) || 0);
            const totalBytes = blockSize * totalBlocks;
            const freeBytes = blockSize * freeBlocks;

            if (totalBytes > 0) {
                return buildDiskMetrics(totalBytes, freeBytes);
            }
        }
    } catch (_) {
    }

    try {
        const script = `(Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${driveLetter}'" | Select-Object Size,FreeSpace) | ConvertTo-Json -Compress`;
        const output = execFileSync('powershell', ['-NoProfile', '-Command', script], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            timeout: 4000
        }).trim();

        if (!output) {
            return null;
        }

        const parsed = JSON.parse(output);
        return buildDiskMetrics(parsed.Size, parsed.FreeSpace);
    } catch (_) {
        return null;
    }
}

async function getSystemMetrics() {
    const now = Date.now();
    if (systemMetricsCache.data && (now - systemMetricsCache.ts) < 5000) {
        return systemMetricsCache.data;
    }
    if (systemMetricsCache.promise) {
        return systemMetricsCache.promise;
    }

    systemMetricsCache.promise = (async () => {
        const totalMem = os.totalmem();
        const freeMem = os.freemem();
        const usedMem = Math.max(0, totalMem - freeMem);
        const memoryPercent = totalMem > 0 ? Math.max(0, Math.min(100, Math.round((usedMem / totalMem) * 100))) : 0;
        const cpuPercent = await getCpuUsagePercent();
        const disk = getDiskMetrics();

        const data = {
            cpu: {
                percent: cpuPercent,
                text: `${cpuPercent}%`
            },
            memory: {
                percent: memoryPercent,
                usedBytes: usedMem,
                totalBytes: totalMem,
                usedText: formatGigabytes(usedMem),
                totalText: formatGigabytes(totalMem),
                text: `${formatGigabytes(usedMem)}/${formatGigabytes(totalMem)}`
            },
            disk: disk || {
                drive: path.parse(process.cwd()).root.replace(/[\\\/]+$/, '') || 'C:',
                percent: 0,
                usedBytes: 0,
                totalBytes: 0,
                usedText: '0.0G',
                totalText: '0.0G'
            },
            uptime: {
                seconds: Math.max(0, Math.floor(process.uptime())),
                text: formatDuration(process.uptime() * 1000)
            }
        };

        systemMetricsCache = {
            ts: Date.now(),
            data,
            promise: null
        };

        return data;
    })().catch((error) => {
        systemMetricsCache.promise = null;
        throw error;
    });

    return systemMetricsCache.promise;
}

function getLocalVersionInfo() {
    return {
        version: String(process.env.PPLUS_VERSION || '1.0.0'),
        revision: String(process.env.PPLUS_REVISION || ''),
        buildDate: String(process.env.PPLUS_BUILD_DATE || ''),
        image: String(process.env.PPLUS_IMAGE || ''),
        imageRepository: String(process.env.PPLUS_IMAGE_REPOSITORY || 'ghcr.io/yf9436/pplus-project')
    };
}

function getUpdaterUnavailableStatus(message = '') {
    return {
        success: false,
        configured: Boolean(PPLUS_UPDATER_URL && PPLUS_UPDATER_TOKEN),
        available: false,
        current: getLocalVersionInfo(),
        latest: {},
        previous: {},
        target: {},
        hasUpdate: false,
        state: 'unavailable',
        phase: 'unavailable',
        lastError: message || (PPLUS_UPDATER_URL ? 'updater unavailable' : 'updater not configured'),
        lastCheckedAt: '',
        startedAt: '',
        completedAt: ''
    };
}

async function callUpdater(pathname, options = {}) {
    if (!PPLUS_UPDATER_URL || !PPLUS_UPDATER_TOKEN) {
        return getUpdaterUnavailableStatus('更新器未配置');
    }
    try {
        const response = await axios({
            url: `${PPLUS_UPDATER_URL}${pathname}`,
            method: options.method || 'GET',
            data: options.body,
            timeout: options.timeoutMs || PPLUS_UPDATER_TIMEOUT_MS,
            headers: {
                Authorization: `Bearer ${PPLUS_UPDATER_TOKEN}`,
                'Content-Type': 'application/json'
            },
            validateStatus: () => true
        });
        const data = response.data && typeof response.data === 'object' ? response.data : {};
        if (response.status >= 200 && response.status < 300) {
            return {
                ...data,
                available: true,
                configured: data.configured !== false
            };
        }
        return {
            ...getUpdaterUnavailableStatus(data.message || `updater HTTP ${response.status}`),
            available: true,
            state: data.state || 'error',
            phase: data.phase || 'error',
            lastError: data.lastError || data.message || `updater HTTP ${response.status}`
        };
    } catch (error) {
        return getUpdaterUnavailableStatus(error.message || String(error));
    }
}

async function getAdminUpdateStatus() {
    const status = await callUpdater('/status', { timeoutMs: 1500 });
    return {
        ...status,
        current: {
            ...getLocalVersionInfo(),
            ...(status.current || {})
        }
    };
}

async function getUpdateBlockers() {
    const blockers = [];
    if (activeForegroundJobs.size > 0) {
        blockers.push({ type: 'foreground', message: `前台任务运行中：${activeForegroundJobs.size} 个` });
    }
    if (activeBackgroundJobs.size > 0) {
        blockers.push({ type: 'background', message: `后台任务运行中：${activeBackgroundJobs.size} 个` });
    }
    const runningTasks = await store.listUpdateBlockingTasks(20).catch(() => []);
    for (const task of runningTasks) {
        const label = task.cdkCode || task.jobKey;
        blockers.push({
            type: 'task_log',
            jobKey: task.jobKey,
            cdkCode: task.cdkCode,
            message: `任务仍在运行：${label}`
        });
    }
    const maintenance = await store.getMaintenanceModeState().catch(() => ({ enabled: false, drain: false }));
    if (maintenance.drain) {
        blockers.push({ type: 'maintenance_drain', message: '维护模式正在等待运行中任务结束' });
    }
    return blockers;
}

async function enqueueAdminProductGenerationTask(count, options = {}) {
    const targetCount = Math.max(1, Math.min(Number(count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));
    const maxConcurrentActivations = await store.getMaxBackgroundConcurrent().catch(() => 1);
    const initialWorkerCount = Math.min(targetCount, Math.max(1, maxConcurrentActivations));
    const queueConfig = productGenerationQueue.getProductGenerationQueueConfig();
    await productGenerationQueue.ensureProductGenerationQueueReady(queueConfig);
    const task = await store.createTaskLog({
        tokenPreview: 'ADMIN_PRODUCT_GEN',
        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
        status: 'running',
        progress: 1
    });
    let queueJob;
    try {
        queueJob = await productGenerationQueue.enqueueProductGenerationJob({
            task,
            count: targetCount,
            options
        });
    } catch (error) {
        await store.updateTaskLog(task.jobKey, {
            status: 'failed',
            message: `Redis/BullMQ 入队失败: ${error.message || error}`,
            cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
            progress: 1
        }).catch(() => { });
        throw error;
    }
    const queuedSummary = JSON.stringify({
        kind: 'admin_product_generation',
        targetCount,
        completedCount: 0,
        successCount: 0,
        failedCount: 0,
        workerCount: initialWorkerCount,
        aborted: false,
        maxTotalAttempts: Math.max(
            targetCount,
            Number(options.maxTotalAttempts || process.env.ADMIN_PRODUCT_MAX_TOTAL_ATTEMPTS || targetCount * 5) || targetCount * 5
        ),
        launchedAttemptCount: 0,
        runtimeAssetAttemptCount: 0,
        skippedPoolEmailCount: 0,
        exhaustedAttemptBudget: false,
        lastError: '',
        queued: true,
        queueName: queueJob.queueName,
        queueJobId: queueJob.id,
        resumedFromJobKey: options.resumeFrom?.jobKey || null,
        resumedFromTargetCount: options.resumeFrom?.targetCount || null,
        resumedFromCompletedCount: options.resumeFrom?.completedCount || null
    });
    await store.updateTaskLog(task.jobKey, {
        status: 'running',
        message: `已进入 Redis/BullMQ 队列 ${queueConfig.queueName}，等待 worker 执行`,
        rawOutput: queuedSummary,
        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
        progress: 1
    });
    const queueCounts = await productGenerationQueue.getProductGenerationQueueCounts()
        .catch(() => null);
    const queueCountsText = queueCounts
        ? ` waiting=${queueCounts.waiting} active=${queueCounts.active} delayed=${queueCounts.delayed} failed=${queueCounts.failed} completed=${queueCounts.completed}`
        : '';
    logTask(task.jobKey, `📮 Redis/BullMQ 已入队 queue=${queueJob.queueName} jobId=${queueJob.id}${queueCountsText}`);
    registerAdminGenerationStop(task.jobKey, () => {
        productGenerationQueue.cancelProductGenerationJob(queueJob.id)
            .then(async (removed) => {
                if (removed) {
                    await store.updateTaskLog(task.jobKey, {
                        status: 'failed',
                        message: '已停止 Redis/BullMQ 队列中的后台成品生产任务',
                        rawOutput: queuedSummary,
                        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
                        progress: 1
                    }).catch(() => { });
                    logTask(task.jobKey, `🛑 Redis/BullMQ 队列任务已移除 jobId=${queueJob.id}`, 'warn');
                    unregisterAdminGenerationStop(task.jobKey);
                }
            })
            .catch((error) => {
                logTask(task.jobKey, `Redis/BullMQ 队列任务停止失败 jobId=${queueJob.id}: ${error.message || error}`, 'warn');
            });
        return true;
    });
    return {
        task,
        workerCount: initialWorkerCount,
        targetCount,
        queued: true,
        queueName: queueJob.queueName,
        queueJobId: queueJob.id
    };
}

function normalizeAdminProductGenerationState(payload = {}, defaults = {}) {
    const targetCount = Math.max(1, Number(payload.targetCount || defaults.targetCount || 1) || 1);
    const maxTotalAttempts = Math.max(
        targetCount,
        Number(payload.maxTotalAttempts || defaults.maxTotalAttempts || targetCount * 5) || targetCount * 5
    );
    const unitProgress = payload.unitProgress && typeof payload.unitProgress === 'object' && !Array.isArray(payload.unitProgress)
        ? payload.unitProgress
        : {};
    const skippedPoolEmailIds = [...new Set(
        (Array.isArray(payload.skippedPoolEmailIds) ? payload.skippedPoolEmailIds : [])
            .map((id) => Number(id))
            .filter((id) => Number.isInteger(id) && id > 0)
    )];
    return {
        kind: 'admin_product_generation',
        queueGranularity: payload.queueGranularity || defaults.queueGranularity || 'unit',
        unitQueue: Boolean(payload.unitQueue ?? defaults.unitQueue),
        targetCount,
        completedCount: Math.max(0, Number(payload.completedCount || 0) || 0),
        successCount: Math.max(0, Number(payload.successCount || 0) || 0),
        failedCount: Math.max(0, Number(payload.failedCount || 0) || 0),
        skippedCount: Math.max(0, Number(payload.skippedCount || 0) || 0),
        activeUnitCount: Math.max(0, Number(payload.activeUnitCount || 0) || 0),
        workerCount: Math.max(1, Number(payload.workerCount || defaults.workerCount || 1) || 1),
        requestedWorkerCount: Math.max(1, Number(payload.requestedWorkerCount || defaults.requestedWorkerCount || payload.workerCount || defaults.workerCount || 1) || 1),
        queueWorkerConcurrency: Math.max(0, Number(payload.queueWorkerConcurrency || defaults.queueWorkerConcurrency || 0) || 0),
        actualWorkerConcurrency: Math.max(1, Number(payload.actualWorkerConcurrency || payload.workerCount || defaults.workerCount || 1) || 1),
        aborted: Boolean(payload.aborted),
        maxTotalAttempts,
        launchedAttemptCount: Math.max(0, Number(payload.launchedAttemptCount || 0) || 0),
        runtimeAssetAttemptCount: Math.max(0, Number(payload.runtimeAssetAttemptCount || 0) || 0),
        paymentEnvironmentFailureStreak: Math.max(0, Number(payload.paymentEnvironmentFailureStreak || 0) || 0),
        paymentEnvironmentCooldownCount: Math.max(0, Number(payload.paymentEnvironmentCooldownCount || 0) || 0),
        paymentEnvironmentConcurrencyReduced: Boolean(payload.paymentEnvironmentConcurrencyReduced),
        adaptiveWorkerLimit: Math.max(1, Number(payload.adaptiveWorkerLimit || payload.workerCount || defaults.workerCount || 1) || 1),
        skippedPoolEmailIds,
        skippedPoolEmailCount: skippedPoolEmailIds.length,
        exhaustedAttemptBudget: Boolean(payload.exhaustedAttemptBudget),
        lastError: String(payload.lastError || ''),
        queued: Boolean(payload.queued ?? defaults.queued),
        queueName: String(payload.queueName || defaults.queueName || ''),
        queueJobId: payload.queueJobId || defaults.queueJobId || null,
        queueJobIds: Array.isArray(payload.queueJobIds) ? payload.queueJobIds : [],
        resumedFromJobKey: payload.resumedFromJobKey || defaults.resumedFromJobKey || null,
        resumedFromTargetCount: payload.resumedFromTargetCount || defaults.resumedFromTargetCount || null,
        resumedFromCompletedCount: payload.resumedFromCompletedCount || defaults.resumedFromCompletedCount || null,
        unitProgress
    };
}

function computeAdminProductGenerationProgress(state) {
    if (state.successCount >= state.targetCount) {
        return 100;
    }
    const activeProgress = Object.values(state.unitProgress || {})
        .reduce((sum, value) => sum + Math.max(0, Math.min(99, Number(value) || 0)), 0);
    const raw = ((state.successCount * 100) + activeProgress) / Math.max(1, state.targetCount);
    return Math.max(1, Math.min(99, Math.floor(raw)));
}

function buildAdminProductGenerationCounterPayloadFromState(state) {
    return {
        productSuccessCount: state.successCount,
        productTargetCount: state.targetCount,
        productCompletedCount: state.completedCount,
        productFailedCount: state.failedCount,
        productLaunchedAttemptCount: state.launchedAttemptCount,
        productMaxTotalAttempts: state.maxTotalAttempts,
        productRuntimeAssetAttemptCount: state.runtimeAssetAttemptCount,
        productWorkerCount: state.workerCount,
        productRequestedWorkerCount: state.requestedWorkerCount || state.workerCount,
        productQueueWorkerConcurrency: state.queueWorkerConcurrency || 0
    };
}

function formatAdminProductGenerationCounters(state) {
    return `成功 ${state.successCount}/${state.targetCount}，失败 ${state.failedCount}，任务尝试 ${state.launchedAttemptCount}/${state.maxTotalAttempts}，资产尝试 ${state.runtimeAssetAttemptCount}`;
}

function applyAdminProductPaymentEnvironmentSignal(state, taskJobKey, reason = '') {
    state.paymentEnvironmentFailureStreak += 1;
    if (state.paymentEnvironmentFailureStreak < ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN) {
        return false;
    }

    state.paymentEnvironmentCooldownCount += 1;
    state.paymentEnvironmentFailureStreak = 0;
    state.paymentEnvironmentConcurrencyReduced = true;
    const nextWorkerCount = Math.max(1, Math.min(
        state.workerCount,
        ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY
    ));
    if (nextWorkerCount < state.workerCount) {
        state.adaptiveWorkerLimit = Math.min(state.adaptiveWorkerLimit, ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY);
        state.workerCount = nextWorkerCount;
        logTask(
            taskJobKey,
            `支付环境连续失败达到阈值，单元队列并发已降为 ${state.workerCount}，后续不再自动扩容${reason ? `: ${reason}` : ''}`,
            'warn'
        );
    } else {
        logTask(
            taskJobKey,
            `支付环境连续失败达到阈值，单元队列保持并发 ${state.workerCount}，后续补发将进入冷却${reason ? `: ${reason}` : ''}`,
            'warn'
        );
    }
    return true;
}

async function mutateAdminProductGenerationTaskState(taskJobKey, updater, defaults = {}) {
    const result = await store.mutateTaskLogRawOutput(taskJobKey, ({ row, payload }) => {
        const state = normalizeAdminProductGenerationState(payload, defaults);
        const update = updater(state, row) || {};
        const nextState = normalizeAdminProductGenerationState(update.state || state, defaults);
        const status = update.status || row.status || 'running';
        const progress = update.progress == null
            ? computeAdminProductGenerationProgress(nextState)
            : update.progress;
        const message = update.message == null
            ? `${formatAdminProductGenerationCounters(nextState)}｜后台成品生产运行中`
            : update.message;
        return {
            payload: nextState,
            status,
            message,
            progress,
            cdkCode: `ADMIN_PRODUCT_GEN:${nextState.targetCount}`,
            result: update.result
        };
    });
    const state = normalizeAdminProductGenerationState(result.payload, defaults);
    broadcastToTask(taskJobKey, {
        type: TERMINAL_TASK_STATUSES.has(result.status) ? 'status' : 'progress',
        jobKey: taskJobKey,
        progress: result.progress,
        status: result.status,
        message: result.message,
        ...buildAdminProductGenerationCounterPayloadFromState(state)
    });
    return {
        ...result,
        state
    };
}

async function publishAdminProductGenerationUnitProgress(taskJobKey, attemptIndex, message, itemProgress, defaults = {}) {
    return mutateAdminProductGenerationTaskState(taskJobKey, (state) => {
        state.unitProgress[String(attemptIndex)] = Math.max(0, Math.min(99, Number(itemProgress) || 0));
        return {
            state,
            status: 'running',
            message: `${formatAdminProductGenerationCounters(state)}｜${message}`
        };
    }, defaults);
}

async function recordAdminProductGenerationRuntimeAssetUse(taskJobKey, attemptIndex, message, defaults = {}) {
    return mutateAdminProductGenerationTaskState(taskJobKey, (state) => {
        state.runtimeAssetAttemptCount += 1;
        return {
            state,
            status: 'running',
            message: `${formatAdminProductGenerationCounters(state)}｜${message}`
        };
    }, defaults);
}

async function recordAdminProductGenerationPaymentEnvironmentFailure(taskJobKey, reason, defaults = {}) {
    return mutateAdminProductGenerationTaskState(taskJobKey, (state) => {
        applyAdminProductPaymentEnvironmentSignal(state, taskJobKey, reason);
        return {
            state,
            status: 'running',
            message: `${formatAdminProductGenerationCounters(state)}｜支付环境失败已记录${reason ? `: ${reason}` : ''}`
        };
    }, defaults);
}

function buildAdminProductGenerationFinalMessage(state) {
    if (state.aborted) {
        return `生产中止，成功 ${state.successCount}/${state.targetCount} 个，失败 ${state.failedCount} 个${state.lastError ? `，原因：${state.lastError}` : ''}`;
    }
    if (state.successCount >= state.targetCount) {
        return `成功生产 ${state.successCount}/${state.targetCount} 个成品号，失败 ${state.failedCount} 个`;
    }
    return `生产未达目标：成功 ${state.successCount}/${state.targetCount} 个，失败 ${state.failedCount} 个，任务尝试 ${state.launchedAttemptCount}/${state.maxTotalAttempts}，资产尝试 ${state.runtimeAssetAttemptCount}${state.lastError ? `，最后错误：${state.lastError}` : ''}`;
}

function reserveAdminProductGenerationFollowupAttempts(state, desiredCount, delayMs = 0) {
    const jobsToEnqueue = [];
    const remainingBudget = Math.max(0, state.maxTotalAttempts - state.launchedAttemptCount);
    const remainingNeeded = Math.max(0, state.targetCount - state.successCount - state.activeUnitCount);
    const openWorkerSlots = Math.max(0, state.workerCount - state.activeUnitCount);
    const scheduleCount = Math.min(
        Math.max(0, Number(desiredCount) || 0),
        remainingBudget,
        remainingNeeded,
        openWorkerSlots
    );
    for (let i = 0; i < scheduleCount; i += 1) {
        state.launchedAttemptCount += 1;
        state.activeUnitCount += 1;
        jobsToEnqueue.push({
            attemptIndex: state.launchedAttemptCount,
            delayMs
        });
    }
    return jobsToEnqueue;
}

async function enqueueReservedAdminProductGenerationUnits(taskJobKey, targetCount, options, jobsToEnqueue = [], queueName = '') {
    if (!jobsToEnqueue.length) {
        return [];
    }
    try {
        const jobs = await productGenerationQueue.enqueueProductGenerationUnitJobs({
            taskJobKey,
            targetCount,
            options,
            attempts: jobsToEnqueue
        });
        logTask(
            taskJobKey,
            `📮 Redis/BullMQ 已补发单元任务 ${jobs.map((job) => `#${job.attemptIndex}`).join(', ')}${queueName ? ` queue=${queueName}` : ''}`
        );
        return jobs;
    } catch (error) {
        await mutateAdminProductGenerationTaskState(taskJobKey, (state) => {
            state.activeUnitCount = Math.max(0, state.activeUnitCount - jobsToEnqueue.length);
            state.aborted = true;
            state.lastError = `Redis/BullMQ 单元任务补发失败: ${error.message || error}`;
            return {
                state,
                status: 'failed',
                progress: Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / state.targetCount))),
                message: buildAdminProductGenerationFinalMessage(state)
            };
        }, { targetCount });
        throw error;
    }
}

async function persistGeneratedProductResult(result, taskJobKey, attemptIndex, maxTotalAttempts) {
    await store.addProduct(result.email, result.sub2apiPath || result.sub2apiFile || '', null, null, result.imapKey || null, {
        plusConfirmed: true
    });
    try {
        const savedProduct = await store.getProductByEmail(result.email);
        if (savedProduct) {
            await maybeQueueAutoProductProtocolRepair(savedProduct, taskJobKey)
                .catch((queueError) => {
                    logTask(
                        taskJobKey,
                        `尝试 ${attemptIndex}/${maxTotalAttempts} 自动补凭证入队失败: ${queueError.message || queueError}`,
                        'warn'
                    );
                });
            const uploadResult = await uploadProductsToSupplierWarehouse([savedProduct], {
                requireAutoEnabled: true
            });
            if (!uploadResult.skipped) {
                logTask(taskJobKey, `尝试 ${attemptIndex}/${maxTotalAttempts} 成品号已自动上传仓库 email=${result.email} mailCode=${uploadResult.uploadedMailCodeCount || 0}`);
            }
        }
    } catch (uploadError) {
        logTask(
            taskJobKey,
            `尝试 ${attemptIndex}/${maxTotalAttempts} 成品号自动上传仓库失败，可稍后在成品号池手动上传: ${uploadError.message || uploadError}`,
            'warn'
        );
    }
}

async function enqueueAdminProductGenerationUnitTask(count, options = {}) {
    const targetCount = Math.max(1, Math.min(Number(count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));
    const maxConcurrentActivations = await store.getMaxBackgroundConcurrent().catch(() => 1);
    const requestedWorkerCount = Math.min(targetCount, Math.max(1, maxConcurrentActivations));
    const maxTotalAttempts = Math.max(
        targetCount,
        Number(options.maxTotalAttempts || process.env.ADMIN_PRODUCT_MAX_TOTAL_ATTEMPTS || targetCount * 5) || targetCount * 5
    );
    const queueConfig = productGenerationQueue.getProductGenerationQueueConfig();
    const queueWorkerConcurrency = queueConfig.workerEnabled
        ? Math.max(1, Number(queueConfig.workerConcurrency || 1) || 1)
        : requestedWorkerCount;
    const initialWorkerCount = Math.max(1, Math.min(requestedWorkerCount, queueWorkerConcurrency));
    const initialAttemptCount = Math.max(1, Math.min(targetCount, initialWorkerCount, maxTotalAttempts));
    await productGenerationQueue.ensureProductGenerationQueueReady(queueConfig);
    const task = await store.createTaskLog({
        tokenPreview: 'ADMIN_PRODUCT_GEN',
        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
        status: 'running',
        progress: 1
    });

    const initialState = normalizeAdminProductGenerationState({
        kind: 'admin_product_generation',
        queueGranularity: 'unit',
        unitQueue: true,
        targetCount,
        completedCount: 0,
        successCount: 0,
        failedCount: 0,
        skippedCount: 0,
        activeUnitCount: initialAttemptCount,
        workerCount: initialWorkerCount,
        requestedWorkerCount,
        queueWorkerConcurrency,
        actualWorkerConcurrency: initialWorkerCount,
        aborted: false,
        maxTotalAttempts,
        launchedAttemptCount: initialAttemptCount,
        runtimeAssetAttemptCount: 0,
        paymentEnvironmentFailureStreak: 0,
        paymentEnvironmentCooldownCount: 0,
        paymentEnvironmentConcurrencyReduced: false,
        adaptiveWorkerLimit: initialWorkerCount,
        skippedPoolEmailIds: [],
        exhaustedAttemptBudget: false,
        lastError: '',
        queued: true,
        queueName: queueConfig.queueName,
        queueJobIds: [],
        resumedFromJobKey: options.resumeFrom?.jobKey || null,
        resumedFromTargetCount: options.resumeFrom?.targetCount || null,
        resumedFromCompletedCount: options.resumeFrom?.completedCount || null,
        unitProgress: {}
    }, {
        targetCount,
        maxTotalAttempts,
        workerCount: initialWorkerCount,
        requestedWorkerCount,
        queueWorkerConcurrency,
        actualWorkerConcurrency: initialWorkerCount,
        queued: true,
        queueName: queueConfig.queueName,
        unitQueue: true
    });

    await store.updateTaskLog(task.jobKey, {
        status: 'running',
        message: `Redis/BullMQ 单元队列已创建，准备启动 ${initialAttemptCount} 个生产单元（请求并发 ${requestedWorkerCount}，worker实际并发 ${queueWorkerConcurrency}，本批生效 ${initialWorkerCount}）`,
        rawOutput: JSON.stringify(initialState),
        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
        progress: 1
    });

    const initialAttempts = Array.from({ length: initialAttemptCount }, (_, index) => ({
        attemptIndex: index + 1,
        delayMs: 0
    }));
    let queueJobs = [];
    try {
        queueJobs = await productGenerationQueue.enqueueProductGenerationUnitJobs({
            task,
            taskJobKey: task.jobKey,
            targetCount,
            options,
            attempts: initialAttempts
        });
        const jobIds = queueJobs.map((job) => job.id);
        await mutateAdminProductGenerationTaskState(task.jobKey, (state) => {
            state.queueJobIds = jobIds;
            return {
                state,
                status: 'running',
                message: `${formatAdminProductGenerationCounters(state)}｜Redis/BullMQ 单元队列已入队 ${jobIds.length} 个生产单元`
            };
        }, {
            targetCount,
            maxTotalAttempts,
            workerCount: initialWorkerCount,
            requestedWorkerCount,
            queueWorkerConcurrency,
            actualWorkerConcurrency: initialWorkerCount,
            queued: true,
            queueName: queueConfig.queueName,
            unitQueue: true
        });
    } catch (error) {
        await store.updateTaskLog(task.jobKey, {
            status: 'failed',
            message: `Redis/BullMQ 单元入队失败: ${error.message || error}`,
            rawOutput: JSON.stringify({
                ...initialState,
                aborted: true,
                lastError: `Redis/BullMQ 单元入队失败: ${error.message || error}`
            }),
            cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
            progress: 1
        }).catch(() => { });
        throw error;
    }

    const queueCounts = await productGenerationQueue.getProductGenerationQueueCounts()
        .catch(() => null);
    const queueCountsText = queueCounts
        ? ` waiting=${queueCounts.waiting} active=${queueCounts.active} delayed=${queueCounts.delayed} failed=${queueCounts.failed} completed=${queueCounts.completed}`
        : '';
    logTask(
        task.jobKey,
        `📮 Redis/BullMQ 单元队列已入队 queue=${queueConfig.queueName} jobs=${queueJobs.length} `
        + `requestedWorkerCount=${requestedWorkerCount} queueWorkerConcurrency=${queueWorkerConcurrency} effectiveWorkerCount=${initialWorkerCount}${queueCountsText}`
    );
    registerAdminGenerationStop(task.jobKey, () => {
        stopProductCreation(task.jobKey);
        mutateAdminProductGenerationTaskState(task.jobKey, (state) => {
            state.aborted = true;
            state.lastError = '任务已停止';
            return {
                state,
                status: 'failed',
                message: buildAdminProductGenerationFinalMessage(state),
                progress: Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / state.targetCount)))
            };
        }, { targetCount, maxTotalAttempts, workerCount: initialWorkerCount, requestedWorkerCount, queueWorkerConcurrency, unitQueue: true })
            .catch((error) => {
                logTask(task.jobKey, `单元队列停止状态写入失败: ${error.message || error}`, 'warn');
            });
        productGenerationQueue.cancelProductGenerationJobsForTask(task.jobKey)
            .then(async (cancelResult) => {
                if (cancelResult.removed > 0) {
                    await mutateAdminProductGenerationTaskState(task.jobKey, (state) => {
                        state.activeUnitCount = Math.max(0, state.activeUnitCount - cancelResult.removed);
                        return {
                            state,
                            status: 'failed',
                            message: buildAdminProductGenerationFinalMessage(state),
                            progress: Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / state.targetCount)))
                        };
                    }, { targetCount, maxTotalAttempts, workerCount: initialWorkerCount, requestedWorkerCount, queueWorkerConcurrency, unitQueue: true }).catch(() => { });
                }
                logTask(
                    task.jobKey,
                    `🛑 Redis/BullMQ 单元队列停止：已移除等待/延迟任务 ${cancelResult.removed} 个，活跃任务 ${cancelResult.active} 个已发送取消信号`,
                    'warn'
                );
            })
            .catch((error) => {
                logTask(task.jobKey, `Redis/BullMQ 单元队列停止失败: ${error.message || error}`, 'warn');
            });
        return true;
    });

    return {
        task,
        workerCount: initialWorkerCount,
        requestedWorkerCount,
        queueWorkerConcurrency,
        targetCount,
        queued: true,
        queueName: queueConfig.queueName,
        queueGranularity: 'unit',
        queueJobIds: queueJobs.map((job) => job.id)
    };
}

async function startAdminProductGenerationTask(count, options = {}) {
    if (!options.fromQueueWorker && productGenerationQueue.isProductGenerationQueueEnabled()) {
        try {
            const queueConfig = productGenerationQueue.getProductGenerationQueueConfig();
            if (queueConfig.granularity === 'unit') {
                return await enqueueAdminProductGenerationUnitTask(count, options);
            }
            return await enqueueAdminProductGenerationTask(count, options);
        } catch (error) {
            const message = `Redis/BullMQ 入队失败: ${error.message || error}`;
            if (productGenerationQueue.isProductGenerationQueueRequired()) {
                throw new Error(message);
            }
            console.warn(`[ProductQueue] ${message}，回退本进程执行`);
            runtimeLog.push({
                jobKey: '',
                level: 'warn',
                source: 'product-queue',
                text: `${message}，已回退本进程执行`
            });
        }
    }
    return startAdminProductGenerationTaskLocal(count, options);
}

async function startAdminProductGenerationTaskLocal(count, options = {}) {
    const targetCount = Math.max(1, Math.min(Number(count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));
    const maxConcurrentActivations = await store.getMaxBackgroundConcurrent();
    const assetCapacity = await getRuntimeAssetLaunchCapacity(maxConcurrentActivations);
    if (!assetCapacity.canStart) {
        throw new Error(buildRuntimeAssetBusyMessage(assetCapacity));
    }
    const initialWorkerCount = Math.min(targetCount, Math.max(1, maxConcurrentActivations), assetCapacity.openSlots);
    let workerCount = initialWorkerCount;
    let activeWorkerCount = 0;
    let launchedWorkerCount = 0;
    let scalingWorkers = false;
    const workerPromises = [];
    const singleItemNoAccountSwap = targetCount === 1;
    const resumeFrom = options.resumeFrom || null;
    const maxTotalAttempts = Math.max(
        targetCount,
        Number(options.maxTotalAttempts || process.env.ADMIN_PRODUCT_MAX_TOTAL_ATTEMPTS || targetCount * 5) || targetCount * 5
    );
    const task = options.task || await store.createTaskLog({
        tokenPreview: 'ADMIN_PRODUCT_GEN',
        cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
        status: 'running',
        progress: 1
    });
    if (!options.task && typeof options.onTaskCreated === 'function') {
        options.onTaskCreated(task);
    }

    const itemProgress = new Map();
    let completed = 0;
    let successCount = 0;
    let failedCount = 0;
    let nextIndex = 1;
    let lastError = '';
    let lastProgress = 1;
    let aborted = false;
    let exhaustedAttemptBudget = false;
    let runtimeAssetAttemptCount = 0;
    let paymentEnvironmentFailureStreak = 0;
    let paymentEnvironmentCooldownCount = 0;
    let paymentEnvironmentConcurrencyReduced = false;
    let adaptiveWorkerLimit = Math.max(1, maxConcurrentActivations);
    const generationSkippedPoolEmailIds = new Set();
    const paymentEnvironmentProgressSignals = new Set();

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        const killed = stopProductCreation(task.jobKey);
        logTask(
            task.jobKey,
            killed > 0
                ? `管理员请求停止：已终止 ${killed} 个当前子进程，本批次不再排队新的成品生产`
                : '管理员请求停止：本批次不再排队新的成品生产',
            'warn'
        );
    });

    const buildGenerationSummary = () => JSON.stringify({
        kind: 'admin_product_generation',
        targetCount,
        completedCount: completed,
        successCount,
        failedCount,
        workerCount,
        aborted,
        maxTotalAttempts,
        launchedAttemptCount: Math.max(completed, nextIndex - 1),
        runtimeAssetAttemptCount,
        paymentEnvironmentFailureStreak,
        paymentEnvironmentCooldownCount,
        paymentEnvironmentConcurrencyReduced,
        adaptiveWorkerLimit,
        requestedWorkerCount: initialWorkerCount,
        queueWorkerConcurrency: 0,
        actualWorkerConcurrency: workerCount,
        skippedPoolEmailCount: generationSkippedPoolEmailIds.size,
        exhaustedAttemptBudget,
        lastError,
        resumedFromJobKey: resumeFrom?.jobKey || null,
        resumedFromTargetCount: resumeFrom?.targetCount || null,
        resumedFromCompletedCount: resumeFrom?.completedCount || null
    });

    const formatGenerationCounters = () => {
        const launchedAttemptCount = Math.max(completed, nextIndex - 1);
        return `成功 ${successCount}/${targetCount}，失败 ${failedCount}，任务尝试 ${launchedAttemptCount}/${maxTotalAttempts}，资产尝试 ${runtimeAssetAttemptCount}`;
    };
    const buildGenerationCounterPayload = () => ({
        productSuccessCount: successCount,
        productTargetCount: targetCount,
        productCompletedCount: completed,
        productFailedCount: failedCount,
        productLaunchedAttemptCount: Math.max(completed, nextIndex - 1),
        productMaxTotalAttempts: maxTotalAttempts,
        productRuntimeAssetAttemptCount: runtimeAssetAttemptCount
    });

    const computeBatchProgress = () => {
        const inFlightProgress = Array.from(itemProgress.values()).reduce((sum, value) => sum + Math.max(0, Math.min(99, Number(value) || 0)), 0);
        const raw = ((successCount * 100) + inFlightProgress) / targetCount;
        return Math.max(1, Math.min(99, Math.floor(raw)));
    };

    const publishBatchProgress = async (message) => {
        const progress = computeBatchProgress();
        lastProgress = progress;
        const displayMessage = `${formatGenerationCounters()}｜${message}`;
        await store.updateTaskLog(task.jobKey, {
            status: 'running',
            message: displayMessage,
            rawOutput: buildGenerationSummary(),
            cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
            progress
        });
        broadcastToTask(task.jobKey, {
            type: 'progress',
            jobKey: task.jobKey,
            progress,
            status: 'running',
            message: displayMessage,
            ...buildGenerationCounterPayload()
        });
    };

    logTask(
        task.jobKey,
        `🎬 后台成品生产启动  count=${targetCount}  workerCount=${workerCount}  ${formatRuntimeAssetAvailability(assetCapacity.availability)}${resumeFrom ? `  resumeFrom=${resumeFrom.jobKey}` : ''}`
    );

    const runPromise = (async () => {
        const worker = async (workerIndex) => {
            activeWorkerCount += 1;
            logTask(task.jobKey, `🧵 后台生产线程 ${workerIndex} 已启动 (${activeWorkerCount}/${workerCount})`);
            try {
                while (true) {
                    if (aborted) {
                        return;
                    }
                    if (successCount >= targetCount) {
                        return;
                    }
                    if (paymentEnvironmentConcurrencyReduced && activeWorkerCount > workerCount) {
                        logTask(
                            task.jobKey,
                            `🧵 后台生产线程 ${workerIndex} 因支付环境降级退出，当前并发上限 ${workerCount}`,
                            'warn'
                        );
                        return;
                    }
                    if (nextIndex > maxTotalAttempts) {
                        exhaustedAttemptBudget = true;
                        lastError = `达到最大尝试次数 ${maxTotalAttempts}，成功 ${successCount}/${targetCount}`;
                        return;
                    }
                    if (successCount + itemProgress.size >= targetCount) {
                        await sleep(500);
                        continue;
                    }
                    const currentIndex = nextIndex;
                    nextIndex += 1;

                    const slotKey = `${task.jobKey}:item:${currentIndex}`;
                    itemProgress.set(currentIndex, 0);

                    try {
                        let produced = false;
                        let attempt = 0;
                        const maxItemAttempts = singleItemNoAccountSwap ? 1 : ADMIN_PRODUCT_ITEM_MAX_ATTEMPTS;
                        let amountSwapCount = 0;
                        const maxAmountSwaps = ADMIN_PRODUCT_AMOUNT_SWAP_LIMIT;

                        while (!produced) {
                            if (aborted) {
                                return;
                            }

                            attempt += 1;
                            itemProgress.set(currentIndex, 1);
                            await publishBatchProgress(
                                activeBackgroundJobs.size >= workerCount
                                    ? `尝试 ${currentIndex}/${maxTotalAttempts} 正在排队等待空闲并发槽位...`
                                    : `线程 ${workerIndex}: 正在生产目标 ${successCount + 1}/${targetCount}（尝试 ${currentIndex}/${maxTotalAttempts}）...`
                            );

                            await waitForAvailableActivationSlot(activeBackgroundJobs, workerCount, [], () => aborted);
                            if (aborted) {
                                throw new Error('任务已停止');
                            }
                            reserveBackgroundSlot(slotKey);

                            try {
                                const loggedRuntimeAssets = new Set();
                                await publishBatchProgress(`线程 ${workerIndex}: 正在生产目标 ${successCount + 1}/${targetCount} (尝试 ${currentIndex}/${maxTotalAttempts}，本条第 ${attempt} 次)...`);
                                const result = await startProductCreation('', async (progressData) => {
                                    itemProgress.set(currentIndex, Math.max(0, Math.min(99, Number(progressData.progress) || 0)));
                                    if (progressData.paymentEnvironmentFailure) {
                                        const signalKey = [
                                            currentIndex,
                                            attempt,
                                            progressData.accountAttempt || 0,
                                            progressData.activationAttempt || 0,
                                            progressData.activationErrorCode || '',
                                            progressData.message || ''
                                        ].join(':');
                                        if (!paymentEnvironmentProgressSignals.has(signalKey)) {
                                            paymentEnvironmentProgressSignals.add(signalKey);
                                            paymentEnvironmentFailureStreak += 1;
                                            const reason = String(progressData.activationErrorCode || progressData.message || 'payment_environment_failure').slice(0, 160);
                                            logTask(
                                                task.jobKey,
                                                `线程 ${workerIndex} · 支付环境失败 ${paymentEnvironmentFailureStreak}/${ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN}: ${reason}`,
                                                'warn'
                                            );
                                            if (paymentEnvironmentFailureStreak >= ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN) {
                                                paymentEnvironmentCooldownCount += 1;
                                                paymentEnvironmentFailureStreak = 0;
                                                if (workerCount > ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY) {
                                                    adaptiveWorkerLimit = Math.min(adaptiveWorkerLimit, ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY);
                                                    workerCount = Math.max(1, adaptiveWorkerLimit);
                                                    paymentEnvironmentConcurrencyReduced = true;
                                                    logTask(
                                                        task.jobKey,
                                                        `支付环境连续失败达到阈值，批次并发已降为 ${workerCount}，本批次不再自动扩容`,
                                                        'warn'
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    if (progressData.phone && (progressData.cardNumber || progressData.cardLast4)) {
                                        const cardForLog = progressData.cardNumber || progressData.cardLast4;
                                        const assetLogKey = `${currentIndex}:${attempt}:${progressData.phone}:${cardForLog}`;
                                        if (!loggedRuntimeAssets.has(assetLogKey)) {
                                            loggedRuntimeAssets.add(assetLogKey);
                                            runtimeAssetAttemptCount += 1;
                                            const isInlinePhoneSwitch = String(progressData.message || '').includes('PayPal 当前页面已切换手机号');
                                            const activationLabel = progressData.activationAttempt && progressData.activationAttemptLimit
                                                ? ` · 激活 ${progressData.activationAttempt}/${progressData.activationAttemptLimit}`
                                                : '';
                                            logTask(
                                                task.jobKey,
                                                isInlinePhoneSwitch
                                                    ? `线程 ${workerIndex} · 任务尝试 ${currentIndex}/${maxTotalAttempts}${activationLabel} · 资产尝试 ${runtimeAssetAttemptCount} PayPal当前页面已切换手机号=${progressData.phone} 银行卡号=${cardForLog}`
                                                    : `线程 ${workerIndex} · 任务尝试 ${currentIndex}/${maxTotalAttempts}${activationLabel} · 资产尝试 ${runtimeAssetAttemptCount} 使用手机号=${progressData.phone} 银行卡号=${cardForLog}`
                                            );
                                        }
                                    }
                                    const itemMessage = progressData.message || `正在生产目标 ${successCount + 1}/${targetCount}...`;
                                    const activationLabel = progressData.activationAttempt && progressData.activationAttemptLimit
                                        ? ` · 激活 ${progressData.activationAttempt}/${progressData.activationAttemptLimit}`
                                        : '';
                                    await publishBatchProgress(`线程 ${workerIndex} · 任务尝试 ${currentIndex}/${maxTotalAttempts}${activationLabel}: ${itemMessage}`);
                                }, {
                                    jobKey: task.jobKey,
                                    maxAccountRetries: singleItemNoAccountSwap ? 1 : ADMIN_PRODUCT_ACCOUNT_RETRIES_PER_ITEM,
                                    excludedPoolEmailIds: generationSkippedPoolEmailIds
                                });

                                if (result?.success) {
                                    await store.addProduct(result.email, result.sub2apiPath || result.sub2apiFile || '', null, null, result.imapKey || null, {
                                        plusConfirmed: true
                                    });
                                    try {
                                        const savedProduct = await store.getProductByEmail(result.email);
                                        if (savedProduct) {
                                            await maybeQueueAutoProductProtocolRepair(savedProduct, task.jobKey)
                                                .catch((queueError) => {
                                                    logTask(
                                                        task.jobKey,
                                                        `尝试 ${currentIndex}/${maxTotalAttempts} 自动补凭证入队失败: ${queueError.message || queueError}`,
                                                        'warn'
                                                    );
                                                });
                                            const uploadResult = await uploadProductsToSupplierWarehouse([savedProduct], {
                                                requireAutoEnabled: true
                                            });
                                            if (!uploadResult.skipped) {
                                                logTask(task.jobKey, `尝试 ${currentIndex}/${maxTotalAttempts} 成品号已自动上传仓库 email=${result.email} mailCode=${uploadResult.uploadedMailCodeCount || 0}`);
                                            }
                                        }
                                    } catch (uploadError) {
                                        logTask(
                                            task.jobKey,
                                            `尝试 ${currentIndex}/${maxTotalAttempts} 成品号自动上传仓库失败，可稍后在成品号池手动上传: ${uploadError.message || uploadError}`,
                                            'warn'
                                        );
                                    }
                                    successCount += 1;
                                    paymentEnvironmentFailureStreak = 0;
                                    produced = true;
                                    logTask(task.jobKey, `线程 ${workerIndex} · 成品成功 ${successCount}/${targetCount}（尝试 ${currentIndex}/${maxTotalAttempts}）email=${result.email}`);
                                } else {
                                    throw new Error('未返回成功结果');
                                }
                            } catch (error) {
                                lastError = error.message || '未知错误';
                                if (aborted || String(lastError).includes('任务已停止')) {
                                    aborted = true;
                                    lastError = '任务已停止';
                                    logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 收到停止指令，当前线程退出`, 'warn');
                                    return;
                                }
                                if (isPaymentEnvironmentGenerationError(error)) {
                                    paymentEnvironmentFailureStreak += 1;
                                    logTask(
                                        task.jobKey,
                                        `线程 ${workerIndex} · 支付环境连续失败 ${paymentEnvironmentFailureStreak}/${ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN}: ${lastError}`,
                                        'warn'
                                    );
                                    if (paymentEnvironmentFailureStreak >= ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN) {
                                        paymentEnvironmentCooldownCount += 1;
                                        paymentEnvironmentFailureStreak = 0;
                                        if (workerCount > 1) {
                                            adaptiveWorkerLimit = Math.min(adaptiveWorkerLimit, ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY);
                                            workerCount = Math.max(1, adaptiveWorkerLimit);
                                            paymentEnvironmentConcurrencyReduced = true;
                                            logTask(
                                                task.jobKey,
                                                `支付环境连续失败达到阈值，批次并发已降为 ${workerCount}，本批次不再自动扩容`,
                                                'warn'
                                            );
                                        }
                                        await publishBatchProgress(`支付环境连续失败，暂停 ${Math.round(ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS / 1000)} 秒后继续`);
                                        await sleep(ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS);
                                    }
                                }
                                if (shouldAbortAdminProductGeneration(error)) {
                                    failedCount += 1;
                                    aborted = true;
                                    logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 遇到致命错误，任务终止: ${lastError}`, 'error');
                                    throw error;
                                }
                                if (shouldSkipAdminProductGenerationItem(error)) {
                                    failedCount += 1;
                                    produced = true;
                                    itemProgress.set(currentIndex, 99);
                                    logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 遇到致命错误，已跳过当前条并继续后续任务: ${lastError}`, 'warn');
                                    await publishBatchProgress(`线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 失败跳过，继续补目标: ${lastError}`);
                                    continue;
                                }
                                if (isAmountValidationFailureError(error)) {
                                    const noPromoEmail = String(error?.email || '').trim();
                                    const noPromoPoolEmailId = Number(error?.poolEmailId || 0);
                                    if (noPromoPoolEmailId > 0) {
                                        generationSkippedPoolEmailIds.add(noPromoPoolEmailId);
                                    }
                                    if (noPromoEmail) {
                                        try {
                                            await store.markPoolEmailNoPromo(noPromoEmail);
                                        } catch (markError) {
                                            logTask(task.jobKey, `线程 ${workerIndex} · 标记邮箱「无优惠」失败 email=${noPromoEmail}: ${markError.message || markError}`, 'warn');
                                        }
                                    }
                                    if (amountSwapCount >= maxAmountSwaps) {
                                        failedCount += 1;
                                        produced = true;
                                        itemProgress.set(currentIndex, 99);
                                        logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 连续 ${amountSwapCount} 次账号无 0 元资格，已跳过当前条并继续补目标: ${lastError}`, 'warn');
                                        await publishBatchProgress(`线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 换号 ${amountSwapCount}/${maxAmountSwaps} 仍失败，跳过: ${lastError}`);
                                        continue;
                                    }
                                    amountSwapCount += 1;
                                    attempt = Math.max(0, attempt - 1);
                                    logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 账号无 0 元资格，自动换号 ${amountSwapCount}/${maxAmountSwaps}: ${lastError}`, 'warn');
                                    await publishBatchProgress(`线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 账号无 0 元资格，自动换号 ${amountSwapCount}/${maxAmountSwaps}`);
                                    await sleep(1000);
                                    continue;
                                }
                                if (attempt >= maxItemAttempts) {
                                    failedCount += 1;
                                    produced = true;
                                    itemProgress.set(currentIndex, 99);
                                    logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 连续失败 ${attempt}/${maxItemAttempts} 次，已跳过当前条并继续补目标: ${lastError}`, 'warn');
                                    await publishBatchProgress(`线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 连续失败 ${attempt}/${maxItemAttempts} 次，继续补目标: ${lastError}`);
                                    continue;
                                }
                                logTask(task.jobKey, `线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 非致命失败，准备重试: ${lastError}`, 'warn');
                                itemProgress.set(currentIndex, 1);
                                await publishBatchProgress(`线程 ${workerIndex} · 尝试 ${currentIndex}/${maxTotalAttempts} 失败重试中: ${lastError}`);
                                await sleep(ADMIN_PRODUCT_RETRY_DELAY_MS);
                            } finally {
                                releaseBackgroundSlot(slotKey);
                            }
                        }
                    } finally {
                        if (!aborted) {
                            completed += 1;
                            itemProgress.delete(currentIndex);
                            await publishBatchProgress(
                                successCount >= targetCount
                                    ? '生产任务收尾中...'
                                    : `成品成功 ${successCount}/${targetCount}，已尝试 ${completed}/${maxTotalAttempts}，继续补足目标...`
                            );
                        }
                    }
                }
            } finally {
                activeWorkerCount = Math.max(0, activeWorkerCount - 1);
                logTask(task.jobKey, `🧵 后台生产线程 ${workerIndex} 已退出 (${activeWorkerCount}/${workerCount})`);
            }
        };

        const launchWorker = () => {
            launchedWorkerCount += 1;
            const workerIndex = launchedWorkerCount;
            const promise = worker(workerIndex);
            workerPromises.push(promise);
            return promise;
        };

        const maybeScaleWorkers = async () => {
            if (scalingWorkers || aborted || successCount >= targetCount || nextIndex > maxTotalAttempts) {
                return;
            }
            scalingWorkers = true;
            try {
                const latestMaxConcurrent = await store.getMaxBackgroundConcurrent()
                    .catch(() => maxConcurrentActivations);
                const configuredLimit = Math.min(
                    adaptiveWorkerLimit,
                    Math.max(1, Number(latestMaxConcurrent) || maxConcurrentActivations || 1)
                );
                const latestCapacity = await getRuntimeAssetLaunchCapacity(configuredLimit)
                    .catch(() => null);
                const openSlots = Math.max(0, Number(latestCapacity?.openSlots || 0));
                const remainingSuccessSlots = Math.max(0, targetCount - successCount - itemProgress.size);
                const remainingAttemptBudget = Math.max(0, maxTotalAttempts - nextIndex + 1);
                const remainingItems = Math.min(remainingSuccessSlots, remainingAttemptBudget);
                const addCount = Math.min(
                    remainingItems,
                    openSlots,
                    Math.max(0, configuredLimit - activeWorkerCount)
                );

                if (addCount <= 0) {
                    return;
                }

                workerCount = Math.max(workerCount, Math.min(configuredLimit, activeWorkerCount + addCount));
                logTask(
                    task.jobKey,
                    `🧵 后台生产并发扩容 +${addCount}，当前线程 ${activeWorkerCount + addCount}/${configuredLimit}，${latestCapacity ? formatRuntimeAssetAvailability(latestCapacity.availability) : '资源状态未知'}`
                );
                for (let i = 0; i < addCount; i += 1) {
                    launchWorker();
                }
            } finally {
                scalingWorkers = false;
            }
        };

        try {
            for (let i = 0; i < initialWorkerCount; i += 1) {
                launchWorker();
            }

            while (workerPromises.length > 0) {
                await maybeScaleWorkers();
                const settled = await Promise.race([
                    ...workerPromises.map((promise, index) => promise
                        .then(() => ({ index }))
                        .catch((error) => ({ index, error }))),
                    sleep(5000).then(() => ({ tick: true }))
                ]);
                if (settled.tick) {
                    continue;
                }
                workerPromises.splice(settled.index, 1);
                if (settled.error) {
                    throw settled.error;
                }
            }

            const finalStatus = aborted || successCount < targetCount ? 'failed' : 'success';
            const finalMessage = aborted
                ? `生产中止，成功 ${successCount}/${targetCount} 个，失败 ${failedCount} 个${lastError ? `，原因：${lastError}` : ''}`
                : successCount < targetCount
                ? `生产未达目标：成功 ${successCount}/${targetCount} 个，失败 ${failedCount} 个，任务尝试 ${Math.max(completed, nextIndex - 1)}/${maxTotalAttempts}，资产尝试 ${runtimeAssetAttemptCount}${lastError ? `，最后错误：${lastError}` : ''}`
                : `成功生产 ${successCount}/${targetCount} 个成品号，失败 ${failedCount} 个`;
            const finalProgress = successCount >= targetCount ? 100 : Math.max(1, Math.min(99, Math.floor((successCount * 100) / targetCount)));

            await store.updateTaskLog(task.jobKey, {
                status: finalStatus,
                message: finalMessage,
                rawOutput: buildGenerationSummary(),
                cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
                progress: finalProgress
            });
            broadcastToTask(task.jobKey, {
                type: 'status',
                jobKey: task.jobKey,
                progress: finalProgress,
                status: finalStatus,
                message: finalMessage,
                ...buildGenerationCounterPayload()
            });
        } catch (error) {
            lastError = error.message || lastError || '未知错误';
            const finalProgress = Math.max(1, Math.min(99, Math.floor((successCount * 100) / targetCount)));
            const finalMessage = `后台成品生产异常：成功 ${successCount}/${targetCount}，失败 ${failedCount}，任务尝试 ${Math.max(completed, nextIndex - 1)}/${maxTotalAttempts}，资产尝试 ${runtimeAssetAttemptCount}，${lastError}`;
            await store.updateTaskLog(task.jobKey, {
                status: 'failed',
                message: finalMessage,
                rawOutput: buildGenerationSummary(),
                cdkCode: `ADMIN_PRODUCT_GEN:${targetCount}`,
                progress: finalProgress
            });
            broadcastToTask(task.jobKey, {
                type: 'status',
                jobKey: task.jobKey,
                progress: finalProgress,
                status: 'failed',
                message: finalMessage,
                ...buildGenerationCounterPayload()
            });
        } finally {
            const releasedSlots = releaseBackgroundSlotsForJobKey(task.jobKey);
            if (releasedSlots > 0) {
                logTask(task.jobKey, `🧹 已释放 ${releasedSlots} 个遗留后台并发槽位`, 'warn');
            }
            unregisterAdminGenerationStop(task.jobKey);
        }
    })();

    if (options.awaitCompletion) {
        await runPromise;
    }
    return { task, workerCount, targetCount };
}

function startAdminProductGenerationUnitStopWatcher(taskJobKey, signal) {
    let stopped = false;
    let timer = null;
    const requestStop = () => {
        if (stopped) {
            return;
        }
        stopped = true;
        stopProductCreation(taskJobKey);
    };

    if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', requestStop, { once: true });
    }

    timer = setInterval(async () => {
        try {
            const task = await store.getTaskStatus(taskJobKey);
            if (!task || task.status !== 'running') {
                requestStop();
                return;
            }
            if (task.raw_output) {
                const payload = JSON.parse(task.raw_output);
                if (payload?.aborted) {
                    requestStop();
                }
            }
        } catch (_) { }
    }, 2000);
    timer.unref?.();

    return {
        isStopped: () => stopped || Boolean(signal?.aborted),
        close: () => {
            if (timer) {
                clearInterval(timer);
                timer = null;
            }
            if (signal && typeof signal.removeEventListener === 'function') {
                signal.removeEventListener('abort', requestStop);
            }
        }
    };
}

async function runAdminProductGenerationUnitAttempt({
    taskJobKey,
    attemptIndex,
    targetCount,
    maxTotalAttempts,
    options = {},
    signal = null,
    shouldAbort = () => false
}) {
    let produced = false;
    let attempt = 0;
    const singleItemNoAccountSwap = targetCount === 1;
    const maxItemAttempts = singleItemNoAccountSwap ? 1 : ADMIN_PRODUCT_ITEM_MAX_ATTEMPTS;
    let amountSwapCount = 0;
    const maxAmountSwaps = ADMIN_PRODUCT_AMOUNT_SWAP_LIMIT;
    const skippedPoolEmailIds = new Set(Array.isArray(options.skippedPoolEmailIds) ? options.skippedPoolEmailIds : []);
    let lastError = '';
    let lastProgressWriteAt = 0;
    let lastProgressMessage = '';
    let lastProgressValue = -1;
    const loggedRuntimeAssets = new Set();
    const recordedPaymentEnvironmentSignals = new Set();
    let paymentEnvironmentSignalRecorded = false;

    const throwIfStopped = () => {
        if (shouldAbort() || signal?.aborted) {
            throw new Error('任务已停止');
        }
    };

    const publishProgress = async (message, progress, force = false) => {
        const safeProgress = Math.max(0, Math.min(99, Number(progress) || 0));
        const now = Date.now();
        if (!force && message === lastProgressMessage && safeProgress === lastProgressValue && now - lastProgressWriteAt < 1000) {
            return;
        }
        lastProgressMessage = message;
        lastProgressValue = safeProgress;
        lastProgressWriteAt = now;
        await publishAdminProductGenerationUnitProgress(
            taskJobKey,
            attemptIndex,
            `单元 ${attemptIndex}/${maxTotalAttempts}: ${message}`,
            safeProgress,
            {
                targetCount,
                maxTotalAttempts,
                unitQueue: true
            }
        );
    };

    while (!produced) {
        throwIfStopped();
        attempt += 1;
        await publishProgress(`正在生产目标单元（本条第 ${attempt}/${maxItemAttempts} 次）`, 1, true);

        try {
            const result = await startProductCreation('', async (progressData) => {
                const progressValue = Math.max(0, Math.min(99, Number(progressData.progress) || 0));
                if (progressData.paymentEnvironmentFailure) {
                    const signalKey = [
                        attemptIndex,
                        attempt,
                        progressData.accountAttempt || 0,
                        progressData.activationAttempt || 0,
                        progressData.activationErrorCode || '',
                        progressData.message || ''
                    ].join(':');
                    if (!recordedPaymentEnvironmentSignals.has(signalKey)) {
                        recordedPaymentEnvironmentSignals.add(signalKey);
                        paymentEnvironmentSignalRecorded = true;
                        const reason = String(progressData.activationErrorCode || progressData.message || 'payment_environment_failure').slice(0, 160);
                        recordAdminProductGenerationPaymentEnvironmentFailure(taskJobKey, reason, {
                            targetCount,
                            maxTotalAttempts,
                            unitQueue: true
                        }).catch((error) => {
                            logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 支付环境状态写入失败: ${error.message || error}`, 'warn');
                        });
                    }
                }
                if (progressData.phone && (progressData.cardNumber || progressData.cardLast4)) {
                    const cardForLog = progressData.cardNumber || progressData.cardLast4;
                    const assetLogKey = `${attemptIndex}:${attempt}:${progressData.phone}:${cardForLog}`;
                    if (!loggedRuntimeAssets.has(assetLogKey)) {
                        loggedRuntimeAssets.add(assetLogKey);
                        const isInlinePhoneSwitch = String(progressData.message || '').includes('PayPal 当前页面已切换手机号');
                        const activationLabel = progressData.activationAttempt && progressData.activationAttemptLimit
                            ? ` · 激活 ${progressData.activationAttempt}/${progressData.activationAttemptLimit}`
                            : '';
                        const assetMessage = isInlinePhoneSwitch
                            ? `单元 ${attemptIndex}/${maxTotalAttempts}${activationLabel} PayPal当前页面已切换手机号=${progressData.phone} 银行卡号=${cardForLog}`
                            : `单元 ${attemptIndex}/${maxTotalAttempts}${activationLabel} 使用手机号=${progressData.phone} 银行卡号=${cardForLog}`;
                        logTask(taskJobKey, assetMessage);
                        recordAdminProductGenerationRuntimeAssetUse(taskJobKey, attemptIndex, assetMessage, {
                            targetCount,
                            maxTotalAttempts,
                            unitQueue: true
                        }).catch((error) => {
                            logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 资产计数写入失败: ${error.message || error}`, 'warn');
                        });
                    }
                }
                const activationLabel = progressData.activationAttempt && progressData.activationAttemptLimit
                    ? ` · 激活 ${progressData.activationAttempt}/${progressData.activationAttemptLimit}`
                    : '';
                publishProgress(
                    `${activationLabel ? `${activationLabel}: ` : ''}${progressData.message || '成品号创建中...'}`,
                    progressValue
                ).catch((error) => {
                    logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 进度写入失败: ${error.message || error}`, 'warn');
                });
            }, {
                jobKey: taskJobKey,
                maxAccountRetries: singleItemNoAccountSwap ? 1 : ADMIN_PRODUCT_ACCOUNT_RETRIES_PER_ITEM,
                excludedPoolEmailIds: skippedPoolEmailIds
            });

            throwIfStopped();
            if (!result?.success) {
                throw new Error('未返回成功结果');
            }
            await persistGeneratedProductResult(result, taskJobKey, attemptIndex, maxTotalAttempts);
            await publishProgress(`成品生产成功 email=${result.email}`, 99, true);
            return {
                success: true,
                email: result.email,
                skippedPoolEmailIds: [...skippedPoolEmailIds]
            };
        } catch (error) {
            lastError = error.message || '未知错误';
            if (String(lastError).includes('任务已停止') || shouldAbort() || signal?.aborted) {
                throw new Error('任务已停止');
            }

            if (isPaymentEnvironmentGenerationError(error)) {
                logTask(
                    taskJobKey,
                    `单元 ${attemptIndex}/${maxTotalAttempts} 支付环境失败: ${lastError}`,
                    'warn'
                );
            }
            if (shouldAbortAdminProductGeneration(error)) {
                throw error;
            }
            if (shouldSkipAdminProductGenerationItem(error)) {
                return {
                    success: false,
                    skipped: true,
                    error: lastError,
                    skippedPoolEmailIds: [...skippedPoolEmailIds],
                    paymentEnvironmentFailure: isPaymentEnvironmentGenerationError(error) && !paymentEnvironmentSignalRecorded,
                    amountValidationFailure: isAmountValidationFailureError(error)
                };
            }
            if (isAmountValidationFailureError(error)) {
                const noPromoEmail = String(error?.email || '').trim();
                const noPromoPoolEmailId = Number(error?.poolEmailId || 0);
                if (noPromoPoolEmailId > 0) {
                    skippedPoolEmailIds.add(noPromoPoolEmailId);
                }
                if (noPromoEmail) {
                    try {
                        await store.markPoolEmailNoPromo(noPromoEmail);
                    } catch (markError) {
                        logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 标记邮箱「无优惠」失败 email=${noPromoEmail}: ${markError.message || markError}`, 'warn');
                    }
                }
                if (amountSwapCount >= maxAmountSwaps) {
                    return {
                        success: false,
                        error: lastError,
                        amountValidationFailure: true,
                        skippedPoolEmailIds: [...skippedPoolEmailIds]
                    };
                }
                amountSwapCount += 1;
                attempt = Math.max(0, attempt - 1);
                logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 账号无 0 元资格，自动换号 ${amountSwapCount}/${maxAmountSwaps}: ${lastError}`, 'warn');
                await publishProgress(`账号无 0 元资格，自动换号 ${amountSwapCount}/${maxAmountSwaps}`, 1, true);
                await sleep(1000);
                continue;
            }
            if (attempt >= maxItemAttempts) {
                return {
                    success: false,
                    error: lastError,
                    skippedPoolEmailIds: [...skippedPoolEmailIds],
                    paymentEnvironmentFailure: isPaymentEnvironmentGenerationError(error) && !paymentEnvironmentSignalRecorded,
                    amountValidationFailure: isAmountValidationFailureError(error)
                };
            }
            logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 非致命失败，准备重试: ${lastError}`, 'warn');
            await publishProgress(`失败重试中: ${lastError}`, 1, true);
            await sleep(ADMIN_PRODUCT_RETRY_DELAY_MS);
        }
    }

    return {
        success: false,
        error: lastError || '未知错误',
        skippedPoolEmailIds: [...skippedPoolEmailIds],
        paymentEnvironmentFailure: lastError ? isPaymentEnvironmentGenerationError(lastError) && !paymentEnvironmentSignalRecorded : false
    };
}

async function completeAdminProductGenerationUnitAttempt({
    taskJobKey,
    attemptIndex,
    targetCount,
    maxTotalAttempts,
    options = {},
    outcome = null,
    error = null
}) {
    const errorMessage = String(error?.message || error || outcome?.error || '').trim();
    const wasStopped = errorMessage.includes('任务已停止');
    const skippedWithoutFailure = Boolean(outcome?.skipped) && !wasStopped;
    const paymentEnvironmentFailure = Boolean(outcome?.paymentEnvironmentFailure || (error && isPaymentEnvironmentGenerationError(error)));
    const amountValidationFailure = Boolean(outcome?.amountValidationFailure || (error && isAmountValidationFailureError(error)));
    const skippedPoolEmailIds = Array.isArray(outcome?.skippedPoolEmailIds) ? outcome.skippedPoolEmailIds : [];
    const mutation = await mutateAdminProductGenerationTaskState(taskJobKey, (state) => {
        delete state.unitProgress[String(attemptIndex)];
        state.completedCount += 1;
        state.activeUnitCount = Math.max(0, state.activeUnitCount - 1);
        for (const id of skippedPoolEmailIds) {
            const numericId = Number(id);
            if (Number.isInteger(numericId) && numericId > 0 && !state.skippedPoolEmailIds.includes(numericId)) {
                state.skippedPoolEmailIds.push(numericId);
            }
        }
        state.skippedPoolEmailCount = state.skippedPoolEmailIds.length;

        if (outcome?.success) {
            state.successCount += 1;
            state.paymentEnvironmentFailureStreak = 0;
            state.lastError = '';
        } else if (skippedWithoutFailure) {
            state.skippedCount += 1;
            state.lastError = errorMessage || state.lastError;
        } else if (wasStopped) {
            state.aborted = true;
            state.lastError = '任务已停止';
        } else {
            state.failedCount += 1;
            state.lastError = errorMessage || '生产单元失败';
            if (paymentEnvironmentFailure) {
                applyAdminProductPaymentEnvironmentSignal(state, taskJobKey, errorMessage);
            } else if (!amountValidationFailure) {
                state.paymentEnvironmentFailureStreak = 0;
            }
            if (shouldAbortAdminProductGeneration(error)) {
                state.aborted = true;
            }
        }

        let status = 'running';
        let message = `${formatAdminProductGenerationCounters(state)}｜单元 ${attemptIndex}/${maxTotalAttempts} 已结束，继续补足目标`;
        let progress = computeAdminProductGenerationProgress(state);
        let jobsToEnqueue = [];
        let delayMs = 0;

        if (state.successCount >= state.targetCount) {
            status = 'success';
            progress = 100;
            message = buildAdminProductGenerationFinalMessage(state);
        } else if (state.aborted) {
            status = 'failed';
            progress = Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / state.targetCount)));
            message = buildAdminProductGenerationFinalMessage(state);
        } else if (state.launchedAttemptCount >= state.maxTotalAttempts && state.activeUnitCount <= 0) {
            state.exhaustedAttemptBudget = true;
            status = 'failed';
            progress = Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / state.targetCount)));
            message = buildAdminProductGenerationFinalMessage(state);
        } else if (!state.aborted) {
            delayMs = paymentEnvironmentFailure && state.paymentEnvironmentConcurrencyReduced
                ? ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS
                : 0;
            jobsToEnqueue = reserveAdminProductGenerationFollowupAttempts(state, state.workerCount, delayMs);
            if (jobsToEnqueue.length > 0) {
                message = `${formatAdminProductGenerationCounters(state)}｜已补发 ${jobsToEnqueue.length} 个生产单元${delayMs ? `，延迟 ${Math.round(delayMs / 1000)} 秒后执行` : ''}`;
            }
        }

        return {
            state,
            status,
            progress,
            message,
            result: {
                jobsToEnqueue,
                delayMs
            }
        };
    }, {
        targetCount,
        maxTotalAttempts,
        unitQueue: true
    });

    const jobsToEnqueue = mutation.result?.jobsToEnqueue || [];
    await enqueueReservedAdminProductGenerationUnits(
        taskJobKey,
        targetCount,
        options,
        jobsToEnqueue,
        mutation.state.queueName
    );

    if (mutation.status !== 'running') {
        unregisterAdminGenerationStop(taskJobKey);
    }

    return mutation;
}

async function processAdminProductGenerationUnitJob(data = {}, job = {}, signal = null) {
    const taskJobKey = String(data?.taskJobKey || '').trim();
    const attemptIndex = Math.max(1, Number(data?.attemptIndex || 0) || 0);
    const targetCount = Math.max(1, Number(data?.targetCount || 1) || 1);
    const options = data.options || {};
    const maxTotalAttempts = Math.max(
        targetCount,
        Number(options.maxTotalAttempts || process.env.ADMIN_PRODUCT_MAX_TOTAL_ATTEMPTS || targetCount * 5) || targetCount * 5
    );
    if (!taskJobKey) {
        throw new Error('Redis/BullMQ product generation unit job missing taskJobKey');
    }
    if (!attemptIndex) {
        throw new Error('Redis/BullMQ product generation unit job missing attemptIndex');
    }

    logTask(taskJobKey, `📥 Redis/BullMQ worker 接手单元任务 jobId=${job.id} attempt=${attemptIndex}/${maxTotalAttempts}`);
    const stopWatcher = startAdminProductGenerationUnitStopWatcher(taskJobKey, signal);
    const slotKey = `${taskJobKey}:unit:${attemptIndex}`;
    let reservedSlot = false;
    let outcome = null;
    let caughtError = null;
    let unitFinalized = false;

    try {
        const taskStatus = await store.getTaskStatus(taskJobKey);
        let taskPayload = {};
        if (taskStatus?.raw_output) {
            try {
                taskPayload = JSON.parse(taskStatus.raw_output);
            } catch (_) {
                taskPayload = {};
            }
        }
        const state = normalizeAdminProductGenerationState(taskPayload, { targetCount, maxTotalAttempts, unitQueue: true });
        if (state.aborted || taskStatus?.status !== 'running' || state.successCount >= state.targetCount) {
            outcome = { success: false, skipped: true, error: state.aborted ? '任务已停止' : '目标已达成' };
            unitFinalized = true;
            return await completeAdminProductGenerationUnitAttempt({
                taskJobKey,
                attemptIndex,
                targetCount,
                maxTotalAttempts,
                options,
                outcome
            });
        }

        await publishAdminProductGenerationUnitProgress(
            taskJobKey,
            attemptIndex,
            `单元 ${attemptIndex}/${maxTotalAttempts}: 等待后台并发槽位`,
            1,
            { targetCount, maxTotalAttempts, unitQueue: true }
        );
        await waitForAvailableActivationSlot(activeBackgroundJobs, state.workerCount, [], () => stopWatcher.isStopped());
        if (stopWatcher.isStopped()) {
            throw new Error('任务已停止');
        }
        reserveBackgroundSlot(slotKey);
        reservedSlot = true;

        outcome = await runAdminProductGenerationUnitAttempt({
            taskJobKey,
            attemptIndex,
            targetCount,
            maxTotalAttempts,
            options: {
                ...options,
                skippedPoolEmailIds: state.skippedPoolEmailIds
            },
            signal,
            shouldAbort: () => stopWatcher.isStopped()
        });
        unitFinalized = true;
        return await completeAdminProductGenerationUnitAttempt({
            taskJobKey,
            attemptIndex,
            targetCount,
            maxTotalAttempts,
            options,
            outcome
        });
    } catch (error) {
        caughtError = error;
        if (!unitFinalized) {
            unitFinalized = true;
            await completeAdminProductGenerationUnitAttempt({
                taskJobKey,
                attemptIndex,
                targetCount,
                maxTotalAttempts,
                options,
                outcome,
                error
            });
        }
        if (String(error?.message || error || '').includes('任务已停止')) {
            return { stopped: true, taskJobKey, attemptIndex };
        }
        return { failed: true, taskJobKey, attemptIndex, error: error.message || String(error) };
    } finally {
        if (reservedSlot) {
            releaseBackgroundSlot(slotKey);
        }
        stopWatcher.close();
        if (caughtError) {
            logTask(taskJobKey, `单元 ${attemptIndex}/${maxTotalAttempts} 已结束: ${caughtError.message || caughtError}`, 'warn');
        }
    }
}

async function startAdminProductGenerationQueueWorkerIfEnabled() {
    const result = await productGenerationQueue.startProductGenerationQueueWorker({
        processor: async (data, job, signal) => {
            if (job.name === productGenerationQueue.ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME) {
                return processAdminProductGenerationUnitJob(data, job, signal);
            }
            const taskJobKey = String(data?.taskJobKey || '').trim();
            const count = Math.max(1, Number(data?.count || 1) || 1);
            const task = {
                jobKey: taskJobKey,
                displayTime: String(data?.taskDisplayTime || '')
            };
            if (!task.jobKey) {
                throw new Error('Redis/BullMQ product generation job missing taskJobKey');
            }
            logTask(task.jobKey, `📥 Redis/BullMQ worker 接手 queueJobId=${job.id}`);
            await store.updateTaskLog(task.jobKey, {
                status: 'running',
                message: `Redis/BullMQ worker 已接手，开始后台成品生产 jobId=${job.id}`,
                cdkCode: `ADMIN_PRODUCT_GEN:${count}`,
                progress: 1
            });
            await startAdminProductGenerationTaskLocal(count, {
                ...(data.options || {}),
                task,
                fromQueueWorker: true,
                awaitCompletion: true
            });
            return { taskJobKey: task.jobKey, count };
        },
        onLog: (jobKey, message, level = 'log') => {
            const key = String(jobKey || '').trim();
            if (key) {
                logTask(key, message, level);
            } else {
                const logger = level === 'error' ? console.error : level === 'warn' ? console.warn : console.log;
                logger(`[ProductQueue] ${message}`);
            }
        }
    });
    if (result.started) {
        console.log(
            `[ProductQueue] Redis/BullMQ worker ready queue=${result.queueName} concurrency=${result.concurrency}${result.reused ? ' reused=1' : ''}`
        );
    }
    return result;
}

function broadcastToTask(jobKey, data) {
    const clients = taskClients.get(jobKey);
    if (clients) {
        const message = JSON.stringify(data);
        for (const client of clients) {
            if (client.readyState === WebSocket.OPEN) {
                client.send(message);
            }
        }
    }
}

function unsubscribeTaskClient(jobKey, ws) {
    if (!jobKey || !taskClients.has(jobKey)) {
        return;
    }
    const clients = taskClients.get(jobKey);
    clients.delete(ws);
    if (clients.size === 0) {
        taskClients.delete(jobKey);
    }
}

function getProductTaskCounterPayload(task = {}) {
    const cdkCode = String(task.cdk_code || task.cdkCode || '');

    let payload = null;
    try {
        payload = task.raw_output ? JSON.parse(task.raw_output) : null;
    } catch (_) { }

    if (cdkCode.startsWith('ADMIN_PRODUCT_GEN:')) {
        const targetFromCdk = Number((cdkCode.match(/^ADMIN_PRODUCT_GEN:(\d+)/) || [])[1] || 0) || 0;
        return {
            productSuccessCount: Math.max(0, Number(payload?.successCount) || 0),
            productTargetCount: Math.max(0, Number(payload?.targetCount) || targetFromCdk),
            productCompletedCount: Math.max(0, Number(payload?.completedCount) || 0),
            productFailedCount: Math.max(0, Number(payload?.failedCount) || 0)
        };
    }

    if (cdkCode.startsWith('PRODUCT_CANDIDATE_PREP:')) {
        const targetFromCdk = Number((cdkCode.match(/^PRODUCT_CANDIDATE_PREP:(\d+)/) || [])[1] || 0) || 0;
        return {
            productSuccessCount: Math.max(0, Number(payload?.preparedCount) || 0),
            productTargetCount: Math.max(0, Number(payload?.targetCount) || targetFromCdk),
            productCompletedCount: Math.max(0, Number(payload?.attemptCount) || 0),
            productFailedCount: Math.max(0, Number(payload?.failedCount) || 0)
        };
    }

    if (cdkCode.startsWith('PRODUCT_STOCK_CTL:')) {
        const targetFromCdk = Number((cdkCode.match(/^PRODUCT_STOCK_CTL:(\d+)/) || [])[1] || 0) || 0;
        return {
            productSuccessCount: Math.max(0, Number(payload?.effectiveReady || payload?.readyStock) || 0),
            productTargetCount: Math.max(0, Number(payload?.targetReady) || targetFromCdk),
            productCompletedCount: Math.max(0, Number(payload?.cycleCount) || 0),
            productFailedCount: Math.max(0, Number(payload?.failureCount) || 0)
        };
    }

    return {};
}

async function sendTaskSnapshot(ws, jobKey) {
    const task = await store.getTaskStatus(jobKey);
    if (!task || ws.readyState !== WebSocket.OPEN) {
        return;
    }

    const productCounters = getProductTaskCounterPayload(task);
    let summary = null;
    if (task.raw_output) {
        try {
            const parsed = JSON.parse(task.raw_output);
            if (parsed && typeof parsed === 'object' && ['mother_batch_register', 'mfa_pending_complete', 'unverified_reverify', 'sub2api_submit', 'sub_account_session_fetch'].includes(parsed.kind)) {
                summary = parsed;
            }
        } catch (_) {
            summary = null;
        }
    }
    const transportSummary = prepareMotherBatchSummaryForTransport(summary);
    ws.send(JSON.stringify({
        type: 'snapshot',
        jobKey,
        status: task.status,
        message: task.message,
        progress: Number(task.progress || 0),
        cdkCode: task.cdk_code || null,
        phone: task.phone || null,
        cardLast4: task.card_last4 || null,
        isTerminal: TERMINAL_TASK_STATUSES.has(task.status),
        summary: transportSummary,
        stats: transportSummary?.stats || null,
        ...productCounters
    }));
}

function logTask(jobKey, message, level = 'log') {
    runtimeLog.push({
        jobKey,
        level,
        source: 'task',
        text: String(message || '')
    });
    const logger = console[level] || console.log;
    logger(`[Task ${jobKey}] ${message}`);
}

function prepareMotherBatchSummaryForTransport(summary) {
    if (!summary || typeof summary !== 'object') {
        return null;
    }
    const transportSummary = { ...summary };
    delete transportSummary.results;
    return transportSummary;
}

function logTaskChunk(jobKey, attempt, source, chunk) {
    const text = String(chunk || '');
    if (!text) {
        return;
    }

    const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = normalized.split('\n');
    for (const line of lines) {
        if (!line.trim()) {
            continue;
        }
        runtimeLog.push({
            jobKey,
            level: source === 'stderr' ? 'stderr' : 'stdout',
            source: `spawn/a${attempt}/${source}`,
            text: line
        });
        console.log(`[Task ${jobKey}][Attempt ${attempt}][${source}] ${line}`);
    }
}

async function shutdownGracefully() {
    cleanupProcesses();
    await productGenerationQueue.closeProductGenerationQueue().catch(() => { });
    await store.flushTaskEventLogs().catch(() => { });
    process.exit(0);
}

process.on('SIGINT', () => { shutdownGracefully(); });
process.on('SIGTERM', () => { shutdownGracefully(); });
process.on('exit', () => cleanupProcesses());

let storeReadyPromise = null;

const JSON_BODY_LIMIT = process.env.JSON_BODY_LIMIT || '15mb';
app.use(express.json({ limit: JSON_BODY_LIMIT }));
app.use(express.static(path.join(__dirname, 'public')));

function ensureStoreReady() {
    if (!storeReadyPromise) {
        storeReadyPromise = store.ensureReady().catch((error) => {
            storeReadyPromise = null;
            throw error;
        });
    }
    return storeReadyPromise;
}

function isLocalInternalRequest(req) {
    const values = [
        req.ip,
        req.socket?.remoteAddress,
        req.connection?.remoteAddress
    ].map((value) => String(value || '').toLowerCase());
    return values.some((value) => (
        value === '127.0.0.1'
        || value === '::1'
        || value === 'localhost'
        || value.endsWith(':127.0.0.1')
    ));
}

async function handleMailRouterOtpRequest(req, res) {
    if (!isLocalInternalRequest(req)) {
        return res.status(403).json({ success: false, message: 'local only' });
    }
    try {
        await ensureStoreReady();
        const source = req.method === 'GET' ? req.query : req.body;
        const email = String(source?.email || '').trim().toLowerCase();
        if (!email) {
            return res.status(400).json({ success: false, message: 'missing email' });
        }
        const excludedCodes = buildMailRouterExcludedCodeSet(source?.exclude || source?.excludeCode || '');
        const result = await mailRouter.waitForOtp({
            email,
            excludeCodes: excludedCodes,
            timeoutMs: Math.max(1000, Math.min(180000, Number(source?.timeoutMs || 120000) || 120000)),
            notBeforeMs: Math.max(0, Number(source?.notBeforeMs || 0) || 0),
            apiUrl: String(source?.apiUrl || source?.emailApiUrl || '').trim(),
            preferImap: String(source?.preferImap || '').trim() === '1'
        });
        return res.json({
            success: Boolean(result.code),
            code: result.code || '',
            source: result.source || '',
            status: mailRouter.status(),
            message: result.code ? 'ok' : 'timeout'
        });
    } catch (error) {
        return res.status(500).json({
            success: false,
            code: '',
            message: error.message || String(error),
            status: mailRouter.status()
        });
    }
}

app.get('/internal/mail-router/otp', handleMailRouterOtpRequest);
app.post('/internal/mail-router/otp', handleMailRouterOtpRequest);

app.post('/internal/mail-router/gmail-pubsub', async (req, res) => {
    try {
        await ensureStoreReady();
        const expectedToken = String(await store.getAppConfigValue('pool_email_gmail_pubsub_token', '') || '').trim();
        const providedToken = String(req.query?.token || req.get('x-pplus-gmail-token') || '').trim();
        if (expectedToken && providedToken !== expectedToken) {
            return res.status(403).json({ success: false, message: 'invalid gmail pubsub token' });
        }
        const result = await mailRouter.handleGmailPubSubNotification(req.body || {});
        return res.json({ success: true, ...result });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message || String(error) });
    }
});

function decodeJwtPart(part) {
    const normalized = String(part || '').replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - normalized.length % 4) % 4), '=');
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
}

function validateAccessToken(token) {
    const value = String(token || '').trim();
    if (!value) {
        return { valid: false, message: '缺少 AccessToken' };
    }

    const parts = value.split('.');
    if (parts.length !== 3 || parts.some((item) => !item)) {
        return { valid: false, message: '该 Token 不合法：格式错误' };
    }

    let header;
    let payload;
    try {
        header = decodeJwtPart(parts[0]);
        payload = decodeJwtPart(parts[1]);
    } catch (_) {
        return { valid: false, message: '该 Token 不合法：无法解析' };
    }

    if (header.typ !== 'JWT') {
        return { valid: false, message: '该 Token 不合法：类型错误' };
    }

    if (header.alg !== 'RS256') {
        return { valid: false, message: '该 Token 不合法：算法错误' };
    }

    if (payload.iss !== 'https://auth.openai.com') {
        return { valid: false, message: '该 Token 不合法：签发方错误' };
    }

    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud].filter(Boolean);
    if (!audiences.includes('https://api.openai.com/v1')) {
        return { valid: false, message: '该 Token 不合法：aud 不匹配' };
    }

    const authInfo = payload['https://api.openai.com/auth'];
    if (!authInfo || !authInfo.chatgpt_account_id || !authInfo.chatgpt_user_id) {
        return { valid: false, message: '该 Token 不合法：缺少账户信息' };
    }

    const scopes = Array.isArray(payload.scp) ? payload.scp : [];
    if (!scopes.includes('model.request')) {
        return { valid: false, message: '该 Token 不合法：缺少 model.request 权限' };
    }

    const exp = Number(payload.exp || 0);
    const now = Math.floor(Date.now() / 1000);
    if (!exp || !Number.isFinite(exp)) {
        return { valid: false, message: '该 Token 不合法：缺少过期时间' };
    }
    if (exp <= now) {
        return { valid: false, message: '该 Token 已过期' };
    }

    return { valid: true };
}

function decodeJwtPayload(token) {
    const parts = String(token || '').trim().split('.');
    if (parts.length < 2 || !parts[1]) {
        return {};
    }
    try {
        return decodeJwtPart(parts[1]);
    } catch (_) {
        return {};
    }
}

function formatUtc8Timestamp(value) {
    const time = Number(value || 0);
    if (!Number.isFinite(time) || time <= 0) {
        return '';
    }
    return new Date(time + (8 * 60 * 60 * 1000))
        .toISOString()
        .replace(/\.\d{3}Z$/, '+08:00');
}

function formatUtcTimestamp(value) {
    const time = Number(value || 0);
    if (!Number.isFinite(time) || time <= 0) {
        return '';
    }
    return new Date(time).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function toPositiveInteger(value) {
    const number = Number(value || 0);
    return Number.isFinite(number) && number > 0 ? Math.floor(number) : 0;
}

function encodeBase64Url(input) {
    return Buffer.from(input)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
}

function decodeBase64Url(input) {
    const normalized = input
        .replace(/-/g, '+')
        .replace(/_/g, '/')
        .padEnd(Math.ceil(input.length / 4) * 4, '=');
    return Buffer.from(normalized, 'base64').toString('utf8');
}

function getDebugScreenshotRoot() {
    return path.resolve(DEBUG_SCREENSHOT_DIR);
}

function toRelativeScreenshotPath(filePath) {
    return path.relative(getDebugScreenshotRoot(), filePath).split(path.sep).join('/');
}

function resolveDebugScreenshotPath(id) {
    let relativePath = '';
    try {
        relativePath = decodeBase64Url(String(id || ''));
    } catch (_) {
        throw new Error('截图标识无效');
    }
    const parts = relativePath.split(/[\\/]+/).filter(Boolean);
    if (!parts.length || parts.some((part) => part === '..') || path.isAbsolute(relativePath)) {
        throw new Error('截图路径无效');
    }
    const fullPath = path.resolve(getDebugScreenshotRoot(), ...parts);
    const root = getDebugScreenshotRoot();
    if (fullPath !== root && !fullPath.startsWith(root + path.sep)) {
        throw new Error('截图路径越界');
    }
    if (!/\.png$/i.test(fullPath)) {
        throw new Error('只允许访问 PNG 截图');
    }
    return fullPath;
}

function parseScreenshotTimestamp(fileName, fallbackMs) {
    const match = String(fileName || '').match(/(\d{12,})/);
    const timestamp = match ? Number(match[1]) : 0;
    if (Number.isFinite(timestamp) && timestamp > 0) {
        return timestamp;
    }
    return Number(fallbackMs || 0);
}

function formatLocalDateTime(ms) {
    const date = new Date(Number(ms || 0));
    if (!Number.isFinite(date.getTime())) {
        return '';
    }
    const pad = (value) => String(value).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function screenshotFlowLabel(relativePath) {
    const firstPart = String(relativePath || '').split('/').find(Boolean) || '其他';
    return firstPart || '其他';
}

function listDebugScreenshotFiles(dir = getDebugScreenshotRoot(), output = []) {
    if (!fs.existsSync(dir)) {
        return output;
    }
    let entries = [];
    try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
        return output;
    }
    for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            listDebugScreenshotFiles(fullPath, output);
        } else if (entry.isFile() && /\.png$/i.test(entry.name)) {
            output.push(fullPath);
        }
    }
    return output;
}

function pruneEmptyScreenshotDirs(dir = getDebugScreenshotRoot()) {
    const root = getDebugScreenshotRoot();
    if (!fs.existsSync(dir)) {
        return;
    }
    let entries = [];
    try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
        return;
    }
    for (const entry of entries) {
        if (entry.isDirectory()) {
            pruneEmptyScreenshotDirs(path.join(dir, entry.name));
        }
    }
    if (dir === root) {
        return;
    }
    try {
        if (!fs.readdirSync(dir).length) {
            fs.rmdirSync(dir);
        }
    } catch (_) { }
}

function pruneDebugScreenshots() {
    const ttlDays = Math.max(0, Number(process.env.SCREENSHOT_TTL_DAYS ?? 7) || 0);
    const maxBytes = Math.max(0, Number(process.env.SCREENSHOT_MAX_BYTES ?? (2 * 1024 * 1024 * 1024)) || 0);
    const now = Date.now();
    const stats = { byTtl: 0, byQuota: 0, bytesFreed: 0, totalRemaining: 0, totalBytesRemaining: 0, errors: 0 };
    let entries = listDebugScreenshotFiles().map((filePath) => {
        try {
            const fileStats = fs.statSync(filePath);
            return { filePath, size: fileStats.size, mtimeMs: fileStats.mtimeMs };
        } catch (_) {
            return null;
        }
    }).filter(Boolean);

    if (ttlDays > 0) {
        const ttlMs = ttlDays * 24 * 60 * 60 * 1000;
        const survivors = [];
        for (const entry of entries) {
            if (now - entry.mtimeMs > ttlMs) {
                try {
                    fs.unlinkSync(entry.filePath);
                    stats.byTtl += 1;
                    stats.bytesFreed += entry.size;
                } catch (_) {
                    stats.errors += 1;
                    survivors.push(entry);
                }
            } else {
                survivors.push(entry);
            }
        }
        entries = survivors;
    }

    if (maxBytes > 0) {
        let total = entries.reduce((sum, entry) => sum + entry.size, 0);
        if (total > maxBytes) {
            entries.sort((a, b) => a.mtimeMs - b.mtimeMs);
            while (total > maxBytes && entries.length) {
                const oldest = entries.shift();
                try {
                    fs.unlinkSync(oldest.filePath);
                    stats.byQuota += 1;
                    stats.bytesFreed += oldest.size;
                    total -= oldest.size;
                } catch (_) {
                    stats.errors += 1;
                }
            }
        }
    }

    pruneEmptyScreenshotDirs();
    const remaining = listDebugScreenshotFiles().map((filePath) => {
        try {
            return fs.statSync(filePath).size;
        } catch (_) {
            return 0;
        }
    });
    stats.totalRemaining = remaining.length;
    stats.totalBytesRemaining = remaining.reduce((sum, size) => sum + size, 0);
    return stats;
}

function parseDateStart(value) {
    const text = String(value || '').trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) {
        return 0;
    }
    const date = new Date(`${text}T00:00:00`);
    return Number.isFinite(date.getTime()) ? date.getTime() : 0;
}

function parseDateEnd(value) {
    const start = parseDateStart(value);
    return start > 0 ? start + 24 * 60 * 60 * 1000 - 1 : 0;
}

function listDebugScreenshots(options = {}) {
    const flow = String(options.flow || 'all').trim();
    const startMs = parseDateStart(options.start_date);
    const endMs = parseDateEnd(options.end_date);
    const items = listDebugScreenshotFiles()
        .map((filePath) => {
            let stat;
            try {
                stat = fs.statSync(filePath);
            } catch (_) {
                return null;
            }
            const relativePath = toRelativeScreenshotPath(filePath);
            const timestamp = parseScreenshotTimestamp(path.basename(filePath), stat.mtimeMs);
            const flowLabel = screenshotFlowLabel(relativePath);
            return {
                id: encodeBase64Url(relativePath),
                fileName: path.basename(filePath),
                relativePath,
                flow: flowLabel,
                timestamp,
                time: formatLocalDateTime(timestamp),
                modifiedAt: formatLocalDateTime(stat.mtimeMs),
                size: stat.size
            };
        })
        .filter(Boolean)
        .filter((item) => (flow && flow !== 'all' ? item.flow === flow : true))
        .filter((item) => (startMs > 0 ? item.timestamp >= startMs : true))
        .filter((item) => (endMs > 0 ? item.timestamp <= endMs : true))
        .sort((left, right) => right.timestamp - left.timestamp);
    const flows = [...new Set(listDebugScreenshotFiles().map((filePath) => screenshotFlowLabel(toRelativeScreenshotPath(filePath))))].sort();
    return { items, flows };
}

function signTokenPayload(encodedPayload) {
    return crypto
        .createHmac('sha256', ADMIN_TOKEN_SECRET)
        .update(encodedPayload)
        .digest('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
}

function safeEqualString(left, right) {
    const leftBuffer = Buffer.from(String(left));
    const rightBuffer = Buffer.from(String(right));
    if (leftBuffer.length !== rightBuffer.length) {
        return false;
    }
    return crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function createPasswordHash(password, salt) {
    return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function verifyPassword(password, storedHash) {
    const parts = String(storedHash || '').split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') {
        return false;
    }

    const [, salt, expectedHash] = parts;
    const actualHash = createPasswordHash(password, salt);
    return safeEqualString(actualHash, expectedHash);
}

function issueAdminToken(passwordVersion) {
    const now = Date.now();
    const payload = {
        sub: 'admin',
        permissions: ['admin'],
        pv: Math.max(1, Number(passwordVersion || 1)),
        iat: now,
        exp: now + ADMIN_TOKEN_TTL_MS
    };
    const encodedPayload = encodeBase64Url(JSON.stringify(payload));
    const signature = signTokenPayload(encodedPayload);
    return {
        token: `${encodedPayload}.${signature}`,
        payload
    };
}

function verifyAdminToken(token) {
    if (!token || typeof token !== 'string') {
        return null;
    }

    const [encodedPayload, signature] = token.split('.');
    if (!encodedPayload || !signature) {
        return null;
    }

    const expectedSignature = signTokenPayload(encodedPayload);
    if (!safeEqualString(signature, expectedSignature)) {
        return null;
    }

    try {
        const payload = JSON.parse(decodeBase64Url(encodedPayload));
        if (!payload || payload.sub !== 'admin' || !Array.isArray(payload.permissions)) {
            return null;
        }
        if (!payload.permissions.includes('admin')) {
            return null;
        }
        if (!payload.exp || Date.now() >= Number(payload.exp)) {
            return null;
        }
        return payload;
    } catch (error) {
        return null;
    }
}

function getBearerToken(req) {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');
    if (scheme === 'Bearer' && token) {
        return token.trim();
    }
    return (req.query?.token || '').trim() || null;
}

async function authenticateAdmin(req, res, next) {
    const token = getBearerToken(req);
    const payload = verifyAdminToken(token);
    if (!payload) {
        return res.status(401).json({ success: false, message: '未授权，请重新登录' });
    }

    try {
        await ensureStoreReady();
        const authConfig = await store.getAdminAuthConfig();
        if (Number(payload.pv || 0) !== authConfig.passwordVersion) {
            return res.status(401).json({ success: false, message: '登录状态已失效，请重新登录' });
        }
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }

    req.admin = payload;
    req.adminToken = token;
    return next();
}

function createCdks(count) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const results = new Set();
    const target = Math.max(1, Math.min(Number(count) || 1, 100));

    while (results.size < target) {
        let cdk = '';
        for (let i = 0; i < 12; i += 1) {
            cdk += chars.charAt(Math.floor(Math.random() * chars.length));
        }
        results.add(cdk);
    }

    return [...results];
}

function buildRuntimeFailure(message, code, status = 'failed', extra = {}) {
    return {
        success: false,
        message,
        code,
        status,
        ...extra
    };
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

    if (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
        || primaryErrorCode === ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED) {
        return {
            status: 'retry',
            code: primaryErrorCode,
            message: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL
                ? '短信取码服务返回致命错误，当前手机号本轮跳过并换号重试'
                : (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
                    ? 'PayPal 拒绝当前短信验证码，当前手机号本轮跳过并换号重试'
                    : (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
                        ? 'PayPal 要求重新发送短信验证码但页内恢复未完成，当前手机号本轮跳过并换号重试'
                        : (primaryErrorCode === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
                            ? 'PayPal 短信验证码输入后仍停留弹窗，当前手机号本轮跳过并换号重试'
                            : 'PayPal 短信页内换号耗尽，准备重新打开支付会话并换号重试'))),
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            skipPhoneForAccount: true,
            phoneSmsProviderFatalFailure: primaryErrorCode === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL,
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

    if (normalized.includes('HTTP 注册未完成')
        || normalized.includes('requires_identity_verification')
        || normalized.includes('missing_chatgpt_session')
        || normalized.includes('HTTP 注册成功但未返回 accessToken')
        || normalized.includes('HTTP register finished but accessToken was not captured')) {
        return {
            status: 'failed',
            message: 'HTTP注册未拿到有效登录态',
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
            proxySessionFailure: true
        };
    }

    if (normalized.includes('金额校验失败')) {
        return {
            status: 'retry',
            code: ERROR_CODES.AMOUNT_VALIDATION_FAILED,
            message: 'Stripe 未确认 0 元订单（长链/优惠券可能失效），将不消耗激活配额并重试',
            reachedPaypal: false,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            amountValidationFailure: true,
            fastRetry: true
        };
    }

    if (normalized.includes('该账号无激活权限')) {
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
        || normalized.includes('SOCKS')
        || normalized.includes('CONNECT')
    )) {
        return {
            status: 'retry',
            message: '支付代理 session 不稳定，已换新 session 重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
            proxySessionFailure: true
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

    if (normalized.includes('代理连接失败') || normalized.includes('代理响应异常')) {
        return {
            status: 'maintenance',
            message: '系统维护中,请联系管理员修复',
            reachedPaypal,
            shouldRetry: false,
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
            proxySessionFailure: true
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

    if (normalized.includes('短信验证码已收到，但未找到可填写的验证码输入框')
        || normalized.includes('短信验证码格式异常')) {
        return {
            status: 'retry',
            message: 'PayPal 短信验证码已拿到但页面输入框异常，本轮不计入接码失败，准备重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (normalized.includes('PayPal最终确认超时')) {
        return {
            status: 'retry',
            message: 'PayPal 最终确认按钮超时：验证码已输入，本轮不计入接码失败，准备重试',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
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
            message: 'PayPal 账号/会话受限，准备重建 checkout session 后重试',
            reachedPaypal: true,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false,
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
        if (rebuildCheckoutSession) {
            return withPayPalRecoveryDetails({
                status: 'retry',
                message: 'PayPal 最终审批失败，准备重建 checkout session 后重试',
                reachedPaypal: true,
                shouldRetry: true,
                deletePhone: false,
                deleteCard: false,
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

    if (normalized.includes('该账号无激活权限,请更换账号重试')) {
        return {
            status: 'failed',
            message: '该账号无激活权限,请更换账号重试',
            reachedPaypal,
            shouldRetry: false,
            deletePhone: false,
            deleteCard: false
        };
    }

    if (!reachedPaypal) {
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
                message: '已进入支付流程但未检测到 PayPal 登录步骤，准备重试',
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

    if (timedOut || normalized.includes("运行时错误")) {
        return {
            status: 'failed',
            message: '激活失败',
            reachedPaypal,
            shouldRetry: true,
            deletePhone: false,
            deleteCard: false
        };
    }

    return {
        status: 'retry',
        message: '激活失败，准备重试',
        reachedPaypal,
        shouldRetry: true,
        deletePhone: false,
        deleteCard: false
    };
}

function getCheckoutProgress(output, status = 'running') {
    const text = String(output || '');
    const markers = [
        ['正在检查代理连通性', 2],
        ['支付浏览器直连出口检测成功', 5],
        ['代理连接成功! 代理公网 IP', 5],
        ['正在检测 PayPal 支付代理连通性', 7],
        ['正在检测 PayPal 支付直连连通性', 7],
        ['PayPal 支付代理预检通过', 9],
        ['PayPal 支付直连预检通过', 9],
        ['[1] 创建订单', 10],
        ['✅ 订单创建成功', 15],
        ['✅ 支付链接已生成', 20],
        ['已创建支付页面，启动无活动监控', 24],
        ['[6] PayPal 自动化流程开始', 28],
        ['正在打开 Stripe Hosted Checkout 页面', 30],
        ['Checkout 页面已打开，开始检查金额', 34],
        ['当前页面金额', 36],
        ['金额校验通过，确认是 0 元订单', 38],
        ['正在定位 PayPal 支付选项', 40],
        ['PayPal 支付选项已展开', 44],
        ['正在填写 Stripe 账单基础信息', 48],
        ['正在填写 Stripe 账单姓名', 49],
        ['Stripe 账单姓名填写完成', 50],
        ['正在填写 Stripe 街道地址', 50],
        ['Stripe 街道地址填写完成', 51],
        ['正在填写 Stripe 邮编', 51],
        ['Stripe 邮编填写完成', 52],
        ['正在填写 Stripe 城市', 52],
        ['Stripe 城市填写完成', 53],
        ['Stripe 账单基础信息填写完成', 54],
        ['正在提交 Stripe Checkout', 56],
        ['Stripe Checkout 已提交，等待 PayPal 页面响应', 60],
        ['✅ [风控] 滑块验证处理成功。', 60],
        ['正在等待 PayPal 创建账户按钮出现', 64],
        ['准备点击创建账户', 68],
        ['已点击创建账户，准备输入邮箱并继续', 70],
        ['正在填写 PayPal 登录邮箱', 72],
        ['已点击 PayPal 邮箱继续按钮', 75],
        ['PayPal 支付信息表单已渲染', 78],
        ['正在填写详细账单信息', 80],
        ['银行卡与身份信息填写完成', 84],
        ['正在输入地址并处理联想', 88],
        ['地址联想已选择', 90],
        ['正在填写 PayPal 账户密码', 91],
        ['PayPal 账户密码填写完成', 92],
        ['正在提交创建账户协议', 93],
        ['创建账户协议已提交', 94],
        ['正在检查是否触发短信验证', 95],
        ['已进入短信验证页面', 96],
        ['等待短信验证码', 97],
        ['验证码提取成功', 98],
        ['短信验证码已输入', 98],
        ['当前未触发短信验证，继续后续流程', 97],
        ['正在等待最终确认按钮', 98],
        ['发现最终确认按钮，正在点击', 99],
        ['最终确认已提交，等待支付结果落地', 99],
        ['支付回调成功，正在确认 Plus 是否真正激活', 99],
        ['PLUS_ACTIVATION_CONFIRMED', 100],
        ['✅ Plus 激活成功', 100]
    ];

    let progress = 0;
    for (const [marker, value] of markers) {
        if (text.includes(marker)) {
            progress = Math.max(progress, value);
        }
    }

    if (status === 'success') return 100;
    return Math.min(progress, 99);
}

function normalizeTaskProgress(progress, status = 'running', previous = 0) {
    const numericProgress = Number(progress);
    const safeProgress = Number.isFinite(numericProgress) ? Math.max(0, Math.round(numericProgress)) : 0;
    const cappedProgress = status === 'success' ? Math.min(safeProgress, 100) : Math.min(safeProgress, 99);
    return Math.max(Math.max(0, Number(previous) || 0), cappedProgress);
}

function runCheckoutScript(jobKey, scriptPath, env, attempt = 1, onProgress = null) {
    return new Promise((resolve) => {
        logTask(jobKey, `启动子进程 attempt=${attempt} script=${scriptPath}`);
        const child = spawn('node', [scriptPath], {
            env,
            windowsHide: true
        });

        let output = '';
        let idleTimer = null;
        let finished = false;
        let timedOut = false;

        activeProcesses.add(child);
        const cleanup = () => {
            activeProcesses.delete(child);
            if (idleTimer) clearTimeout(idleTimer);
        };

        const finish = (result) => {
            if (finished) {
                return;
            }
            finished = true;
            cleanup();
            resolve({ attempt, ...result });
        };

        const resetIdleTimer = () => {
            if (idleTimer) {
                clearTimeout(idleTimer);
            }
            idleTimer = setTimeout(() => {
                timedOut = true;
                output += '\n[TIMEOUT] 超过 1 分钟没有打印，任务终止。\n';
                logTask(jobKey, `attempt=${attempt} 超过 ${PROCESS_IDLE_TIMEOUT_MS / 1000} 秒无输出，终止子进程`, 'warn');
                child.kill();
            }, PROCESS_IDLE_TIMEOUT_MS);
        };

        const appendChunk = (source, chunk) => {
            const text = chunk.toString();
            output += text;
            logTaskChunk(jobKey, attempt, source, text);
            if (onProgress) {
                onProgress(getCheckoutProgress(output), { source, text, output }).catch((error) => console.error('[Progress Update Error]', error));
            }
            resetIdleTimer();
        };

        resetIdleTimer();
        child.stdout.on('data', (chunk) => appendChunk('stdout', chunk));
        child.stderr.on('data', (chunk) => appendChunk('stderr', chunk));
        child.on('error', (error) => {
            output += `\n[SPAWN_ERROR] ${error.message}\n`;
            logTask(jobKey, `attempt=${attempt} 子进程启动失败: ${error.message}`, 'error');
        });
        child.on('close', (code, signal) => {
            cleanup();
            logTask(jobKey, `attempt=${attempt} 子进程退出 code=${code} signal=${signal || 'none'} timedOut=${timedOut}`);
            finish({
                code,
                signal,
                timedOut,
                output,
                analysis: analyzeProcessOutput(output, timedOut)
            });
        });
    });
}

async function getBrowserHeadfulEnv() {
    const configured = await store.getAppConfigValue('browser_headful', process.env.HEADFUL || '0')
        .catch(() => process.env.HEADFUL || '0');
    return String(configured || '').trim() === '1' ? '1' : '0';
}

async function getOrderProxyExpectedCountryEnv() {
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

async function getPaymentNetworkModeEnv(paymentProxy = '') {
    const configured = await store.getAppConfigValue(
        'payment_network_mode',
        process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || ''
    ).catch(() => process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || '');
    return normalizePaymentNetworkMode(configured, paymentProxy);
}

async function getPaypalSignupEmailStrategyEnv() {
    const configured = await store.getAppConfigValue(
        'paypal_signup_email_strategy',
        process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY || 'gmail'
    ).catch(() => process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY || 'gmail');
    return normalizePaypalSignupEmailStrategy(configured);
}

app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get(['/admin-login', '/admin-login/', '/admin-login.html'], (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin-login.html'));
});

app.post('/api/admin/login', async (req, res) => {
    const password = String(req.body?.password || '');

    try {
        await ensureStoreReady();
        const authConfig = await store.getAdminAuthConfig();
        if (!verifyPassword(password, authConfig.passwordHash)) {
            return res.status(401).json({ success: false, message: '密码错误' });
        }

        const { token, payload } = issueAdminToken(authConfig.passwordVersion);
        return res.json({
            success: true,
            token,
            expiresAt: payload.exp,
            issuedAt: payload.iat,
            permissions: payload.permissions
        });
    } catch (error) {
        const message = String(error.message || '');
        const statusCode = /没有需要补协议凭证|没有待协议的成品号/.test(message) ? 400 : 500;
        return res.status(statusCode).json({ success: false, message });
    }
});

/** 运行日志：必须挂在 app.use('/api/admin', authenticateAdmin) 之前，并为每条路由单独鉴权，否则部分环境下会 404 */
app.get('/api/admin/runtime-logs', authenticateAdmin, (req, res) => {
    try {
        const wantTail = String(req.query.tail || '') === '1' || String(req.query.tail || '') === 'true';
        const after = Math.max(0, parseInt(String(req.query.after || '0'), 10) || 0);
        let limit = parseInt(String(req.query.limit || '500'), 10) || 500;
        limit = Math.min(2000, Math.max(1, limit));

        const entries = wantTail ? runtimeLog.tail(limit) : runtimeLog.after(after, limit);
        const nextAfter = entries.length ? entries[entries.length - 1].id : after;
        res.json({ success: true, entries, nextAfter });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/runtime-logs/clear', authenticateAdmin, (req, res) => {
    try {
        runtimeLog.clear();
        runtimeLog.push({ jobKey: '', level: 'system', source: 'server', text: '🧹 运行日志已手动清空' });
        res.json({ success: true, message: '运行日志已清空' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

/** 与 runtime-logs 相同：必须挂在 app.use('/api/admin', authenticateAdmin) 之前并单独鉴权，否则部分环境下该 POST 会 404 */
app.post('/api/admin/products/generate-stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || '').trim();
        if (jobKey) {
            const ok = requestAdminGenerationStop(jobKey);
            return res.json({
                success: true,
                stopped: ok ? 1 : 0,
                message: ok
                    ? '已发送停止指令：本批次不再开始新的成品条次，当前注册/结账子进程会被终止'
                    : '未找到该 Job 的运行中批次，可能已结束或未在本进程启动'
            });
        }

        const keys = [...adminGenerationStopHandlers.keys()];
        let stopped = 0;
        for (const key of keys) {
            if (requestAdminGenerationStop(key)) {
                stopped += 1;
            }
        }

        return res.json({
            success: true,
            stopped,
            message: stopped > 0
                ? `已向 ${stopped} 个后台批次发送停止指令，当前子进程会被终止`
                : '当前没有在本进程内登记的后台成品批量任务（若任务刚结束请在任务管理中刷新列表）'
        });
    } catch (error) {
        const message = String(error.message || '');
        const statusCode = /没有需要补协议凭证|没有待协议的成品号/.test(message) ? 400 : 500;
        return res.status(statusCode).json({ success: false, message });
    }
});

/** 代理批量测试：和 pool-emails 一样必须挂在 app.use 之前。
 *  支持 http(s) / socks5 / socks (走 proxy-agent 自动识别协议)。 */
app.post('/api/admin/proxy/test', authenticateAdmin, async (req, res) => {
    try {
        const { ProxyAgent } = require('proxy-agent');
        const proxies = Array.isArray(req.body?.proxies) ? req.body.proxies : [];
        const cleaned = proxies.map((p) => String(p || '').trim()).filter(Boolean);
        if (!cleaned.length) {
            return res.status(400).json({ success: false, message: '未提供代理 URL' });
        }
        if (cleaned.length > 50) {
            return res.status(400).json({ success: false, message: '一次最多测试 50 条代理' });
        }

        const PROBE_URLS = [
            'https://api.ipify.org/?format=text',
            'https://ifconfig.me/ip'
        ];

        const subst = (raw) => {
            if (!/\{session\}/i.test(raw)) return raw;
            const sid = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
            return raw.replace(/\{session\}/gi, sid);
        };

        const testOne = async (raw) => {
            const proxyUrl = subst(raw);
            const t0 = Date.now();
            let agent;
            try {
                agent = new ProxyAgent({ getProxyForUrl: () => proxyUrl });
            } catch (e) {
                return { ok: false, error: `代理 URL 解析失败: ${e.message}`, latencyMs: Date.now() - t0 };
            }
            let lastErr = '';
            for (const probeUrl of PROBE_URLS) {
                try {
                    const r = await axios.get(probeUrl, {
                        httpsAgent: agent,
                        httpAgent: agent,
                        proxy: false,
                        timeout: 12000,
                        validateStatus: () => true
                    });
                    if (r.status === 200) {
                        const ip = String(r.data || '').trim().split(/\s+/)[0];
                        let geo = {};
                        try {
                            const geoResponse = await axios.get('https://ipwho.is/', {
                                httpsAgent: agent,
                                httpAgent: agent,
                                proxy: false,
                                timeout: 12000,
                                validateStatus: () => true
                            });
                            if (geoResponse.status === 200 && geoResponse.data && geoResponse.data.success !== false) {
                                geo = {
                                    country: String(geoResponse.data.country || ''),
                                    countryCode: String(geoResponse.data.country_code || '').toUpperCase(),
                                    region: String(geoResponse.data.region_code || geoResponse.data.region || ''),
                                    city: String(geoResponse.data.city || '')
                                };
                            }
                        } catch (_) { }
                        return { ok: true, ip, ...geo, latencyMs: Date.now() - t0, probedVia: probeUrl };
                    }
                    lastErr = `HTTP ${r.status} via ${probeUrl}`;
                } catch (e) {
                    lastErr = `${e.code || ''} ${e.message}`.trim();
                }
            }
            return { ok: false, error: lastErr || '未知错误', latencyMs: Date.now() - t0 };
        };

        const results = await Promise.all(cleaned.map((p) => testOne(p)));
        return res.json({ success: true, results });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

/** 邮箱池：与 runtime-logs 相同，必须挂在 app.use('/api/admin', authenticateAdmin) 之前并单独鉴权，否则部分环境下会 404 */
function normalizeSmsbowerText(value, fallback = '') {
    const text = String(value == null ? fallback : value).trim();
    return text || fallback;
}

function normalizeSmsbowerCount(value, fallback = 1, max = 50) {
    const n = Math.floor(Number(value));
    if (!Number.isFinite(n)) {
        return Math.max(1, Math.min(max, Math.floor(Number(fallback) || 1)));
    }
    return Math.max(1, Math.min(max, n));
}

function normalizeSmsbowerSplitCount(value, fallback = 5) {
    const n = Math.floor(Number(value));
    if (!Number.isFinite(n)) {
        return Math.max(0, Math.min(999, Math.floor(Number(fallback) || 0)));
    }
    return Math.max(0, Math.min(999, n));
}

function normalizePoolEmailSplitMode(value) {
    const text = String(value || '').trim().toLowerCase();
    return ['gmail_googlemail', 'gmail-googlemail', 'googlemail', 'dual'].includes(text)
        ? 'gmail_googlemail'
        : 'standard';
}

function normalizePoolEmailSplitSuffix(value, fallback = '+gol{NN}') {
    if (typeof store.normalizePoolEmailSplitSuffix === 'function') {
        return store.normalizePoolEmailSplitSuffix(value, fallback);
    }
    const text = String(value == null ? fallback : value).trim().toLowerCase().replace(/\s+/g, '');
    return text ? (text.startsWith('+') ? text : `+${text}`) : '+gol{nn}';
}

function redactSmsbowerMessage(value) {
    return String(value || '')
        .replace(/([?&](?:api_key|key|token|secret)=)[^&\s]+/gi, '$1[REDACTED]')
        .replace(/("(?:api_key|key|token|secret)"\s*:\s*")[^"]+(")/gi, '$1[REDACTED]$2');
}

function redactGmailnatorMessage(value) {
    return redactSmsbowerMessage(value)
        .replace(/(X-RapidAPI-Key["':\s=]+)[A-Za-z0-9._-]+/gi, '$1[REDACTED]')
        .replace(/([?&](?:rapidapi_key|rapidapi-key)=)[^&\s]+/gi, '$1[REDACTED]');
}

function normalizeGmailnatorHost(value) {
    return String(value || 'gmailnator.p.rapidapi.com')
        .trim()
        .replace(/^https?:\/\//i, '')
        .replace(/\/+$/, '')
        || 'gmailnator.p.rapidapi.com';
}

function normalizeGmailnatorTypes(value) {
    const items = String(value || 'public_gmail_dot,public_gmail_plus,public_googlemail')
        .split(/[\n,;\s]+/)
        .map((item) => item.trim())
        .filter(Boolean)
        .slice(0, 8);
    return items.length ? [...new Set(items)] : ['public_gmail_dot', 'public_gmail_plus', 'public_googlemail'];
}

function isGmailnatorAcceptedMailbox(email) {
    const value = String(email || '').trim().toLowerCase();
    const at = value.lastIndexOf('@');
    if (at <= 0 || at >= value.length - 1) {
        return false;
    }
    const domain = value.slice(at + 1);
    return domain === 'gmail.com' || domain === 'googlemail.com';
}

function collectEmailsFromValue(value, out = []) {
    if (!value) {
        return out;
    }
    if (typeof value === 'string') {
        const matches = value.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || [];
        for (const email of matches) {
            out.push(email.toLowerCase());
        }
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectEmailsFromValue(item, out);
        }
        return out;
    }
    if (typeof value === 'object') {
        for (const key of ['email', 'mail', 'address']) {
            collectEmailsFromValue(value[key], out);
        }
        for (const item of Object.values(value)) {
            if (item && (Array.isArray(item) || typeof item === 'object')) {
                collectEmailsFromValue(item, out);
            }
        }
    }
    return out;
}

function collectSixDigitCodesFromValue(value, out = []) {
    if (value == null) {
        return out;
    }
    if (typeof value === 'string' || typeof value === 'number') {
        const matches = String(value).match(/(?<!\d)\d{6}(?!\d)/g) || [];
        for (const code of matches) {
            out.push(code);
        }
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectSixDigitCodesFromValue(item, out);
        }
        return out;
    }
    if (typeof value === 'object') {
        for (const item of Object.values(value)) {
            collectSixDigitCodesFromValue(item, out);
        }
    }
    return out;
}

function collectGmailnatorMailTextValues(value, out = []) {
    if (value == null) {
        return out;
    }
    if (typeof value === 'string') {
        out.push(value);
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectGmailnatorMailTextValues(item, out);
        }
        return out;
    }
    if (typeof value === 'object') {
        for (const [key, item] of Object.entries(value)) {
            const normalizedKey = String(key || '').toLowerCase();
            if (/^(subject|title|body|text|html|content|message|snippet|preview)$/.test(normalizedKey)) {
                collectGmailnatorMailTextValues(item, out);
            } else if (item && (Array.isArray(item) || typeof item === 'object')) {
                collectGmailnatorMailTextValues(item, out);
            }
        }
    }
    return out;
}

function normalizeMailTextForCodeExtraction(value) {
    return String(value || '')
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&#(\d+);/g, (_, n) => {
            const code = Number(n);
            return Number.isFinite(code) ? String.fromCharCode(code) : ' ';
        })
        .replace(/&[a-z0-9#]+;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function collectGmailnatorMailTextCodes(value) {
    const codes = [];
    const textValues = collectGmailnatorMailTextValues(value);
    for (const text of textValues) {
        collectSixDigitCodesFromValue(normalizeMailTextForCodeExtraction(text), codes);
    }
    return [...new Set(codes)];
}

function collectGmailnatorMessages(value, out = []) {
    if (!value) {
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectGmailnatorMessages(item, out);
        }
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }
    const id = String(value.id || value.messageid || value.messageId || value.message_id || value.mid || '').trim();
    const subject = String(value.subject || value.title || '').trim();
    const body = String(value.body || value.text || value.html || value.message || value.content || '').trim();
    const date = String(value.date || value.received_at || value.receivedAt || value.created_at || value.createdAt || value.timestamp || value.time || '').trim();
    const from = String(value.from || value.sender || '').trim();
    if (id || subject || body) {
        out.push({ id, subject, body, date, from, raw: value });
    }
    for (const item of Object.values(value)) {
        if (item && (Array.isArray(item) || typeof item === 'object')) {
            collectGmailnatorMessages(item, out);
        }
    }
    return out;
}

async function requestGmailnatorJson({ apiKey, host, path: endpointPath, body, method = 'POST', timeoutMs = 30000 }) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1000, Number(timeoutMs || 30000) || 30000));
    const url = `https://${normalizeGmailnatorHost(host)}${endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`}`;
    try {
        const response = await fetch(url, {
            method,
            headers: {
                accept: 'application/json,text/plain,*/*',
                'content-type': 'application/json',
                'user-agent': 'PPlus-Gmailnator/1.0',
                'X-RapidAPI-Key': apiKey,
                'X-RapidAPI-Host': normalizeGmailnatorHost(host)
            },
            body: method === 'GET' ? undefined : JSON.stringify(body || {}),
            signal: controller.signal
        });
        const text = await response.text();
        let data = null;
        try {
            data = text ? JSON.parse(text) : null;
        } catch (_) {
            data = text;
        }
        if (!response.ok) {
            const err = new Error(`Gmailnator HTTP ${response.status}: ${redactGmailnatorMessage(String(text || response.statusText).slice(0, 240))}`);
            err.statusCode = response.status;
            err.data = data;
            throw err;
        }
        return { data, text, response };
    } finally {
        clearTimeout(timer);
    }
}

function buildGmailnatorGenerateBodies(types) {
    const normalizedTypes = normalizeGmailnatorTypes(types);
    return [
        { options: normalizedTypes },
        { email: normalizedTypes },
        { type: normalizedTypes },
        { types: normalizedTypes },
        { option: normalizedTypes[0] },
        { type: normalizedTypes[0] }
    ];
}

async function requestGmailnatorEmail({ apiKey, host, types }) {
    const endpoints = ['/api/emails/generate', '/api/email/generate', '/api/generate', '/generate-email'];
    const bodies = buildGmailnatorGenerateBodies(types);
    const errors = [];
    for (const endpoint of endpoints) {
        for (const body of bodies) {
            try {
                const { data, text } = await requestGmailnatorJson({ apiKey, host, path: endpoint, body });
                const emails = [...new Set(collectEmailsFromValue(data).concat(collectEmailsFromValue(text)))];
                const acceptedEmail = emails.find((email) => isGmailnatorAcceptedMailbox(email));
                if (acceptedEmail) {
                    return {
                        email: acceptedEmail,
                        endpoint,
                        raw: data
                    };
                }
                if (emails.length) {
                    errors.push(`${endpoint}: 返回非 Gmail 域名 ${emails.slice(0, 3).join(', ')}，已跳过`);
                    continue;
                }
                errors.push(`${endpoint}: 未解析到邮箱`);
            } catch (error) {
                errors.push(`${endpoint}: ${redactGmailnatorMessage(error.message || String(error || '')).slice(0, 180)}`);
                if (error.statusCode && error.statusCode !== 400 && error.statusCode !== 404 && error.statusCode !== 422) {
                    throw error;
                }
            }
        }
    }
    throw new Error(`Gmailnator 未返回 Gmail/Googlemail 邮箱：${errors.slice(0, 3).join('；')}`);
}

function getGmailnatorInternalBaseUrl(req = null) {
    const configured = String(
        process.env.GMAILNATOR_INTERNAL_BASE_URL
        || process.env.INTERNAL_MAIL_CODE_BASE_URL
        || process.env.PPLUS_INTERNAL_BASE_URL
        || ''
    ).trim().replace(/\/+$/, '');
    if (configured) {
        return configured;
    }
    return `http://127.0.0.1:${PORT}`;
}

async function getGmailnatorProxySecret() {
    await ensureStoreReady();
    let secret = String(await store.getAppConfigValue('gmailnator_proxy_secret', '') || '').trim();
    if (!secret) {
        secret = crypto.randomBytes(24).toString('hex');
        await store.setAppConfigValue('gmailnator_proxy_secret', secret);
    }
    return secret;
}

function signGmailnatorProxyToken(secret, email) {
    return crypto
        .createHmac('sha256', String(secret || ''))
        .update(`gmailnator:${String(email || '').trim().toLowerCase()}`)
        .digest('hex')
        .slice(0, 32);
}

async function buildGmailnatorCodeUrl(email, req = null) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const secret = await getGmailnatorProxySecret();
    const params = new URLSearchParams();
    params.set('e', normalizedEmail);
    params.set('t', signGmailnatorProxyToken(secret, normalizedEmail));
    return `${getGmailnatorInternalBaseUrl(req)}/api/internal/mail-code/gmailnator?${params.toString()}`;
}

async function getStoredGmailnatorConfig() {
    const [
        apiKey,
        host,
        types,
        count,
        splitCount,
        splitMode,
        splitSuffix
    ] = await Promise.all([
        store.getAppConfigValue('gmailnator_api_key', ''),
        store.getAppConfigValue('gmailnator_host', 'gmailnator.p.rapidapi.com'),
        store.getAppConfigValue('gmailnator_types', 'public_gmail_dot,public_gmail_plus,public_googlemail'),
        store.getAppConfigValue('gmailnator_count', '1'),
        store.getAppConfigValue('gmailnator_split_count', '5'),
        store.getAppConfigValue('gmailnator_split_mode', 'gmail_googlemail'),
        store.getAppConfigValue('gmailnator_split_suffix', '+gol{NN}')
    ]);
    return {
        apiKey: String(apiKey || '').trim(),
        host: normalizeGmailnatorHost(host),
        types: normalizeGmailnatorTypes(types).join(','),
        count: normalizeSmsbowerCount(count, 1, 50),
        splitCount: normalizeSmsbowerSplitCount(splitCount, 5),
        splitMode: normalizePoolEmailSplitMode(splitMode || 'gmail_googlemail'),
        splitSuffix: normalizePoolEmailSplitSuffix(splitSuffix || '+gol{NN}')
    };
}

async function saveGmailnatorConfigValues(config = {}) {
    const tasks = [];
    const apiKey = String(config.apiKey || config.api_key || '').trim();
    if (apiKey) {
        tasks.push(store.setAppConfigValue('gmailnator_api_key', apiKey));
    }
    if (config.host != null) {
        tasks.push(store.setAppConfigValue('gmailnator_host', normalizeGmailnatorHost(config.host)));
    }
    if (config.types != null) {
        tasks.push(store.setAppConfigValue('gmailnator_types', normalizeGmailnatorTypes(config.types).join(',')));
    }
    if (config.count != null) {
        tasks.push(store.setAppConfigValue('gmailnator_count', String(normalizeSmsbowerCount(config.count, 1, 50))));
    }
    if (config.splitCount != null || config.split_count != null) {
        tasks.push(store.setAppConfigValue('gmailnator_split_count', String(normalizeSmsbowerSplitCount(config.splitCount ?? config.split_count, 5))));
    }
    if (config.splitMode != null || config.split_mode != null) {
        tasks.push(store.setAppConfigValue('gmailnator_split_mode', normalizePoolEmailSplitMode(config.splitMode ?? config.split_mode)));
    }
    if (config.splitSuffix != null || config.split_suffix != null) {
        tasks.push(store.setAppConfigValue('gmailnator_split_suffix', normalizePoolEmailSplitSuffix(config.splitSuffix ?? config.split_suffix)));
    }
    if (tasks.length) {
        await Promise.all(tasks);
    }
}


const DEFAULT_MAIL_GATEWAY_BASE_URL = process.env.MAIL_GATEWAY_BASE_URL || 'http://mail-api-gateway:3100';

function normalizeMailGatewayBaseUrl(value) {
    return String(value == null ? DEFAULT_MAIL_GATEWAY_BASE_URL : value)
        .trim()
        .replace(/\/+$/, '')
        || DEFAULT_MAIL_GATEWAY_BASE_URL;
}

function validateMailGatewayBaseUrl(value) {
    const normalized = normalizeMailGatewayBaseUrl(value);
    let parsed;
    try {
        parsed = new URL(normalized);
    } catch (_) {
        throw new Error('封装 API Base URL 格式不正确，必须是 http(s)://...');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Error('封装 API Base URL 必须以 http:// 或 https:// 开头');
    }
    return normalized;
}

function normalizeMailGatewayProvider(value) {
    const provider = String(value || 'rapidapi_temp_gmail').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_');
    return provider || 'rapidapi_temp_gmail';
}

function normalizeMailGatewayMode(value) {
    return String(value || '').trim().toLowerCase() === 'dot' ? 'dot' : 'plus';
}

function redactMailGatewayMessage(value) {
    return redactGmailnatorMessage(value)
        .replace(/(authorization\s*[:=]\s*bearer\s+)[^\s,"']+/gi, '$1[REDACTED]')
        .replace(/("authorization"\s*:\s*"bearer\s+)[^"]+(")/gi, '$1[REDACTED]$2')
        .replace(/([?&](?:token|api_key|key|secret|mail_gateway_api_key)=)[^&\s]+/gi, '$1[REDACTED]');
}

function normalizeMailGatewayCodeUrl(value) {
    let text = String(value || '').trim();
    if (!text) {
        return '';
    }
    text = text.replace(/^-+(?=https?:\/\/)/i, '');
    if (/^https?:\/\//i.test(text)) {
        return text;
    }
    if (/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?\/\S+/.test(text)) {
        return `https://${text}`;
    }
    return text;
}

function parseMailGatewayImportLine(value) {
    const text = String(value || '').trim();
    if (!text) {
        return null;
    }
    const emailMatch = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    const urlMatch = text.match(/https?:\/\/\S+/i);
    if (!emailMatch || !urlMatch) {
        return null;
    }
    return {
        email: emailMatch[0].toLowerCase(),
        codeUrl: normalizeMailGatewayCodeUrl(urlMatch[0].replace(/[\s,;]+$/g, ''))
    };
}

function collectMailGatewayActivationItems(value, out = []) {
    if (!value) {
        return out;
    }
    if (typeof value === 'string') {
        for (const line of value.split(/\r?\n/)) {
            const parsed = parseMailGatewayImportLine(line);
            if (parsed) {
                out.push(parsed);
            }
        }
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectMailGatewayActivationItems(item, out);
        }
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }

    const importLine = value.import_line || value.importLine || value.line;
    if (importLine) {
        const parsed = parseMailGatewayImportLine(importLine);
        if (parsed) {
            out.push({ ...parsed, mailId: value.id || value.mailId || value.mail_id || parsed.email, raw: value });
        }
    }

    const email = String(value.email || value.mail || value.address || '').trim().toLowerCase();
    const codeUrl = normalizeMailGatewayCodeUrl(value.codeUrl || value.code_url || value.codeURL || value.url || value.password || '');
    if (email && email.includes('@') && /^https?:\/\//i.test(codeUrl)) {
        out.push({
            email,
            mailId: String(value.id || value.mailId || value.mail_id || email).trim() || email,
            codeUrl,
            raw: value
        });
    }

    for (const key of ['items', 'data', 'mailboxes', 'emails', 'result', 'results']) {
        if (value[key] && value[key] !== value) {
            collectMailGatewayActivationItems(value[key], out);
        }
    }
    return out;
}

async function getStoredMailGatewayConfig() {
    const [baseUrl, apiKey, provider, mode, count, splitCount, splitMode, splitSuffix] = await Promise.all([
        store.getAppConfigValue('mail_gateway_base_url', DEFAULT_MAIL_GATEWAY_BASE_URL),
        store.getAppConfigValue('mail_gateway_api_key', process.env.MAIL_GATEWAY_API_KEY || ''),
        store.getAppConfigValue('mail_gateway_provider', 'rapidapi_temp_gmail'),
        store.getAppConfigValue('mail_gateway_mode', 'plus'),
        store.getAppConfigValue('mail_gateway_count', '1'),
        store.getAppConfigValue('mail_gateway_split_count', '0'),
        store.getAppConfigValue('mail_gateway_split_mode', 'standard'),
        store.getAppConfigValue('mail_gateway_split_suffix', '+gol{NN}')
    ]);
    return {
        baseUrl: normalizeMailGatewayBaseUrl(baseUrl),
        apiKey: String(apiKey || '').trim(),
        provider: normalizeMailGatewayProvider(provider),
        mode: normalizeMailGatewayMode(mode),
        count: normalizeSmsbowerCount(count, 1, 50),
        splitCount: normalizeSmsbowerSplitCount(splitCount, 0),
        splitMode: normalizePoolEmailSplitMode(splitMode || 'standard'),
        splitSuffix: normalizePoolEmailSplitSuffix(splitSuffix || '+gol{NN}')
    };
}

async function saveMailGatewayConfigValues(config = {}) {
    const tasks = [];
    const apiKey = String(config.apiKey || config.api_key || '').trim();
    if (apiKey) {
        tasks.push(store.setAppConfigValue('mail_gateway_api_key', apiKey));
    }
    if (config.baseUrl != null || config.base_url != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_base_url', normalizeMailGatewayBaseUrl(config.baseUrl ?? config.base_url)));
    }
    if (config.provider != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_provider', normalizeMailGatewayProvider(config.provider)));
    }
    if (config.mode != null || config.type != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_mode', normalizeMailGatewayMode(config.mode ?? config.type)));
    }
    if (config.count != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_count', String(normalizeSmsbowerCount(config.count, 1, 50))));
    }
    if (config.splitCount != null || config.split_count != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_split_count', String(normalizeSmsbowerSplitCount(config.splitCount ?? config.split_count, 0))));
    }
    if (config.splitMode != null || config.split_mode != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_split_mode', normalizePoolEmailSplitMode(config.splitMode ?? config.split_mode)));
    }
    if (config.splitSuffix != null || config.split_suffix != null) {
        tasks.push(store.setAppConfigValue('mail_gateway_split_suffix', normalizePoolEmailSplitSuffix(config.splitSuffix ?? config.split_suffix)));
    }
    if (tasks.length) {
        await Promise.all(tasks);
    }
}

async function requestMailGatewayMailboxes({ baseUrl, apiKey, provider, mode, count }) {
    const normalizedBaseUrl = validateMailGatewayBaseUrl(baseUrl);
    const endpoint = new URL('/api/mailboxes/create', normalizedBaseUrl).toString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 45000);
    try {
        const headers = {
            accept: 'application/json,text/plain,*/*',
            'content-type': 'application/json',
            'user-agent': 'PPlus-Mail-Gateway/1.0'
        };
        if (apiKey) {
            headers.authorization = `Bearer ${apiKey}`;
        }
        const response = await fetch(endpoint, {
            method: 'POST',
            headers,
            body: JSON.stringify({
                provider: normalizeMailGatewayProvider(provider),
                mode: normalizeMailGatewayMode(mode),
                count: normalizeSmsbowerCount(count, 1, 50),
                requestedBy: 'pplus'
            }),
            signal: controller.signal
        });
        const text = await response.text();
        let data = null;
        try {
            data = text ? JSON.parse(text) : null;
        } catch (_) {
            data = text;
        }
        if (!response.ok) {
            const msg = typeof data === 'object' && data ? (data.message || data.error || '') : '';
            throw new Error(`封装 API HTTP ${response.status}: ${redactMailGatewayMessage(String(msg || text || response.statusText).slice(0, 260))}`);
        }
        if (data && typeof data === 'object' && data.success === false) {
            throw new Error(`封装 API 返回失败: ${redactMailGatewayMessage(String(data.message || data.error || text || '').slice(0, 260))}`);
        }
        const rawActivations = collectMailGatewayActivationItems(data).concat(collectMailGatewayActivationItems(text));
        const dedup = new Map();
        for (const item of rawActivations) {
            const email = String(item.email || '').trim().toLowerCase();
            const codeUrl = normalizeMailGatewayCodeUrl(item.codeUrl || item.code_url || '');
            if (!email || !email.includes('@') || !/^https?:\/\//i.test(codeUrl)) {
                continue;
            }
            const key = email;
            if (!dedup.has(key)) {
                dedup.set(key, {
                    email,
                    mailId: String(item.mailId || item.mail_id || item.id || email).trim() || email,
                    codeUrl,
                    raw: item.raw || item
                });
            }
        }
        return {
            data,
            text,
            activations: [...dedup.values()].slice(0, normalizeSmsbowerCount(count, 1, 50))
        };
    } finally {
        clearTimeout(timer);
    }
}

function normalizeGmailnatorMessageSnapshot(email, source, data) {
    const messages = collectGmailnatorMessages(data);
    const codes = collectGmailnatorMailTextCodes(data);
    const first = messages.find((item) => collectGmailnatorMailTextCodes(item.raw).length > 0)
        || messages[0]
        || {};
    return {
        success: true,
        email,
        provider: 'gmailnator',
        code: codes[0] || '',
        codes,
        subject: first.subject || '',
        body: first.body || JSON.stringify(data || '').slice(0, 1200),
        received_at: first.date || new Date().toISOString(),
        source,
        raw: data
    };
}

async function fetchGmailnatorLatestCodeSnapshot({ apiKey, host, email }) {
    const inboxBodies = [
        { email, limit: 10 },
        { mail: email, limit: 10 },
        { inbox: email, limit: 10 }
    ];
    const inboxEndpoints = ['/api/inbox', '/api/messages', '/api/email/inbox'];
    const errors = [];
    let lastInboxData = null;
    for (const endpoint of inboxEndpoints) {
        for (const body of inboxBodies) {
            try {
                const { data } = await requestGmailnatorJson({ apiKey, host, path: endpoint, body, timeoutMs: 25000 });
                lastInboxData = data;
                const messages = collectGmailnatorMessages(data)
                    .filter((item) => item.id)
                    .slice(0, 5);
                for (const message of messages) {
                    const detail = await fetchGmailnatorMessageDetail({ apiKey, host, email, messageId: message.id }).catch((error) => {
                        errors.push(`detail ${message.id}: ${redactGmailnatorMessage(error.message || String(error || '')).slice(0, 160)}`);
                        return null;
                    });
                    if (detail && collectSixDigitCodesFromValue(detail).length) {
                        return normalizeGmailnatorMessageSnapshot(email, 'detail', detail);
                    }
                }

                const codes = collectGmailnatorMailTextCodes(data);
                if (codes.length) {
                    return normalizeGmailnatorMessageSnapshot(email, endpoint, data);
                }

                return normalizeGmailnatorMessageSnapshot(email, endpoint, data);
            } catch (error) {
                errors.push(`${endpoint}: ${redactGmailnatorMessage(error.message || String(error || '')).slice(0, 160)}`);
                if (error.statusCode && error.statusCode !== 400 && error.statusCode !== 404 && error.statusCode !== 422) {
                    throw error;
                }
            }
        }
    }
    return {
        success: true,
        email,
        provider: 'gmailnator',
        code: '',
        codes: [],
        subject: '',
        body: lastInboxData ? JSON.stringify(lastInboxData).slice(0, 1200) : `暂无验证码：${errors.slice(0, 3).join('；')}`,
        received_at: new Date().toISOString(),
        errors: errors.slice(0, 6)
    };
}

async function fetchGmailnatorMessageDetail({ apiKey, host, email, messageId }) {
    const encodedMessageId = encodeURIComponent(String(messageId || ''));
    if (encodedMessageId) {
        try {
            const { data } = await requestGmailnatorJson({
                apiKey,
                host,
                path: `/api/inbox/${encodedMessageId}`,
                method: 'GET',
                timeoutMs: 25000
            });
            return data;
        } catch (error) {
            if (!error.statusCode || ![400, 404, 422].includes(Number(error.statusCode))) {
                throw error;
            }
        }
    }
    const endpoints = ['/api/messageid', '/api/message', '/api/messages/read', '/api/message/read'];
    const bodies = [
        { email, messageid: messageId },
        { email, messageId },
        { email, id: messageId },
        { mail: email, messageid: messageId },
        { mail: email, id: messageId }
    ];
    const errors = [];
    for (const endpoint of endpoints) {
        for (const body of bodies) {
            try {
                const { data } = await requestGmailnatorJson({ apiKey, host, path: endpoint, body, timeoutMs: 25000 });
                return data;
            } catch (error) {
                errors.push(`${endpoint}: ${redactGmailnatorMessage(error.message || String(error || '')).slice(0, 120)}`);
                if (error.statusCode && error.statusCode !== 400 && error.statusCode !== 404 && error.statusCode !== 422) {
                    throw error;
                }
            }
        }
    }
    throw new Error(errors[0] || 'Gmailnator message detail failed');
}

function normalizeSmsbowerServiceNeedle(value) {
    return String(value || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
}

function collectSmsbowerMailServiceRows(value, out = []) {
    if (!value) {
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectSmsbowerMailServiceRows(item, out);
        }
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }
    const code = String(value.code || value.service || value.service_code || value.id || value.key || '').trim();
    const name = String(value.name || value.title || value.service_name || value.label || value.text || '').trim();
    if (code || name) {
        out.push({ code: code || name, name: name || code, raw: value });
    }
    for (const [key, item] of Object.entries(value)) {
        if (['status', 'success', 'error', 'message', 'msg', 'count', 'price'].includes(key)) {
            continue;
        }
        if (item && typeof item === 'object') {
            if (!Array.isArray(item) && !String(item.code || item.service || item.service_code || item.id || item.key || '').trim()) {
                out.push({
                    code: key,
                    name: String(item.name || item.title || item.service_name || item.label || key).trim(),
                    raw: item
                });
            }
            collectSmsbowerMailServiceRows(item, out);
        } else if (typeof item === 'string' && key.length <= 64) {
            out.push({ code: key, name: item || key, raw: item });
        }
    }
    return out;
}

async function fetchSmsbowerMailServices(apiKey) {
    const endpoints = [
        'https://smsbower.page/api/mail/getMailServicesList',
        'https://smsbower.page/api/mail/getServices',
        'https://smsbower.page/stubs/handler_api.php'
    ];
    const errors = [];
    for (const endpoint of endpoints) {
        const params = new URLSearchParams();
        params.set('api_key', apiKey);
        if (endpoint.includes('handler_api.php')) {
            params.set('action', 'getMailServicesList');
        }
        const url = `${endpoint}?${params.toString()}`;
        try {
            const response = await fetch(url, {
                method: 'GET',
                headers: {
                    accept: 'application/json,text/plain,*/*',
                    'user-agent': 'PPlus-Mail-Pool/1.0'
                }
            });
            const text = await response.text();
            if (!response.ok) {
                errors.push(`HTTP ${response.status}: ${redactSmsbowerMessage(text.slice(0, 120))}`);
                continue;
            }
            let data = null;
            try {
                data = text ? JSON.parse(text) : null;
            } catch (_) {
                data = null;
            }
            const rows = collectSmsbowerMailServiceRows(data || text)
                .filter((item) => String(item.code || '').trim());
            const dedup = new Map();
            for (const row of rows) {
                const code = String(row.code || '').trim();
                if (!code) continue;
                const key = code.toLowerCase();
                if (!dedup.has(key)) {
                    dedup.set(key, {
                        code,
                        name: String(row.name || code).trim() || code
                    });
                }
            }
            if (dedup.size > 0) {
                return { services: [...dedup.values()], errors };
            }
        } catch (error) {
            errors.push(error.message || String(error || ''));
        }
    }
    return { services: [], errors };
}

function getSmsbowerServiceAliasNeedles(value) {
    const base = normalizeSmsbowerServiceNeedle(value);
    const out = new Set([base]);
    if (['chatgpt', 'openai', 'gpt'].includes(base)) {
        ['chatgpt', 'openai', 'gpt', 'openaiapi', 'chat'].forEach((item) => out.add(item));
    }
    return [...out].filter(Boolean);
}

async function resolveSmsbowerMailServiceCode(apiKey, requestedService) {
    const requested = normalizeSmsbowerText(requestedService, 'chatgpt');
    const requestedNorm = normalizeSmsbowerServiceNeedle(requested);
    const { services, errors } = await fetchSmsbowerMailServices(apiKey).catch((error) => ({
        services: [],
        errors: [error.message || String(error || '')]
    }));
    if (!services.length) {
        return {
            service: requested,
            serviceName: '',
            resolved: false,
            serviceLookupErrors: errors
        };
    }
    const needles = getSmsbowerServiceAliasNeedles(requested);
    const scored = services
        .map((item) => {
            const code = String(item.code || '').trim();
            const name = String(item.name || '').trim();
            const codeNorm = normalizeSmsbowerServiceNeedle(code);
            const nameNorm = normalizeSmsbowerServiceNeedle(name);
            let score = 0;
            if (codeNorm === requestedNorm) score = 100;
            else if (nameNorm === requestedNorm) score = 95;
            else if (needles.some((needle) => codeNorm === needle)) score = 90;
            else if (needles.some((needle) => nameNorm === needle)) score = 85;
            else if (needles.some((needle) => nameNorm.includes(needle))) score = 70;
            else if (needles.some((needle) => codeNorm.includes(needle))) score = 60;
            return { ...item, score };
        })
        .filter((item) => item.score > 0)
        .sort((a, b) => b.score - a.score);
    const match = scored[0];
    if (!match) {
        const examples = services.slice(0, 8).map((item) => `${item.code}${item.name && item.name !== item.code ? `=${item.name}` : ''}`).join('，');
        const suffix = examples ? `；服务列表示例：${examples}` : '';
        throw new Error(`SMSBower 需要传 service code，当前 service="${requested}" 未在服务列表匹配到。请填写 SMSBower 邮箱服务列表里的 code${suffix}`);
    }
    return {
        service: match.code,
        serviceName: match.name || match.code,
        resolved: match.code !== requested,
        serviceLookupErrors: errors
    };
}

async function getStoredSmsbowerConfig() {
    const [
        apiKey,
        serviceCode,
        serviceName,
        domain,
        count,
        splitCount,
        splitMode,
        splitSuffix,
        maxPrice
    ] = await Promise.all([
        store.getAppConfigValue('smsbower_api_key', ''),
        store.getAppConfigValue('smsbower_service_code', 'chatgpt'),
        store.getAppConfigValue('smsbower_service_name', ''),
        store.getAppConfigValue('smsbower_domain', 'gmail.com'),
        store.getAppConfigValue('smsbower_count', '1'),
        store.getAppConfigValue('smsbower_split_count', '5'),
        store.getAppConfigValue('smsbower_split_mode', 'gmail_googlemail'),
        store.getAppConfigValue('smsbower_split_suffix', '+gol{NN}'),
        store.getAppConfigValue('smsbower_max_price', '')
    ]);
    return {
        apiKey: String(apiKey || '').trim(),
        serviceCode: String(serviceCode || 'chatgpt').trim() || 'chatgpt',
        serviceName: String(serviceName || '').trim(),
        domain: String(domain || 'gmail.com').trim() || 'gmail.com',
        count: normalizeSmsbowerCount(count, 1, 50),
        splitCount: normalizeSmsbowerSplitCount(splitCount, 5),
        splitMode: normalizePoolEmailSplitMode(splitMode || 'gmail_googlemail'),
        splitSuffix: normalizePoolEmailSplitSuffix(splitSuffix || '+gol{NN}'),
        maxPrice: String(maxPrice || '').trim()
    };
}

async function saveSmsbowerConfigValues(config = {}) {
    const tasks = [];
    const apiKey = String(config.apiKey || config.api_key || '').trim();
    if (apiKey) {
        tasks.push(store.setAppConfigValue('smsbower_api_key', apiKey));
    }
    if (config.serviceCode != null || config.service_code != null || config.service != null) {
        tasks.push(store.setAppConfigValue('smsbower_service_code', String(config.serviceCode ?? config.service_code ?? config.service ?? '').trim()));
    }
    if (config.serviceName != null || config.service_name != null) {
        tasks.push(store.setAppConfigValue('smsbower_service_name', String(config.serviceName ?? config.service_name ?? '').trim()));
    }
    if (config.domain != null) {
        tasks.push(store.setAppConfigValue('smsbower_domain', normalizeSmsbowerText(config.domain, 'gmail.com')));
    }
    if (config.count != null) {
        tasks.push(store.setAppConfigValue('smsbower_count', String(normalizeSmsbowerCount(config.count, 1, 50))));
    }
    if (config.splitCount != null || config.split_count != null) {
        tasks.push(store.setAppConfigValue('smsbower_split_count', String(normalizeSmsbowerSplitCount(config.splitCount ?? config.split_count, 5))));
    }
    if (config.splitMode != null || config.split_mode != null) {
        tasks.push(store.setAppConfigValue('smsbower_split_mode', normalizePoolEmailSplitMode(config.splitMode ?? config.split_mode)));
    }
    if (config.splitSuffix != null || config.split_suffix != null) {
        tasks.push(store.setAppConfigValue('smsbower_split_suffix', normalizePoolEmailSplitSuffix(config.splitSuffix ?? config.split_suffix)));
    }
    if (config.maxPrice != null || config.max_price != null) {
        tasks.push(store.setAppConfigValue('smsbower_max_price', String(config.maxPrice ?? config.max_price ?? '').trim()));
    }
    if (tasks.length) {
        await Promise.all(tasks);
    }
}

async function requestSmsbowerMailActivation({ apiKey, service, domain, alias = 0, maxPrice = '' }) {
    const params = new URLSearchParams();
    params.set('api_key', apiKey);
    params.set('service', service);
    params.set('domain', domain);
    params.set('alias', String(alias ? 1 : 0));
    if (String(maxPrice || '').trim()) {
        params.set('maxPrice', String(maxPrice || '').trim());
    }
    const url = `https://smsbower.page/api/mail/getActivation?${params.toString()}`;
    const response = await fetch(url, {
        method: 'GET',
        headers: {
            accept: 'application/json,text/plain,*/*',
            'user-agent': 'PPlus-Mail-Pool/1.0'
        }
    });
    const text = await response.text();
    let data = null;
    try {
        data = text ? JSON.parse(text) : null;
    } catch (_) {
        data = null;
    }
    const ok = data && (Number(data.status || 0) === 1 || data.success === true);
    const email = String(data?.mail || data?.email || '').trim().toLowerCase();
    const mailId = String(data?.mailId || data?.mail_id || data?.id || '').trim();
    if (!response.ok) {
        const errorText = String(data?.error || data?.message || text || '').trim();
        if (response.status === 422 && /pass\s+service\s+code|service\s+code/i.test(errorText)) {
            throw new Error(`SMSBower HTTP 422: 需要 service code，当前传入 service="${service}"；请填写服务代码，不要只填服务名称。原始返回：${redactSmsbowerMessage(errorText.slice(0, 160))}`);
        }
        throw new Error(`SMSBower HTTP ${response.status}: ${redactSmsbowerMessage(errorText.slice(0, 240) || response.statusText)}`);
    }
    if (!ok || !email || !mailId) {
        throw new Error(`SMSBower 未返回可用邮箱: ${redactSmsbowerMessage(text.slice(0, 240))}`);
    }
    const codeParams = new URLSearchParams();
    codeParams.set('api_key', apiKey);
    codeParams.set('mailId', mailId);
    return {
        email,
        mailId,
        codeUrl: `https://smsbower.page/api/mail/getCode?${codeParams.toString()}`,
        raw: data
    };
}

async function acquireOnePoolEmailFromConfiguredApi(providerInput = 'smsbower') {
    const provider = normalizeMotherBatchAutoEmailApiProvider(providerInput);
    if (provider === 'smsbower') {
        const stored = await getStoredSmsbowerConfig();
        if (!stored.apiKey) {
            throw new Error('SMSBower API Key 未配置，无法自动补充邮箱');
        }
        const resolved = await resolveSmsbowerMailServiceCode(stored.apiKey, stored.serviceCode || 'chatgpt');
        const activation = await requestSmsbowerMailActivation({
            apiKey: stored.apiKey,
            service: resolved.service,
            domain: stored.domain || 'gmail.com',
            alias: false,
            maxPrice: stored.maxPrice || ''
        });
        if (resolved.service && resolved.service !== stored.serviceCode) {
            await saveSmsbowerConfigValues({
                serviceCode: resolved.service,
                serviceName: resolved.serviceName || '',
                domain: stored.domain,
                count: stored.count,
                splitCount: stored.splitCount,
                splitMode: stored.splitMode,
                splitSuffix: stored.splitSuffix,
                maxPrice: stored.maxPrice
            }).catch(() => { });
        }
        const importResult = await store.importSmsbowerPoolEmails([activation], stored.splitCount, stored.splitMode, {
            source: 'smsbower',
            ttlMinutes: 25,
            splitSuffix: stored.splitSuffix
        });
        return {
            provider,
            providerLabel: formatMotherBatchAutoEmailApiProvider(provider),
            activations: [activation],
            importResult,
            message: `SMSBower 自动请求 1 个邮箱：${activation.email}`
        };
    }

    if (provider === 'gmailnator') {
        const stored = await getStoredGmailnatorConfig();
        if (!stored.apiKey) {
            throw new Error('Gmailnator RapidAPI Key 未配置，无法自动补充邮箱');
        }
        const seen = new Set();
        const errors = [];
        for (let i = 0; i < 8; i += 1) {
            try {
                const generated = await requestGmailnatorEmail({ apiKey: stored.apiKey, host: stored.host, types: stored.types });
                const email = String(generated.email || '').trim().toLowerCase();
                if (!email || seen.has(email)) {
                    continue;
                }
                seen.add(email);
                const activation = {
                    email,
                    mailId: email,
                    codeUrl: await buildGmailnatorCodeUrl(email, null),
                    raw: generated.raw
                };
                const importResult = await store.importSmsbowerPoolEmails([activation], stored.splitCount, stored.splitMode, {
                    source: 'gmailnator',
                    splitSuffix: stored.splitSuffix
                });
                return {
                    provider,
                    providerLabel: formatMotherBatchAutoEmailApiProvider(provider),
                    activations: [activation],
                    importResult,
                    message: `Gmailnator 自动请求 1 个邮箱：${activation.email}`
                };
            } catch (error) {
                errors.push(redactGmailnatorMessage(error.message || String(error || '')).slice(0, 180));
            }
        }
        throw new Error(errors[0] || 'Gmailnator 未获取到可用邮箱');
    }

    const stored = await getStoredMailGatewayConfig();
    const { activations } = await requestMailGatewayMailboxes({
        baseUrl: stored.baseUrl,
        apiKey: stored.apiKey,
        provider: stored.provider,
        mode: stored.mode,
        count: 1
    });
    if (!activations.length) {
        throw new Error('封装 API 未返回可导入邮箱');
    }
    const activation = activations[0];
    const importResult = await store.importSmsbowerPoolEmails([activation], stored.splitCount, stored.splitMode, {
        source: 'mail_gateway',
        splitSuffix: stored.splitSuffix
    });
    return {
        provider,
        providerLabel: formatMotherBatchAutoEmailApiProvider(provider),
        activations: [activation],
        importResult,
        message: `封装 API 自动请求 1 个邮箱：${activation.email}`
    };
}

function normalizeTigerSmsText(value, fallback = '') {
    const text = String(value ?? '').trim();
    return text || fallback;
}

function normalizeTigerSmsCount(value) {
    return Math.max(1, Math.min(50, Number.parseInt(value, 10) || 1));
}

function normalizeTigerSmsMaxPriceInput(value) {
    const text = String(value ?? '').trim();
    if (!text) {
        return '';
    }
    if (!/^\d+(?:\.\d+)?$/.test(text)) {
        throw new Error('Tiger SMS 最高价必须是数字，例如 0.2；留空表示不限制');
    }
    return text;
}

function redactTigerSmsMessage(message) {
    return redactTigerSmsSecret(String(message || ''));
}

async function getStoredTigerSmsConfig() {
    const [
        apiKey,
        baseUrl,
        serviceCode,
        country,
        maxPrice,
        count
    ] = await Promise.all([
        store.getAppConfigValue('tiger_sms_api_key', process.env.TIGER_SMS_API_KEY || ''),
        store.getAppConfigValue('tiger_sms_base_url', process.env.TIGER_SMS_BASE_URL || DEFAULT_TIGER_SMS_BASE_URL),
        store.getAppConfigValue('tiger_sms_service_code', process.env.TIGER_SMS_SERVICE_CODE || ''),
        store.getAppConfigValue('tiger_sms_country', process.env.TIGER_SMS_COUNTRY || '6'),
        store.getAppConfigValue('tiger_sms_max_price', process.env.TIGER_SMS_MAX_PRICE || ''),
        store.getAppConfigValue('tiger_sms_count', process.env.TIGER_SMS_COUNT || '1')
    ]);
    return {
        apiKey: normalizeTigerSmsText(apiKey),
        baseUrl: normalizeTigerSmsBaseUrl(baseUrl || DEFAULT_TIGER_SMS_BASE_URL),
        serviceCode: normalizeTigerSmsText(serviceCode),
        country: normalizeTigerSmsText(country, '6'),
        maxPrice: normalizeTigerSmsMaxPriceInput(maxPrice),
        count: normalizeTigerSmsCount(count)
    };
}

async function saveTigerSmsConfigValues(config = {}) {
    const tasks = [];
    const apiKey = normalizeTigerSmsText(config.apiKey ?? config.api_key);
    if (apiKey) {
        tasks.push(store.setAppConfigValue('tiger_sms_api_key', apiKey));
    }
    if (config.baseUrl != null || config.base_url != null) {
        tasks.push(store.setAppConfigValue('tiger_sms_base_url', normalizeTigerSmsBaseUrl(config.baseUrl ?? config.base_url)));
    }
    if (config.serviceCode != null || config.service_code != null || config.service != null) {
        tasks.push(store.setAppConfigValue('tiger_sms_service_code', normalizeTigerSmsText(config.serviceCode ?? config.service_code ?? config.service)));
    }
    if (config.country != null) {
        tasks.push(store.setAppConfigValue('tiger_sms_country', normalizeTigerSmsText(config.country, '6')));
    }
    if (config.maxPrice != null || config.max_price != null) {
        tasks.push(store.setAppConfigValue('tiger_sms_max_price', normalizeTigerSmsMaxPriceInput(config.maxPrice ?? config.max_price)));
    }
    if (config.count != null) {
        tasks.push(store.setAppConfigValue('tiger_sms_count', String(normalizeTigerSmsCount(config.count))));
    }
    if (tasks.length) {
        await Promise.all(tasks);
    }
}

function buildTigerSmsClientFromConfig(config = {}) {
    return createTigerSmsClient({
        apiKey: config.apiKey,
        baseUrl: config.baseUrl
    });
}

function buildTigerSmsConfigResponse(config, extra = {}) {
    return {
        apiKeySet: Boolean(config.apiKey),
        baseUrl: config.baseUrl,
        serviceCode: config.serviceCode,
        country: config.country,
        maxPrice: config.maxPrice,
        count: normalizeTigerSmsCount(config.count ?? 1),
        ...extra
    };
}

function buildTigerSmsGetNumberParams(config) {
    const service = normalizeTigerSmsText(config.serviceCode);
    if (!service) {
        throw new Error('请先填写 Tiger SMS 服务 code（service），例如对应目标平台的服务代码');
    }
    const params = {
        service,
        country: normalizeTigerSmsText(config.country, '6')
    };
    if (config.maxPrice) {
        params.maxPrice = config.maxPrice;
    }
    return params;
}

app.post('/api/admin/phones/tiger-sms-config', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredTigerSmsConfig();
        const apiKeyInput = normalizeTigerSmsText(req.body?.apiKey ?? req.body?.api_key);
        const config = {
            apiKey: apiKeyInput || stored.apiKey,
            baseUrl: normalizeTigerSmsBaseUrl(req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl),
            serviceCode: normalizeTigerSmsText(req.body?.serviceCode ?? req.body?.service_code ?? req.body?.service ?? stored.serviceCode),
            country: normalizeTigerSmsText(req.body?.country ?? stored.country, '6'),
            maxPrice: normalizeTigerSmsMaxPriceInput(req.body?.maxPrice ?? req.body?.max_price ?? stored.maxPrice),
            count: normalizeTigerSmsCount(req.body?.count ?? stored.count)
        };
        await saveTigerSmsConfigValues({
            apiKey: apiKeyInput,
            baseUrl: config.baseUrl,
            serviceCode: config.serviceCode,
            country: config.country,
            maxPrice: config.maxPrice,
            count: config.count
        });
        res.json({
            success: true,
            message: 'Tiger SMS 配置已保存',
            ...buildTigerSmsConfigResponse(config)
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactTigerSmsMessage(error.message || String(error || '')) });
    }
});

app.post('/api/admin/phones/tiger-sms-test', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredTigerSmsConfig();
        const apiKeyInput = normalizeTigerSmsText(req.body?.apiKey ?? req.body?.api_key);
        const config = {
            apiKey: apiKeyInput || stored.apiKey,
            baseUrl: normalizeTigerSmsBaseUrl(req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl),
            serviceCode: normalizeTigerSmsText(req.body?.serviceCode ?? req.body?.service_code ?? req.body?.service ?? stored.serviceCode),
            country: normalizeTigerSmsText(req.body?.country ?? stored.country, '6'),
            maxPrice: normalizeTigerSmsMaxPriceInput(req.body?.maxPrice ?? req.body?.max_price ?? stored.maxPrice),
            count: normalizeTigerSmsCount(req.body?.count ?? stored.count)
        };
        if (!config.apiKey) {
            return res.status(400).json({ success: false, message: '请先填写 Tiger SMS API Key' });
        }
        const client = buildTigerSmsClientFromConfig(config);
        const balance = await client.getBalance();
        res.json({
            success: true,
            message: `Tiger SMS 连接成功，余额：${balance.balance || '0'}${balance.currency ? `（currency=${balance.currency}）` : ''}`,
            ...buildTigerSmsConfigResponse(config),
            balance: balance.balance,
            currency: balance.currency,
            raw: balance.raw
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactTigerSmsMessage(error.message || String(error || '')) });
    }
});

app.post('/api/admin/phones/tiger-sms-purchase', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredTigerSmsConfig();
        const apiKeyInput = normalizeTigerSmsText(req.body?.apiKey ?? req.body?.api_key);
        const config = {
            apiKey: apiKeyInput || stored.apiKey,
            baseUrl: normalizeTigerSmsBaseUrl(req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl),
            serviceCode: normalizeTigerSmsText(req.body?.serviceCode ?? req.body?.service_code ?? req.body?.service ?? stored.serviceCode),
            country: normalizeTigerSmsText(req.body?.country ?? stored.country, '6'),
            maxPrice: normalizeTigerSmsMaxPriceInput(req.body?.maxPrice ?? req.body?.max_price ?? stored.maxPrice),
            count: normalizeTigerSmsCount(req.body?.count ?? stored.count)
        };
        if (!config.apiKey) {
            return res.status(400).json({ success: false, message: '请先填写 Tiger SMS API Key' });
        }
        const count = config.count;
        const params = buildTigerSmsGetNumberParams(config);
        await saveTigerSmsConfigValues({
            apiKey: apiKeyInput,
            baseUrl: config.baseUrl,
            serviceCode: config.serviceCode,
            country: config.country,
            maxPrice: config.maxPrice,
            count: config.count
        });

        const client = buildTigerSmsClientFromConfig(config);
        const activations = [];
        const errors = [];
        for (let i = 0; i < count; i += 1) {
            try {
                const activation = await client.getNumber(params, { v2: true, fallbackToV1: true });
                activations.push(activation);
            } catch (error) {
                const message = redactTigerSmsMessage(error.message || String(error || ''));
                errors.push(message);
                if (/NO_BALANCE|BAD_KEY|BAD_SERVICE|BAD_COUNTRY|BAD_MAX_PRICE|WRONG_MAX_PRICE|NO_PROVIDERS/i.test(message)) {
                    break;
                }
            }
        }

        if (!activations.length) {
            return res.status(400).json({
                success: false,
                message: errors[0] || 'Tiger SMS 未获取到可用号码',
                errors,
                ...buildTigerSmsConfigResponse(config, { count })
            });
        }

        const importResult = await store.importPhoneAssets(activations.map((activation) => ({
            phone: activation.phoneForPool || normalizeTigerSmsPhoneForPool(activation.phoneNumber),
            key: activation.statusUrl,
            statusUrl: activation.statusUrl
        })));
        const parts = [
            `Tiger SMS 获取 ${activations.length}/${count} 个号码`,
            `新写入 ${importResult.imported} 个手机号`
        ];
        if (importResult.updated) {
            parts.push(`更新 ${importResult.updated} 个已有号码`);
        }
        if (errors.length) {
            parts.push(`失败 ${errors.length} 次`);
        }
        res.json({
            success: true,
            message: parts.join('，'),
            ...buildTigerSmsConfigResponse(config, { count }),
            activations: activations.map((activation) => ({
                activationId: activation.activationId,
                phoneNumber: activation.phoneNumber,
                phone: activation.phoneForPool || normalizeTigerSmsPhoneForPool(activation.phoneNumber),
                statusUrl: activation.statusUrl,
                activationCost: activation.activationCost,
                currency: activation.currency
            })),
            errors,
            ...importResult
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactTigerSmsMessage(error.message || String(error || '')) });
    }
});

function normalizeSub2ApiText(value, fallback = '') {
    const text = String(value ?? '').trim();
    return text || fallback;
}

function normalizeSub2ApiSubmitTarget(value, fallback = 'sub2api') {
    const raw = String(value ?? fallback ?? 'sub2api').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_');
    if (['codex2api', 'codex2', 'codex_2_api', 'codex'].includes(raw)) return 'codex2api';
    if (['sub2api', 'sub2', 'sub_2_api', 'sub2_api', ''].includes(raw)) return 'sub2api';
    return normalizeSub2ApiSubmitTarget(fallback || 'sub2api', 'sub2api');
}

function getSub2ApiSubmitTargetLabel(value) {
    return normalizeSub2ApiSubmitTarget(value) === 'codex2api' ? 'Codex2API' : 'Sub2API';
}

function normalizeSub2ApiConfigShape(raw = {}, fallback = {}) {
    const submitTarget = normalizeSub2ApiSubmitTarget(
        raw.submitTarget ?? raw.submit_target ?? raw.target ?? fallback.submitTarget ?? process.env.SUB2API_SUBMIT_TARGET ?? process.env.OAUTH_SUBMIT_TARGET ?? 'sub2api'
    );
    const adminToken = normalizeSub2ApiAdminToken(raw.adminToken ?? raw.admin_token ?? fallback.adminToken ?? '');
    const proxyId = normalizeOptionalInteger(raw.proxyId ?? raw.proxy_id ?? fallback.proxyId ?? null, { min: 1, fallback: null });
    const baseUrlRaw = normalizeSub2ApiText(raw.baseUrl ?? raw.base_url ?? fallback.baseUrl ?? '');
    const codex2BaseUrlRaw = normalizeSub2ApiText(raw.codex2BaseUrl ?? raw.codex2_base_url ?? fallback.codex2BaseUrl ?? '');
    const codex2AdminSecret = normalizeCodex2ApiAdminSecret(
        raw.codex2AdminSecret ?? raw.codex2_admin_secret ?? raw.codex2AdminToken ?? raw.codex2_admin_token ?? fallback.codex2AdminSecret ?? ''
    );
    return {
        submitTarget,
        baseUrl: baseUrlRaw ? normalizeSub2ApiBaseUrl(baseUrlRaw) : '',
        adminToken,
        authType: normalizeSub2ApiAdminAuthType(raw.authType ?? raw.auth_type ?? fallback.authType ?? 'api_key', adminToken),
        redirectUri: normalizeSub2ApiRedirectUri(raw.redirectUri ?? raw.redirect_uri ?? fallback.redirectUri ?? DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
        groupIdsText: Array.isArray(raw.groupIds ?? raw.group_ids)
            ? parseSub2ApiGroupIds(raw.groupIds ?? raw.group_ids).join(',')
            : normalizeSub2ApiText(raw.groupIds ?? raw.group_ids ?? fallback.groupIdsText ?? ''),
        proxyId,
        concurrency: Math.max(0, Number(raw.concurrency ?? fallback.concurrency ?? 1) || 1),
        priority: Math.max(0, Number(raw.priority ?? fallback.priority ?? 50) || 50),
        namePrefix: normalizeSub2ApiText(raw.namePrefix ?? raw.name_prefix ?? fallback.namePrefix ?? ''),
        codex2BaseUrl: codex2BaseUrlRaw ? normalizeCodex2ApiBaseUrl(codex2BaseUrlRaw) : '',
        codex2AdminSecret,
        codex2AuthType: normalizeCodex2ApiAdminAuthType(raw.codex2AuthType ?? raw.codex2_auth_type ?? fallback.codex2AuthType ?? 'admin_key'),
        codex2RedirectUri: normalizeCodex2ApiRedirectUri(raw.codex2RedirectUri ?? raw.codex2_redirect_uri ?? fallback.codex2RedirectUri ?? DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
        codex2NamePrefix: normalizeSub2ApiText(raw.codex2NamePrefix ?? raw.codex2_name_prefix ?? fallback.codex2NamePrefix ?? '')
    };
}

async function getStoredSub2ApiConfig() {
    const [
        submitTarget,
        baseUrl,
        adminToken,
        authType,
        redirectUri,
        groupIdsText,
        proxyId,
        concurrency,
        priority,
        namePrefix,
        codex2BaseUrl,
        codex2AdminSecret,
        codex2AuthType,
        codex2RedirectUri,
        codex2NamePrefix
    ] = await Promise.all([
        store.getAppConfigValue('sub2api_submit_target', process.env.SUB2API_SUBMIT_TARGET || process.env.OAUTH_SUBMIT_TARGET || 'sub2api'),
        store.getAppConfigValue('sub2api_base_url', process.env.SUB2API_BASE_URL || ''),
        store.getAppConfigValue('sub2api_admin_token', process.env.SUB2API_ADMIN_TOKEN || ''),
        store.getAppConfigValue('sub2api_admin_auth_type', process.env.SUB2API_ADMIN_AUTH_TYPE || 'api_key'),
        store.getAppConfigValue('sub2api_openai_redirect_uri', process.env.SUB2API_OPENAI_REDIRECT_URI || DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
        store.getAppConfigValue('sub2api_openai_group_ids', process.env.SUB2API_OPENAI_GROUP_IDS || ''),
        store.getAppConfigValue('sub2api_openai_proxy_id', process.env.SUB2API_OPENAI_PROXY_ID || ''),
        store.getAppConfigValue('sub2api_openai_concurrency', process.env.SUB2API_OPENAI_CONCURRENCY || '1'),
        store.getAppConfigValue('sub2api_openai_priority', process.env.SUB2API_OPENAI_PRIORITY || '50'),
        store.getAppConfigValue('sub2api_openai_name_prefix', process.env.SUB2API_OPENAI_NAME_PREFIX || ''),
        store.getAppConfigValue('codex2api_base_url', process.env.CODEX2API_BASE_URL || ''),
        store.getAppConfigValue('codex2api_admin_secret', process.env.CODEX2API_ADMIN_SECRET || ''),
        store.getAppConfigValue('codex2api_admin_auth_type', process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key'),
        store.getAppConfigValue('codex2api_openai_redirect_uri', process.env.CODEX2API_OPENAI_REDIRECT_URI || DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
        store.getAppConfigValue('codex2api_openai_name_prefix', process.env.CODEX2API_OPENAI_NAME_PREFIX || '')
    ]);
    return normalizeSub2ApiConfigShape({
        submitTarget,
        baseUrl,
        adminToken,
        authType,
        redirectUri,
        groupIds: groupIdsText,
        proxyId,
        concurrency,
        priority,
        namePrefix,
        codex2BaseUrl,
        codex2AdminSecret,
        codex2AuthType,
        codex2RedirectUri,
        codex2NamePrefix
    });
}

async function saveSub2ApiConfigValues(config = {}) {
    const stored = await getStoredSub2ApiConfig().catch(() => ({
        submitTarget: 'sub2api',
        baseUrl: '',
        adminToken: '',
        authType: 'api_key',
        redirectUri: DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
        groupIdsText: '',
        proxyId: null,
        concurrency: 1,
        priority: 50,
        namePrefix: '',
        codex2BaseUrl: '',
        codex2AdminSecret: '',
        codex2AuthType: 'admin_key',
        codex2RedirectUri: DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
        codex2NamePrefix: ''
    }));
    const next = normalizeSub2ApiConfigShape(config, stored);
    const tasks = [
        store.setAppConfigValue('sub2api_submit_target', next.submitTarget),
        store.setAppConfigValue('sub2api_base_url', next.baseUrl),
        store.setAppConfigValue('sub2api_admin_auth_type', next.authType),
        store.setAppConfigValue('sub2api_openai_redirect_uri', next.redirectUri),
        store.setAppConfigValue('sub2api_openai_group_ids', next.groupIdsText),
        store.setAppConfigValue('sub2api_openai_proxy_id', next.proxyId ? String(next.proxyId) : ''),
        store.setAppConfigValue('sub2api_openai_concurrency', String(next.concurrency)),
        store.setAppConfigValue('sub2api_openai_priority', String(next.priority)),
        store.setAppConfigValue('sub2api_openai_name_prefix', next.namePrefix),
        store.setAppConfigValue('codex2api_base_url', next.codex2BaseUrl),
        store.setAppConfigValue('codex2api_admin_auth_type', next.codex2AuthType),
        store.setAppConfigValue('codex2api_openai_redirect_uri', next.codex2RedirectUri),
        store.setAppConfigValue('codex2api_openai_name_prefix', next.codex2NamePrefix)
    ];
    const adminTokenInput = normalizeSub2ApiAdminToken(config.adminToken ?? config.admin_token ?? '');
    if (adminTokenInput) {
        tasks.push(store.setAppConfigValue('sub2api_admin_token', adminTokenInput));
        next.adminToken = adminTokenInput;
        next.authType = normalizeSub2ApiAdminAuthType(next.authType, adminTokenInput);
    }
    const codex2AdminSecretInput = normalizeCodex2ApiAdminSecret(config.codex2AdminSecret ?? config.codex2_admin_secret ?? config.codex2AdminToken ?? config.codex2_admin_token ?? '');
    if (codex2AdminSecretInput) {
        tasks.push(store.setAppConfigValue('codex2api_admin_secret', codex2AdminSecretInput));
        next.codex2AdminSecret = codex2AdminSecretInput;
    }
    await Promise.all(tasks);
    return next;
}

function buildSub2ApiConfigResponse(config, extra = {}) {
    return {
        submitTarget: config.submitTarget,
        target: config.submitTarget,
        targetLabel: getSub2ApiSubmitTargetLabel(config.submitTarget),
        baseUrl: config.baseUrl,
        adminTokenSet: Boolean(config.adminToken),
        authType: config.authType,
        redirectUri: config.redirectUri,
        groupIds: config.groupIdsText,
        proxyId: config.proxyId || '',
        concurrency: config.concurrency,
        priority: config.priority,
        namePrefix: config.namePrefix,
        codex2BaseUrl: config.codex2BaseUrl,
        codex2AdminSecretSet: Boolean(config.codex2AdminSecret),
        codex2AuthType: config.codex2AuthType,
        codex2RedirectUri: config.codex2RedirectUri,
        codex2NamePrefix: config.codex2NamePrefix,
        ...extra
    };
}

async function getSub2ApiOAuthBrowserProxy() {
    const picked = await getSub2ApiOAuthSubmitProxy(new Set());
    return picked.proxy;
}

function substituteSub2ApiOAuthProxySession(rawProxy) {
    const raw = String(rawProxy || '').trim();
    if (!raw || !/\{session\}/i.test(raw)) {
        return raw;
    }
    const sid = `${Date.now().toString(36)}${crypto.randomBytes(5).toString('hex')}`;
    return raw.replace(/\{session\}/gi, sid);
}

function shuffleSub2ApiOAuthItems(items = []) {
    const out = Array.isArray(items) ? items.slice() : [];
    for (let i = out.length - 1; i > 0; i -= 1) {
        const j = crypto.randomInt(i + 1);
        [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
}

const sub2ApiOAuthProxyCooldownUntil = new Map();

function getSub2ApiOAuthProxyCooldownMs() {
    return Math.max(0, Number(process.env.SUB2API_OAUTH_CF_PROXY_COOLDOWN_MS || 5 * 60 * 1000) || 5 * 60 * 1000);
}

function pruneSub2ApiOAuthProxyCooldown(now = Date.now()) {
    for (const [key, until] of sub2ApiOAuthProxyCooldownUntil.entries()) {
        if (Number(until || 0) <= now) {
            sub2ApiOAuthProxyCooldownUntil.delete(key);
        }
    }
}

function isSub2ApiOAuthChallengeBlockedMessage(message = '') {
    return /http_auth_challenge_blocked|cloudflare\s+challenge|cf\s+challenge|challenge[_\s-]*blocked/i.test(String(message || ''));
}

function isSub2ApiOAuthCloudflareMessage(message = '') {
    const text = String(message || '');
    return isSub2ApiOAuthChallengeBlockedMessage(text)
        || /checking your browser|verify you are human|verifying you are human|just a moment|attention required|security check|human verification|cloudflare|cf[-_\s]?(?:challenge|verification)|security verification|verify you are not a bot|malicious bots|Invalid content type:\s*text\/html|text\/html;\s*charset=UTF-8|Route Error\s*\(400|status(?:=|:|\s*)403/i.test(text);
}

function getSub2ApiOAuthBrowserMaxAttempts() {
    // 一个账号最多两个全新环境：首次尝试 + CF/短信失败后的唯一一次重试。
    // 不再允许旧逻辑把同一个账号拖进 3 次以上的重复登录。
    return 2;
}

function isSub2ApiOAuthBrowserRetryableMessage(message = '') {
    const text = String(message || '');
    return isSub2ApiOAuthChallengeBlockedMessage(text)
        || /performing security verification|security verification|verify you are not a bot|malicious bots/i.test(text)
        || /page(?:\s|_)?crash|browser.*closed|target.*closed|net::ERR_PROXY|net::ERR_TUNNEL|net::ERR_CONNECTION|timeout/i.test(text)
        || /页面停滞超过|浏览器子进程超时|OpenAI 触发设备\/二维码验证/i.test(text);
}

function isSub2ApiOAuthSmsRetryableMessage(message = '') {
    const text = String(message || '');
    if (/Tiger SMS API Key 未配置|Tiger SMS 服务 code 未配置|BAD_KEY|BAD_ACTION|BAD_SERVICE|BAD_COUNTRY|BAD_VALUES|BAD_MAX_PRICE|WRONG_MAX_PRICE|NO_BALANCE/i.test(text)) {
        return false;
    }
    return /Tiger SMS 等待短信验证码超时|手机号验证码页未找到验证码输入框|NO_NUMBERS|NO_PROVIDERS|NO_ACTIVATION|STATUS_WAIT_RETRY|短信验证码|手机验证/i.test(text);
}

function describeSub2ApiOAuthProxyPick(proxyPick = {}) {
    if (!proxyPick || !proxyPick.proxy) {
        return 'direct';
    }
    const rawLine = String(proxyPick.rawLine || proxyPick.proxy || '').trim();
    const uniqueKey = String(proxyPick.uniqueKey || '').trim();
    const keyHash = uniqueKey ? crypto.createHash('sha1').update(uniqueKey).digest('hex').slice(0, 8) : '';
    const indexMatch = uniqueKey.match(/^[^:]+:(\d+):/);
    const redacted = redactMotherBatchLog(rawLine)
        .replace(/\s+/g, ' ')
        .slice(0, 180);
    const parts = [proxyPick.sourceKey || 'proxy'];
    if (indexMatch) parts.push(`idx=${indexMatch[1]}`);
    if (keyHash) parts.push(`key=${keyHash}`);
    if (proxyPick.reused) parts.push('reused');
    if (proxyPick.cooling) parts.push('cooling');
    if (redacted) parts.push(redacted);
    return parts.join(':');
}

function markSub2ApiOAuthProxyCooldown(proxyPick = {}, reason = '') {
    const key = String(proxyPick.uniqueKey || '').trim();
    if (!key || key === 'direct') return null;
    const cooldownMs = getSub2ApiOAuthProxyCooldownMs();
    if (cooldownMs <= 0) return null;
    const now = Date.now();
    const until = now + cooldownMs;
    sub2ApiOAuthProxyCooldownUntil.set(key, until);
    proxyPick.cooldownUntil = until;
    proxyPick.cooldownReason = String(reason || '').slice(0, 180);
    return { key, cooldownMs, cooldownUntil: until };
}

async function getSub2ApiOAuthSubmitProxy(usedProxyKeys = new Set()) {
    const now = Date.now();
    pruneSub2ApiOAuthProxyCooldown(now);
    for (const configKey of ['register_proxy', 'proxy']) {
        const rawConfig = String(await store.getAppConfigValue(configKey, '').catch(() => '') || '').trim();
        if (!rawConfig) {
            continue;
        }
        if (isDirectProxyValue(rawConfig)) {
            return { proxy: '', sourceKey: configKey, uniqueKey: `${configKey}:direct`, reused: false };
        }
        const candidates = rawConfig
            .split(/\r?\n/)
            .map((line) => String(line || '').trim())
            .filter((line) => line && !isDirectProxyValue(line))
            .map((line, index) => {
                const withSession = substituteSub2ApiOAuthProxySession(line);
                return {
                    rawLine: line,
                    proxy: normalizeMotherBatchRegisterProxyForHttpTool(withSession),
                    sourceKey: configKey,
                    uniqueKey: `${configKey}:${index}:${line.replace(/\{session\}/gi, '{session}')}`,
                    reused: false
                };
            })
            .filter((item) => item.proxy && !isDirectProxyValue(item.proxy));
        if (!candidates.length) {
            continue;
        }
        const annotated = candidates.map((item) => ({
            ...item,
            cooldownUntil: Number(sub2ApiOAuthProxyCooldownUntil.get(item.uniqueKey) || 0) || 0
        }));
        const available = annotated.filter((item) => Number(item.cooldownUntil || 0) <= now);
        const shuffled = shuffleSub2ApiOAuthItems(available.length ? available : annotated);
        const picked = shuffled.find((item) => !usedProxyKeys.has(item.uniqueKey)) || shuffled[0];
        picked.reused = usedProxyKeys.has(picked.uniqueKey);
        picked.cooling = Number(picked.cooldownUntil || 0) > now;
        usedProxyKeys.add(picked.uniqueKey);
        return picked;
    }
    return { proxy: '', sourceKey: '', uniqueKey: 'direct', reused: false };
}

function createSub2ApiOAuthFingerprint({ email = '', id = '' } = {}) {
    const profileId = `${Date.now().toString(36)}_${Number(id || 0) || 0}_${crypto.randomBytes(6).toString('hex')}`;
    const chromeMajor = [136, 137, 138][crypto.randomInt(3)];
    const platforms = [
        {
            name: 'Windows',
            ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`,
            secChUaPlatform: '"Windows"',
            timezones: ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles'],
            locale: 'en-US',
            acceptLanguage: 'en-US,en;q=0.9'
        },
        {
            name: 'macOS',
            ua: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`,
            secChUaPlatform: '"macOS"',
            timezones: ['America/New_York', 'America/Los_Angeles', 'America/Toronto', 'America/Vancouver'],
            locale: 'en-US',
            acceptLanguage: 'en-US,en;q=0.9'
        }
    ];
    const screens = [
        { width: 1366, height: 768 },
        { width: 1440, height: 900 },
        { width: 1536, height: 864 },
        { width: 1600, height: 900 },
        { width: 1920, height: 1080 },
        { width: 1920, height: 1200 },
        { width: 2560, height: 1440 }
    ];
    const platform = platforms[crypto.randomInt(platforms.length)];
    const viewport = screens[crypto.randomInt(screens.length)];
    const emailSlug = String(email || '').trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '_').slice(0, 80) || 'account';
    return {
        profileId,
        flowName: `codex_oauth_http_sub2_${profileId}_${emailSlug}`,
        userAgent: platform.ua,
        chromeMajor,
        secChUa: `"Chromium";v="${chromeMajor}", "Not-A.Brand";v="24", "Google Chrome";v="${chromeMajor}"`,
        secChUaPlatform: platform.secChUaPlatform,
        locale: platform.locale,
        acceptLanguage: platform.acceptLanguage,
        timezoneId: platform.timezones[crypto.randomInt(platform.timezones.length)],
        viewport,
        screen: {
            width: viewport.width,
            height: viewport.height,
            availWidth: viewport.width,
            availHeight: Math.max(640, viewport.height - 40),
            colorDepth: crypto.randomInt(4) === 0 ? 30 : 24
        },
        deviceScaleFactor: [1, 1, 1.25, 1.5][crypto.randomInt(4)],
        deviceId: crypto.randomUUID()
    };
}

function runSub2ApiOAuthBrowserChild(flowConfig = {}) {
    return new Promise((resolve, reject) => {
        const scriptPath = path.join(__dirname, 'sub2api-oauth-submit.js');
        const isSessionFetch = String(flowConfig.mode || flowConfig.flowType || flowConfig.flow_type || '').trim() === 'session_fetch';
        const runDir = path.join(__dirname, 'logs', isSessionFetch ? 'sub_account_session_fetch' : 'sub2api_oauth');
        const childLabel = isSessionFetch ? 'Session/AT 获取' : 'Sub2API OAuth';
        fs.mkdirSync(runDir, { recursive: true });
        const fileName = `flow_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`;
        const configPath = path.join(runDir, fileName);
        fs.writeFileSync(configPath, JSON.stringify(flowConfig, null, 2), 'utf8');
        const child = fork(scriptPath, ['--config', configPath], {
            env: {
                ...process.env,
                HEADFUL: String(flowConfig.headful ? '1' : (process.env.HEADFUL || '0'))
            },
            stdio: ['ignore', 'pipe', 'pipe', 'ipc']
        });
        activeProcesses.add(child);
        let settled = false;
        let output = '';
        let resultPayload = null;
        let errorMessage = '';
        const timeoutMs = Math.max(60000, Number(flowConfig.timeoutMs || 8 * 60 * 1000) || 8 * 60 * 1000);
        const timer = setTimeout(() => {
            if (settled) return;
            errorMessage = `${childLabel} 浏览器子进程超时`;
            child.kill('SIGKILL');
        }, timeoutMs + 30000);
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            activeProcesses.delete(child);
            try {
                fs.unlinkSync(configPath);
            } catch (_) { }
            fn(value);
        };
        const appendOutput = (chunk) => {
            const text = String(chunk || '');
            output += text;
            if (output.length > 20000) {
                output = output.slice(-20000);
            }
        };
        child.stdout?.on('data', appendOutput);
        child.stderr?.on('data', appendOutput);
        let lastStatusLogAt = 0;
        let lastStatusLogMessage = '';
        child.on('message', (msg) => {
            if (!msg || typeof msg !== 'object') return;
            if (msg.type === 'result') {
                resultPayload = msg.result || {};
            } else if (msg.type === 'error') {
                errorMessage = String(msg.message || '').trim();
            } else if (msg.type === 'status') {
                const statusMessage = redactSub2ApiSecret(redactTigerSmsSecret(String(msg.message || '').trim()));
                if (statusMessage) {
                    appendOutput(`${statusMessage}\n`);
                    const taskJobKey = String(flowConfig.taskJobKey || flowConfig.jobKey || '').trim();
                    const now = Date.now();
                    if (taskJobKey && (statusMessage !== lastStatusLogMessage || now - lastStatusLogAt > 10000)) {
                        lastStatusLogAt = now;
                        lastStatusLogMessage = statusMessage;
                        const prefix = String(flowConfig.taskLogPrefix || childLabel || '').trim();
                        logTask(taskJobKey, prefix ? `${prefix}: ${statusMessage}` : statusMessage);
                    }
                }
            }
        });
        child.on('error', (error) => {
            errorMessage = error.message || String(error || '');
        });
        child.on('close', (code, signal) => {
            if (code === 0 && resultPayload) {
                finish(resolve, { result: resultPayload, output });
                return;
            }
            const detail = errorMessage || output.split(/\r?\n/).filter(Boolean).slice(-3).join(' | ') || `exit=${code} signal=${signal || ''}`;
            finish(reject, new Error(redactSub2ApiSecret(redactTigerSmsSecret(detail))));
        });
    });
}


function getSub2ApiOAuthStorageStatePath(email) {
    const safeEmail = String(email || '').trim();
    if (!safeEmail) return '';
    const statePath = path.join(__dirname, 'logs', 'http_register', 'state', `${safeEmail}.json`);
    try {
        return fs.existsSync(statePath) ? statePath : '';
    } catch (_) {
        return '';
    }
}

function getSubAccountSessionFetchArtifactPath(email) {
    const safeEmail = sanitizeSessionArtifactFileName(email);
    const dir = path.join(__dirname, 'logs', 'sub_account_sessions');
    fs.mkdirSync(dir, { recursive: true });
    return path.join(dir, `${safeEmail}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`);
}

function getSubAccountSessionFetchStorageStatePath(email) {
    const safeEmail = String(email || '').trim();
    if (!safeEmail) return '';
    const dir = path.join(__dirname, 'logs', 'sub_account_session_fetch', 'state');
    fs.mkdirSync(dir, { recursive: true });
    return path.join(dir, `${sanitizeSessionArtifactFileName(safeEmail)}.json`);
}

function getSubAccountSessionFetchTracePath(email) {
    const safeEmail = String(email || '').trim();
    if (!safeEmail) return '';
    const dir = path.join(__dirname, 'logs', 'sub_account_session_fetch', 'trace');
    fs.mkdirSync(dir, { recursive: true });
    return path.join(dir, `${sanitizeSessionArtifactFileName(safeEmail)}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.jsonl`);
}

function normalizeSub2ApiOAuthSubmitMode(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (['browser', 'playwright', 'chromium'].includes(raw)) return 'browser';
    if (['http', 'curl', 'curl_cffi', 'protocol'].includes(raw)) return 'http';
    if (['auto', 'fallback', ''].includes(raw)) return 'auto';
    return 'auto';
}

function runSub2ApiOAuthHttpChild(flowConfig = {}) {
    return new Promise((resolve, reject) => {
        const scriptPath = path.join(__dirname, 'sub2api_http_oauth_bridge.py');
        const runDir = path.join(__dirname, 'logs', 'sub2api_oauth');
        fs.mkdirSync(runDir, { recursive: true });
        const fileName = `http_flow_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`;
        const resultFileName = `http_result_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`;
        const configPath = path.join(runDir, fileName);
        const resultPath = path.join(runDir, resultFileName);
        const toolRoot = String(flowConfig.toolRoot || process.env.SUB2API_OAUTH_HTTP_TOOL_ROOT || path.join(__dirname, 'docker', 'http_auth_tool')).trim();
        const configPayload = {
            ...flowConfig,
            toolRoot,
            resultPath
        };
        fs.writeFileSync(configPath, JSON.stringify(configPayload, null, 2), 'utf8');
        const pythonBin = process.env.PYTHON_BIN || process.env.PYTHON || 'python3';
        const child = spawn(pythonBin, [scriptPath, '--config', configPath], {
            cwd: __dirname,
            env: {
                ...process.env,
                PYTHONUTF8: '1',
                PYTHONIOENCODING: 'utf-8',
                LANG: process.env.LANG || 'C.UTF-8',
                HTTP_REGISTER_TOOL_ROOT: toolRoot,
                AIO_API_PROXY: String(flowConfig.proxy || '').trim() || 'direct',
                AIO_CODEX_OAUTH_HTTP_FINGERPRINT_FLOW: String(flowConfig.fingerprintFlow || flowConfig.fingerprint?.flowName || '').trim(),
                AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK: process.env.AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK || '0',
                AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE: process.env.AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE || 'chrome136'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        activeProcesses.add(child);
        let settled = false;
        let output = '';
        let stdoutBuffer = '';
        let stderrBuffer = '';
        let resultPayload = null;
        let errorMessage = '';
        let timedOut = false;
        const timeoutMs = Math.max(60000, Number(flowConfig.timeoutMs || 8 * 60 * 1000) || 8 * 60 * 1000);
        const marker = '__SUB2API_OAUTH_RESULT__';
        const appendOutput = (text) => {
            output += String(text || '');
            if (output.length > 30000) {
                output = output.slice(-30000);
            }
        };
        const killChildTree = (signal = 'SIGTERM') => {
            const pid = Number(child.pid || 0);
            if (pid > 0) {
                try {
                    execFileSync('sh', ['-lc', `pkill -${signal.replace(/^SIG/, '')} -P ${pid} 2>/dev/null || true`], { stdio: 'ignore' });
                } catch (_) { }
            }
            try {
                child.kill(signal);
            } catch (_) { }
        };
        const timer = setTimeout(() => {
            if (settled) return;
            timedOut = true;
            errorMessage = 'Sub2API OAuth HTTP 子进程超时';
            killChildTree('SIGTERM');
            setTimeout(() => killChildTree('SIGKILL'), 10000).unref?.();
        }, timeoutMs + 30000);
        timer.unref?.();
        const handleLine = (line) => {
            const raw = String(line || '').trimEnd();
            if (!raw) return;
            if (raw.startsWith(marker)) {
                try {
                    resultPayload = JSON.parse(raw.slice(marker.length));
                    if (resultPayload && resultPayload.success === false) {
                        errorMessage = String(resultPayload.message || resultPayload.error || '').trim();
                    }
                } catch (error) {
                    errorMessage = `Sub2API OAuth HTTP 结果解析失败: ${error.message}`;
                }
                return;
            }
            appendOutput(`${raw}\n`);
        };
        const consume = (chunk, source) => {
            if (source === 'stderr') {
                stderrBuffer += String(chunk || '');
                const lines = stderrBuffer.split(/\r?\n/);
                stderrBuffer = lines.pop() || '';
                lines.forEach(handleLine);
                return;
            }
            stdoutBuffer += String(chunk || '');
            const lines = stdoutBuffer.split(/\r?\n/);
            stdoutBuffer = lines.pop() || '';
            lines.forEach(handleLine);
        };
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            activeProcesses.delete(child);
            try { fs.unlinkSync(configPath); } catch (_) { }
            fn(value);
        };
        child.stdout?.on('data', (chunk) => consume(chunk, 'stdout'));
        child.stderr?.on('data', (chunk) => consume(chunk, 'stderr'));
        child.on('error', (error) => {
            errorMessage = error.message || String(error || '');
        });
        child.on('close', (code, signal) => {
            if (stdoutBuffer) handleLine(stdoutBuffer);
            if (stderrBuffer) handleLine(stderrBuffer);
            if (!resultPayload) {
                try {
                    if (fs.existsSync(resultPath)) {
                        resultPayload = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
                    }
                } catch (_) { }
            }
            if (code === 0 && resultPayload?.success && resultPayload?.code) {
                finish(resolve, { result: resultPayload, output, resultPath });
                return;
            }
            const detail = timedOut
                ? 'Sub2API OAuth HTTP 子进程超时'
                : (errorMessage || resultPayload?.message || resultPayload?.error || output.split(/\r?\n/).filter(Boolean).slice(-4).join(' | ') || `exit=${code} signal=${signal || ''}`);
            finish(reject, new Error(redactSub2ApiSecret(redactTigerSmsSecret(detail))));
        });
    });
}

app.post('/api/admin/sub2api/config', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const config = await saveSub2ApiConfigValues({
            submitTarget: req.body?.submitTarget ?? req.body?.submit_target ?? req.body?.target ?? 'sub2api',
            adminToken: req.body?.adminToken ?? req.body?.admin_token ?? '',
            baseUrl: req.body?.baseUrl ?? req.body?.base_url ?? '',
            authType: req.body?.authType ?? req.body?.auth_type ?? 'api_key',
            redirectUri: req.body?.redirectUri ?? req.body?.redirect_uri ?? DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
            groupIds: req.body?.groupIds ?? req.body?.group_ids ?? '',
            proxyId: req.body?.proxyId ?? req.body?.proxy_id ?? '',
            concurrency: req.body?.concurrency ?? 1,
            priority: req.body?.priority ?? 50,
            namePrefix: req.body?.namePrefix ?? req.body?.name_prefix ?? '',
            codex2BaseUrl: req.body?.codex2BaseUrl ?? req.body?.codex2_base_url ?? '',
            codex2AdminSecret: req.body?.codex2AdminSecret ?? req.body?.codex2_admin_secret ?? req.body?.codex2AdminToken ?? req.body?.codex2_admin_token ?? '',
            codex2AuthType: req.body?.codex2AuthType ?? req.body?.codex2_auth_type ?? 'admin_key',
            codex2RedirectUri: req.body?.codex2RedirectUri ?? req.body?.codex2_redirect_uri ?? DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
            codex2NamePrefix: req.body?.codex2NamePrefix ?? req.body?.codex2_name_prefix ?? ''
        });
        res.json({
            success: true,
            message: `${getSub2ApiSubmitTargetLabel(config.submitTarget)} 配置已保存`,
            ...buildSub2ApiConfigResponse(config)
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactSub2ApiSecret(error.message || String(error || '')) });
    }
});

app.post('/api/admin/sub2api/test', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredSub2ApiConfig();
        const adminTokenInput = normalizeSub2ApiAdminToken(req.body?.adminToken ?? req.body?.admin_token ?? '');
        const codex2AdminSecretInput = normalizeCodex2ApiAdminSecret(req.body?.codex2AdminSecret ?? req.body?.codex2_admin_secret ?? req.body?.codex2AdminToken ?? req.body?.codex2_admin_token ?? '');
        const config = normalizeSub2ApiConfigShape({
            submitTarget: req.body?.submitTarget ?? req.body?.submit_target ?? req.body?.target ?? stored.submitTarget,
            baseUrl: req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl,
            adminToken: adminTokenInput || stored.adminToken,
            authType: req.body?.authType ?? req.body?.auth_type ?? stored.authType,
            redirectUri: req.body?.redirectUri ?? req.body?.redirect_uri ?? stored.redirectUri,
            groupIds: req.body?.groupIds ?? req.body?.group_ids ?? stored.groupIdsText,
            proxyId: req.body?.proxyId ?? req.body?.proxy_id ?? stored.proxyId,
            concurrency: req.body?.concurrency ?? stored.concurrency,
            priority: req.body?.priority ?? stored.priority,
            namePrefix: req.body?.namePrefix ?? req.body?.name_prefix ?? stored.namePrefix,
            codex2BaseUrl: req.body?.codex2BaseUrl ?? req.body?.codex2_base_url ?? stored.codex2BaseUrl,
            codex2AdminSecret: codex2AdminSecretInput || stored.codex2AdminSecret,
            codex2AuthType: req.body?.codex2AuthType ?? req.body?.codex2_auth_type ?? stored.codex2AuthType,
            codex2RedirectUri: req.body?.codex2RedirectUri ?? req.body?.codex2_redirect_uri ?? stored.codex2RedirectUri,
            codex2NamePrefix: req.body?.codex2NamePrefix ?? req.body?.codex2_name_prefix ?? stored.codex2NamePrefix
        }, stored);
        const targetLabel = getSub2ApiSubmitTargetLabel(config.submitTarget);
        if (config.submitTarget === 'codex2api') {
            const client = createCodex2ApiClient({
                baseUrl: config.codex2BaseUrl,
                adminSecret: config.codex2AdminSecret,
                authType: config.codex2AuthType
            });
            await client.request('/api/admin/health', {}, { method: 'GET' });
        } else {
            const client = createSub2ApiClient({
                baseUrl: config.baseUrl,
                adminToken: config.adminToken,
                authType: config.authType
            });
            await client.request('/api/v1/admin/accounts?page=1&page_size=1', {}, { method: 'GET' });
        }
        res.json({
            success: true,
            message: `${targetLabel} 连接成功`,
            ...buildSub2ApiConfigResponse(config)
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactSub2ApiSecret(error.message || String(error || '')) });
    }
});

app.get('/api/admin/pool-emails', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const expiredCleanup = await store.cleanupExpiredSmsbowerPoolEmails().catch(() => ({ deleted: 0 }));
        const page = Math.max(1, Math.floor(Number(req.query.page || 1) || 1));
        const pageSize = Math.max(1, Math.min(500, Math.floor(Number(req.query.pageSize || req.query.limit || 50) || 50)));
        const keyword = String(req.query.keyword || req.query.search || '').trim();
        const status = String(req.query.status || req.query.filter || 'all').trim().toLowerCase();
        const result = await store.listPoolEmails({
            paginated: true,
            page,
            pageSize,
            keyword,
            status
        });
        res.json({
            success: true,
            items: Array.isArray(result?.items) ? result.items : [],
            page: Number(result?.page || page),
            pageSize: Number(result?.pageSize || pageSize),
            total: Number(result?.total || 0),
            totalPages: Number(result?.totalPages || 1),
            keyword: result?.keyword || keyword,
            status: result?.status || status || 'all',
            expiredSmsbowerDeleted: Number(expiredCleanup?.deleted || 0)
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/import', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const text = String(req.body?.text ?? '');
        const result = await store.bulkImportPoolEmails(text);
        const parts = [`已写入或合并 ${result.applied} 条邮箱记录`];
        if (result.oauthCount) {
            parts.push(`其中 OAuth2 ${result.oauthCount} 条`);
        }
        if (result.apiCount) {
            parts.push(`邮箱 API ${result.apiCount} 条`);
        }
        if (result.resetFailedCount) {
            parts.push(`重复导入已重置失败状态 ${result.resetFailedCount} 条`);
        }
        if (result.skipped) {
            parts.push(`跳过非法行 ${result.skipped} 行`);
        }
        res.json({
            success: true,
            message: parts.join('，'),
            applied: result.applied,
            parsed: result.parsed,
            oauthCount: result.oauthCount,
            apiCount: result.apiCount,
            resetFailedCount: result.resetFailedCount || 0,
            skipped: result.skipped
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

function getMotherBatchRegisterLogDir() {
    return path.join(__dirname, 'logs', 'mother_batch_register');
}

function getHttpRegisterTraceDir() {
    return path.join(__dirname, 'logs', 'http_register', 'trace');
}

function readJsonFileSafe(filePath) {
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (_) {
        return null;
    }
}

function extractCandidatePasswordFromMotherBatchResult(payload = {}) {
    if (!payload || typeof payload !== 'object') {
        return '';
    }
    const directCandidates = [
        payload.password,
        payload.motherPassword,
        payload.mother_password,
        payload.registerPassword,
        payload.register_password
    ];
    for (const candidate of directCandidates) {
        const value = String(candidate || '').trim();
        if (value) {
            return value;
        }
    }
    const nestedCandidates = [
        payload.result,
        payload.partialResult,
        payload.partial_result,
        payload.data
    ];
    for (const nested of nestedCandidates) {
        if (nested && typeof nested === 'object') {
            const value = extractCandidatePasswordFromMotherBatchResult(nested);
            if (value) {
                return value;
            }
        }
    }
    return '';
}

function findPasswordlessCandidatePassword(email) {
    const targetEmail = String(email || '').trim();
    if (!targetEmail) {
        return { password: '', fileName: '' };
    }
    const logDir = getMotherBatchRegisterLogDir();
    let entries = [];
    try {
        entries = fs.readdirSync(logDir, { withFileTypes: true });
    } catch (_) {
        return { password: '', fileName: '' };
    }
    const prefix = `${targetEmail}_`;
    const files = entries
        .filter((entry) => entry.isFile())
        .map((entry) => entry.name)
        .filter((name) => name.startsWith(prefix) && name.endsWith('.json'))
        .filter((name) => !name.startsWith('password-set-') && !name.endsWith('.config.json'))
        .map((name) => {
            const filePath = path.join(logDir, name);
            let mtimeMs = 0;
            try {
                mtimeMs = fs.statSync(filePath).mtimeMs;
            } catch (_) { }
            return { name, filePath, mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const file of files) {
        const payload = readJsonFileSafe(file.filePath);
        const password = extractCandidatePasswordFromMotherBatchResult(payload);
        if (password) {
            return { password, fileName: file.name };
        }
    }
    return { password: '', fileName: '' };
}

function analyzePasswordlessCandidateTrace(email) {
    const targetEmail = String(email || '').trim();
    if (!targetEmail) {
        return {
            hasTrace: false,
            hasUserAlreadyExists: false,
            hasRegisterPasswordSuccess: false,
            hasOtpSuccess: false
        };
    }
    const traceDir = getHttpRegisterTraceDir();
    let entries = [];
    try {
        entries = fs.readdirSync(traceDir, { withFileTypes: true });
    } catch (_) {
        return {
            hasTrace: false,
            hasUserAlreadyExists: false,
            hasRegisterPasswordSuccess: false,
            hasOtpSuccess: false
        };
    }
    const prefix = `${targetEmail}_`;
    const files = entries
        .filter((entry) => entry.isFile())
        .map((entry) => entry.name)
        .filter((name) => name.startsWith(prefix) && name.endsWith('.jsonl'))
        .map((name) => {
            const filePath = path.join(traceDir, name);
            let mtimeMs = 0;
            try {
                mtimeMs = fs.statSync(filePath).mtimeMs;
            } catch (_) { }
            return { name, filePath, mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs)
        .slice(0, 5);
    let merged = '';
    for (const file of files) {
        try {
            merged += `\n${fs.readFileSync(file.filePath, 'utf8')}`;
        } catch (_) { }
    }
    return {
        hasTrace: files.length > 0,
        hasUserAlreadyExists: /user_already_exists|An account already exists for this email address/i.test(merged),
        hasRegisterPasswordSuccess: /http_register_password_before_otp_completed/i.test(merged),
        hasOtpSuccess: /http_login_otp_submit[\w_-]*"[\s\S]{0,800}"status"\s*:\s*200/i.test(merged)
            || /"stage"\s*:\s*"http_login_otp_submit[^"]*"[\s\S]{0,800}"status"\s*:\s*200/i.test(merged)
    };
}


function buildPasswordlessRegisteredCandidateRows(rows = []) {
    const missingPassword = [];
    const missingCodeLink = [];
    const skippedUnconfirmedAlreadyExists = [];
    const exportRows = [];
    for (const row of Array.isArray(rows) ? rows : []) {
        const traceInfo = analyzePasswordlessCandidateTrace(row.email);
        if (!traceInfo.hasUserAlreadyExists) {
            skippedUnconfirmedAlreadyExists.push(row.email);
            continue;
        }
        const passwordInfo = findPasswordlessCandidatePassword(row.email);
        if (!passwordInfo.password) {
            missingPassword.push(row.email);
            continue;
        }
        if (!row.codeLink) {
            missingCodeLink.push(row.email);
            continue;
        }
        exportRows.push({
            ...row,
            password: passwordInfo.password,
            passwordSourceFile: passwordInfo.fileName,
            traceInfo
        });
    }
    return {
        exportRows,
        missingPassword,
        missingCodeLink,
        skippedUnconfirmedAlreadyExists
    };
}

app.post('/api/admin/pool-emails/export-failed-code-links', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        const rows = await store.listFailedPoolEmailCodeLinkExportRows(ids);
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: ids.length
                    ? '选中的邮箱里没有注册失败记录'
                    : '当前没有注册失败邮箱可导出'
            });
        }

        // 冲突处理：passwordless_login + user_already_exists 的账号应走
        // “疑似已注册”导出，保留密码列；普通失败导出排除它们，避免格式丢密码。
        const candidateRows = await store.listPasswordlessRegisteredCandidateExportRows(ids);
        const candidatePrepared = buildPasswordlessRegisteredCandidateRows(candidateRows);
        const suspectedRegisteredIds = new Set(candidatePrepared.exportRows.map((row) => Number(row.id)).filter((id) => id > 0));
        const ordinaryRows = rows.filter((row) => !suspectedRegisteredIds.has(Number(row.id)));
        const exportRows = ordinaryRows.filter((row) => row.email && row.codeLink);
        const skippedSuspectedRegistered = rows.length - ordinaryRows.length;
        const skippedMissingCodeLink = ordinaryRows.length - exportRows.length;
        if (!exportRows.length) {
            return res.status(400).json({
                success: false,
                message: skippedSuspectedRegistered > 0
                    ? '匹配到的失败邮箱均为「疑似已注册」，请使用“导出疑似已注册”按钮导出邮箱--密码--取码链接'
                    : '注册失败邮箱缺少取码链接，无法导出'
            });
        }

        const lines = exportRows.map((row) => `${row.email}----${row.codeLink}`);
        const datePart = new Date().toISOString().slice(0, 10);
        const fileName = `注册失败邮箱-取码链接_${datePart}_${Date.now()}.txt`;
        const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
        const deletion = await store.hardDeletePoolEmails(exportRows.map((row) => row.id));
        res.setHeader('X-PPlus-Exported-Count', String(exportRows.length));
        res.setHeader('X-PPlus-Failed-Count', String(rows.length));
        res.setHeader('X-PPlus-Requested-Count', String(ids.length || rows.length));
        res.setHeader('X-PPlus-Skipped-Non-Failed', String(ids.length ? Math.max(0, ids.length - rows.length) : 0));
        res.setHeader('X-PPlus-Skipped-Missing-Code-Link', String(Math.max(0, skippedMissingCodeLink)));
        res.setHeader('X-PPlus-Skipped-Suspected-Registered', String(Math.max(0, skippedSuspectedRegistered)));
        res.setHeader('X-PPlus-Deleted-Count', String(deletion.deleted || 0));
        // 兼容旧前端字段名；现在这里代表“已物理删除”。
        res.setHeader('X-PPlus-Deactivated-Count', String(deletion.deleted || 0));
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/export-passwordless-registered-candidates', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        const rows = await store.listPasswordlessRegisteredCandidateExportRows(ids);
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: ids.length
                    ? '选中的邮箱里没有 passwordless_login 疑似已注册记录'
                    : '当前没有 passwordless_login 疑似已注册邮箱可导出'
            });
        }

        const {
            exportRows,
            missingPassword,
            missingCodeLink,
            skippedUnconfirmedAlreadyExists
        } = buildPasswordlessRegisteredCandidateRows(rows);

        if (!exportRows.length) {
            const parts = [];
            if (skippedUnconfirmedAlreadyExists.length) parts.push(`${skippedUnconfirmedAlreadyExists.length} 个 trace 未确认 user_already_exists`);
            if (missingPassword.length) parts.push(`${missingPassword.length} 个缺母号任务密码日志`);
            if (missingCodeLink.length) parts.push(`${missingCodeLink.length} 个缺取码链接`);
            return res.status(400).json({
                success: false,
                message: `没有可导出的疑似已注册邮箱${parts.length ? `：${parts.join('，')}` : ''}`
            });
        }

        const lines = exportRows.map((row) => `${row.email}--${row.password}--${row.codeLink}`);
        const datePart = new Date().toISOString().slice(0, 10);
        const fileName = `疑似已注册邮箱-密码-取码链接_${datePart}_${Date.now()}.txt`;
        const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
        const deletion = await store.hardDeletePoolEmails(exportRows.map((row) => row.id));
        res.setHeader('X-PPlus-Exported-Count', String(exportRows.length));
        res.setHeader('X-PPlus-Candidate-Count', String(rows.length));
        res.setHeader('X-PPlus-Requested-Count', String(ids.length || rows.length));
        res.setHeader('X-PPlus-Skipped-Non-Candidate', String(ids.length ? Math.max(0, ids.length - rows.length) : 0));
        res.setHeader('X-PPlus-Skipped-Missing-Password', String(missingPassword.length));
        res.setHeader('X-PPlus-Skipped-Missing-Code-Link', String(missingCodeLink.length));
        res.setHeader('X-PPlus-Skipped-Unconfirmed-Already-Exists', String(skippedUnconfirmedAlreadyExists.length));
        res.setHeader('X-PPlus-Deleted-Count', String(deletion.deleted || 0));
        // 兼容旧前端字段名；现在这里代表“已物理删除”。
        res.setHeader('X-PPlus-Deactivated-Count', String(deletion.deleted || 0));
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/smsbower-config', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredSmsbowerConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || stored.apiKey;
        const requestedService = normalizeSmsbowerText(
            req.body?.service ?? req.body?.serviceCode ?? req.body?.service_code ?? stored.serviceCode,
            stored.serviceCode || 'chatgpt'
        );
        let serviceCode = requestedService;
        let serviceName = '';
        let serviceResolved = false;
        if (apiKey && requestedService) {
            const resolved = await resolveSmsbowerMailServiceCode(apiKey, requestedService);
            serviceCode = resolved.service;
            serviceName = resolved.serviceName || '';
            serviceResolved = Boolean(resolved.resolved);
        }
        const domain = normalizeSmsbowerText(req.body?.domain ?? stored.domain, stored.domain || 'gmail.com');
        const count = normalizeSmsbowerCount(req.body?.count ?? stored.count, stored.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count ?? stored.splitCount, stored.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? stored.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? stored.splitSuffix);
        const maxPrice = String(req.body?.maxPrice ?? req.body?.max_price ?? stored.maxPrice ?? '').trim();
        await saveSmsbowerConfigValues({
            apiKey: apiKeyInput,
            serviceCode,
            serviceName,
            domain,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            maxPrice
        });
        res.json({
            success: true,
            message: serviceResolved
                ? `SMSBower 配置已保存，service 已解析为 ${serviceCode}${serviceName ? `（${serviceName}）` : ''}`
                : 'SMSBower 配置已保存',
            apiKeySet: Boolean(apiKey),
            service: serviceCode,
            serviceName,
            serviceResolved,
            domain,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            maxPrice
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactSmsbowerMessage(error.message || String(error || '')) });
    }
});

app.post('/api/admin/pool-emails/smsbower-purchase', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const storedSmsbowerConfig = await getStoredSmsbowerConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || storedSmsbowerConfig.apiKey;
        if (!apiKey) {
            return res.status(400).json({ success: false, message: '请先填写 SMSBower API Key' });
        }
        const service = normalizeSmsbowerText(req.body?.service, storedSmsbowerConfig.serviceCode || 'chatgpt');
        const domain = normalizeSmsbowerText(req.body?.domain, storedSmsbowerConfig.domain || 'gmail.com');
        const count = normalizeSmsbowerCount(req.body?.count ?? storedSmsbowerConfig.count, storedSmsbowerConfig.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count, storedSmsbowerConfig.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? storedSmsbowerConfig.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? storedSmsbowerConfig.splitSuffix);
        const alias = String(req.body?.alias || '').trim() === '1' || req.body?.alias === true;
        const maxPrice = String(req.body?.maxPrice ?? req.body?.max_price ?? storedSmsbowerConfig.maxPrice ?? '').trim();
        const activations = [];
        const errors = [];
        const resolvedService = await resolveSmsbowerMailServiceCode(apiKey, service);
        const serviceCode = resolvedService.service;
        await saveSmsbowerConfigValues({
            apiKey: apiKeyInput,
            serviceCode,
            serviceName: resolvedService.serviceName || '',
            domain,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            maxPrice
        });

        for (let i = 0; i < count; i += 1) {
            try {
                const activation = await requestSmsbowerMailActivation({
                    apiKey,
                    service: serviceCode,
                    domain,
                    alias,
                    maxPrice
                });
                activations.push(activation);
            } catch (error) {
                errors.push(redactSmsbowerMessage(error.message || String(error || '')));
            }
        }

        if (!activations.length) {
            return res.status(400).json({
                success: false,
                message: errors[0] || 'SMSBower 未获取到可用邮箱',
                errors
            });
        }

        const importResult = await store.importSmsbowerPoolEmails(activations, splitCount, splitMode, {
            source: 'smsbower',
            ttlMinutes: 25,
            splitSuffix
        });
        const parts = [
            `SMSBower 获取 ${activations.length}/${count} 个邮箱`,
            `写入 ${importResult.imported} 个母邮箱`
        ];
        if (resolvedService.resolved) {
            parts.push(`service 已自动解析为 ${serviceCode}${resolvedService.serviceName ? `（${resolvedService.serviceName}）` : ''}`);
        }
        if (splitCount > 0) {
            parts.push(`自动分裂 ${importResult.childrenCreated} 个子邮箱`);
            if (importResult.childrenExisting) {
                parts.push(`已存在/更新 ${importResult.childrenExisting} 个子邮箱`);
            }
        }
        if (errors.length) {
            parts.push(`失败 ${errors.length} 次`);
        }
        res.json({
            success: true,
            message: parts.join('，'),
            activations: activations.map((item) => ({
                email: item.email,
                mailId: item.mailId
            })),
            errors,
            apiKeySet: true,
            service: serviceCode,
            serviceName: resolvedService.serviceName || '',
            serviceResolved: Boolean(resolvedService.resolved),
            domain,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            maxPrice,
            ...importResult
        });
    } catch (error) {
        const message = redactSmsbowerMessage(error.message || String(error || ''));
        res.status(/SMSBower|service code|服务代码|service=/.test(message) ? 400 : 500).json({ success: false, message });
    }
});

app.post('/api/admin/pool-emails/gmailnator-config', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredGmailnatorConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || stored.apiKey;
        const host = normalizeGmailnatorHost(req.body?.host ?? stored.host);
        const types = normalizeGmailnatorTypes(req.body?.types ?? stored.types).join(',');
        const count = normalizeSmsbowerCount(req.body?.count ?? stored.count, stored.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count ?? stored.splitCount, stored.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? stored.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? stored.splitSuffix);
        await saveGmailnatorConfigValues({
            apiKey: apiKeyInput,
            host,
            types,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });
        res.json({
            success: true,
            message: 'Gmailnator 配置已保存',
            apiKeySet: Boolean(apiKey),
            host,
            types,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactGmailnatorMessage(error.message || String(error || '')) });
    }
});

app.post('/api/admin/pool-emails/gmailnator-purchase', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredGmailnatorConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || stored.apiKey;
        if (!apiKey) {
            return res.status(400).json({ success: false, message: '请先填写 Gmailnator RapidAPI Key' });
        }
        const host = normalizeGmailnatorHost(req.body?.host ?? stored.host);
        const types = normalizeGmailnatorTypes(req.body?.types ?? stored.types).join(',');
        const count = normalizeSmsbowerCount(req.body?.count ?? stored.count, stored.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count, stored.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? stored.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? stored.splitSuffix);
        await saveGmailnatorConfigValues({
            apiKey: apiKeyInput,
            host,
            types,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });

        const activations = [];
        const errors = [];
        const seen = new Set();
        const maxAttempts = Math.max(count, Math.min(100, count * 8));
        for (let i = 0; i < maxAttempts && activations.length < count; i += 1) {
            try {
                const generated = await requestGmailnatorEmail({ apiKey, host, types });
                const email = String(generated.email || '').trim().toLowerCase();
                if (!email || seen.has(email)) {
                    continue;
                }
                seen.add(email);
                activations.push({
                    email,
                    mailId: email,
                    codeUrl: await buildGmailnatorCodeUrl(email, req),
                    raw: generated.raw
                });
            } catch (error) {
                errors.push(redactGmailnatorMessage(error.message || String(error || '')));
            }
        }

        if (!activations.length) {
            return res.status(400).json({
                success: false,
                message: errors[0] || 'Gmailnator 未获取到可用邮箱',
                errors
            });
        }

        const importResult = await store.importSmsbowerPoolEmails(activations, splitCount, splitMode, {
            source: 'gmailnator',
            splitSuffix
        });
        const parts = [
            `Gmailnator 获取 ${activations.length}/${count} 个 Gmail 邮箱`,
            `写入 ${importResult.imported} 个母邮箱`
        ];
        if (splitCount > 0) {
            parts.push(`自动分裂 ${importResult.childrenCreated} 个子邮箱`);
            if (importResult.childrenExisting) {
                parts.push(`已存在/更新 ${importResult.childrenExisting} 个子邮箱`);
            }
        }
        if (errors.length) {
            parts.push(`失败 ${errors.length} 次`);
        }
        res.json({
            success: true,
            message: parts.join('，'),
            activations: activations.map((item) => ({ email: item.email })),
            errors,
            apiKeySet: true,
            host,
            types,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            ...importResult
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactGmailnatorMessage(error.message || String(error || '')) });
    }
});


app.post('/api/admin/pool-emails/mail-gateway-config', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredMailGatewayConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || stored.apiKey;
        const baseUrl = validateMailGatewayBaseUrl(req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl);
        const provider = normalizeMailGatewayProvider(req.body?.provider ?? stored.provider);
        const mode = normalizeMailGatewayMode(req.body?.mode ?? req.body?.type ?? stored.mode);
        const count = normalizeSmsbowerCount(req.body?.count ?? stored.count, stored.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count ?? stored.splitCount, stored.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? stored.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? stored.splitSuffix);
        await saveMailGatewayConfigValues({
            apiKey: apiKeyInput,
            baseUrl,
            provider,
            mode,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });
        res.json({
            success: true,
            message: '封装 API 配置已保存',
            apiKeySet: Boolean(apiKey),
            baseUrl,
            provider,
            mode,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });
    } catch (error) {
        res.status(400).json({ success: false, message: redactMailGatewayMessage(error.message || String(error || '')) });
    }
});

app.post('/api/admin/pool-emails/mail-gateway-purchase', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const stored = await getStoredMailGatewayConfig();
        const apiKeyInput = String(req.body?.apiKey || req.body?.api_key || '').trim();
        const apiKey = apiKeyInput || stored.apiKey;
        const baseUrl = validateMailGatewayBaseUrl(req.body?.baseUrl ?? req.body?.base_url ?? stored.baseUrl);
        const provider = normalizeMailGatewayProvider(req.body?.provider ?? stored.provider);
        const mode = normalizeMailGatewayMode(req.body?.mode ?? req.body?.type ?? stored.mode);
        const count = normalizeSmsbowerCount(req.body?.count ?? stored.count, stored.count || 1, 50);
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count, stored.splitCount);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode ?? stored.splitMode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix ?? stored.splitSuffix);
        await saveMailGatewayConfigValues({
            apiKey: apiKeyInput,
            baseUrl,
            provider,
            mode,
            count,
            splitCount,
            splitMode,
            splitSuffix
        });

        const { activations } = await requestMailGatewayMailboxes({
            baseUrl,
            apiKey,
            provider,
            mode,
            count
        });

        if (!activations.length) {
            return res.status(400).json({
                success: false,
                message: '封装 API 未返回可导入邮箱；需要返回 email + code_url/import_line'
            });
        }

        const importResult = await store.importSmsbowerPoolEmails(activations, splitCount, splitMode, {
            source: 'mail_gateway',
            splitSuffix
        });
        const parts = [
            `封装 API 获取 ${activations.length}/${count} 个邮箱`,
            `写入 ${importResult.imported} 个母邮箱`
        ];
        if (splitCount > 0) {
            parts.push(`自动分裂 ${importResult.childrenCreated} 个子邮箱`);
            if (importResult.childrenExisting) {
                parts.push(`已存在/更新 ${importResult.childrenExisting} 个子邮箱`);
            }
        }
        res.json({
            success: true,
            message: parts.join('，'),
            activations: activations.map((item) => ({
                email: item.email,
                mailId: item.mailId
            })),
            apiKeySet: Boolean(apiKey),
            baseUrl,
            provider,
            mode,
            count,
            splitCount,
            splitMode,
            splitSuffix,
            ...importResult
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactMailGatewayMessage(error.message || String(error || '')) });
    }
});

app.get('/api/internal/mail-code/gmailnator', async (req, res) => {
    try {
        await ensureStoreReady();
        const email = String(req.query.e || req.query.email || '').trim().toLowerCase();
        const token = String(req.query.t || req.query.token || '').trim();
        if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
            return res.status(400).json({ success: false, message: 'missing_email' });
        }
        const secret = await getGmailnatorProxySecret();
        const expected = signGmailnatorProxyToken(secret, email);
        if (!token || token !== expected) {
            return res.status(403).json({ success: false, message: 'invalid_token' });
        }
        const config = await getStoredGmailnatorConfig();
        if (!config.apiKey) {
            return res.status(500).json({ success: false, message: 'Gmailnator RapidAPI Key 未配置' });
        }
        const snapshot = await fetchGmailnatorLatestCodeSnapshot({
            apiKey: config.apiKey,
            host: config.host,
            email
        });
        res.setHeader('Cache-Control', 'no-store');
        return res.json(snapshot);
    } catch (error) {
        const message = redactGmailnatorMessage(error.message || String(error || '')).slice(0, 240);
        const isRateLimited = Number(error?.statusCode || 0) === 429 || /rate limit|too many|429/i.test(message);
        return res.status(isRateLimited ? 429 : 200).json({
            success: !isRateLimited,
            provider: 'gmailnator',
            code: '',
            codes: [],
            subject: '',
            body: isRateLimited ? `Gmailnator RapidAPI 返回限流：${message}` : `Gmailnator 取码暂不可用：${message}`,
            received_at: new Date().toISOString()
        });
    }
});

app.post('/api/admin/pool-emails/split', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
        const splitCount = normalizeSmsbowerSplitCount(req.body?.splitCount ?? req.body?.split_count, 5);
        const splitMode = normalizePoolEmailSplitMode(req.body?.splitMode ?? req.body?.split_mode);
        const splitSuffix = normalizePoolEmailSplitSuffix(req.body?.splitSuffix ?? req.body?.split_suffix);
        await Promise.all([
            store.setAppConfigValue('pool_email_split_count', String(splitCount)),
            store.setAppConfigValue('pool_email_split_mode', splitMode),
            store.setAppConfigValue('pool_email_split_suffix', splitSuffix)
        ]);
        if (splitCount <= 0) {
            return res.status(400).json({
                success: false,
                message: '分裂数量必须大于 0'
            });
        }
        const result = await store.splitPoolEmails(ids, splitCount, splitMode, splitSuffix);
        if (!result.requested) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要分裂的母邮箱'
            });
        }
        const parts = [
            `已处理 ${result.mothers} 个母邮箱`,
            `新增 ${result.created} 个子邮箱`
        ];
        if (result.existing) {
            parts.push(`已存在/更新 ${result.existing} 个子邮箱`);
        }
        if (result.skippedChild) {
            parts.push(`跳过子邮箱 ${result.skippedChild} 个`);
        }
        if (result.skippedInvalid) {
            parts.push(`跳过格式异常 ${result.skippedInvalid} 个`);
        }
        if (result.skippedMissing) {
            parts.push(`跳过不存在 ${result.skippedMissing} 个`);
        }
        res.json({
            success: true,
            message: parts.join('，'),
            ...result
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/clear-cooldown', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
        const result = await store.clearPoolEmailMotherCooldown(ids);
        if (!result.requested) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要解除冷却的邮箱'
            });
        }
        res.json({
            success: true,
            ...result,
            message: result.cleared > 0
                ? `已解除 ${result.cleared} 条邮箱的冷却状态`
                : '没有匹配到可解除的邮箱'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/pool-emails', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const deleted = await store.clearPoolEmails();
        res.json({
            success: true,
            deleted,
            message: deleted > 0 ? `已清空 ${deleted} 条邮箱记录` : '邮箱池本来就是空的'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/pool-emails/:id', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        await store.deletePoolEmail(Number(req.params.id));
        res.json({ success: true, message: '邮箱记录已删除' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/pool-emails/:id/messages', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const row = await store.getPoolEmailCredentials(Number(req.params.id));
        if (!row) {
            return res.status(400).json({ success: false, message: '邮箱不存在' });
        }
        if (/^https?:\/\//i.test(String(row.password || '').trim())) {
            return res.status(400).json({ success: false, message: '邮箱 API 模式不支持 IMAP 邮件预览' });
        }
        const masterEnabled = String(await store.getAppConfigValue('pool_email_master_imap_enabled', '0')) === '1';
        const masterUser = String(await store.getAppConfigValue('pool_email_master_imap_user', '')).trim();
        const masterPass = String(await store.getAppConfigValue('pool_email_master_imap_password', ''));
        if (!row.refreshToken && !row.password && !(masterEnabled && masterUser && masterPass)) {
            return res.status(400).json({ success: false, message: '邮箱未配置可用凭证，且主邮箱 IMAP 未配置' });
        }
        const host = await store.getAppConfigValue('pool_email_imap_host', 'outlook.office365.com');
        const includeJunk = String(await store.getAppConfigValue('pool_email_include_junk', '1')) === '1';
        const useMaster = masterEnabled && masterUser && masterPass;
        const messages = await listRecentEmailsForAdmin({
            email: useMaster ? masterUser : row.email,
            loginEmail: useMaster ? masterUser : row.email,
            password: useMaster ? masterPass : row.password,
            clientId: useMaster ? '' : row.clientId,
            refreshToken: useMaster ? '' : row.refreshToken,
            host: useMaster
                ? String(await store.getAppConfigValue('pool_email_master_imap_host', 'imap.mail.me.com')).trim() || 'imap.mail.me.com'
                : String(host || 'outlook.office365.com').trim() || 'outlook.office365.com',
            port: useMaster
                ? Math.max(1, Math.min(65535, Number(await store.getAppConfigValue('pool_email_master_imap_port', '993')) || 993))
                : 993,
            folder: useMaster
                ? String(await store.getAppConfigValue('pool_email_master_imap_folder', 'INBOX')).trim() || 'INBOX'
                : 'INBOX',
            includeJunk,
            limit: Math.min(80, Math.max(5, Number(req.query.limit) || 40))
        });
        res.json({ success: true, messages });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

const MOTHER_BATCH_REGISTER_MAX_COUNT = Math.max(1, Number(process.env.MOTHER_BATCH_REGISTER_MAX_COUNT || 999) || 999);
const MOTHER_BATCH_REGISTER_MAX_CONCURRENCY = Math.max(1, Math.min(20, Number(process.env.MOTHER_BATCH_REGISTER_MAX_CONCURRENCY || 5) || 5));
const MOTHER_BATCH_REGISTER_MAX_EXTRA_ATTEMPTS = Math.max(0, Math.min(200, Number(process.env.MOTHER_BATCH_REGISTER_MAX_EXTRA_ATTEMPTS || 10) || 10));
const MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES = Math.max(1, Number(process.env.MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES || 30) || 30);
const MOTHER_BATCH_REGISTER_MAX_PROXY_RETRIES = Math.max(0, Math.min(20, Number(process.env.MOTHER_BATCH_REGISTER_MAX_PROXY_RETRIES || 5) || 5));
const MOTHER_BATCH_REGISTER_CHILD_TIMEOUT_MS = Math.max(
    10 * 60 * 1000,
    Math.min(3 * 60 * 60 * 1000, Number(process.env.MOTHER_BATCH_REGISTER_CHILD_TIMEOUT_MS || 60 * 60 * 1000) || 60 * 60 * 1000)
);
const MOTHER_BATCH_REGISTER_PROXY_FAILURE_COOLDOWN_MINUTES = Math.max(1, Math.min(24 * 60, Number(process.env.MOTHER_BATCH_REGISTER_PROXY_FAILURE_COOLDOWN_MINUTES || 5) || 5));
const MOTHER_BATCH_REGISTER_PROXY_WAIT_MS = Math.max(0, Math.min(10 * 60 * 1000, Number(process.env.MOTHER_BATCH_REGISTER_PROXY_WAIT_MS || 60 * 1000) || 60 * 1000));
const MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_ENABLED = !/^(0|false|off|no)$/i.test(String(process.env.MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_ENABLED || '1').trim());
const MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_TIMEOUT_MS = Math.max(2000, Math.min(60000, Number(process.env.MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_TIMEOUT_MS || 12000) || 12000));
const MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_URLS = String(process.env.MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_URLS || 'https://api.ipify.org/?format=json,https://api64.ipify.org/?format=json,https://ifconfig.me/ip')
    .split(/[\n,;\s]+/)
    .map((value) => value.trim())
    .filter(Boolean)
    .slice(0, 8);
// 注册代理出口 IP 只在“注册链路判定为代理/IP失败”时冷却。
// 当前 SOCKS5 出口约 5 分钟自动轮换，因此失败出口 IP 冷却 5 分钟；
// 正常使用/成功释放时不再进入冷却，只靠 activeExitIps 避免并发复用同一出口。
const MOTHER_BATCH_REGISTER_PROXY_EXIT_IP_FAILURE_COOLDOWN_MS = 5 * 60 * 1000;

function isMotherBatchRegisterDbTransientError(error) {
    const raw = String(error?.message || error || '').toLowerCase();
    const code = String(error?.code || error?.cause?.code || '').toUpperCase();
    const errno = Number(error?.errno || error?.cause?.errno || 0);
    return code === 'ER_QUERY_INTERRUPTED'
        || errno === 1317
        || raw.includes('query execution was interrupted')
        || raw.includes('mysql 执行失败: query execution was interrupted');
}

function isMotherBatchRegisterEmailOtpNoCodeFailure(error) {
    const raw = String(error?.message || error || '');
    const text = raw.toLowerCase();
    if (!text) {
        return false;
    }
    if (!text.includes('http_auth_otp_failed')) {
        return false;
    }
    if (text.includes('mfa challenge') || text.includes('mfa totp') || text.includes('factor_id') || text.includes('issue_challenge')) {
        return false;
    }
    return raw.includes('未在超时内获取到可用邮箱验证码')
        || raw.includes('本轮未收到邮箱验证码')
        || text.includes('no usable code');
}

function isMotherBatchRegisterSmsbowerCodeLimitFailure(error) {
    const raw = String(error?.message || error || '');
    const text = raw.toLowerCase();
    if (!text) {
        return false;
    }
    return text.includes('smsbower_code_limit_reached')
        || text.includes('smsbower_code_limit_before_add_password')
        || raw.includes('当前 mailId 已达到可收验证码次数上限')
        || /maximum\s+number\s+of\s+codes\s+reached/i.test(raw);
}

function isMotherBatchRegisterAddPasswordUnconfirmedFailure(error) {
    const raw = String(error?.message || error || '');
    const text = raw.toLowerCase();
    return text.includes('add_password_unconfirmed_after_timeout');
}

function isMotherBatchRegisterPasswordBeforeOtpNewIpRetryFailure(error) {
    const raw = motherBatchRegisterFailureTextForClassification(error);
    const text = raw.toLowerCase();
    if (!text) {
        return false;
    }
    return text.includes('register_password_before_email_otp_needs_new_ip')
        || text.includes('password_before_email_otp_requires_new_proxy')
        || text.includes('passwordrequiredcleanretryneedsnewproxy')
        || (
            text.includes('password_before_email_otp_required')
            && text.includes('submit_password_before_email_otp')
            && text.includes('需要冷却当前出口 ip')
        );
}

function hasMotherBatchRegisterRateLimitMarker(text) {
    return text.includes('rate_limit_exceeded')
        || text.includes('http 429')
        || text.includes('status\":429')
        || text.includes('status\": 429')
        || text.includes('请求过多')
        || text.includes('too many requests');
}

function isMotherBatchOpenAiRegisterRateLimitFailure(error) {
    const raw = motherBatchRegisterFailureTextForClassification(error);
    const text = raw.toLowerCase();
    if (!text || !hasMotherBatchRegisterRateLimitMarker(text)) {
        return false;
    }
    return text.includes('http 注册失败')
        || text.includes('chatgpt http')
        || text.includes('openai')
        || text.includes('auth0')
        || text.includes('submit_email')
        || text.includes('submit_otp')
        || text.includes('submit_password_before_email_otp')
        || text.includes('http_auth_otp_failed')
        || text.includes('邮箱提交失败')
        || text.includes('邮箱验证码提交失败');
}

function isMotherBatchRegisterEmailApiRateLimitFailure(error) {
    const raw = motherBatchRegisterFailureTextForClassification(error);
    const text = raw.toLowerCase();
    if (!text || !hasMotherBatchRegisterRateLimitMarker(text)) {
        return false;
    }
    if (isMotherBatchOpenAiRegisterRateLimitFailure(error)) {
        return false;
    }
    return text.includes('email api')
        || text.includes('邮箱api')
        || text.includes('邮箱 api')
        || text.includes('接码邮箱 api')
        || text.includes('smsbower')
        || text.includes('gmailnator')
        || text.includes('mail_gateway')
        || text.includes('封装api')
        || text.includes('取码接口')
        || text.includes('收信接口');
}

function motherBatchRegisterFailureTextForClassification(error) {
    const parts = [String(error?.message || ''), String(error?.stack || '')];
    if (typeof error === 'string') {
        parts.push(error);
    }
    const result = error?.result;
    if (result && typeof result === 'object') {
        const registrationAlreadyCompleted = Boolean(
            result.registrationCompleted
            || result.mfaBound
            || String(result.partialSuccessCode || '').includes('registered_mfa_bound')
            || String(result.partialSuccessCode || '').includes('registered_mfa_bound_unverified')
        );
        parts.push(
            String(result.error || ''),
            String(result.errorCode || result.error_code || ''),
            String(result.stage || ''),
            String(result.message || ''),
            result.details && typeof result.details === 'object' ? JSON.stringify({
                status: result.details.status,
                errorCode: result.details.errorCode || result.details.error_code || '',
                stage: result.details.stage || ''
            }) : '',
            !registrationAlreadyCompleted ? String(result.failureCategory || '') : '',
            (!registrationAlreadyCompleted && result.registerFailureCfBlocked) ? 'register_failure_screenshot_cf_blocked' : '',
            String(result.partialSuccessCode || ''),
            String(result.tracePath || ''),
            String(result.passwordRequiredCleanRetryError || '')
        );
        // 注册未完成前的诊断截图如果落在 CF 页面，说明本轮出口/环境质量不适合继续消耗邮箱。
        // 注册/MFA 已完成后的验登类截图不作为重跑同邮箱的依据，避免重复注册已创建账号。
        if (!registrationAlreadyCompleted) {
            const shot = result.registerFailureScreenshot;
            if (shot && typeof shot === 'object') {
                parts.push(
                    shot.cfBlocked ? 'register_failure_screenshot_cf_blocked' : '',
                    String(shot.blockedReason || ''),
                    String(shot.title || ''),
                    String(shot.finalUrl || ''),
                    String(shot.bodyPreview || ''),
                    String(shot.error || '')
                );
            }
        }
    }
    return parts.filter(Boolean).join('\n');
}


function isMotherBatchUserAlreadyExistsFailure(error) {
    const raw = motherBatchRegisterFailureTextForClassification(error);
    const text = raw.toLowerCase();
    if (!text) {
        return false;
    }
    return text.includes('user_already_exists')
        || text.includes('account already exists for this email address or phone number')
        || text.includes('account already exists')
        || text.includes('already exists for this email')
        || text.includes('email already exists')
        || raw.includes('该邮箱已被注册')
        || raw.includes('账号已存在')
        || raw.includes('账户已存在');
}

function isMotherBatchRegisterProxyFailure(error) {
    const raw = motherBatchRegisterFailureTextForClassification(error);
    const text = raw.toLowerCase();
    if (!text) {
        return false;
    }
    // password-before-email-OTP 的专用换 IP 重试由 processSlot 限制为每邮箱一次；
    // 不放进通用代理失败分类，避免重试后仍失败时被当作代理故障无限跳过邮箱。
    if (isMotherBatchRegisterPasswordBeforeOtpNewIpRetryFailure(error)) {
        return false;
    }
    // 添加密码提交后已经进入“是否生效待确认”状态时，不再按代理失败重跑同一个邮箱。
    // 否则会用同一 SMSBower mailId 重新 HTTP 注册，快速耗尽验证码次数。
    if (isMotherBatchRegisterAddPasswordUnconfirmedFailure(error)) {
        return false;
    }
    if (isMotherBatchOpenAiRegisterRateLimitFailure(error)) {
        return true;
    }
    if (
        isMotherBatchRegisterEmailOtpNoCodeFailure(error)
        || isMotherBatchRegisterSmsbowerCodeLimitFailure(error)
        || isMotherBatchRegisterEmailApiRateLimitFailure(error)
    ) {
        return false;
    }
    // Add password 阶段命中 Cloudflare 时，HTTP 注册通常已经成功；如果按“代理失败”重跑同一邮箱，
    // 下一轮会因为 username/email 已存在而继续消耗同一个邮箱资源。这里交给邮箱失败冷却，避免重注。
    if (text.includes('add_password_challenge_blocked')) {
        return false;
    }
    const registerProxyRetryableMarkers = [
        'add_password_proxy_timeout',
        'http_auth_challenge_blocked',
        'http_register_challenge_blocked',
        'no_available_register_proxy',
        'register_proxy_session_missing_access_token'
    ];
    if (registerProxyRetryableMarkers.some((keyword) => text.includes(keyword))) {
        return true;
    }
    const challengeKeywords = [
        'register_failure_screenshot_cf_blocked',
        'cloudflare challenge',
        'cloudflare/安全验证',
        'challenge-error-text',
        'enable javascript and cookies to continue',
        'performing security verification',
        'security service to protect against malicious bots',
        'verify you are not a bot',
        'verify you are human',
        'just a moment',
        'ray id:',
        'verification successful. waiting for chatgpt.com to respond',
        '__cf_chl',
        'cf_chl'
    ];
    if (challengeKeywords.some((keyword) => text.includes(keyword))) {
        return true;
    }
    const proxyKeywords = [
        'proxy',
        'socks',
        'tunnel',
        '代理',
        'proxy_bridge',
        'err_proxy_connection_failed',
        'err_tunnel_connection_failed',
        'could not resolve proxy',
        "couldn't resolve proxy",
        'could not connect to proxy',
        'proxy connection',
        'proxy authentication',
        'proxy auth',
        '407 proxy',
        'socks connect',
        'socks5',
        'failed to open socks',
        'received invalid response from proxy'
    ];
    if (proxyKeywords.some((keyword) => text.includes(keyword))) {
        return true;
    }
    const networkKeywords = [
        'connection timed out',
        'operation timed out',
        'oops, an error occurred',
        'timed out after',
        'connection timeout',
        'connect timeout',
        'page.goto: timeout',
        'timeout 90000ms exceeded',
        'tls connect error',
        'openssl_internal',
        'ssl connect error',
        'econnreset',
        'econnrefused',
        'etimedout',
        'ehostunreach',
        'enetunreach',
        'connection reset by peer',
        'connection closed',
        'empty reply from server',
        'failed to connect',
        'curl error 28',
        'curl: (28)',
        '(28) connection timed out',
        'curl error 7',
        'curl: (7)',
        '(7) failed to connect',
        'curl error 5',
        'curl: (5)',
        'curl error 56',
        'curl: (56)',
        'curl error 97',
        'curl: (97)',
        'net::err_connection_reset',
        'net::err_connection_closed',
        'net::err_connection_timed_out'
    ];
    return networkKeywords.some((keyword) => text.includes(keyword));
}

function normalizeMotherBatchRegisterMode(value) {
    return String(value || '').trim().toLowerCase() === 'continuous' ? 'continuous' : 'auto';
}

function normalizeMotherBatchRegisterConcurrency(value) {
    const n = Math.floor(Number(value) || 1);
    return Math.max(1, Math.min(MOTHER_BATCH_REGISTER_MAX_CONCURRENCY, n));
}

function normalizeMotherBatchEnableMfa(value) {
    if (value === true) {
        return true;
    }
    if (value === false || value == null || value === '') {
        return false;
    }
    return ['1', 'true', 'yes', 'y', 'on'].includes(String(value).trim().toLowerCase());
}

function normalizeMotherBatchAutoEmailApiProvider(value) {
    const provider = String(value || '').trim().toLowerCase();
    return ['smsbower', 'gmailnator', 'mail_gateway'].includes(provider) ? provider : 'smsbower';
}

function formatMotherBatchAutoEmailApiProvider(provider) {
    switch (normalizeMotherBatchAutoEmailApiProvider(provider)) {
        case 'gmailnator': return 'Gmailnator';
        case 'mail_gateway': return '封装API';
        case 'smsbower':
        default: return 'SMSBower';
    }
}

function redactMotherBatchLog(value) {
    return String(value || '')
        .replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@')
        .replace(/eyJ[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[JWT_REDACTED]')
        .replace(/([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]')
        .replace(/("(?:accessToken|checkoutAccessToken|refresh_token|sessionToken|secret|mfaSecret|authorization)"\s*:\s*")[^"]+(")/gi, '$1[REDACTED]$2');
}

function normalizeMotherBatchRegisterProxyForHttpTool(proxyValue) {
    const raw = String(proxyValue || '').trim();
    if (!raw || raw.toLowerCase() === 'direct') return '';
    try {
        const parsed = new URL(raw);
        const host = String(parsed.hostname || '').toLowerCase();
        const isLocal = ['127.0.0.1', 'localhost', '::1'].includes(host);
        if (parsed.protocol === 'socks5:' && isLocal) {
            parsed.protocol = 'http:';
            return parsed.toString();
        }
        if (parsed.protocol === 'socks5:') {
            parsed.protocol = 'socks5h:';
            return parsed.toString();
        }
    } catch (_) {
        return raw;
    }
    return raw;
}

function extractMotherBatchProxyProbeIp(value) {
    if (value == null) {
        return '';
    }
    if (typeof value === 'object') {
        for (const key of ['ip', 'query', 'origin', 'address']) {
            const direct = extractMotherBatchProxyProbeIp(value[key]);
            if (direct) return direct;
        }
        for (const item of Object.values(value)) {
            const nested = extractMotherBatchProxyProbeIp(item);
            if (nested) return nested;
        }
        return '';
    }
    const text = String(value || '');
    const candidates = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])/g) || [];
    for (const candidate of candidates.map((item) => item.replace(/[^\da-f:.]/ig, '')).filter(Boolean)) {
        if (net.isIP(candidate)) {
            return candidate;
        }
    }
    return '';
}

function normalizeMotherBatchProxyExitIp(value) {
    const ip = String(value || '').trim();
    return net.isIP(ip) ? ip.toLowerCase() : '';
}

function pruneMotherBatchProxyExitIpCooldowns(cooldownMap, now = Date.now()) {
    if (!cooldownMap || typeof cooldownMap.entries !== 'function') {
        return 0;
    }
    let pruned = 0;
    for (const [ip, until] of cooldownMap.entries()) {
        if (Number(until || 0) <= now) {
            cooldownMap.delete(ip);
            pruned += 1;
        }
    }
    return pruned;
}

function getMotherBatchProxyExitIpCooldownMs(cooldownMap, ip, now = Date.now()) {
    const key = normalizeMotherBatchProxyExitIp(ip);
    if (!key || !cooldownMap || typeof cooldownMap.get !== 'function') {
        return 0;
    }
    const until = Number(cooldownMap.get(key) || 0);
    if (!until || until <= now) {
        if (until) cooldownMap.delete(key);
        return 0;
    }
    return until - now;
}

function getMotherBatchProxyExitIpMinCooldownMs(cooldownMap, now = Date.now()) {
    if (!cooldownMap || typeof cooldownMap.values !== 'function') {
        return 0;
    }
    pruneMotherBatchProxyExitIpCooldowns(cooldownMap, now);
    let min = 0;
    for (const until of cooldownMap.values()) {
        const wait = Number(until || 0) - now;
        if (wait > 0 && (!min || wait < min)) {
            min = wait;
        }
    }
    return min;
}

function cooldownMotherBatchProxyExitIpAfterFailure(proxyPick, cooldownMap, reason = '', now = Date.now()) {
    const exitIpKey = normalizeMotherBatchProxyExitIp(proxyPick?.proxyExitIpKey || proxyPick?.proxyExitIp || '');
    if (!exitIpKey || !cooldownMap || typeof cooldownMap.set !== 'function') {
        return null;
    }
    const cooldownUntil = now + MOTHER_BATCH_REGISTER_PROXY_EXIT_IP_FAILURE_COOLDOWN_MS;
    const previousUntil = Number(cooldownMap.get(exitIpKey) || 0);
    const finalUntil = Math.max(previousUntil, cooldownUntil);
    cooldownMap.set(exitIpKey, finalUntil);
    if (proxyPick && typeof proxyPick === 'object') {
        proxyPick.proxyExitIpCooldownStartedAt = now;
        proxyPick.proxyExitIpCooldownUntil = finalUntil;
        proxyPick.proxyExitIpCooldownReason = String(reason || '').slice(0, 180);
    }
    return {
        exitIpKey,
        cooldownUntil: finalUntil,
        cooldownMs: Math.max(0, finalUntil - now)
    };
}

async function probeMotherBatchRegisterProxyExitIp(proxyValue) {
    const proxyUrl = normalizeMotherBatchRegisterProxyForHttpTool(proxyValue);
    const started = Date.now();
    if (!proxyUrl) {
        return { ok: false, ip: '', error: 'empty_proxy', latencyMs: 0, probedVia: '' };
    }
    let agent;
    try {
        const { ProxyAgent } = require('proxy-agent');
        agent = new ProxyAgent({ getProxyForUrl: () => proxyUrl });
    } catch (error) {
        return {
            ok: false,
            ip: '',
            error: `代理 URL 解析失败: ${error.message}`,
            latencyMs: Date.now() - started,
            probedVia: ''
        };
    }
    let lastError = '';
    const probeUrls = MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_URLS.length
        ? MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_URLS
        : ['https://api.ipify.org/?format=json'];
    for (const probeUrl of probeUrls) {
        try {
            const response = await axios.get(probeUrl, {
                httpsAgent: agent,
                httpAgent: agent,
                proxy: false,
                timeout: MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_TIMEOUT_MS,
                validateStatus: () => true
            });
            if (response.status >= 200 && response.status < 300) {
                const ip = normalizeMotherBatchProxyExitIp(extractMotherBatchProxyProbeIp(response.data));
                if (ip) {
                    return {
                        ok: true,
                        ip,
                        error: '',
                        latencyMs: Date.now() - started,
                        probedVia: probeUrl
                    };
                }
                lastError = `未解析到有效出口 IP via ${probeUrl}`;
            } else {
                lastError = `HTTP ${response.status} via ${probeUrl}`;
            }
        } catch (error) {
            lastError = `${error.code || ''} ${error.message || String(error || '')}`.trim();
        }
    }
    return {
        ok: false,
        ip: '',
        error: lastError || '未知代理出口 IP 探测错误',
        latencyMs: Date.now() - started,
        probedVia: ''
    };
}

function isMotherBatchRandomPassword(value) {
    const password = String(value || '').trim();
    return /^[A-Za-z0-9]{12}$/.test(password)
        && /[A-Za-z]/.test(password)
        && /\d/.test(password);
}

function hasMotherBatchMfaLink(value) {
    const text = String(value || '').trim();
    return Boolean(text) && (
        /^https?:\/\/2fa\.live\/tok\/[A-Z2-7=]{16,}/i.test(text)
        || /^otpauth:\/\//i.test(text)
        || /(?:secret=|\/tok\/)[A-Z2-7=]{16,}/i.test(text)
    );
}

function isUnverifiedReverifyPasswordRejected(value) {
    const text = String(value || '').toLowerCase();
    return /invalid_username_or_password|密码提交失败|login failed/.test(text);
}

function readJsonFileSafe(filePath) {
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (_) {
        return null;
    }
}

function getRegisterTracePasswordConfirmation(tracePath) {
    const result = {
        confirmed: false,
        fakePasswordlessLogin: false,
        invalidAuthStep: false,
        detail: 'trace_missing'
    };
    const filePath = String(tracePath || '').trim();
    if (!filePath || !fs.existsSync(filePath)) {
        return result;
    }
    result.detail = 'password_submit_not_observed';
    let completedSeen = false;
    try {
        const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
        for (const line of lines) {
            if (!line.trim()) continue;
            let item = null;
            try { item = JSON.parse(line); } catch (_) { continue; }
            const stage = String(item?.stage || '');
            if (stage.startsWith('http_register_password') && Number(item.status || 0) === 400) {
                const errorText = `${item.errorCode || ''} ${item.errorMessage || ''} ${JSON.stringify(item.hints || {})}`;
                if (/invalid_auth_step/i.test(errorText)) {
                    result.invalidAuthStep = true;
                }
            }
            if (stage.startsWith('http_register_password') && Number(item.status || 0) >= 200 && Number(item.status || 0) < 300) {
                const continueUrl = String(item.continueUrl || '').toLowerCase();
                const pageType = String(item.pageType || '').toLowerCase();
                const mode = String(item.emailVerificationMode || '').toLowerCase();
                if ((continueUrl.includes('/api/accounts/email-otp/send') || pageType === 'email_otp_send') && mode !== 'passwordless_login') {
                    result.confirmed = true;
                    result.detail = 'password_submit_to_email_otp_send_observed';
                }
            }
            if (stage === 'http_register_password_before_otp_completed') {
                completedSeen = true;
                const continueUrl = String(item.continueUrl || '').toLowerCase();
                const pageType = String(item.pageType || '').toLowerCase();
                const mode = String(item.emailVerificationMode || '').toLowerCase();
                if ((continueUrl.includes('/api/accounts/email-otp/send') || pageType === 'email_otp_send') && mode !== 'passwordless_login') {
                    result.confirmed = true;
                    result.detail = 'password_before_otp_completed';
                } else if (mode === 'passwordless_login') {
                    result.fakePasswordlessLogin = true;
                    result.detail = 'passwordless_login_existing_account_password_not_set';
                }
            }
            if (stage === 'http_register_password_before_otp_not_applied') {
                result.fakePasswordlessLogin = /passwordless_login|not_set/i.test(String(item.reason || ''));
                result.detail = String(item.reason || 'password_before_otp_not_applied');
            }
        }
    } catch (error) {
        result.detail = `trace_read_failed:${error.message}`;
    }
    if (!result.confirmed && result.invalidAuthStep && completedSeen) {
        result.fakePasswordlessLogin = true;
        result.detail = result.detail || 'invalid_auth_step_password_not_applied';
    }
    return result;
}

function listUnverifiedReverifyHistoricalPasswordCandidates(email, currentPassword, options = {}) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const current = String(currentPassword || '').trim();
    const limit = Math.max(1, Math.min(10, Number(options.limit || 3) || 3));
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
        return [];
    }
    const resultDir = path.join(__dirname, 'logs', 'mother_batch_register');
    let names = [];
    try {
        names = fs.readdirSync(resultDir);
    } catch (_) {
        return [];
    }
    const candidates = [];
    const seen = new Set([current].filter(Boolean));
    for (const name of names) {
        if (!name.startsWith(`${normalizedEmail}_`) || !name.endsWith('.json')) continue;
        const filePath = path.join(resultDir, name);
        const payload = readJsonFileSafe(filePath);
        if (!payload || typeof payload !== 'object') continue;
        const password = String(payload.password || '').trim();
        if (!isMotherBatchRandomPassword(password) || seen.has(password)) continue;
        const tracePath = String(payload.tracePath || '').trim();
        const traceStatus = getRegisterTracePasswordConfirmation(tracePath);
        if (!traceStatus.confirmed) continue;
        seen.add(password);
        let mtimeMs = 0;
        try { mtimeMs = fs.statSync(filePath).mtimeMs; } catch (_) { }
        candidates.push({
            password,
            filePath,
            tracePath,
            mtimeMs,
            detail: traceStatus.detail
        });
    }
    return candidates
        .sort((a, b) => Number(b.mtimeMs || 0) - Number(a.mtimeMs || 0))
        .slice(0, limit);
}

function extractMotherBatchPartialCheckpoint(partialResult = null, fallbackPassword = '') {
    const result = partialResult && typeof partialResult === 'object' ? partialResult : {};
    const registerPasswordStep = result.registerPasswordStep && typeof result.registerPasswordStep === 'object'
        ? result.registerPasswordStep
        : {};
    const mfaLink = String(result.mfaLink || result.mfa_link || '').trim();
    const candidatePassword = String(result.password || fallbackPassword || '').trim();
    const passwordKnown = isMotherBatchRandomPassword(candidatePassword) && (
        Boolean(result.registerPasswordVerified)
        || Boolean(result.passwordAddedViaSecurity)
        || Boolean(result.passwordSetBeforeMfa)
        || Boolean(registerPasswordStep.completed)
        || Boolean(result.freshLoginVerified)
        || hasMotherBatchMfaLink(mfaLink)
    );
    // 母号流程要求“邮箱验证码前已设置随机密码”。只保存“已创建账号”
    // 但没有 mother_password 的 checkpoint 会在下次运行时秒进 resume，
    // 然后被 mother_batch_register.py 以 checkpoint_registered_without_password 拒绝。
    // 因此 partial checkpoint 只有在密码/MFA 登录材料可恢复时才标记 registered。
    const registered = Boolean(passwordKnown);
    return {
        registered,
        password: passwordKnown ? candidatePassword : '',
        mfaLink: hasMotherBatchMfaLink(mfaLink) ? mfaLink : '',
        loginVerified: Boolean(result.freshLoginVerified),
        usageLimitType: String(result.usageLimitType || '').trim().toLowerCase(),
        usageLimitMarked: Boolean(result.usageLimitMarked),
        stage: String(result.savedAt ? 'partial_result' : '')
    };
}

function isMotherBatchRegisteredButUnverifiedResult(partialResult = null, fallbackPassword = '', options = {}) {
    if (options.enableMfa === false) {
        return false;
    }
    const result = partialResult && typeof partialResult === 'object' ? partialResult : {};
    const registerPasswordStep = result.registerPasswordStep && typeof result.registerPasswordStep === 'object'
        ? result.registerPasswordStep
        : {};
    const candidatePassword = String(result.password || fallbackPassword || '').trim();
    const mfaLink = String(result.mfaLink || result.mfa_link || '').trim();
    const partialCode = String(result.partialSuccessCode || '').trim().toLowerCase();
    const markerText = [
        partialCode,
        result.error,
        result.freshLoginError,
        result.message,
        result.stage,
        result.freshMfaLoginTracePath,
        result.freshMfaLoginStatePath
    ].map((item) => String(item || '').trim().toLowerCase()).filter(Boolean).join(' ');
    const registrationCompleted = Boolean(result.registrationCompleted)
        || partialCode === 'registered_mfa_bound_unverified'
        || partialCode === 'registered_mfa_bound_fresh_login_pending';
    const passwordConfirmed = Boolean(result.passwordSetBeforeMfa)
        && (
            Boolean(result.registerPasswordVerified)
            || Boolean(result.passwordAddedViaSecurity)
            || Boolean(result.passwordSetDuringRegistration)
            || Boolean(registerPasswordStep.completed)
        );
    const mfaBound = hasMotherBatchMfaLink(mfaLink)
        && (
            Boolean(result.mfaBound)
            || Boolean(result.mfaRequested)
            || Boolean(result.mfaEnabledAt)
            || Boolean(result.mfaAlreadyEnabled)
            || partialCode.startsWith('registered_mfa_bound')
        );
    const freshLoginStage = Boolean(result.freshLoginVerificationStage)
        || Boolean(result.freshLoginVerificationFailed)
        || Boolean(result.freshLoginPending)
        || /fresh[_-]?mfa|freshlogin|fresh login|全新登录|password_not_verified|no_access_token_after_verify|mfa_challenge_not_verified|registered_mfa_bound/.test(markerText);
    return registrationCompleted
        && isMotherBatchRandomPassword(candidatePassword)
        && passwordConfirmed
        && mfaBound
        && freshLoginStage
        && !Boolean(result.freshLoginVerified);
}

function isMotherBatchRegisterOnlyResult(result = null) {
    if (!result || typeof result !== 'object') {
        return false;
    }
    const partialCode = String(result.partialSuccessCode || '').trim().toLowerCase();
    return Boolean(result.registerOnly || result.registrationOnly)
        && (Boolean(result.registrationCompleted) || partialCode === 'register_only_otp_completed');
}

async function checkpointMotherBatchPartialResult({ task, slot, partialResult, fallbackPassword = '', reason = '' }) {
    const checkpoint = extractMotherBatchPartialCheckpoint(partialResult, fallbackPassword);
    if (!checkpoint.registered && !checkpoint.password && !checkpoint.mfaLink && !checkpoint.loginVerified) {
        return null;
    }
    const affected = await store.markPoolEmailMotherBatchCheckpoint({
        id: slot.id,
        email: slot.email,
        registered: checkpoint.registered,
        password: checkpoint.password,
        mfaLink: checkpoint.mfaLink,
        loginVerified: checkpoint.loginVerified,
        usageLimitType: checkpoint.usageLimitType,
        usageLimitMarked: checkpoint.usageLimitMarked
    }).catch((error) => {
        logTask(task.jobKey, `母号 checkpoint 保存失败 ${slot.email}: ${error.message}`, 'warn');
        return 0;
    });
    if (affected > 0) {
        if (checkpoint.registered) slot.registered = true;
        if (checkpoint.password) slot.motherPassword = checkpoint.password;
        if (checkpoint.mfaLink) slot.motherMfaLink = checkpoint.mfaLink;
        if (checkpoint.loginVerified) slot.motherLoginVerified = true;
        logTask(
            task.jobKey,
            `母号流程 checkpoint 已保存 ${slot.email}: registered=${checkpoint.registered ? 1 : 0}, password=${checkpoint.password ? 1 : 0}, mfa=${checkpoint.mfaLink ? 1 : 0}${reason ? `, reason=${reason}` : ''}`
        );
    }
    return { ...checkpoint, affectedRows: affected };
}

async function runMotherBatchRegisterSingle({
    task,
    slot,
    password,
    enableMfa = false,
    onStop,
    childSet = null,
    logPrefix = '',
    registerProxyPick = null,
    resumeExisting = false,
    allowRegisterOnlyOtpFallback = false,
    flowLabel = '母号注册',
    registrationMode = 'http'
}) {
    const resultDir = path.join(__dirname, 'logs', 'mother_batch_register');
    fs.mkdirSync(resultDir, { recursive: true });
    const resultPath = path.join(resultDir, `${slot.email}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.json`);
    const pythonBin = process.env.PYTHON_BIN || process.env.PYTHON || 'python3';
    const normalizedRegistrationMode = String(registrationMode || '').trim().toLowerCase() === 'browser' ? 'browser' : 'http';
    const browserHeadful = normalizedRegistrationMode === 'browser'
        ? await getBrowserHeadfulEnv()
        : (process.env.HEADFUL || '0');
    let registerProxy = '';
    let registerProxyLabel = '';
    if (registerProxyPick && Object.prototype.hasOwnProperty.call(registerProxyPick, 'proxy')) {
        registerProxy = normalizeMotherBatchRegisterProxyForHttpTool(registerProxyPick.proxy || '');
        registerProxyLabel = String(registerProxyPick.proxyResourceLabel || '').trim();
    } else {
        try {
            registerProxy = normalizeMotherBatchRegisterProxyForHttpTool(await store.getActiveProxy('register_proxy'));
        } catch (error) {
            logTask(task.jobKey, `母号注册代理读取失败，改用直连: ${error.message}`, 'warn');
        }
    }
    const args = [
        path.join(__dirname, 'mother_batch_register.py'),
        '--email', slot.email,
        '--code-url', slot.password,
        '--password', password,
        '--pool-email-id', String(slot.id || 0),
        '--result-path', resultPath
    ];
    if (enableMfa) {
        args.push('--enable-mfa');
    }
    if (allowRegisterOnlyOtpFallback) {
        args.push('--allow-register-only-otp-fallback');
    }
    if (normalizedRegistrationMode === 'browser') {
        args.push('--register-mode', 'browser');
    }
    logTask(
        task.jobKey,
        `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}${flowLabel}流程：${resumeExisting ? '复用已注册账号' : '提邮箱 -> 注册账号'} -> ${resumeExisting ? '使用现有密码登录' : '使用密码继续 -> 输入验证码注册'} -> ${enableMfa ? '添加/复用 MFA -> 全新登录验登' : '完成'}。`
    );
    const resumePasswordKnown = isMotherBatchRandomPassword(slot.motherPassword || '') && String(slot.motherPassword || '').trim() === String(password || '').trim();
    const resumeRegistered = Boolean(resumeExisting || resumePasswordKnown);
    if (resumeRegistered) {
        args.push('--resume-registered');
        if (resumePasswordKnown) {
            args.push('--resume-password-known');
        }
        if (hasMotherBatchMfaLink(slot.motherMfaLink || '')) {
            args.push('--mfa-link', String(slot.motherMfaLink || '').trim());
        }
        logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}检测到已注册账号，跳过重复注册（registered=${slot.registered ? 1 : 0}, password=${resumePasswordKnown ? 1 : 0}, mfa=${hasMotherBatchMfaLink(slot.motherMfaLink || '') ? 1 : 0}）。`);
    } else if (slot.registered && !slot.motherPassword && !slot.motherMfaLink && !slot.motherLoginVerified) {
        logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}检测到旧版坏 checkpoint（registered=1 但无母号密码/MFA），不再跳过 HTTP 注册。`, 'warn');
    }
    if (registerProxy) {
        args.push('--proxy', registerProxy);
        const exitIpText = registerProxyPick?.proxyExitIp ? `，出口IP ${registerProxyPick.proxyExitIp}` : '';
        logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}母号注册代理已启用（register_proxy${registerProxyLabel ? ` ${registerProxyLabel}` : ''}${exitIpText}）。`);
    } else {
        logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}母号注册代理未启用，走直连。`, 'warn');
    }

    return new Promise((resolve, reject) => {
        const child = spawn(pythonBin, args, {
            cwd: __dirname,
            env: {
                ...process.env,
                PYTHONUTF8: '1',
                PYTHONIOENCODING: 'utf-8',
                LANG: process.env.LANG || 'C.UTF-8',
                PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_MIN_INTERVAL_SECONDS: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_MIN_INTERVAL_SECONDS || '2.5',
                PPLUS_HTTP_REGISTER_EMAIL_API_429_BACKOFF_SECONDS: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_429_BACKOFF_SECONDS || '15',
                PPLUS_HTTP_REGISTER_EMAIL_API_429_GLOBAL_BACKOFF: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_429_GLOBAL_BACKOFF || '1',
                MOTHER_BATCH_REGISTER_PROXY: registerProxy,
                OPENAI_HTTP_REGISTER_PROXY_URL: registerProxy,
                OAI_HTTP_REGISTER_PROXY_URL: registerProxy,
                REGISTER_SESSION_ADDON_MODE: '0',
                PPLUS_DEFAULT_REGISTER_SESSION_ADDON_MODE: '0',
                PPLUS_HTTP_REGISTER_SKIP_SESSION_FETCH: '1',
                PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS: '0',
                PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_MAX_ATTEMPTS: process.env.PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_MAX_ATTEMPTS || '1',
                PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_NEW_PROXY: process.env.PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_NEW_PROXY || '1',
                MOTHER_BATCH_REGISTRATION_MODE: normalizedRegistrationMode,
                PPLUS_MOTHER_BATCH_REGISTRATION_MODE: normalizedRegistrationMode,
                HEADFUL: browserHeadful,
                PPLUS_MOTHER_BATCH_BROWSER_HEADFUL: browserHeadful
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        if (childSet && typeof childSet.add === 'function') {
            childSet.add(child);
        }
        let stdoutBuffer = '';
        let stderrBuffer = '';
        let finalResult = null;
        let timedOut = false;
        const killChildTree = (signal = 'SIGTERM') => {
            const pid = Number(child.pid || 0);
            if (pid > 0) {
                try {
                    execFileSync('sh', ['-lc', `pkill -${signal.replace(/^SIG/, '')} -P ${pid} 2>/dev/null || true`], { stdio: 'ignore' });
                } catch (_) { }
            }
            try {
                child.kill(signal);
            } catch (_) { }
        };
        const timeout = setTimeout(() => {
            timedOut = true;
            const timeoutMinutes = Math.round(MOTHER_BATCH_REGISTER_CHILD_TIMEOUT_MS / 60000);
            logTask(
                task.jobKey,
                `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}母号注册子进程超过 ${timeoutMinutes} 分钟未退出，已强制结束并释放 worker`,
                'warn'
            );
            killChildTree('SIGTERM');
            setTimeout(() => killChildTree('SIGKILL'), 10000).unref?.();
        }, MOTHER_BATCH_REGISTER_CHILD_TIMEOUT_MS);
        timeout.unref?.();
        const handleLine = (line, source = 'stdout') => {
            const raw = String(line || '').trimEnd();
            if (!raw) return;
            if (raw.startsWith('__MOTHER_BATCH_RESULT__')) {
                try {
                    finalResult = JSON.parse(raw.slice('__MOTHER_BATCH_RESULT__'.length));
                } catch (error) {
                    logTask(task.jobKey, `母号批量注册结果解析失败: ${error.message}`, 'warn');
                }
                return;
            }
            const prefix = logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : '';
            logTask(task.jobKey, `${prefix}${redactMotherBatchLog(raw)}`, source === 'stderr' ? 'warn' : 'log');
        };
        const consume = (chunk, source) => {
            if (source === 'stderr') {
                stderrBuffer += String(chunk || '');
                const lines = stderrBuffer.split(/\r?\n/);
                stderrBuffer = lines.pop() || '';
                lines.forEach((line) => handleLine(line, source));
                return;
            }
            stdoutBuffer += String(chunk || '');
            const lines = stdoutBuffer.split(/\r?\n/);
            stdoutBuffer = lines.pop() || '';
            lines.forEach((line) => handleLine(line, source));
        };
        child.stdout.on('data', (chunk) => consume(chunk, 'stdout'));
        child.stderr.on('data', (chunk) => consume(chunk, 'stderr'));
        child.on('error', (error) => {
            clearTimeout(timeout);
            if (childSet && typeof childSet.delete === 'function') {
                childSet.delete(child);
            }
            reject(error);
        });
        child.on('close', (code, signal) => {
            clearTimeout(timeout);
            if (childSet && typeof childSet.delete === 'function') {
                childSet.delete(child);
            }
            if (stdoutBuffer) handleLine(stdoutBuffer, 'stdout');
            if (stderrBuffer) handleLine(stderrBuffer, 'stderr');
            if (!finalResult) {
                try {
                    if (fs.existsSync(resultPath)) {
                        finalResult = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
                    }
                } catch (_) { }
            }
            if (code === 0 && finalResult?.success) {
                resolve({ ...finalResult, resultPath });
            } else {
                const message = timedOut
                    ? `MOTHER_BATCH_CHILD_TIMEOUT 母号批量注册子进程超过 ${Math.round(MOTHER_BATCH_REGISTER_CHILD_TIMEOUT_MS / 60000)} 分钟未退出，已强制结束`
                    : (finalResult?.error || `母号批量注册子进程退出 code=${code} signal=${signal || ''}`);
                const error = new Error(redactMotherBatchLog(message));
                error.result = finalResult || null;
                error.resultPath = resultPath;
                reject(error);
            }
        });
        if (!childSet) {
            registerAdminGenerationStop(task.jobKey, () => {
                if (typeof onStop === 'function') {
                    onStop();
                }
                try {
                    child.kill('SIGTERM');
                } catch (_) { }
            });
        }
    });
}

async function reserveMotherBatchRegisterProxyForSlot({
    task,
    ownerKey,
    excludedKeys = [],
    logPrefix = '',
    proxyExitIpState = null
}) {
    const started = Date.now();
    let warnedWait = false;
    let warnedExitIpWait = false;
    const baseExcludedKeys = new Set(
        (Array.isArray(excludedKeys) ? excludedKeys : [])
            .map((value) => String(value || '').trim())
            .filter(Boolean)
    );
    let localExcludedKeys = new Set(baseExcludedKeys);
    const maxWaitMs = Math.max(
        MOTHER_BATCH_REGISTER_PROXY_WAIT_MS,
        MOTHER_BATCH_REGISTER_PROXY_EXIT_IP_FAILURE_COOLDOWN_MS > 0
            ? MOTHER_BATCH_REGISTER_PROXY_EXIT_IP_FAILURE_COOLDOWN_MS + 5000
            : 0
    );
    while (true) {
        pruneMotherBatchProxyExitIpCooldowns(proxyExitIpState?.cooldownExitIps);
        const pick = await store.reserveActiveProxy({
            configKey: 'register_proxy',
            resourceType: 'register_proxy',
            ownerKey,
            excludeResourceKeys: [...localExcludedKeys],
            staleMinutes: 90
        }).catch((error) => {
            logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理池占用失败，改用直连: ${error.message}`, 'warn');
            return {
                proxy: '',
                proxyRaw: '',
                proxyResourceKey: '',
                proxyResourceLabel: '',
                proxyPoolSize: 0,
                unavailableReason: ''
            };
        });
        if (pick.proxy && MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_ENABLED) {
            const probe = await probeMotherBatchRegisterProxyExitIp(pick.proxy);
            if (!probe.ok) {
                if (typeof proxyExitIpState?.onProbeFailure === 'function') {
                    proxyExitIpState.onProbeFailure(pick, probe);
                }
                const proxyKey = String(pick.proxyResourceKey || '').trim();
                if (proxyKey) {
                    localExcludedKeys.add(proxyKey);
                }
                await recordMotherBatchRegisterProxyOutcome(
                    pick,
                    'failure',
                    `proxy_ip_probe_failed:${String(probe.error || '').slice(0, 180)}`
                );
                await releaseMotherBatchRegisterProxy(pick);
                logTask(
                    task.jobKey,
                    `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理出口 IP 探测失败，已冷却并切换：${pick.proxyResourceLabel || proxyKey || 'proxy'}；错误：${String(probe.error || '').slice(0, 180)}`,
                    'warn'
                );
                if (pick.proxyPoolSize > 0 && localExcludedKeys.size >= Number(pick.proxyPoolSize || 0)) {
                    return {
                        ...pick,
                        proxy: '',
                        unavailableReason: 'probe_failed'
                    };
                }
                continue;
            }

            const exitIpKey = normalizeMotherBatchProxyExitIp(probe.ip);
            const activeBy = exitIpKey ? proxyExitIpState?.activeExitIps?.get(exitIpKey) : '';
            const cooldownMs = exitIpKey
                ? getMotherBatchProxyExitIpCooldownMs(proxyExitIpState?.cooldownExitIps, exitIpKey)
                : 0;
            if (exitIpKey && (activeBy || cooldownMs > 0)) {
                if (typeof proxyExitIpState?.onExitIpCooldownSkip === 'function') {
                    proxyExitIpState.onExitIpCooldownSkip(pick, probe, activeBy ? 'active' : 'cooldown');
                } else if (typeof proxyExitIpState?.onDuplicateExitIp === 'function') {
                    proxyExitIpState.onDuplicateExitIp(pick, probe, activeBy);
                }
                const proxyKey = String(pick.proxyResourceKey || '').trim();
                if (proxyKey) {
                    localExcludedKeys.add(proxyKey);
                }
                await releaseMotherBatchRegisterProxy(pick);
                const waitSeconds = Math.ceil((activeBy ? 3000 : cooldownMs) / 1000);
                logTask(
                    task.jobKey,
                    `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理出口 IP ${exitIpKey} ${activeBy ? '正在被其他 worker 使用' : `注册失败后冷却中，剩余约 ${waitSeconds}s`}，已释放并优先切换其他代理：${pick.proxyResourceLabel || proxyKey || 'proxy'}。`,
                    'warn'
                );
                if (pick.proxyPoolSize > 0 && localExcludedKeys.size >= Number(pick.proxyPoolSize || 0)) {
                    if (Date.now() - started < maxWaitMs) {
                        if (!warnedExitIpWait) {
                            warnedExitIpWait = true;
                            logTask(
                                task.jobKey,
                                `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理池暂无可立即使用的出口 IP，等待使用中 IP 释放或失败出口 IP 5 分钟冷却后继续。`,
                                'warn'
                            );
                        }
                        const minCooldownMs = getMotherBatchProxyExitIpMinCooldownMs(proxyExitIpState?.cooldownExitIps);
                        await sleep(Math.max(500, Math.min(3000, activeBy ? 3000 : (minCooldownMs || cooldownMs || 3000))));
                        localExcludedKeys = new Set(baseExcludedKeys);
                        continue;
                    }
                    return {
                        ...pick,
                        proxy: '',
                        proxyExitIp: exitIpKey,
                        unavailableReason: activeBy ? 'active_exit_ip' : 'cooling_exit_ip'
                    };
                }
                continue;
            }

            pick.proxyExitIp = exitIpKey;
            pick.proxyExitIpKey = exitIpKey;
            pick.proxyProbeLatencyMs = probe.latencyMs;
            pick.proxyProbeUrl = probe.probedVia;
            if (exitIpKey) {
                proxyExitIpState?.activeExitIps?.set(exitIpKey, ownerKey);
                if (!proxyExitIpState?.usedExitIps?.has(exitIpKey)) {
                    proxyExitIpState?.usedExitIps?.set(exitIpKey, ownerKey);
                }
            }
            if (typeof proxyExitIpState?.onProbeSuccess === 'function') {
                proxyExitIpState.onProbeSuccess(pick, probe);
            }
            logTask(
                task.jobKey,
                `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理出口 IP 校验通过：${exitIpKey}${pick.proxyResourceLabel ? `（${pick.proxyResourceLabel}）` : ''}，耗时 ${probe.latencyMs}ms。`
            );
            return pick;
        }
        if (pick.proxy || !pick.proxyPoolSize || pick.unavailableReason !== 'busy_or_cooling') {
            return pick;
        }
        if (Date.now() - started >= MOTHER_BATCH_REGISTER_PROXY_WAIT_MS) {
            return pick;
        }
        if (!warnedWait) {
            warnedWait = true;
            logTask(task.jobKey, `${logPrefix ? `[${redactMotherBatchLog(logPrefix)}] ` : ''}注册代理池暂无未占用代理，等待释放后继续。`, 'warn');
        }
        await sleep(3000);
    }
}

async function releaseMotherBatchRegisterProxy(proxyPick) {
    const resourceKey = String(proxyPick?.proxyResourceKey || '').trim();
    if (!resourceKey) {
        return;
    }
    await store.releaseActiveProxy({
        resourceType: 'register_proxy',
        resourceKey
    }).catch(() => { });
}

async function recordMotherBatchRegisterProxyOutcome(proxyPick, outcome, reason = '', options = {}) {
    const resourceKey = String(proxyPick?.proxyResourceKey || '').trim();
    if (!resourceKey) {
        return;
    }
    const cooldownMs = Number.isFinite(Number(options?.cooldownMs))
        ? Math.max(0, Number(options.cooldownMs))
        : (outcome === 'failure' ? MOTHER_BATCH_REGISTER_PROXY_FAILURE_COOLDOWN_MINUTES * 60 * 1000 : 0);
    const scoreDelta = Number.isFinite(Number(options?.scoreDelta))
        ? Number(options.scoreDelta)
        : (outcome === 'failure' ? -20 : 5);
    await store.recordRuntimeResourceOutcome({
        resourceType: 'register_proxy',
        resourceKey,
        resourceLabel: proxyPick.proxyResourceLabel || '',
        outcome,
        reason,
        cooldownMs: outcome === 'failure' ? cooldownMs : 0,
        scoreDelta
    }).catch(() => { });
}

async function startMotherBatchRegisterTask(options = {}) {
    const mode = normalizeMotherBatchRegisterMode(options.mode);
    const continuousPoolEmailIds = mode === 'continuous'
        ? await store.listMotherBatchRegisterAvailablePoolEmailIds(100000)
        : [];
    const continuousPoolEmailIdSet = new Set(continuousPoolEmailIds.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0));
    const targetCount = mode === 'continuous'
        ? continuousPoolEmailIdSet.size
        : Math.max(1, Math.min(Number(options.count) || 1, MOTHER_BATCH_REGISTER_MAX_COUNT));
    const concurrency = normalizeMotherBatchRegisterConcurrency(options.concurrency);
    const autoAcquireEmailApi = mode === 'auto' && (options.autoAcquireEmailApi === true || String(options.autoAcquireEmailApi || '').trim() === '1');
    const autoAcquireEmailApiProvider = normalizeMotherBatchAutoEmailApiProvider(options.autoAcquireEmailApiProvider || options.emailApiProvider || 'smsbower');
    const enableMfa = normalizeMotherBatchEnableMfa(options.enableMfa);
    const requestedRegistrationMode = String(options.registrationMode || options.motherBatchRegistrationMode || '').trim().toLowerCase();
    const registrationModeDefault = String(requestedRegistrationMode || process.env.MOTHER_BATCH_REGISTRATION_MODE || process.env.PPLUS_MOTHER_BATCH_REGISTRATION_MODE || process.env.REGISTRATION_MODE || 'browser');
    const registrationModeConfig = requestedRegistrationMode || await store.getAppConfigValue('mother_batch_registration_mode', registrationModeDefault).catch(() => registrationModeDefault);
    const registrationMode = String(registrationModeConfig || '').trim().toLowerCase() === 'http' ? 'http' : 'browser';
    const registerFlowText = enableMfa ? '基础注册 + 可选 MFA 验登' : '基础注册（不添加 MFA）';
    const maxAttempts = mode === 'continuous'
        ? targetCount
        : Math.max(targetCount, targetCount + MOTHER_BATCH_REGISTER_MAX_EXTRA_ATTEMPTS);
    const task = await store.createTaskLog({
        tokenPreview: 'MOTHER_BATCH_REGISTER',
        cdkCode: `MOTHER_BATCH_REGISTER:${mode === 'continuous' ? 'C' : 'A'}:${targetCount || 0}:W${concurrency}`,
        status: 'running',
        message: `母号批量注册任务准备启动（${registerFlowText} · ${registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}）`,
        progress: 1
    });

    let aborted = false;
    let attemptCount = 0;
    let successCount = 0;
    let weeklyMarkedCount = 0;
    let monthlyIgnoredCount = 0;
    let failedCount = 0;
    let registeredUnverifiedCount = 0;
    let registerOnlyCount = 0;
    let unknownAccountCount = 0;
    let activeCount = 0;
    let noMoreSlots = false;
    let codeResourceWaitCount = 0;
    let dbTransientRetryCount = 0;
    let apiAutoAcquireAttemptCount = 0;
    let apiAutoAcquireSuccessCount = 0;
    let apiAutoAcquireImportedCount = 0;
    let apiAutoAcquireErrorCount = 0;
    let apiAutoAcquireInFlight = null;
    let proxyFailureRetryCount = 0;
    let proxyUnavailableWaitCount = 0;
    let proxyInfrastructureFailureCount = 0;
    let proxyIpProbeSuccessCount = 0;
    let proxyIpProbeFailureCount = 0;
    let proxyDuplicateExitIpSkipCount = 0;
    let proxyExitIpCooldownSkipCount = 0;
    let emailApiRateLimitSkipCount = 0;
    let consecutiveFailureCount = 0;
    let consecutiveFailureExcludedCount = 0;
    let smsbowerCodeLimitExcludedCount = 0;
    let consecutiveFailureStop = false;
    let lastError = '';
    const results = [];
    const skippedIds = new Set();
    const activeChildren = new Set();
    const activeSlots = new Map();
    const usedProxyExitIps = new Map();
    const activeProxyExitIps = new Map();
    const coolingProxyExitIps = new Map();
    const taskStartedAtMs = Date.now();
    const motherBatchOutcomeEvents = [];
    const recordMotherBatchOutcome = (type, extra = {}) => {
        const now = Date.now();
        motherBatchOutcomeEvents.push({
            type: String(type || '').trim(),
            ts: now,
            email: String(extra.email || '').trim().slice(0, 255),
            detail: String(extra.detail || '').trim().slice(0, 120)
        });
        const keepAfter = now - 24 * 60 * 60 * 1000;
        while (motherBatchOutcomeEvents.length && Number(motherBatchOutcomeEvents[0].ts || 0) < keepAfter) {
            motherBatchOutcomeEvents.shift();
        }
    };
    const roundOne = (value) => Math.round(Number(value || 0) * 10) / 10;
    const calcRate = (success, failed) => {
        const total = Math.max(0, Number(success || 0) + Number(failed || 0));
        return total > 0 ? roundOne((Number(success || 0) / total) * 100) : null;
    };
    const getMotherBatchRegisteredCompletionCount = () => successCount + registeredUnverifiedCount + registerOnlyCount + unknownAccountCount;
    const getMotherBatchProcessedCompletionCount = () => successCount + failedCount + registeredUnverifiedCount + registerOnlyCount + unknownAccountCount;
    const buildMotherBatchStats = () => {
        const now = Date.now();
        const cutoff = now - 60 * 60 * 1000;
        const recent = motherBatchOutcomeEvents.filter((item) => Number(item.ts || 0) >= cutoff);
        const countType = (items, type) => items.filter((item) => item.type === type).length;
        const success1h = countType(recent, 'success');
        const failed1h = countType(recent, 'failure');
        const registeredUnverified1h = countType(recent, 'registered_unverified');
        const registerOnly1h = countType(recent, 'register_only');
        const unknownAccount1h = countType(recent, 'unknown_account');
        const proxySkipped1h = countType(recent, 'proxy_skipped');
        const completed1h = success1h + failed1h + registeredUnverified1h + registerOnly1h + unknownAccount1h;
        const totalCompleted = successCount + failedCount + registeredUnverifiedCount + registerOnlyCount + unknownAccountCount;
        const elapsedSeconds = Math.max(0, Math.floor((now - taskStartedAtMs) / 1000));
        const elapsedHours = Math.max(1 / 3600, elapsedSeconds / 3600);
        return {
            startedAt: new Date(taskStartedAtMs).toISOString(),
            updatedAt: new Date(now).toISOString(),
            elapsedSeconds,
            total: {
                target: targetCount,
                maxAttempts,
                attempted: attemptCount,
                completed: totalCompleted,
                success: successCount,
                failed: failedCount,
                registeredUnverified: registeredUnverifiedCount,
                registerOnly: registerOnlyCount,
                unknownAccount: unknownAccountCount,
                active: activeCount,
                successRate: calcRate(successCount, failedCount),
                avgCompletedPerHour: roundOne(totalCompleted / elapsedHours),
                avgSuccessPerHour: roundOne(successCount / elapsedHours)
            },
            lastHour: {
                success: success1h,
                failed: failed1h,
                registeredUnverified: registeredUnverified1h,
                registerOnly: registerOnly1h,
                unknownAccount: unknownAccount1h,
                completed: completed1h,
                successRate: calcRate(success1h, failed1h),
                proxySkipped: proxySkipped1h,
                completedPerHour: completed1h,
                successPerHour: success1h
            },
            proxy: {
                infrastructureFailure: proxyInfrastructureFailureCount,
                retry: proxyFailureRetryCount,
                unavailableWait: proxyUnavailableWaitCount,
                probeSuccess: proxyIpProbeSuccessCount,
                probeFailure: proxyIpProbeFailureCount,
                exitIpCooldownSkip: proxyExitIpCooldownSkipCount,
                emailApiRateLimitSkip: emailApiRateLimitSkipCount
            },
            recentEvents: motherBatchOutcomeEvents.slice(-10).map((item) => ({
                ...item,
                at: new Date(Number(item.ts || 0)).toISOString()
            }))
        };
    };
    const buildSummary = () => ({
        kind: 'mother_batch_register',
        mode,
        targetCount,
        currentPoolCount: mode === 'continuous' ? continuousPoolEmailIdSet.size : null,
        concurrency,
        maxAttempts,
        enableMfa,
        registerFlowText,
        registrationMode,
        autoAcquireEmailApi,
        autoAcquireEmailApiProvider,
        apiAutoAcquireAttemptCount,
        apiAutoAcquireSuccessCount,
        apiAutoAcquireImportedCount,
        apiAutoAcquireErrorCount,
        proxyFailureRetryCount,
        proxyUnavailableWaitCount,
        proxyInfrastructureFailureCount,
        proxyIpProbeEnabled: MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_ENABLED,
        proxyIpProbeSuccessCount,
        proxyIpProbeFailureCount,
        proxyDuplicateExitIpSkipCount,
        proxyExitIpCooldownSkipCount,
        emailApiRateLimitSkipCount,
        usedProxyExitIpCount: usedProxyExitIps.size,
        activeProxyExitIpCount: activeProxyExitIps.size,
        coolingProxyExitIpCount: (() => {
            pruneMotherBatchProxyExitIpCooldowns(coolingProxyExitIps);
            return coolingProxyExitIps.size;
        })(),
        proxyExitIpCooldownMs: MOTHER_BATCH_REGISTER_PROXY_EXIT_IP_FAILURE_COOLDOWN_MS,
        proxyExitIpCooldownPolicy: 'failure_only_5m',
        maxProxyRetries: MOTHER_BATCH_REGISTER_MAX_PROXY_RETRIES,
        attemptCount,
        successCount,
        weeklyMarkedCount,
        monthlyIgnoredCount,
        failedCount,
        registeredUnverifiedCount,
        registerOnlyCount,
        unknownAccountCount,
        consecutiveFailureCount,
        consecutiveFailureExcludedCount,
        smsbowerCodeLimitExcludedCount,
        maxConsecutiveFailures: MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES,
        consecutiveFailureStop,
        activeCount,
        noMoreSlots,
        codeResourceWaitCount,
        dbTransientRetryCount,
        dbTransientReserveRetryCount: dbTransientRetryCount,
        lastError,
        aborted,
        stats: buildMotherBatchStats(),
        activeSlots: Array.from(activeSlots.values()),
        results
    });
    const updateProgress = async (message, progress = null, status = 'running') => {
        const computed = progress == null
            ? (mode === 'continuous'
                ? (targetCount > 0
                    ? Math.max(1, Math.min(99, Math.round((getMotherBatchProcessedCompletionCount() / targetCount) * 100)))
                    : 100)
                : Math.max(1, Math.min(99, Math.round((getMotherBatchRegisteredCompletionCount() / targetCount) * 100))))
            : progress;
        const summary = buildSummary();
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        await store.updateTaskLog(task.jobKey, {
            status,
            message: String(message || '').slice(0, 255),
            progress: computed,
            rawOutput: JSON.stringify(summary)
        }).catch(() => { });
        broadcastToTask(task.jobKey, {
            jobKey: task.jobKey,
            status,
            message,
            progress: computed,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    };
    const runMotherBatchDbOperationWithRetry = async (label, operation, retryOptions = {}) => {
        const attempts = Math.max(1, Math.min(5, Number(retryOptions.attempts || 3) || 3));
        const retryDelayMs = Math.max(250, Math.min(5000, Number(retryOptions.delayMs || 1000) || 1000));
        for (let dbTry = 1; dbTry <= attempts; dbTry += 1) {
            try {
                return await operation();
            } catch (error) {
                if (!isMotherBatchRegisterDbTransientError(error) || aborted || dbTry >= attempts) {
                    throw error;
                }
                dbTransientRetryCount += 1;
                lastError = error.message || String(error || '');
                logTask(
                    task.jobKey,
                    `${label} 被 MySQL 中断，${retryDelayMs}ms 后重试（${dbTry}/${attempts}）：${lastError}`,
                    'warn'
                );
                await updateProgress(`${label} 被 MySQL 中断，正在重试（${dbTry}/${attempts}，不会停止任务）`);
                await sleep(retryDelayMs);
            }
        }
        return null;
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        for (const child of Array.from(activeChildren)) {
            try {
                child.kill('SIGTERM');
            } catch (_) { }
        }
    });

    activeMotherBatchRegisterJob = {
        jobKey: task.jobKey,
        stop: () => {
            aborted = true;
            requestAdminGenerationStop(task.jobKey);
        }
    };

    (async () => {
        const acquireTicket = () => {
            if (aborted || noMoreSlots) {
                return false;
            }
            if (mode === 'continuous') {
                if (targetCount <= 0 || getMotherBatchProcessedCompletionCount() + activeCount >= targetCount) {
                    noMoreSlots = true;
                    return false;
                }
            } else {
                if (getMotherBatchRegisteredCompletionCount() >= targetCount || getMotherBatchRegisteredCompletionCount() + activeCount >= targetCount) {
                    return false;
                }
                if (attemptCount + activeCount >= maxAttempts) {
                    noMoreSlots = true;
                    return false;
                }
            }
            activeCount += 1;
            return true;
        };
        const releaseTicket = () => {
            activeCount = Math.max(0, activeCount - 1);
        };

        const autoAcquireOneEmailFromApi = async (workerIndex) => {
            if (!autoAcquireEmailApi) {
                return null;
            }
            if (apiAutoAcquireAttemptCount >= maxAttempts) {
                throw new Error(`自动请求邮箱次数已达上限 ${maxAttempts}`);
            }
            if (apiAutoAcquireInFlight) {
                await updateProgress(`worker ${workerIndex} 等待其他线程完成邮箱 API 自动补充`);
                return apiAutoAcquireInFlight;
            }
            apiAutoAcquireAttemptCount += 1;
            const attemptNo = apiAutoAcquireAttemptCount;
            const providerLabel = formatMotherBatchAutoEmailApiProvider(autoAcquireEmailApiProvider);
            await updateProgress(`邮箱池不足，正在通过 ${providerLabel} 自动请求第 ${attemptNo} 个新邮箱（每次 1 个）`);
            apiAutoAcquireInFlight = (async () => {
                try {
                    const acquired = await acquireOnePoolEmailFromConfiguredApi(autoAcquireEmailApiProvider);
                    apiAutoAcquireSuccessCount += 1;
                    apiAutoAcquireImportedCount += Number(acquired?.importResult?.imported || 0)
                        + Number(acquired?.importResult?.childrenCreated || 0);
                    const email = String(acquired?.activations?.[0]?.email || '').trim();
                    logTask(task.jobKey, `邮箱池不足，${acquired.providerLabel || providerLabel} 已自动请求 1 个邮箱${email ? ` ${email}` : ''}，导入母邮箱 ${Number(acquired?.importResult?.imported || 0)}，分裂 ${Number(acquired?.importResult?.childrenCreated || 0)}`);
                    await updateProgress(`${acquired.providerLabel || providerLabel} 已自动补充 1 个邮箱${email ? `：${email}` : ''}，继续注册`);
                    return acquired;
                } catch (error) {
                    apiAutoAcquireErrorCount += 1;
                    throw error;
                } finally {
                    apiAutoAcquireInFlight = null;
                }
            })();
            return apiAutoAcquireInFlight;
        };

        const unclaimProxyExitIp = (proxyPick) => {
            const exitIpKey = normalizeMotherBatchProxyExitIp(proxyPick?.proxyExitIpKey || proxyPick?.proxyExitIp || '');
            if (!exitIpKey) {
                return;
            }
            activeProxyExitIps.delete(exitIpKey);
        };

        const processSlot = async (slot, workerIndex, attemptNo) => {
            const checkpointPassword = String(slot.motherPassword || '').trim();
            const password = isMotherBatchRandomPassword(checkpointPassword)
                ? checkpointPassword
                : generateSafeAccountPassword(12);
            const activeSlotKey = Number(slot.id || 0) || `${workerIndex}:${attemptNo}`;
            activeSlots.set(activeSlotKey, {
                id: Number(slot.id || 0),
                email: slot.email,
                workerIndex,
                attemptNo,
                startedAt: new Date().toISOString()
            });
            await updateProgress(`并发 ${concurrency} · worker ${workerIndex} 正在注册母号 ${slot.email} (${attemptNo}) · ${enableMfa ? '含 MFA 验登' : '不添加 MFA'}`);
            try {
                let result = null;
                let passwordBeforeOtpNewIpRetryUsed = false;
                const excludedProxyKeys = new Set();
                for (let proxyTry = 1; ; proxyTry += 1) {
                    const logPrefix = `W${workerIndex} ${slot.email}${proxyTry > 1 ? ` P${proxyTry}` : ''}`;
                    const proxyPick = await reserveMotherBatchRegisterProxyForSlot({
                        task,
                        ownerKey: `${task.jobKey}:W${workerIndex}:${slot.id || slot.email}:P${proxyTry}`,
                        excludedKeys: [...excludedProxyKeys],
                        logPrefix,
                        proxyExitIpState: {
                            usedExitIps: usedProxyExitIps,
                            activeExitIps: activeProxyExitIps,
                            cooldownExitIps: coolingProxyExitIps,
                            onProbeSuccess: () => { proxyIpProbeSuccessCount += 1; },
                            onProbeFailure: () => { proxyIpProbeFailureCount += 1; },
                            onDuplicateExitIp: () => { proxyDuplicateExitIpSkipCount += 1; },
                            onExitIpCooldownSkip: () => {
                                proxyDuplicateExitIpSkipCount += 1;
                                proxyExitIpCooldownSkipCount += 1;
                            }
                        }
                    });
                    if (!proxyPick.proxy && proxyPick.proxyPoolSize > 0) {
                        proxyUnavailableWaitCount += 1;
                        const reasonText = proxyPick.unavailableReason === 'busy_or_cooling'
                            ? '暂无未占用或未冷却的注册代理'
                            : (proxyPick.unavailableReason === 'active_exit_ip'
                                ? '注册代理出口 IP 正在使用中'
                                : (proxyPick.unavailableReason === 'cooling_exit_ip'
                                    ? '注册代理出口 IP 注册失败后仍在 5 分钟冷却中'
                                : (proxyPick.unavailableReason === 'probe_failed'
                                    ? '注册代理出口 IP 探测均失败'
                                    : `注册代理不可用：${proxyPick.unavailableReason || 'unknown'}`)));
                        throw new Error(`NO_AVAILABLE_REGISTER_PROXY ${reasonText}`);
                    }
                    try {
                        result = await runMotherBatchRegisterSingle({
                            task,
                            slot,
                            password,
                            enableMfa,
                            allowRegisterOnlyOtpFallback: false,
                            onStop: () => { aborted = true; },
                            childSet: activeChildren,
                            logPrefix,
                            registerProxyPick: proxyPick,
                            registrationMode
                        });
                        await recordMotherBatchRegisterProxyOutcome(proxyPick, 'success', 'mother_batch_register_success');
                        unclaimProxyExitIp(proxyPick);
                        await releaseMotherBatchRegisterProxy(proxyPick);
                        break;
                    } catch (error) {
                        const alreadyExistsFailure = isMotherBatchUserAlreadyExistsFailure(error);
                        const passwordBeforeOtpNewIpRetryFailure = !alreadyExistsFailure
                            && Boolean(proxyPick?.proxy)
                            && isMotherBatchRegisterPasswordBeforeOtpNewIpRetryFailure(error);
                        const passwordBeforeOtpShouldSwitchProxy = passwordBeforeOtpNewIpRetryFailure && !passwordBeforeOtpNewIpRetryUsed;
                        const passwordBeforeOtpRetryExhausted = passwordBeforeOtpNewIpRetryFailure && passwordBeforeOtpNewIpRetryUsed;
                        if (passwordBeforeOtpRetryExhausted && error.result && typeof error.result === 'object') {
                            error.result.passwordRequiredCleanRetryAlreadyRetriedWithNewProxy = true;
                            error.result.failureCategory = 'password_before_email_otp_new_proxy_retry_exhausted';
                            error.result.message = 'HTTP 注册密码分支未确认：已换新代理/IP和全新 storage 环境重试 1 次仍失败。';
                            error.result.errorCode = error.result.errorCode || 'password_before_email_otp_required';
                            error.result.stage = error.result.stage || 'submit_password_before_email_otp';
                        }
                        const genericProxyFailure = !passwordBeforeOtpNewIpRetryFailure && isMotherBatchRegisterProxyFailure(error);
                        const shouldSwitchProxy = !alreadyExistsFailure && Boolean(proxyPick?.proxy) && (passwordBeforeOtpShouldSwitchProxy || genericProxyFailure);
                        const checkpoint = await checkpointMotherBatchPartialResult({
                            task,
                            slot,
                            partialResult: error.result,
                            fallbackPassword: password,
                            reason: passwordBeforeOtpShouldSwitchProxy ? 'password_before_email_otp_new_ip_retry' : (shouldSwitchProxy ? 'proxy_failure_before_retry' : 'single_failure')
                        });
                        if (shouldSwitchProxy) {
                            if (passwordBeforeOtpShouldSwitchProxy) {
                                passwordBeforeOtpNewIpRetryUsed = true;
                            }
                            const proxyKey = String(proxyPick.proxyResourceKey || '').trim();
                            if (proxyKey) {
                                excludedProxyKeys.add(proxyKey);
                            }
                            await recordMotherBatchRegisterProxyOutcome(
                                proxyPick,
                                'failure',
                                (passwordBeforeOtpShouldSwitchProxy
                                    ? 'password_before_email_otp_new_ip_retry'
                                    : String(error.message || error || '')).slice(0, 180),
                                passwordBeforeOtpShouldSwitchProxy
                                    ? { cooldownMs: 0, scoreDelta: -5 }
                                    : {}
                            );
                            const exitIpFailureCooldown = cooldownMotherBatchProxyExitIpAfterFailure(
                                proxyPick,
                                coolingProxyExitIps,
                                String(error.message || error || '')
                            );
                            unclaimProxyExitIp(proxyPick);
                            await releaseMotherBatchRegisterProxy(proxyPick);
                            const maxProxyTries = Math.max(1, Math.min(
                                Number(proxyPick.proxyPoolSize || 1) || 1,
                                MOTHER_BATCH_REGISTER_MAX_PROXY_RETRIES + 1
                            ));
                            if (!aborted && proxyTry < maxProxyTries && excludedProxyKeys.size < Number(proxyPick.proxyPoolSize || 0)) {
                                proxyFailureRetryCount += 1;
                                const cooledText = exitIpFailureCooldown?.exitIpKey
                                    ? `已冷却失败出口 IP ${exitIpFailureCooldown.exitIpKey} 5 分钟`
                                    : '已冷却当前代理 5 分钟';
                                const switchMessage = passwordBeforeOtpShouldSwitchProxy
                                    ? `母号注册密码页分支异常 W${workerIndex} ${slot.email}：${cooledText}，换新代理/IP和全新 storage 环境重试一次（${proxyTry}/${maxProxyTries - 1}）`
                                    : `母号注册代理失效 W${workerIndex} ${slot.email}：${cooledText}，切换代理池未占用代理重新注册（${proxyTry}/${maxProxyTries - 1}）`;
                                logTask(task.jobKey, `${switchMessage}；错误：${String(error.message || error || '').slice(0, 160)}`, 'warn');
                                await updateProgress(switchMessage);
                                continue;
                            }
                        } else {
                            unclaimProxyExitIp(proxyPick);
                            await releaseMotherBatchRegisterProxy(proxyPick);
                        }
                        throw error;
                    }
                }
                if (isMotherBatchRegisterOnlyResult(result)) {
                    const registerOnlyReason = String(result.registerOnlyReason || result.partialSuccessCode || '').trim();
                    await runMotherBatchDbOperationWithRetry(`标记仅注册账号 ${slot.email}`, () => store.markPoolEmailRegisterOnlyResult({
                        id: slot.id,
                        email: slot.email,
                        codeUrl: slot.password,
                        storageStatePath: result.storageStatePath || '',
                        sessionArtifactPath: result.sessionArtifactPath || '',
                        tracePath: result.otpOnlyTracePath || result.tracePath || '',
                        reason: registerOnlyReason
                    }));
                    registerOnlyCount += 1;
                    consecutiveFailureCount = 0;
                    recordMotherBatchOutcome('register_only', { email: slot.email, detail: registerOnlyReason || 'otp_only' });
                    skippedIds.add(Number(slot.id));
                    slot.registered = true;
                    results.push({
                        email: slot.email,
                        enableMfa,
                        registerOnly: true,
                        registrationCompleted: true,
                        reason: registerOnlyReason,
                        resultPath: result.resultPath || ''
                    });
                    const registerOnlyText = `，已通过直接 OTP 完成仅注册并下放“仅注册号池”，不计入邮箱失败/连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`;
                    logTask(task.jobKey, `母号仅注册完成 W${workerIndex} ${slot.email}: ${registerOnlyReason || 'otp_only'}${registerOnlyText}`, 'warn');
                    await updateProgress(`母号仅注册完成 ${slot.email}${registerOnlyText}`);
                    return;
                }
                const finalPassword = String(result.password || password || '').trim();
                if (!isMotherBatchRandomPassword(finalPassword)) {
                    throw new Error('母号注册未使用 12 位随机字母+数字密码，拒绝标记成功');
                }
                if (!result.registrationCompleted) {
                    throw new Error('母号注册流程未到“输入验证码注册/注册完毕”，拒绝标记成功');
                }
                if (!result.passwordSetBeforeMfa || !(result.registerPasswordVerified || result.passwordAddedViaSecurity)) {
                    throw new Error(enableMfa
                        ? '母号注册未在开启 MFA 前完成密码设置，拒绝标记成功'
                        : '母号注册未完成 12 位随机密码设置，拒绝标记成功');
                }
                const finalMfaLink = String(result.mfaLink || '').trim();
                const finalLoginVerified = enableMfa ? Boolean(result.freshLoginVerified) : false;
                if (enableMfa && !finalLoginVerified) {
                    throw new Error('母号注册已勾选 MFA，但未通过全新登录态的随机密码+MFA 验证，拒绝标记成功');
                }
                if (enableMfa && !finalMfaLink) {
                    throw new Error('母号注册已勾选 MFA，但未保存可用 MFA 链接，拒绝标记成功');
                }
                const marked = enableMfa && Boolean(result.usageLimitMarked);
                // 未开启 Codex analytics 用量判断时 usageLimitType 为空；成功 MFA 验登账号
                // 默认按 monthly 下放到月限号池，只有明确 weekly/marked 才进周限号池。
                const rawLimitType = enableMfa ? String(result.usageLimitType || '').trim().toLowerCase() : '';
                const limitType = enableMfa ? (rawLimitType || (finalLoginVerified && !marked ? 'monthly' : '')) : '';
                await runMotherBatchDbOperationWithRetry(`标记母号成功 ${slot.email}`, () => store.markPoolEmailMotherBatchResult({
                    id: slot.id,
                    email: slot.email,
                    password: finalPassword,
                    mfaLink: finalMfaLink,
                    loginVerified: finalLoginVerified,
                    usageLimitType: limitType,
                    usageLimitMarked: marked
                }));
                successCount += 1;
                recordMotherBatchOutcome('success', { email: slot.email, detail: limitType || (enableMfa ? 'mfa_verified' : 'base_registered') });
                consecutiveFailureCount = 0;
                if (marked || limitType === 'weekly') {
                    weeklyMarkedCount += 1;
                } else if (limitType === 'monthly') {
                    monthlyIgnoredCount += 1;
                }
                results.push({
                    email: slot.email,
                    password: finalPassword,
                    mfaLink: finalMfaLink,
                    enableMfa,
                    loginVerified: finalLoginVerified,
                    usageLimitType: limitType,
                    usageLimitMarked: marked,
                    resultPath: result.resultPath || ''
                });
                await updateProgress(
                    enableMfa
                        ? `母号注册成功 ${slot.email} · MFA 已验证${limitType ? ` · ${limitType}` : ''}${marked ? ' · 已标记 weekly' : ' · 未标记'}`
                        : `母号注册成功 ${slot.email} · 已完成邮箱验证码注册和随机密码设置 · 未添加 MFA`,
                    null
                );
            } catch (error) {
                if (aborted) {
                    skippedIds.add(Number(slot.id));
                    await store.releasePoolEmailReservation(slot.id).catch(() => { });
                    logTask(task.jobKey, `母号注册已停止 W${workerIndex} ${slot.email}: ${error.message || String(error || '')}`, 'warn');
                    await updateProgress(`母号注册已停止 ${slot.email}`);
                    return;
                }
                lastError = error.message || String(error || '');
                await checkpointMotherBatchPartialResult({
                    task,
                    slot,
                    partialResult: error.result,
                    fallbackPassword: password,
                    reason: 'final_failure'
                });
                if (isMotherBatchRegisteredButUnverifiedResult(error.result, password, { enableMfa })) {
                    const unverifiedResult = error.result || {};
                    const finalPassword = String(unverifiedResult.password || password || '').trim();
                    const finalMfaLink = String(unverifiedResult.mfaLink || unverifiedResult.mfa_link || '').trim();
                    await runMotherBatchDbOperationWithRetry(`标记母号注册完成但未验登 ${slot.email}`, () => store.markPoolEmailMotherBatchResult({
                        id: slot.id,
                        email: slot.email,
                        password: finalPassword,
                        mfaLink: finalMfaLink,
                        loginVerified: false,
                        usageLimitType: '',
                        usageLimitMarked: false
                    }));
                    registeredUnverifiedCount += 1;
                    consecutiveFailureCount = 0;
                    recordMotherBatchOutcome('registered_unverified', { email: slot.email, detail: 'fresh_login_failed' });
                    skippedIds.add(Number(slot.id));
                    slot.registered = true;
                    slot.motherPassword = finalPassword;
                    slot.motherMfaLink = finalMfaLink;
                    slot.motherLoginVerified = false;
                    results.push({
                        email: slot.email,
                        password: finalPassword,
                        mfaLink: finalMfaLink,
                        enableMfa: true,
                        loginVerified: false,
                        registeredUnverified: true,
                        error: lastError,
                        resultPath: unverifiedResult.resultPath || error.resultPath || ''
                    });
                    const unverifiedText = `，注册/MFA 已完成但全新登录验登失败，已归类为“未验登”，不计入邮箱失败/连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`;
                    logTask(
                        task.jobKey,
                        `母号注册完成但未验登 W${workerIndex} ${slot.email}: ${lastError}${unverifiedText}`,
                        'warn'
                    );
                    await updateProgress(`母号注册完成但未验登 ${slot.email}: ${lastError}${unverifiedText}`);
                    if (mode !== 'continuous' && attemptCount >= maxAttempts && getMotherBatchRegisteredCompletionCount() < targetCount) {
                        noMoreSlots = true;
                    }
                    return;
                }
                if (isMotherBatchUserAlreadyExistsFailure(error)) {
                    const alreadyExistsResult = error.result || {};
                    failedCount += 1;
                    consecutiveFailureCount += 1;
                    recordMotherBatchOutcome('failure', { email: slot.email, detail: 'user_already_exists' });
                    skippedIds.add(Number(slot.id));
                    const failureMark = await runMotherBatchDbOperationWithRetry(`标记已注册邮箱永久失败 ${slot.email}`, () => store.markPoolEmailMotherBatchFailure({
                        id: slot.id,
                        error: lastError,
                        permanent: true,
                        noCooldown: true
                    })).catch(async () => {
                        await store.releasePoolEmailReservation(slot.id).catch(() => { });
                        return { cooldownMinutes: 0, permanent: true };
                    });
                    results.push({
                        email: slot.email,
                        enableMfa,
                        userAlreadyExists: true,
                        permanentFailure: true,
                        error: lastError,
                        resultPath: alreadyExistsResult.resultPath || error.resultPath || ''
                    });
                    const alreadyExistsText = `，OpenAI 返回 user_already_exists，已标记为注册失败且不再自动注册（无冷却、不回流候选），连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}`;
                    logTask(task.jobKey, `母号注册失败 W${workerIndex} ${slot.email}: ${lastError}${alreadyExistsText}`, 'error');
                    await updateProgress(`母号注册失败 ${slot.email}: ${lastError}${alreadyExistsText}`);
                    if (consecutiveFailureCount >= MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES) {
                        consecutiveFailureStop = true;
                        aborted = true;
                        noMoreSlots = true;
                        const stopMessage = `母号注册连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES} 次，已停止本次注册进程；最后错误：${String(lastError || '').slice(0, 160)}`;
                        logTask(task.jobKey, stopMessage, 'error');
                        for (const child of Array.from(activeChildren)) {
                            try {
                                child.kill('SIGTERM');
                            } catch (_) { }
                        }
                        await updateProgress(stopMessage);
                    }
                    if (mode !== 'continuous' && attemptCount >= maxAttempts && getMotherBatchRegisteredCompletionCount() < targetCount) {
                        noMoreSlots = true;
                    }
                    return;
                }
                if (isMotherBatchRegisterProxyFailure(error)) {
                    proxyInfrastructureFailureCount += 1;
                    recordMotherBatchOutcome('proxy_skipped', { email: slot.email, detail: 'proxy_or_network_failure' });
                    skippedIds.add(Number(slot.id));
                    await store.releasePoolEmailReservation(slot.id).catch(() => { });
                    const proxyText = `，不计入邮箱注册失败/连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`;
                    logTask(
                        task.jobKey,
                        `母号注册代理/网络失败 W${workerIndex} ${slot.email}: ${lastError}${proxyText}`,
                        'warn'
                    );
                    await updateProgress(`母号注册代理/网络失败 ${slot.email}: ${lastError}${proxyText}`);
                    if (mode !== 'continuous' && attemptCount >= maxAttempts) {
                        noMoreSlots = true;
                    }
                    return;
                }
                if (isMotherBatchRegisterEmailApiRateLimitFailure(error)) {
                    emailApiRateLimitSkipCount += 1;
                    recordMotherBatchOutcome('email_api_rate_limited', { email: slot.email, detail: 'email_api_429' });
                    skippedIds.add(Number(slot.id));
                    await store.releasePoolEmailReservation(slot.id).catch(() => { });
                    const rateLimitText = `，真实邮箱/取码接口 429/请求过多，已跳过本邮箱并等待全局取码节流，不计入邮箱注册失败/连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`;
                    logTask(
                        task.jobKey,
                        `母号注册取码接口限流 W${workerIndex} ${slot.email}: ${lastError}${rateLimitText}`,
                        'warn'
                    );
                    await updateProgress(`母号注册取码接口限流 ${slot.email}: ${lastError}${rateLimitText}`);
                    if (mode !== 'continuous' && attemptCount >= maxAttempts) {
                        noMoreSlots = true;
                    }
                    return;
                }
                const excludedEmailOtpNoCodeFailure = isMotherBatchRegisterEmailOtpNoCodeFailure(error);
                const excludedSmsbowerCodeLimitFailure = isMotherBatchRegisterSmsbowerCodeLimitFailure(error);
                const excludedAddPasswordUnconfirmedFailure = isMotherBatchRegisterAddPasswordUnconfirmedFailure(error);
                const excludedFromConsecutiveFailure = excludedEmailOtpNoCodeFailure || excludedSmsbowerCodeLimitFailure || excludedAddPasswordUnconfirmedFailure;
                failedCount += 1;
                recordMotherBatchOutcome('failure', { email: slot.email, detail: lastError });
                if (excludedFromConsecutiveFailure) {
                    consecutiveFailureExcludedCount += 1;
                    if (excludedSmsbowerCodeLimitFailure) {
                        smsbowerCodeLimitExcludedCount += 1;
                    }
                } else {
                    consecutiveFailureCount += 1;
                }
                skippedIds.add(Number(slot.id));
                const failureMark = await runMotherBatchDbOperationWithRetry(`标记母号失败 ${slot.email}`, () => store.markPoolEmailMotherBatchFailure({
                    id: slot.id,
                    error: lastError
                })).catch(async () => {
                    await store.releasePoolEmailReservation(slot.id).catch(() => { });
                    return { cooldownMinutes: 0 };
                });
                const cooldownText = failureMark?.expiredDeleted
                    ? '，已超过 SMSBower 25 分钟有效期并自动删除'
                    : (failureMark?.cooldownMinutes
                        ? `，冷却 ${failureMark.cooldownMinutes} 分钟`
                        : '');
                const consecutiveText = excludedFromConsecutiveFailure
                    ? (excludedSmsbowerCodeLimitFailure
                        ? `，SMSBower 当前 mailId 已达收码上限，已跳过后续添加密码，不计入连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`
                        : (excludedAddPasswordUnconfirmedFailure
                            ? `，添加密码提交后状态未确认且验证码资源不足/不可复用，不重跑同邮箱且不计入连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`
                            : `，HTTP 注册三轮未收到邮箱验证码，不计入连续失败（当前连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}）`))
                    : `，连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES}`;
                logTask(task.jobKey, `母号注册失败 W${workerIndex} ${slot.email}: ${lastError}${cooldownText}${consecutiveText}`, 'error');
                await updateProgress(`母号注册失败 ${slot.email}: ${lastError}${cooldownText}${consecutiveText}`);
                if (!excludedFromConsecutiveFailure && consecutiveFailureCount >= MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES) {
                    consecutiveFailureStop = true;
                    aborted = true;
                    noMoreSlots = true;
                    const stopMessage = `母号注册连续失败 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES} 次，已停止本次注册进程；最后错误：${String(lastError || '').slice(0, 160)}`;
                    logTask(task.jobKey, stopMessage, 'error');
                    for (const child of Array.from(activeChildren)) {
                        try {
                            child.kill('SIGTERM');
                        } catch (_) { }
                    }
                    await updateProgress(stopMessage);
                    return;
                }
                if (mode !== 'continuous' && attemptCount >= maxAttempts) {
                    noMoreSlots = true;
                }
            } finally {
                activeSlots.delete(activeSlotKey);
            }
        };

        const worker = async (workerIndex) => {
            while (!aborted) {
                if (!acquireTicket()) {
                    return;
                }
                let slot = null;
                let released = false;
                try {
                    try {
                        slot = await store.reserveMotherBatchPoolEmail(
                            task.jobKey,
                            [...skippedIds],
                            mode === 'continuous' ? { allowedIds: [...continuousPoolEmailIdSet], onlyAllowed: true } : {}
                        );
                    } catch (error) {
                        if (isMotherBatchRegisterDbTransientError(error) && !aborted) {
                            dbTransientRetryCount += 1;
                            lastError = error.message || String(error || '');
                            logTask(
                                task.jobKey,
                                `worker ${workerIndex} 抢邮箱查询被 MySQL 中断，已忽略并重试：${lastError}`,
                                'warn'
                            );
                            await updateProgress(`worker ${workerIndex} 抢邮箱查询被 MySQL 中断，1 秒后重试（不会停止任务）`);
                            releaseTicket();
                            released = true;
                            await sleep(1000);
                            continue;
                        }
                        throw error;
                    }
                    if (!slot) {
                        if (autoAcquireEmailApi && mode === 'auto' && getMotherBatchRegisteredCompletionCount() < targetCount && !aborted) {
                            try {
                                await autoAcquireOneEmailFromApi(workerIndex);
                                releaseTicket();
                                released = true;
                                await sleep(500);
                                continue;
                            } catch (error) {
                                lastError = error.message || String(error || '');
                                logTask(task.jobKey, `邮箱池不足，自动请求邮箱失败: ${lastError}`, 'error');
                                await updateProgress(`邮箱池不足，自动请求邮箱失败：${lastError}`);
                                releaseTicket();
                                released = true;
                                noMoreSlots = true;
                                return;
                            }
                        }
                        const hasOtherActiveWorker = activeCount > 1;
                        releaseTicket();
                        released = true;
                        if (hasOtherActiveWorker && !aborted) {
                            codeResourceWaitCount += 1;
                            await updateProgress(`worker ${workerIndex} 暂无空闲接码资源，等待其他注册释放接码锁`);
                            await sleep(3000);
                            continue;
                        }
                        noMoreSlots = true;
                        return;
                    }
                    attemptCount += 1;
                    const attemptNo = attemptCount;
                    await processSlot(slot, workerIndex, attemptNo);
                } finally {
                    if (!released) {
                        releaseTicket();
                    }
                }
            }
        };

        try {
            await updateProgress(mode === 'continuous'
                ? `母号持续注册任务已启动，按当前邮箱池可用 ${targetCount} 个执行，并发 ${concurrency}，流程：${registerFlowText} · ${registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}`
                : `母号批量注册任务已启动，并发 ${concurrency}，流程：${registerFlowText} · ${registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}${autoAcquireEmailApi ? `，邮箱不足时自动通过 ${formatMotherBatchAutoEmailApiProvider(autoAcquireEmailApiProvider)} 每次请求 1 个新邮箱` : ''}`);
            await Promise.all(Array.from({ length: concurrency }, (_, index) => worker(index + 1)));
            const finalStatus = aborted || getMotherBatchRegisteredCompletionCount() <= 0 ? 'failed' : 'success';
            const proxyInfraText = proxyInfrastructureFailureCount
                ? `，代理/网络跳过 ${proxyInfrastructureFailureCount} 次（未计入邮箱失败）`
                : '';
            const emailApiRateLimitText = emailApiRateLimitSkipCount
                ? `，接码 API 限流跳过 ${emailApiRateLimitSkipCount} 次（未计入邮箱失败）`
                : '';
            const registeredUnverifiedText = registeredUnverifiedCount
                ? `，注册完成但未验登 ${registeredUnverifiedCount}`
                : '';
            const registerOnlyText = registerOnlyCount
                ? `，仅注册 ${registerOnlyCount}`
                : '';
            const unknownAccountText = unknownAccountCount
                ? `，未知号池 ${unknownAccountCount}`
                : '';
            const proxyIpProbeText = MOTHER_BATCH_REGISTER_PROXY_IP_PROBE_ENABLED
                ? `，代理IP校验 ${proxyIpProbeSuccessCount} 成功/${proxyIpProbeFailureCount} 失败，IP使用/冷却跳过 ${proxyExitIpCooldownSkipCount}`
                : '';
            const finalMessage = aborted
                ? (consecutiveFailureStop
                    ? `${mode === 'continuous' ? '母号持续注册' : '母号批量注册'}因连续 ${consecutiveFailureCount}/${MOTHER_BATCH_REGISTER_MAX_CONSECUTIVE_FAILURES} 次失败已停止：成功 ${successCount}${registeredUnverifiedText}${registerOnlyText}${unknownAccountText}，失败 ${failedCount}；最后错误：${String(lastError || '').slice(0, 120)}`
                    : `${mode === 'continuous' ? '母号持续注册' : '母号批量注册'}已停止：成功 ${successCount}${registeredUnverifiedText}${registerOnlyText}${unknownAccountText}，失败 ${failedCount}${proxyInfraText}${emailApiRateLimitText}${proxyIpProbeText}`)
                : (getMotherBatchRegisteredCompletionCount() > 0
                    ? `${mode === 'continuous' ? `母号持续注册完成：本次邮箱池 ${targetCount} 个，` : '母号批量注册完成：'}已验登成功 ${successCount}${registeredUnverifiedText}${registerOnlyText}${unknownAccountText}，失败 ${failedCount}，流程：${registerFlowText} · ${registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}${proxyInfraText}${emailApiRateLimitText}${proxyIpProbeText}${enableMfa ? `，weekly 标记 ${weeklyMarkedCount}，monthly 忽略 ${monthlyIgnoredCount}` : ''}${apiAutoAcquireAttemptCount ? `，自动请求邮箱 ${apiAutoAcquireSuccessCount}/${apiAutoAcquireAttemptCount}` : ''}`
                    : (failedCount > 0
                        ? `${mode === 'continuous' ? `母号持续注册完成：本次邮箱池 ${targetCount} 个，` : '母号批量注册完成：'}成功 0${registeredUnverifiedText}${registerOnlyText}${unknownAccountText}，失败 ${failedCount}${proxyInfraText}${emailApiRateLimitText}${proxyIpProbeText}，已对失败邮箱设置冷却${apiAutoAcquireAttemptCount ? `，自动请求邮箱 ${apiAutoAcquireSuccessCount}/${apiAutoAcquireAttemptCount}` : ''}；最后错误：${String(lastError || '').slice(0, 120)}`
                        : (proxyInfrastructureFailureCount > 0
                            ? `${mode === 'continuous' ? `母号持续注册完成：本次邮箱池 ${targetCount} 个，` : '母号批量注册完成：'}成功 0，代理/网络失败跳过 ${proxyInfrastructureFailureCount} 次，未计入邮箱失败${emailApiRateLimitText}${proxyIpProbeText}；最后错误：${String(lastError || '').slice(0, 120)}`
                            : (emailApiRateLimitSkipCount > 0
                                ? `${mode === 'continuous' ? `母号持续注册完成：本次邮箱池 ${targetCount} 个，` : '母号批量注册完成：'}成功 0，接码 API 限流跳过 ${emailApiRateLimitSkipCount} 次，未计入邮箱失败${proxyIpProbeText}；最后错误：${String(lastError || '').slice(0, 120)}`
                            : (lastError
                            ? `没有可用的邮箱 API 记录可用于母号批量注册；最后错误：${String(lastError || '').slice(0, 120)}`
                            : '没有可用的邮箱 API 记录可用于母号批量注册')))));
            await updateProgress(finalMessage, 100, finalStatus);
        } catch (error) {
            lastError = error.message || String(error || '');
            await updateProgress(`母号批量注册异常：${lastError}`, 100, 'failed');
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            if (activeMotherBatchRegisterJob?.jobKey === task.jobKey) {
                activeMotherBatchRegisterJob = null;
            }
        }
    })();

    return {
        task,
        mode,
        targetCount,
        concurrency,
        currentPoolCount: mode === 'continuous' ? continuousPoolEmailIdSet.size : null,
        enableMfa,
        registerFlowText,
        registrationMode,
        autoAcquireEmailApi,
        autoAcquireEmailApiProvider
    };
}

async function startMfaPendingCompletionTask(options = {}) {
    const requestedIds = Array.isArray(options.ids)
        ? Array.from(new Set(options.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
    const rows = await store.getMfaPendingAccountCredentials(requestedIds);
    const usableRows = rows.filter((row) => row && row.email);
    const targetCount = usableRows.length;
    if (!targetCount) {
        throw createAdminRouteError(400, '没有可处理的待补 MFA 账号；请确认选中的账号仍在待补 MFA 号池，且已保存账号密码');
    }
    const concurrency = Math.max(
        1,
        Math.min(
            10,
            Math.floor(Number(options.concurrency || 1) || 1),
            targetCount
        )
    );
    const task = await store.createTaskLog({
        tokenPreview: 'MFA_PENDING_COMPLETE',
        cdkCode: `MFA_PENDING_COMPLETE:${targetCount}:W${concurrency}`,
        status: 'running',
        message: `待补 MFA 任务准备启动（${targetCount} 个，并发 ${concurrency}）`,
        progress: 1
    });

    let aborted = false;
    let attemptCount = 0;
    let successCount = 0;
    let unverifiedCount = 0;
    let failedCount = 0;
    let activeCount = 0;
    let consecutiveFailureCount = 0;
    let maxConsecutiveFailures = Math.max(
        1,
        Math.min(100, Number(process.env.MFA_PENDING_MAX_CONSECUTIVE_FAILURES || 30) || 30)
    );
    let consecutiveFailureStop = false;
    let lastError = '';
    const results = [];
    const activeChildren = new Set();
    const activeSlots = new Map();
    const proxyState = {
        usedExitIps: new Map(),
        activeExitIps: new Map(),
        coolingExitIps: new Map()
    };
    const taskStartedAtMs = Date.now();

    const buildSummary = () => ({
        kind: 'mfa_pending_complete',
        targetCount,
        concurrency,
        attemptCount,
        successCount,
        unverifiedCount,
        failedCount,
        activeCount,
        consecutiveFailureCount,
        maxConsecutiveFailures,
        consecutiveFailureStop,
        aborted,
        lastError,
        stats: {
            elapsedSeconds: Math.max(0, Math.floor((Date.now() - taskStartedAtMs) / 1000)),
            total: {
                target: targetCount,
                attempted: attemptCount,
                completed: successCount + unverifiedCount + failedCount,
                success: successCount,
                unverified: unverifiedCount,
                failed: failedCount,
                active: activeCount
            },
            activeSlots: Array.from(activeSlots.values())
        },
        activeSlots: Array.from(activeSlots.values()),
        results
    });
    const updateProgress = async (message, progress = null, status = 'running') => {
        const completed = successCount + unverifiedCount + failedCount;
        const computed = progress == null
            ? (targetCount > 0 ? Math.max(1, Math.min(99, Math.round((completed / targetCount) * 100))) : 100)
            : progress;
        const summary = buildSummary();
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        await store.updateTaskLog(task.jobKey, {
            status,
            message: String(message || '').slice(0, 255),
            progress: computed,
            rawOutput: JSON.stringify(summary)
        }).catch(() => { });
        broadcastToTask(task.jobKey, {
            jobKey: task.jobKey,
            status,
            message,
            progress: computed,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    };
    const releaseProxyState = (proxyPick) => {
        const exitIpKey = normalizeMotherBatchProxyExitIp(proxyPick?.proxyExitIpKey || proxyPick?.proxyExitIp || '');
        if (exitIpKey) {
            proxyState.activeExitIps.delete(exitIpKey);
        }
    };
    const runOne = async (candidate, workerIndex) => {
        if (aborted) return;
        const pending = await store.reserveMfaPendingAccount(
            candidate.id,
            `${task.jobKey}:W${workerIndex}:${candidate.id}`
        );
        if (!pending) {
            return;
        }
        attemptCount += 1;
        activeCount += 1;
        const activeSlotKey = Number(pending.id || 0) || `${workerIndex}:${attemptCount}`;
        activeSlots.set(activeSlotKey, {
            id: pending.id,
            sourcePoolEmailId: pending.sourcePoolEmailId,
            email: pending.email,
            workerIndex,
            attemptNo: attemptCount,
            startedAt: new Date().toISOString(),
            flowStage: pending.flowStage || ''
        });
        await updateProgress(`worker ${workerIndex} 正在补全 ${pending.email}：${pending.flowStage === 'mfa_required' ? '添加 MFA 后验登' : '复用已有 MFA 验登'}`);
        let proxyPick = null;
        try {
            const accountPassword = String(pending.password || '').trim();
            if (!isMotherBatchRandomPassword(accountPassword)) {
                throw new Error('MFA_PENDING_PASSWORD_UNKNOWN 当前账号没有可验证的 12 位账号密码，暂不自动处理');
            }
            proxyPick = await reserveMotherBatchRegisterProxyForSlot({
                task,
                ownerKey: `${task.jobKey}:W${workerIndex}:${pending.id}`,
                logPrefix: `MFA W${workerIndex} ${pending.email}`,
                proxyExitIpState: {
                    usedExitIps: proxyState.usedExitIps,
                    activeExitIps: proxyState.activeExitIps,
                    cooldownExitIps: proxyState.coolingExitIps
                }
            });
            if (!proxyPick.proxy && proxyPick.proxyPoolSize > 0) {
                throw new Error(`NO_AVAILABLE_REGISTER_PROXY ${proxyPick.unavailableReason || '注册代理池暂无可用代理'}`);
            }
            const result = await runMotherBatchRegisterSingle({
                task,
                slot: {
                    id: pending.sourcePoolEmailId || pending.id,
                    email: pending.email,
                    password: pending.codeUrl,
                    registered: true,
                    motherPassword: accountPassword,
                    motherMfaLink: pending.mfaLink,
                    motherLoginVerified: pending.loginVerified
                },
                password: accountPassword,
                enableMfa: true,
                resumeExisting: true,
                flowLabel: '待补 MFA',
                childSet: activeChildren,
                logPrefix: `MFA W${workerIndex} ${pending.email}`,
                registerProxyPick: proxyPick,
                onStop: () => { aborted = true; }
            });
            const finalPassword = String(result.password || accountPassword).trim();
            const finalMfaLink = String(result.mfaLink || pending.mfaLink || '').trim();
            if (!isMotherBatchRandomPassword(finalPassword)) {
                throw new Error('MFA_PENDING_PASSWORD_INVALID 补全结果中的密码格式不符合 12 位字母数字密码');
            }
            if (!finalMfaLink) {
                throw new Error('MFA_PENDING_LINK_MISSING 补全完成但没有保存 MFA 链接');
            }
            if (!result.freshLoginVerified) {
                throw new Error('MFA_PENDING_LOGIN_NOT_VERIFIED 补全完成但全新登录验登未通过');
            }
            const marked = Boolean(result.usageLimitMarked);
            const rawLimitType = String(result.usageLimitType || pending.usageLimitType || '').trim().toLowerCase();
            const limitType = rawLimitType || (!marked ? 'monthly' : 'weekly');
            await store.markMfaPendingAccountResult({
                id: pending.id,
                sourcePoolEmailId: pending.sourcePoolEmailId,
                password: finalPassword,
                mfaLink: finalMfaLink,
                loginVerified: true,
                usageLimitType: limitType,
                usageLimitMarked: marked
            });
            successCount += 1;
            consecutiveFailureCount = 0;
            results.push({
                id: pending.id,
                email: pending.email,
                success: true,
                loginVerified: true,
                usageLimitType: limitType,
                resultPath: result.resultPath || ''
            });
            await updateProgress(`待补 MFA 成功 ${pending.email}：已完成 MFA 和全新登录验登`);
        } catch (error) {
            lastError = error.message || String(error || '');
            if (proxyPick && isMotherBatchRegisterProxyFailure(error)) {
                const exitIpFailureCooldown = cooldownMotherBatchProxyExitIpAfterFailure(proxyPick, proxyState.coolingExitIps, lastError);
                await recordMotherBatchRegisterProxyOutcome(proxyPick, 'failure', lastError.slice(0, 180));
                if (exitIpFailureCooldown?.exitIpKey) {
                    logTask(
                        task.jobKey,
                        `待补 MFA 代理/IP失败 W${workerIndex} ${pending.email}：已冷却失败出口 IP ${exitIpFailureCooldown.exitIpKey} 5 分钟；错误：${lastError.slice(0, 160)}`,
                        'warn'
                    );
                }
            }
            const partial = error.result || null;
            if (isMotherBatchRegisteredButUnverifiedResult(partial, pending.password, { enableMfa: true })) {
                const finalPassword = String(partial.password || pending.password || '').trim();
                const finalMfaLink = String(partial.mfaLink || partial.mfa_link || pending.mfaLink || '').trim();
                if (finalMfaLink && isMotherBatchRandomPassword(finalPassword)) {
                    await store.markMfaPendingAccountResult({
                        id: pending.id,
                        sourcePoolEmailId: pending.sourcePoolEmailId,
                        password: finalPassword,
                        mfaLink: finalMfaLink,
                        loginVerified: false,
                        usageLimitType: pending.usageLimitType || '',
                        usageLimitMarked: false
                    });
                    unverifiedCount += 1;
                    consecutiveFailureCount = 0;
                    results.push({
                        id: pending.id,
                        email: pending.email,
                        success: false,
                        unverified: true,
                        error: lastError
                    });
                    await updateProgress(`补 MFA 完成但验登失败 ${pending.email}：已转入未验登号池`);
                } else {
                    failedCount += 1;
                    consecutiveFailureCount += 1;
                    await store.markMfaPendingAccountFailure({ id: pending.id, error: lastError });
                }
            } else {
                failedCount += 1;
                consecutiveFailureCount += 1;
                await store.markMfaPendingAccountFailure({ id: pending.id, error: lastError });
                results.push({
                    id: pending.id,
                    email: pending.email,
                    success: false,
                    error: lastError
                });
                await updateProgress(`补 MFA 失败 ${pending.email}：${lastError}`, null, 'running');
            }
            if (consecutiveFailureCount >= maxConsecutiveFailures && !aborted) {
                consecutiveFailureStop = true;
                aborted = true;
                const stopMessage = `待补 MFA 连续失败 ${consecutiveFailureCount}/${maxConsecutiveFailures} 次，已自动停止；最后错误：${lastError.slice(0, 160)}`;
                await updateProgress(stopMessage, null, 'running');
                for (const child of Array.from(activeChildren)) {
                    try { child.kill('SIGTERM'); } catch (_) { }
                }
            }
        } finally {
            releaseProxyState(proxyPick);
            if (proxyPick) {
                await releaseMotherBatchRegisterProxy(proxyPick);
            }
            activeSlots.delete(activeSlotKey);
            activeCount = Math.max(0, activeCount - 1);
        }
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        for (const child of Array.from(activeChildren)) {
            try { child.kill('SIGTERM'); } catch (_) { }
        }
    });
    activeMfaPendingCompletionJob = {
        jobKey: task.jobKey,
        stop: () => {
            aborted = true;
            requestAdminGenerationStop(task.jobKey);
        }
    };

    (async () => {
        try {
            await updateProgress(`待补 MFA 任务已启动：${targetCount} 个账号，并发 ${concurrency}`);
            let cursor = 0;
            const worker = async (workerIndex) => {
                while (!aborted) {
                    const index = cursor++;
                    if (index >= usableRows.length) return;
                    await runOne(usableRows[index], workerIndex);
                }
            };
            await Promise.all(Array.from({ length: concurrency }, (_, index) => worker(index + 1)));
            const completed = successCount + unverifiedCount + failedCount;
            const finalStatus = aborted && completed === 0 ? 'failed' : (completed > 0 ? 'success' : 'failed');
            const finalMessage = aborted
                ? (consecutiveFailureStop
                    ? `待补 MFA 已因连续 ${consecutiveFailureCount}/${maxConsecutiveFailures} 次失败停止：成功 ${successCount}，转未验登 ${unverifiedCount}，失败 ${failedCount}`
                    : `待补 MFA 已停止：成功 ${successCount}，转未验登 ${unverifiedCount}，失败 ${failedCount}`)
                : `待补 MFA 完成：成功 ${successCount}，转未验登 ${unverifiedCount}，失败 ${failedCount}`;
            await updateProgress(finalMessage, 100, finalStatus);
        } catch (error) {
            lastError = error.message || String(error || '');
            await updateProgress(`待补 MFA 任务异常：${lastError}`, 100, 'failed');
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            if (activeMfaPendingCompletionJob?.jobKey === task.jobKey) {
                activeMfaPendingCompletionJob = null;
            }
        }
    })().catch((error) => {
        console.error(`[MFA Pending ${task.jobKey}] background loop crashed:`, error);
    });

    return {
        task,
        targetCount,
        concurrency,
        skipped: Math.max(0, requestedIds.length - usableRows.length)
    };
}


async function startUnverifiedReverifyTask(options = {}) {
    const requestedIds = normalizeAdminNumericIds(options.ids);
    if (!requestedIds.length) {
        throw createAdminRouteError(400, '请先勾选要补验登的未验登账号');
    }
    if (activeUnverifiedReverifyJob?.jobKey) {
        throw createAdminRouteError(409, `已有未验登补验登任务正在运行：${activeUnverifiedReverifyJob.jobKey}`);
    }
    const rows = await store.getUnverifiedAccountVerifyCredentials(requestedIds);
    const usableRows = rows.filter((row) => row && row.email && row.password && row.mfaLink && row.codeUrl);
    const targetCount = usableRows.length;
    const initialSkipped = Math.max(0, requestedIds.length - targetCount);
    if (!targetCount) {
        throw createAdminRouteError(400, '没有可补验登的未验登账号；需要账号仍在未验登号池，且已保存 12 位账号密码、MFA 链接和原邮箱取码 URL');
    }
    const concurrency = Math.max(
        1,
        Math.min(
            10,
            Math.floor(Number(options.concurrency || 1) || 1),
            targetCount
        )
    );
    const task = await store.createTaskLog({
        tokenPreview: 'UNVERIFIED_REVERIFY',
        cdkCode: `UNVERIFIED_REVERIFY:${targetCount}:W${concurrency}`,
        status: 'running',
        message: `未验登补验登任务准备启动（${targetCount} 个，并发 ${concurrency}）`,
        progress: 1
    });

    let aborted = false;
    let attemptCount = 0;
    let successCount = 0;
    let failedCount = 0;
    let skipped = initialSkipped;
    let activeCount = 0;
    let consecutiveFailureCount = 0;
    const maxConsecutiveFailures = Math.max(
        1,
        Math.min(100, Number(process.env.UNVERIFIED_REVERIFY_MAX_CONSECUTIVE_FAILURES || 30) || 30)
    );
    let consecutiveFailureStop = false;
    let lastError = '';
    const results = [];
    const activeChildren = new Set();
    const activeSlots = new Map();
    const proxyState = {
        usedExitIps: new Map(),
        activeExitIps: new Map(),
        coolingExitIps: new Map()
    };
    const taskStartedAtMs = Date.now();

    const buildSummary = () => ({
        kind: 'unverified_reverify',
        targetCount,
        requestedCount: requestedIds.length,
        concurrency,
        attemptCount,
        successCount,
        failedCount,
        skipped,
        activeCount,
        consecutiveFailureCount,
        maxConsecutiveFailures,
        consecutiveFailureStop,
        aborted,
        lastError,
        stats: {
            elapsedSeconds: Math.max(0, Math.floor((Date.now() - taskStartedAtMs) / 1000)),
            total: {
                target: targetCount,
                requested: requestedIds.length,
                attempted: attemptCount,
                completed: successCount + failedCount + Math.max(0, skipped - initialSkipped),
                success: successCount,
                failed: failedCount,
                skipped,
                active: activeCount
            },
            activeSlots: Array.from(activeSlots.values())
        },
        activeSlots: Array.from(activeSlots.values()),
        results
    });
    const updateProgress = async (message, progress = null, status = 'running') => {
        const completed = successCount + failedCount + Math.max(0, skipped - initialSkipped);
        const computed = progress == null
            ? (targetCount > 0 ? Math.max(1, Math.min(99, Math.round((completed / targetCount) * 100))) : 100)
            : Math.max(0, Math.min(100, Number(progress) || 0));
        const summary = buildSummary();
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        await store.updateTaskLog(task.jobKey, {
            status,
            message: String(message || '').slice(0, 255),
            progress: computed,
            rawOutput: JSON.stringify(summary)
        }).catch(() => { });
        broadcastToTask(task.jobKey, {
            jobKey: task.jobKey,
            status,
            message,
            progress: computed,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    };
    const releaseProxyState = (proxyPick) => {
        const exitIpKey = normalizeMotherBatchProxyExitIp(proxyPick?.proxyExitIpKey || proxyPick?.proxyExitIp || '');
        if (exitIpKey) {
            proxyState.activeExitIps.delete(exitIpKey);
        }
    };
    const runOne = async (candidate, workerIndex) => {
        if (aborted) return;
        const pending = await store.reserveUnverifiedAccountForVerify(
            candidate.id,
            `${task.jobKey}:W${workerIndex}:${candidate.id}`
        );
        if (!pending) {
            skipped += 1;
            await updateProgress(`worker ${workerIndex} 跳过未验登账号 #${candidate.id}：已被其他任务占用或不再满足补验登条件`);
            return;
        }
        attemptCount += 1;
        activeCount += 1;
        const activeSlotKey = Number(pending.id || 0) || `${workerIndex}:${attemptCount}`;
        activeSlots.set(activeSlotKey, {
            id: pending.id,
            sourcePoolEmailId: pending.sourcePoolEmailId,
            email: pending.email,
            workerIndex,
            attemptNo: attemptCount,
            startedAt: new Date().toISOString(),
            flowStage: 'fresh_login_verify'
        });
        await updateProgress(`worker ${workerIndex} 正在补验登 ${pending.email}：使用已保存密码/MFA 直接全新登录验登`);
        let proxyPick = null;
        let accountPassword = String(pending.password || '').trim();
        let mfaLink = String(pending.mfaLink || '').trim();
        let codeUrl = String(pending.codeUrl || '').trim();
        try {
            if (!isMotherBatchRandomPassword(accountPassword)) {
                throw new Error('UNVERIFIED_REVERIFY_PASSWORD_UNKNOWN 当前账号没有可验证的 12 位账号密码，暂不自动处理');
            }
            if (!hasMotherBatchMfaLink(mfaLink)) {
                throw new Error('UNVERIFIED_REVERIFY_MFA_LINK_MISSING 当前账号没有可用 MFA 链接，暂不自动处理');
            }
            if (!codeUrl) {
                throw new Error('UNVERIFIED_REVERIFY_CODE_URL_MISSING 当前账号缺少原邮箱取码 URL，无法处理登录邮箱验证码');
            }
            proxyPick = await reserveMotherBatchRegisterProxyForSlot({
                task,
                ownerKey: `${task.jobKey}:W${workerIndex}:${pending.id}`,
                logPrefix: `未验登 W${workerIndex} ${pending.email}`,
                proxyExitIpState: {
                    usedExitIps: proxyState.usedExitIps,
                    activeExitIps: proxyState.activeExitIps,
                    cooldownExitIps: proxyState.coolingExitIps
                }
            });
            if (!proxyPick.proxy && proxyPick.proxyPoolSize > 0) {
                throw new Error(`NO_AVAILABLE_REGISTER_PROXY ${proxyPick.unavailableReason || '注册代理池暂无可用代理'}`);
            }
            const result = await runMotherBatchRegisterSingle({
                task,
                slot: {
                    id: pending.sourcePoolEmailId || pending.id,
                    email: pending.email,
                    password: codeUrl,
                    registered: true,
                    motherPassword: accountPassword,
                    motherMfaLink: mfaLink,
                    motherLoginVerified: false
                },
                password: accountPassword,
                enableMfa: true,
                resumeExisting: true,
                flowLabel: '未验登补验登',
                childSet: activeChildren,
                logPrefix: `未验登 W${workerIndex} ${pending.email}`,
                registerProxyPick: proxyPick,
                onStop: () => { aborted = true; }
            });
            const finalPassword = String(result.password || accountPassword).trim();
            const finalMfaLink = String(result.mfaLink || mfaLink || '').trim();
            if (!isMotherBatchRandomPassword(finalPassword)) {
                throw new Error('UNVERIFIED_REVERIFY_PASSWORD_INVALID 补验登结果中的密码格式不符合 12 位字母数字密码');
            }
            if (!hasMotherBatchMfaLink(finalMfaLink)) {
                throw new Error('UNVERIFIED_REVERIFY_MFA_LINK_INVALID 补验登结果中没有可用 MFA 链接');
            }
            if (!result.freshLoginVerified) {
                throw new Error('UNVERIFIED_REVERIFY_LOGIN_NOT_VERIFIED 全新登录验登未通过');
            }
            const moved = await store.moveUnverifiedAccountToSubPoolAfterVerify({
                id: pending.id,
                sourcePoolEmailId: pending.sourcePoolEmailId,
                email: pending.email,
                password: finalPassword,
                mfaLink: finalMfaLink
            });
            if (!moved) {
                throw new Error('UNVERIFIED_REVERIFY_MOVE_TO_SUB_FAILED 验登通过，但写入月限号池失败');
            }
            successCount += 1;
            consecutiveFailureCount = 0;
            results.push({
                id: pending.id,
                sourcePoolEmailId: pending.sourcePoolEmailId,
                email: pending.email,
                success: true,
                loginVerified: true,
                movedTo: 'sub_account_pool',
                resultPath: result.resultPath || ''
            });
            await updateProgress(`未验登补验登成功 ${pending.email}：已转入月限号池`);
        } catch (error) {
            const initialError = redactMotherBatchLog(error.message || String(error || ''));
            lastError = initialError;
            if (proxyPick && isMotherBatchRegisterProxyFailure(error)) {
                const exitIpFailureCooldown = cooldownMotherBatchProxyExitIpAfterFailure(proxyPick, proxyState.coolingExitIps, initialError);
                await recordMotherBatchRegisterProxyOutcome(proxyPick, 'failure', initialError.slice(0, 180));
                if (exitIpFailureCooldown?.exitIpKey) {
                    logTask(
                        task.jobKey,
                        `未验登补验登代理/IP失败 W${workerIndex} ${pending.email}：已冷却失败出口 IP ${exitIpFailureCooldown.exitIpKey} 5 分钟；错误：${initialError.slice(0, 160)}`,
                        'warn'
                    );
                }
            }
            if (isUnverifiedReverifyPasswordRejected(initialError)) {
                const historicalCandidates = listUnverifiedReverifyHistoricalPasswordCandidates(pending.email, accountPassword, { limit: 3 });
                if (historicalCandidates.length) {
                    logTask(
                        task.jobKey,
                        `[未验登 W${workerIndex} ${redactMotherBatchLog(pending.email)}] 当前保存密码被登录接口拒绝，发现 ${historicalCandidates.length} 个历史有效密码候选，开始回退补验登。`,
                        'warn'
                    );
                }
                for (const candidate of historicalCandidates) {
                    if (aborted) break;
                    try {
                        activeSlots.set(activeSlotKey, {
                            id: pending.id,
                            sourcePoolEmailId: pending.sourcePoolEmailId,
                            email: pending.email,
                            workerIndex,
                            attemptNo: attemptCount,
                            startedAt: new Date().toISOString(),
                            flowStage: 'fresh_login_verify_historical_password'
                        });
                        logTask(
                            task.jobKey,
                            `[未验登 W${workerIndex} ${redactMotherBatchLog(pending.email)}] 尝试历史密码候选（${redactMotherBatchLog(path.basename(candidate.filePath || 'unknown'))}，${candidate.detail || 'confirmed'}）。`,
                            'warn'
                        );
                        const fallbackResult = await runMotherBatchRegisterSingle({
                            task,
                            slot: {
                                id: pending.sourcePoolEmailId || pending.id,
                                email: pending.email,
                                password: codeUrl,
                                registered: true,
                                motherPassword: candidate.password,
                                motherMfaLink: mfaLink,
                                motherLoginVerified: false
                            },
                            password: candidate.password,
                            enableMfa: true,
                            resumeExisting: true,
                            flowLabel: '未验登补验登（历史密码候选）',
                            childSet: activeChildren,
                            logPrefix: `未验登 W${workerIndex} ${pending.email}`,
                            registerProxyPick: proxyPick,
                            onStop: () => { aborted = true; }
                        });
                        const recoveredPassword = String(fallbackResult.password || candidate.password || '').trim();
                        const recoveredMfaLink = String(fallbackResult.mfaLink || mfaLink || '').trim();
                        if (!fallbackResult.freshLoginVerified) {
                            throw new Error('UNVERIFIED_REVERIFY_HISTORICAL_LOGIN_NOT_VERIFIED 历史密码候选未通过全新登录验登');
                        }
                        const moved = await store.moveUnverifiedAccountToSubPoolAfterVerify({
                            id: pending.id,
                            sourcePoolEmailId: pending.sourcePoolEmailId,
                            email: pending.email,
                            password: recoveredPassword,
                            mfaLink: recoveredMfaLink
                        });
                        if (!moved) {
                            throw new Error('UNVERIFIED_REVERIFY_MOVE_TO_SUB_FAILED 历史密码候选验登通过，但写入月限号池失败');
                        }
                        successCount += 1;
                        consecutiveFailureCount = 0;
                        results.push({
                            id: pending.id,
                            sourcePoolEmailId: pending.sourcePoolEmailId,
                            email: pending.email,
                            success: true,
                            loginVerified: true,
                            movedTo: 'sub_account_pool',
                            recoveredWithHistoricalPassword: true,
                            resultPath: fallbackResult.resultPath || ''
                        });
                        await updateProgress(`未验登补验登成功 ${pending.email}：当前保存密码失效，已用历史有效密码候选验登并转入月限号池`);
                        return;
                    } catch (fallbackError) {
                        const fallbackMessage = redactMotherBatchLog(fallbackError.message || String(fallbackError || ''));
                        lastError = `${initialError}; 历史密码候选失败：${fallbackMessage}`.slice(0, 4000);
                        logTask(
                            task.jobKey,
                            `[未验登 W${workerIndex} ${redactMotherBatchLog(pending.email)}] 历史密码候选补验登失败：${fallbackMessage}`,
                            'warn'
                        );
                    }
                }
            }
            failedCount += 1;
            consecutiveFailureCount += 1;
            await store.markUnverifiedAccountVerifyFailure({ id: pending.id, error: lastError }).catch(() => { });
            results.push({
                id: pending.id,
                sourcePoolEmailId: pending.sourcePoolEmailId,
                email: pending.email,
                success: false,
                error: lastError,
                resultPath: error.resultPath || ''
            });
            await updateProgress(`未验登补验登失败 ${pending.email}：${lastError}`, null, 'running');
            if (consecutiveFailureCount >= maxConsecutiveFailures && !aborted) {
                consecutiveFailureStop = true;
                aborted = true;
                const stopMessage = `未验登补验登连续失败 ${consecutiveFailureCount}/${maxConsecutiveFailures} 次，已自动停止；最后错误：${lastError.slice(0, 160)}`;
                await updateProgress(stopMessage, null, 'running');
                for (const child of Array.from(activeChildren)) {
                    try { child.kill('SIGTERM'); } catch (_) { }
                }
            }
        } finally {
            releaseProxyState(proxyPick);
            if (proxyPick) {
                await releaseMotherBatchRegisterProxy(proxyPick);
            }
            activeSlots.delete(activeSlotKey);
            activeCount = Math.max(0, activeCount - 1);
        }
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        for (const child of Array.from(activeChildren)) {
            try { child.kill('SIGTERM'); } catch (_) { }
        }
    });
    activeUnverifiedReverifyJob = {
        jobKey: task.jobKey,
        stop: () => {
            aborted = true;
            requestAdminGenerationStop(task.jobKey);
        }
    };

    (async () => {
        try {
            await updateProgress(`未验登补验登任务已启动：${targetCount} 个账号，并发 ${concurrency}${initialSkipped ? `，跳过 ${initialSkipped} 个不可补验登账号` : ''}`);
            let cursor = 0;
            const worker = async (workerIndex) => {
                while (!aborted) {
                    const index = cursor++;
                    if (index >= usableRows.length) return;
                    await runOne(usableRows[index], workerIndex);
                }
            };
            await Promise.all(Array.from({ length: concurrency }, (_, index) => worker(index + 1)));
            const finalStatus = aborted ? 'maintenance' : (successCount > 0 ? 'success' : 'failed');
            const finalMessage = aborted
                ? (consecutiveFailureStop
                    ? `未验登补验登已因连续 ${consecutiveFailureCount}/${maxConsecutiveFailures} 次失败停止：成功 ${successCount}，失败 ${failedCount}，跳过 ${skipped}`
                    : `未验登补验登已停止：成功 ${successCount}，失败 ${failedCount}，跳过 ${skipped}`)
                : `未验登补验登完成：成功 ${successCount}，失败 ${failedCount}${skipped ? `，跳过 ${skipped}` : ''}`;
            await updateProgress(finalMessage, 100, finalStatus);
        } catch (error) {
            lastError = redactMotherBatchLog(error.message || String(error || ''));
            await updateProgress(`未验登补验登任务异常：${lastError}`, 100, 'failed');
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            if (activeUnverifiedReverifyJob?.jobKey === task.jobKey) {
                activeUnverifiedReverifyJob = null;
            }
        }
    })().catch((error) => {
        console.error(`[Unverified Reverify ${task.jobKey}] background loop crashed:`, error);
    });

    return {
        task,
        targetCount,
        concurrency,
        skipped: initialSkipped
    };
}

app.get('/api/admin/mfa-pending-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const base = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listMfaPendingAccounts({
            ...base,
            flowStage: String(req.query?.flowStage || req.query?.flow_stage || '').trim()
        });
        return sendAccountPoolListResponse(res, result, base);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/mfa-pending-accounts/start', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        if (activeMfaPendingCompletionJob?.jobKey) {
            return res.status(409).json({
                success: false,
                jobKey: activeMfaPendingCompletionJob.jobKey,
                message: '已有待补 MFA 任务正在运行'
            });
        }
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要补全的账号' });
        }
        const concurrency = Math.max(1, Math.min(10, Math.floor(Number(req.body?.concurrency || 1) || 1)));
        await store.setAppConfigValue('mfa_pending_concurrency', String(concurrency));
        const launched = await startMfaPendingCompletionTask({ ids, concurrency });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            targetCount: launched.targetCount,
            concurrency: launched.concurrency,
            skipped: launched.skipped,
            message: `待补 MFA 后台任务已启动：${launched.targetCount} 个账号，并发 ${launched.concurrency}${launched.skipped ? `，跳过 ${launched.skipped} 个已不在待处理池的账号` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/mfa-pending-accounts/active', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        let jobKey = String(activeMfaPendingCompletionJob?.jobKey || '').trim();
        let task = jobKey ? await store.getTaskStatus(jobKey).catch(() => null) : null;
        if (!task || TERMINAL_TASK_STATUSES.has(String(task.status || ''))) {
            const latest = await store.getLatestMfaPendingCompletionTask({ runningOnly: true }).catch(() => null);
            if (latest?.job_key || latest?.jobKey) {
                jobKey = String(latest.job_key || latest.jobKey || '').trim();
                task = latest;
            }
        }
        if (!jobKey || !task || String(task.status || '') !== 'running') {
            return res.json({ success: true, active: false, message: '当前没有运行中的待补 MFA 任务' });
        }
        const summary = parseTaskSummaryByKind(task, 'mfa_pending_complete');
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        return res.json({
            success: true,
            active: true,
            jobKey,
            canStop: activeMfaPendingCompletionJob?.jobKey === jobKey,
            status: task.status || 'running',
            message: task.message || '待补 MFA 任务运行中',
            progress: Number(task.progress || 0),
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/mfa-pending-accounts/stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || activeMfaPendingCompletionJob?.jobKey || '').trim();
        if (!jobKey) {
            return res.json({ success: true, stopped: 0, message: '当前没有运行中的待补 MFA 任务' });
        }
        const ok = requestAdminGenerationStop(jobKey);
        if (activeMfaPendingCompletionJob?.jobKey === jobKey && typeof activeMfaPendingCompletionJob.stop === 'function') {
            activeMfaPendingCompletionJob.stop();
        }
        res.json({
            success: true,
            stopped: ok ? 1 : 0,
            jobKey,
            message: ok ? '已发送停止待补 MFA 任务指令' : '未找到运行中的待补 MFA 任务'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/mfa-pending-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要移除的待补 MFA 账号' });
        }
        const result = await store.deleteMfaPendingAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已移除 ${result.deleted} 个待补 MFA 账号`
                : '没有匹配到可移除的待补 MFA 账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/register-only-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const base = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listRegisterOnlyAccounts(base);
        return sendAccountPoolListResponse(res, result, base);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/register-only-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listRegisterOnlyAccountExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll ? '仅注册号池里没有可导出的账号' : '请先勾选要导出的仅注册账号'
            });
        }
        const markedCount = await store.markRegisterOnlyAccountExported(rows.map((row) => row.id));
        const lines = rows.map((row) => row.email);
        const fileName = `仅注册邮箱_${new Date().toISOString().slice(0, 10)}_${Date.now()}.txt`;
        const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
        res.setHeader('X-PPlus-Exported-Count', String(rows.length));
        res.setHeader('X-PPlus-Requested-Count', String(exportAll ? rows.length : ids.length));
        res.setHeader('X-PPlus-Skipped-Count', String(Math.max(0, Number(exportAll ? rows.length : ids.length) - rows.length)));
        res.setHeader('X-PPlus-Marked-Exported', String(markedCount));
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/register-only-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的仅注册账号' });
        }
        const result = await store.deleteRegisterOnlyAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个仅注册账号`
                : '没有匹配到可删除的仅注册账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/mother-batch-register', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        if (activeMotherBatchRegisterJob?.jobKey) {
            return res.status(409).json({
                success: false,
                jobKey: activeMotherBatchRegisterJob.jobKey,
                message: '已有母号批量注册任务正在运行'
            });
        }
        const mode = normalizeMotherBatchRegisterMode(req.body?.mode);
        const count = Math.max(1, Math.min(Number(req.body?.count) || 1, MOTHER_BATCH_REGISTER_MAX_COUNT));
        const concurrency = normalizeMotherBatchRegisterConcurrency(req.body?.concurrency);
        const autoAcquireEmailApi = mode === 'auto' && (req.body?.autoAcquireEmailApi === true || String(req.body?.autoAcquireEmailApi || '').trim() === '1');
        const autoAcquireEmailApiProvider = normalizeMotherBatchAutoEmailApiProvider(req.body?.autoAcquireEmailApiProvider || req.body?.emailApiProvider || 'smsbower');
        const enableMfa = normalizeMotherBatchEnableMfa(req.body?.enableMfa);
        const requestedRegistrationMode = String(req.body?.registrationMode || req.body?.motherBatchRegistrationMode || '').trim().toLowerCase();
        const registrationModeDefault = String(process.env.MOTHER_BATCH_REGISTRATION_MODE || process.env.PPLUS_MOTHER_BATCH_REGISTRATION_MODE || process.env.REGISTRATION_MODE || 'browser');
        const savedRegistrationMode = await store.getAppConfigValue('mother_batch_registration_mode', registrationModeDefault).catch(() => registrationModeDefault);
        const registrationMode = requestedRegistrationMode === 'http'
            ? 'http'
            : (requestedRegistrationMode === 'browser'
                ? 'browser'
                : (String(savedRegistrationMode || '').trim().toLowerCase() === 'http' ? 'http' : 'browser'));
        await Promise.all([
            store.setAppConfigValue('mother_batch_register_count', String(count)),
            store.setAppConfigValue('mother_batch_register_concurrency', String(concurrency)),
            store.setAppConfigValue('mother_batch_registration_mode', registrationMode),
            store.setAppConfigValue('mother_batch_auto_request_api', autoAcquireEmailApi ? '1' : '0'),
            store.setAppConfigValue('mother_batch_auto_request_api_provider', autoAcquireEmailApiProvider),
            store.setAppConfigValue('mother_batch_enable_mfa', enableMfa ? '1' : '0'),
            store.setAppConfigValue('pool_email_api_provider', autoAcquireEmailApiProvider)
        ]);
        const launched = await startMotherBatchRegisterTask({
            mode,
            count,
            concurrency,
            registrationMode,
            autoAcquireEmailApi,
            autoAcquireEmailApiProvider,
            enableMfa
        });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            mode: launched.mode,
            count: launched.targetCount,
            concurrency,
            enableMfa: launched.enableMfa,
            registrationMode: launched.registrationMode,
            registerFlowText: launched.registerFlowText,
            message: launched.mode === 'continuous'
                ? `母号持续注册任务已启动，按当前邮箱池可用 ${launched.targetCount} 个执行，并发 ${concurrency}，流程：${launched.registerFlowText} · ${launched.registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}`
                : `母号批量注册任务已启动，目标 ${launched.targetCount} 个，并发 ${concurrency}，流程：${launched.registerFlowText} · ${launched.registrationMode === 'browser' ? '浏览器注册' : 'HTTP注册'}${launched.autoAcquireEmailApi ? `，邮箱不足时自动通过 ${formatMotherBatchAutoEmailApiProvider(launched.autoAcquireEmailApiProvider)} 每次请求 1 个新邮箱` : ''}`
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/pool-emails/mother-batch-register-active', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        let jobKey = String(activeMotherBatchRegisterJob?.jobKey || '').trim();
        let task = jobKey ? await store.getTaskStatus(jobKey).catch(() => null) : null;
        if (!task || TERMINAL_TASK_STATUSES.has(String(task.status || ''))) {
            const latest = await store.getLatestMotherBatchRegisterTask({ runningOnly: true }).catch(() => null);
            if (latest?.job_key || latest?.jobKey) {
                jobKey = String(latest.job_key || latest.jobKey || '').trim();
                task = latest;
            }
        }
        if (!jobKey || !task || String(task.status || '') !== 'running') {
            return res.json({
                success: true,
                active: false,
                message: '当前没有运行中的母号注册任务'
            });
        }
        let summary = null;
        try {
            const parsed = task.raw_output ? JSON.parse(task.raw_output) : null;
            if (parsed && typeof parsed === 'object' && parsed.kind === 'mother_batch_register') {
                summary = parsed;
            }
        } catch (_) {
            summary = null;
        }
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        return res.json({
            success: true,
            active: true,
            jobKey,
            canStop: activeMotherBatchRegisterJob?.jobKey === jobKey,
            status: task.status || 'running',
            message: task.message || '母号注册任务运行中',
            progress: Number(task.progress || 0),
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/mother-batch-register-stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || activeMotherBatchRegisterJob?.jobKey || '').trim();
        if (!jobKey) {
            return res.json({ success: true, stopped: 0, message: '当前没有运行中的母号批量注册任务' });
        }
        const ok = requestAdminGenerationStop(jobKey);
        res.json({
            success: true,
            stopped: ok ? 1 : 0,
            jobKey,
            message: ok ? '已发送停止母号批量注册任务指令' : '未找到运行中的母号批量注册任务'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/pool-emails/mother-batch-export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listMotherBatchCredentialExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll
                    ? '邮箱管理里没有可导出的周限账号；需要先完成母号批量注册并成功设置 12 位随机密码（MFA 可选，未添加则导出第三列为空）'
                    : '选中的账号里没有可导出的母号；需要先完成母号批量注册并成功设置 12 位随机密码（MFA 可选，未添加则导出第三列为空）'
            });
        }
        const markedCount = await store.markMotherBatchCredentialsExported(rows.map((row) => row.id));
        sendCredentialPoolExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '周限账号',
            suffix: '邮箱-密码-MFA可空',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/mother-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const items = await store.listMotherAccounts();
        res.json({ success: true, items });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/mother-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listMotherAccountCredentialExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll
                    ? '周限号池里没有可导出的账号；需要周限账号已完成随机密码、MFA，并通过全新登录验证'
                    : '选中的账号里没有可导出的母号；需要周限账号已完成随机密码、MFA，并通过全新登录验证'
            });
        }
        const markedCount = await store.markMotherAccountCredentialsExported(rows.map((row) => row.id));
        sendCredentialPoolExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '周限账号',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/mother-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的周限账号' });
        }
        const result = await store.deleteMotherAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个周限账号`
                : '没有匹配到可删除的周限账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/sub-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const options = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listSubAccounts(options);
        return sendAccountPoolListResponse(res, result, options);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/sub-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listSubAccountCredentialExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll
                    ? '月限号池里没有可导出的账号；需要月限账号已完成随机密码、MFA，并通过全新登录验证'
                    : '选中的账号里没有可导出的月限账号；需要月限账号已完成随机密码、MFA，并通过全新登录验证'
            });
        }
        const markedCount = await store.markSubAccountCredentialsExported(rows.map((row) => row.id));
        sendCredentialPoolExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '月限账号',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

function formatSub2SubmittedExportDate(value) {
    if (!value) return '';
    const date = value instanceof Date ? value : new Date(value);
    if (!Number.isFinite(date.getTime())) {
        return String(value || '').replace('T', ' ').slice(0, 19);
    }
    return date.toISOString().replace('T', ' ').slice(0, 19);
}

function sendSub2SubmittedAccountExport(res, rows = [], { requestedCount = 0, label = '账号', markedCount = null } = {}) {
    const lines = rows.map((row) => [
        row.email,
        row.password,
        row.mfaLink,
        row.sub2apiAccountId || '',
        formatSub2SubmittedExportDate(row.sub2apiSubmittedAt || row.sub2apiLastAttemptAt)
    ].join('--'));
    const fileName = `${label}已提交Sub2_${new Date().toISOString().slice(0, 10)}_${Date.now()}.txt`;
    const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
    res.setHeader('X-PPlus-Exported-Count', String(rows.length));
    res.setHeader('X-PPlus-Requested-Count', String(requestedCount || rows.length));
    res.setHeader('X-PPlus-Skipped-Count', String(Math.max(0, Number(requestedCount || rows.length) - rows.length)));
    if (markedCount != null) {
        res.setHeader('X-PPlus-Marked-Exported', String(markedCount));
    }
    res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(fileBuffer);
}

function sendCredentialPoolExport(res, rows = [], { requestedCount = 0, label = '账号', suffix = '邮箱-密码-MFA', markedCount = null } = {}) {
    const lines = rows.map((row) => `${row.email}--${row.password}--${row.mfaLink || ''}`);
    const fileName = `${label}${suffix}_${new Date().toISOString().slice(0, 10)}_${Date.now()}.txt`;
    const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
    res.setHeader('X-PPlus-Exported-Count', String(rows.length));
    res.setHeader('X-PPlus-Requested-Count', String(requestedCount || rows.length));
    res.setHeader('X-PPlus-Skipped-Count', String(Math.max(0, Number(requestedCount || rows.length) - rows.length)));
    if (markedCount != null) {
        res.setHeader('X-PPlus-Marked-Exported', String(markedCount));
    }
    res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(fileBuffer);
}

app.post('/api/admin/sub-accounts/sub2api-export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all';
        if (!ids.length && !exportAll) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要导出的已提交 Sub2 月限账号，或选择导出全部已提交'
            });
        }
        const rows = await store.listSubAccountSub2apiSubmittedExportRows(ids, { all: exportAll });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: '没有可导出的已提交 Sub2 月限账号'
            });
        }
        sendSub2SubmittedAccountExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '月限账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/sub-accounts/sub2api-submit', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要提交的月限账号' });
        }
        const rows = await store.listSubAccountCredentialExportRows(ids);
        const launched = await startSub2ApiSubmitTask({
            sourceType: 'sub',
            ids,
            rows,
            reqBody: req.body || {}
        });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            sourceType: launched.sourceType,
            requested: ids.length,
            matched: rows.length,
            skipped: launched.skipped,
            targetCount: launched.targetCount,
            oauthMode: launched.oauthMode,
            submitTarget: launched.submitTarget,
            targetLabel: launched.targetLabel,
            message: `${launched.targetLabel || 'Sub2API'} 后台提交任务已启动：月限账号 ${launched.targetCount} 个${launched.skipped ? `，跳过 ${launched.skipped} 个不可提交` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});

app.delete('/api/admin/sub-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的月限账号' });
        }
        const result = await store.deleteSubAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个月限账号`
                : '没有匹配到可删除的月限账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

function createAdminRouteError(statusCode, message) {
    const error = new Error(message);
    error.statusCode = statusCode;
    return error;
}

function normalizeAdminNumericIds(ids = []) {
    return Array.isArray(ids)
        ? Array.from(new Set(ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
        : [];
}

function normalizeAdminAccountListOptions(query = {}) {
    return {
        paginated: true,
        page: Math.max(1, Math.floor(Number(query.page || 1) || 1)),
        pageSize: Math.max(1, Math.min(500, Math.floor(Number(query.pageSize || query.page_size || query.limit || 50) || 50))),
        keyword: String(query.keyword || query.search || '').trim().slice(0, 255),
        status: String(query.status || query.filter || 'all').trim().toLowerCase() || 'all',
        sourceType: String(query.sourceType || query.source || 'all').trim().toLowerCase() || 'all'
    };
}

function sendAccountPoolListResponse(res, result, fallbackOptions = {}) {
    if (Array.isArray(result)) {
        const pageSize = Math.max(1, Number(fallbackOptions.pageSize || result.length || 50) || 50);
        return res.json({
            success: true,
            items: result,
            page: 1,
            pageSize,
            total: result.length,
            totalPages: Math.max(1, Math.ceil(result.length / pageSize)),
            keyword: String(fallbackOptions.keyword || ''),
            status: String(fallbackOptions.status || 'all'),
            source: String(fallbackOptions.sourceType || fallbackOptions.source || 'all')
        });
    }
    return res.json({
        success: true,
        items: Array.isArray(result?.items) ? result.items : [],
        page: Math.max(1, Number(result?.page || fallbackOptions.page || 1) || 1),
        pageSize: Math.max(1, Number(result?.pageSize || fallbackOptions.pageSize || 50) || 50),
        total: Math.max(0, Number(result?.total || 0) || 0),
        totalPages: Math.max(1, Number(result?.totalPages || 1) || 1),
        keyword: String(result?.keyword ?? fallbackOptions.keyword ?? ''),
        status: String(result?.status ?? fallbackOptions.status ?? 'all'),
        source: String(result?.source ?? fallbackOptions.sourceType ?? fallbackOptions.source ?? 'all')
    });
}

function normalizeSub2ApiSubmitSourceType(value) {
    const raw = String(value || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_');
    if (['unverified', 'unverified_account', 'unverified_accounts'].includes(raw)) return 'unverified';
    if (['unknown', 'unknown_account', 'unknown_accounts'].includes(raw)) return 'unknown';
    if (['sub2', 'sub2_account', 'sub2_accounts', 'sub2_pool', 'sub2_account_pool'].includes(raw)) return 'sub2';
    return 'sub';
}

function getSub2ApiSubmitSourceLabel(sourceType) {
    const normalized = normalizeSub2ApiSubmitSourceType(sourceType);
    if (normalized === 'unverified') return '未验登账号';
    if (normalized === 'unknown') return '未知号池账号';
    if (normalized === 'sub2') return 'Sub2号池账号';
    return '月限账号';
}

function getSub2ApiSubmitEmptyMessage(sourceType) {
    const normalized = normalizeSub2ApiSubmitSourceType(sourceType);
    if (normalized === 'unverified') {
        return '选中的账号里没有可提交的未验登账号；需要注册/MFA 已完成并保存随机密码和 MFA';
    }
    if (normalized === 'unknown') {
        return '选中的账号里没有可提交的未知号池账号；需要账号已完成密码、MFA，并通过全新登录验证';
    }
    if (normalized === 'sub2') {
        return '选中的账号里没有可补登的 Sub2 号池账号；需要账号保存了密码和 MFA';
    }
    return '选中的账号里没有可提交的月限账号；需要账号已完成密码、MFA，并通过全新登录验证';
}

function parseTaskSummaryByKind(task = {}, kind = '') {
    try {
        const parsed = task.raw_output ? JSON.parse(task.raw_output) : null;
        if (parsed && typeof parsed === 'object' && (!kind || parsed.kind === kind)) {
            return parsed;
        }
    } catch (_) { }
    return null;
}

function buildSub2ApiSubmitStats({ startedAt = Date.now(), targetCount = 0, attemptCount = 0, successCount = 0, failedCount = 0, skipped = 0, activeCount = 0 } = {}) {
    const elapsedSeconds = Math.max(0, Math.round((Date.now() - Number(startedAt || Date.now())) / 1000));
    const completedCount = Math.max(0, Number(successCount || 0) + Number(failedCount || 0) + Number(skipped || 0));
    const successRate = completedCount > 0 ? Number(((Number(successCount || 0) / completedCount) * 100).toFixed(2)) : 0;
    const avgPerHour = elapsedSeconds > 0 ? Number(((completedCount / elapsedSeconds) * 3600).toFixed(2)) : 0;
    return {
        elapsedSeconds,
        target: Math.max(0, Number(targetCount || 0) || 0),
        attempted: Math.max(0, Number(attemptCount || 0) || 0),
        completed: completedCount,
        success: Math.max(0, Number(successCount || 0) || 0),
        failed: Math.max(0, Number(failedCount || 0) || 0),
        skipped: Math.max(0, Number(skipped || 0) || 0),
        active: Math.max(0, Number(activeCount || 0) || 0),
        successRate,
        avgPerHour
    };
}

async function loadSub2ApiSubmitRuntimeConfig(reqBody = {}) {
    const storedConfig = await getStoredSub2ApiConfig();
    const submitTarget = normalizeSub2ApiSubmitTarget(
        reqBody?.submitTarget ?? reqBody?.submit_target ?? reqBody?.target ?? storedConfig.submitTarget
    );
    const targetLabel = getSub2ApiSubmitTargetLabel(submitTarget);
    const tigerConfig = await getStoredTigerSmsConfig();
    if (!tigerConfig.apiKey) {
        throw createAdminRouteError(400, '请先配置 Tiger SMS API Key');
    }
    if (!tigerConfig.serviceCode) {
        throw createAdminRouteError(400, '请先配置 Tiger SMS 服务 code，用于 OAuth 手机验证');
    }
    if (submitTarget === 'codex2api') {
        if (!storedConfig.codex2BaseUrl) {
            throw createAdminRouteError(400, '请先配置 Codex2API Base URL');
        }
        if (!storedConfig.codex2AdminSecret) {
            throw createAdminRouteError(400, '请先配置 Codex2API Admin Secret / Admin Key');
        }
    } else {
        if (!storedConfig.baseUrl) {
            throw createAdminRouteError(400, '请先配置 Sub2API Base URL');
        }
        if (!storedConfig.adminToken) {
            throw createAdminRouteError(400, '请先配置 Sub2API Admin Token / Admin API Key');
        }
    }
    const client = submitTarget === 'codex2api'
        ? createCodex2ApiClient({
            baseUrl: storedConfig.codex2BaseUrl,
            adminSecret: storedConfig.codex2AdminSecret,
            authType: storedConfig.codex2AuthType
        })
        : createSub2ApiClient({
            baseUrl: storedConfig.baseUrl,
            adminToken: storedConfig.adminToken,
            authType: storedConfig.authType
        });
    const oauthSubmitMode = normalizeSub2ApiOAuthSubmitMode(reqBody?.oauthMode ?? reqBody?.oauth_mode ?? process.env.SUB2API_OAUTH_MODE ?? 'browser');
    const oauthTimeoutMs = Math.max(60000, Number(reqBody?.timeoutMs || reqBody?.timeout_ms || 8 * 60 * 1000) || 8 * 60 * 1000);
    const oauthHeadful = String(reqBody?.headful || '').trim() === '1' || reqBody?.headful === true;
    const resubmit = reqBody?.resubmit === true || String(reqBody?.resubmit || '').trim() === '1';
    return { storedConfig, tigerConfig, client, oauthSubmitMode, oauthTimeoutMs, oauthHeadful, resubmit, submitTarget, targetLabel };
}

async function submitOneAccountCredentialRowToSub2Api(row, context = {}) {
    const storedConfig = context.storedConfig;
    const tigerConfig = context.tigerConfig;
    const client = context.client;
    const submitTarget = normalizeSub2ApiSubmitTarget(context.submitTarget ?? storedConfig?.submitTarget ?? 'sub2api');
    const targetLabel = context.targetLabel || getSub2ApiSubmitTargetLabel(submitTarget);
    if (!row || !row.email) {
        throw new Error(`账号行为空，无法提交 ${targetLabel}`);
    }
    if (row.sub2apiSubmitted && !context.resubmit) {
        return {
            id: row.id,
            email: row.email,
            success: true,
            skipped: true,
            message: '已提交过，跳过；如需重提请勾选强制重提'
        };
    }

    const usedProxyKeys = context.usedProxyKeys || new Set();
    const redirectUri = submitTarget === 'codex2api'
        ? storedConfig.codex2RedirectUri
        : storedConfig.redirectUri;
    const oauthAttempts = [];
    const maxTotalAttempts = 2;
    const maxSmsFailures = 2;
    const maxCfFailures = 2;
    let smsFailures = 0;
    let cfFailures = 0;
    let childResult = null;
    let usedOAuthMode = '';
    let finalOauthProxy = null;
    let finalOauthFingerprint = null;
    let finalSessionId = '';
    let lastError = null;

    const buildOAuthFlowConfig = (authUrl, proxyPick, fingerprint, extra = {}) => ({
        authUrl,
        redirectUri,
        email: row.email,
        password: row.password,
        mfaLink: row.mfaLink,
        // OAuth 提交永远使用干净 context；成功后的 session/AT 由独立取 session 流程处理。
        storageStatePath: '',
        storage_state_path: '',
        stripPromptLogin: false,
        proxy: proxyPick.proxy,
        proxySourceKey: proxyPick.sourceKey,
        proxyReusedInBatch: proxyPick.reused,
        proxyLabel: describeSub2ApiOAuthProxyPick(proxyPick),
        retryReason: extra.retryReason || '',
        isolationDir: extra.isolationDir || '',
        fingerprint,
        fingerprintFlow: fingerprint.flowName,
        tiger: {
            apiKey: tigerConfig.apiKey,
            baseUrl: tigerConfig.baseUrl,
            serviceCode: tigerConfig.serviceCode,
            country: tigerConfig.country,
            maxPrice: tigerConfig.maxPrice
        },
        timeoutMs: context.oauthTimeoutMs,
        headful: context.oauthHeadful,
        taskJobKey: context.taskJobKey || '',
        taskLogPrefix: context.taskLogPrefix || `${targetLabel} OAuth 浏览器`
    });

    const newIsolationDir = () => path.join(
        __dirname,
        'logs',
        'sub2api_oauth_browser_isolation',
        `${sanitizeSessionArtifactFileName(row.email)}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`
    );

    const generateFreshAuth = async (proxyPick) => {
        const auth = await client.generateOpenAIAuthUrl(
            submitTarget === 'codex2api'
                ? {
                    redirectUri,
                    proxyUrl: proxyPick.proxy
                }
                : {
                    redirectUri,
                    proxyId: storedConfig.proxyId
                }
        );
        const authUrl = String(auth.auth_url || auth.authUrl || '').trim();
        const sessionId = String(auth.session_id || auth.sessionId || '').trim();
        if (!authUrl || !sessionId) {
            throw new Error(`${targetLabel} 未返回 auth_url/session_id`);
        }
        return { authUrl, sessionId };
    };

    const runHttpOnce = async () => {
        const proxyPick = await getSub2ApiOAuthSubmitProxy(usedProxyKeys);
        const fingerprint = createSub2ApiOAuthFingerprint({ email: row.email, id: row.id });
        const auth = await generateFreshAuth(proxyPick);
        const flowConfig = buildOAuthFlowConfig(auth.authUrl, proxyPick, fingerprint, {
            retryReason: 'explicit_http_mode'
        });
        try {
            const result = await runSub2ApiOAuthHttpChild(flowConfig);
            return {
                result,
                proxyPick,
                fingerprint,
                sessionId: auth.sessionId,
                mode: 'http'
            };
        } catch (error) {
            const message = redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || '')));
            oauthAttempts.push({
                mode: 'http',
                attempt: 1,
                success: false,
                message,
                proxy: describeSub2ApiOAuthProxyPick(proxyPick),
                fingerprintId: fingerprint.profileId,
                freshAuth: true,
                cleanStorageState: true
            });
            throw error;
        }
    };

    // 只有显式配置 http 时才走 HTTP；默认/auto 已收敛到浏览器线性流程。
    if (context.oauthSubmitMode === 'http') {
        const httpResult = await runHttpOnce();
        childResult = httpResult.result;
        finalOauthProxy = httpResult.proxyPick;
        finalOauthFingerprint = httpResult.fingerprint;
        finalSessionId = httpResult.sessionId;
        usedOAuthMode = httpResult.mode;
    } else {
        // 短信收不到通常不是 IP/指纹问题：下一轮只重新拉授权链接并换手机号，复用同一代理/指纹/持久化 profile。
        // Cloudflare 才判定为环境问题：下一轮重新选择代理、指纹和隔离 profile。
        let smsRetryEnvironment = null;
        for (let attemptIndex = 1; attemptIndex <= maxTotalAttempts; attemptIndex += 1) {
            let oauthProxy = null;
            let oauthFingerprint = null;
            let auth = null;
            let flowConfig = null;
            let isolationDir = '';
            let reuseSmsEnvironment = false;
            try {
                reuseSmsEnvironment = Boolean(smsRetryEnvironment?.proxyPick && smsRetryEnvironment?.fingerprint);
                if (reuseSmsEnvironment) {
                    oauthProxy = smsRetryEnvironment.proxyPick;
                    oauthFingerprint = smsRetryEnvironment.fingerprint;
                    isolationDir = smsRetryEnvironment.isolationDir || newIsolationDir();
                    smsRetryEnvironment = null;
                } else {
                    oauthProxy = await getSub2ApiOAuthSubmitProxy(usedProxyKeys);
                    oauthFingerprint = createSub2ApiOAuthFingerprint({ email: row.email, id: row.id });
                    isolationDir = newIsolationDir();
                }
                auth = await generateFreshAuth(oauthProxy);
                flowConfig = buildOAuthFlowConfig(auth.authUrl, oauthProxy, oauthFingerprint, {
                    retryReason: attemptIndex === 1 ? 'initial' : (reuseSmsEnvironment ? `sms_retry_same_environment_${smsFailures}` : `fresh_retry_${attemptIndex}`),
                    isolationDir
                });
                if (context.taskJobKey) {
                    logTask(
                        context.taskJobKey,
                        reuseSmsEnvironment
                            ? `${context.taskLogPrefix || `[${targetLabel}] ${row.email}`}: 🔐 OAuth 第 ${attemptIndex}/${maxTotalAttempts} 次：短信超时后重新拉授权链接 + 换手机号，复用原代理/指纹，proxy=${describeSub2ApiOAuthProxyPick(oauthProxy)}，fingerprint=${oauthFingerprint.profileId}`
                            : `${context.taskLogPrefix || `[${targetLabel}] ${row.email}`}: 🔐 OAuth 第 ${attemptIndex}/${maxTotalAttempts} 次：新授权链接 + 新代理 + 新指纹，proxy=${describeSub2ApiOAuthProxyPick(oauthProxy)}，fingerprint=${oauthFingerprint.profileId}`
                    );
                }
                const result = await runSub2ApiOAuthBrowserChild(flowConfig);
                childResult = result;
                finalOauthProxy = oauthProxy;
                finalOauthFingerprint = oauthFingerprint;
                finalSessionId = auth.sessionId;
                usedOAuthMode = attemptIndex > 1 ? (reuseSmsEnvironment ? `browser_sms_retry_${attemptIndex}` : `browser_retry_${attemptIndex}`) : 'browser';
                break;
            } catch (error) {
                lastError = error;
                const message = redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || '')));
                const isCf = isSub2ApiOAuthCloudflareMessage(message);
                const isSms = isSub2ApiOAuthSmsRetryableMessage(message);
                const attemptRecord = {
                    mode: 'browser',
                    attempt: attemptIndex,
                    success: false,
                    message,
                    proxy: describeSub2ApiOAuthProxyPick(oauthProxy),
                    fingerprintId: oauthFingerprint?.profileId || '',
                    freshAuth: Boolean(auth?.authUrl),
                    cleanStorageState: true,
                    environmentReused: reuseSmsEnvironment,
                    classification: isCf ? 'cloudflare' : (isSms ? 'sms' : 'fatal')
                };
                if (isCf) {
                    cfFailures += 1;
                    smsRetryEnvironment = null;
                    const cooldown = markSub2ApiOAuthProxyCooldown(oauthProxy, message);
                    if (cooldown) attemptRecord.proxyCooldownMs = cooldown.cooldownMs;
                } else if (isSms) {
                    smsFailures += 1;
                    smsRetryEnvironment = {
                        proxyPick: oauthProxy,
                        fingerprint: oauthFingerprint,
                        isolationDir: flowConfig?.isolationDir || isolationDir || ''
                    };
                    attemptRecord.nextRetryKeepsEnvironment = true;
                } else {
                    smsRetryEnvironment = null;
                }
                oauthAttempts.push(attemptRecord);
                const buildWrappedAttemptError = (prefix, sourceError = error) => {
                    const wrapped = new Error(`${prefix}：${oauthAttempts.map((item) => item.message).join('；')}`);
                    wrapped.oauthAttempts = oauthAttempts;
                    wrapped.proxyLabel = describeSub2ApiOAuthProxyPick(oauthProxy);
                    wrapped.fingerprintId = oauthFingerprint?.profileId || '';
                    wrapped.cause = sourceError;
                    return wrapped;
                };
                if (isCf && cfFailures >= maxCfFailures) {
                    throw buildWrappedAttemptError('Cloudflare 连续两次命中，判定失败');
                }
                if (isSms && smsFailures >= maxSmsFailures) {
                    throw buildWrappedAttemptError('TigerSMS 连续两次未取得验证码，判定失败');
                }
                if ((!isCf && !isSms) || attemptIndex >= maxTotalAttempts) {
                    throw buildWrappedAttemptError('OAuth 提交流程失败');
                }
                if (context.taskJobKey) {
                    logTask(
                        context.taskJobKey,
                        isSms
                            ? `${context.taskLogPrefix || `[${targetLabel}] ${row.email}`}: 🔁 短信未取到，废弃当前授权和手机号；下一次只重新拉授权并换手机号，保留原代理/指纹环境`
                            : `${context.taskLogPrefix || `[${targetLabel}] ${row.email}`}: 🔁 遇到 CF，废弃当前授权和环境；下一次重新拉授权并更换代理/指纹`
                    );
                }
            }
        }
        if (!childResult) {
            throw lastError || new Error(`${targetLabel} OAuth 未完成`);
        }
    }

    const callback = childResult.result || {};
    if (!String(callback.code || '').trim()) {
        throw new Error(`${targetLabel} OAuth ${usedOAuthMode || context.oauthSubmitMode} 模式未返回 code`);
    }
    const oauthMode = usedOAuthMode || context.oauthSubmitMode || 'browser';
    const namePrefix = submitTarget === 'codex2api' ? storedConfig.codex2NamePrefix : storedConfig.namePrefix;
    const accountName = `${namePrefix || ''}${row.email}`;
    const createPayload = {
        sessionId: finalSessionId,
        code: callback.code,
        state: callback.state,
        redirectUri,
        name: accountName
    };
    if (submitTarget === 'codex2api') {
        if (finalOauthProxy?.proxy) createPayload.proxyUrl = finalOauthProxy.proxy;
    } else {
        createPayload.proxyId = storedConfig.proxyId;
        createPayload.groupIds = parseSub2ApiGroupIds(storedConfig.groupIdsText);
        createPayload.concurrency = storedConfig.concurrency;
        createPayload.priority = storedConfig.priority;
    }
    const created = await client.createOpenAIAccountFromOAuth(createPayload);
    const accountId = String(created.id || created.account_id || created.accountId || created?.account?.id || '').trim();
    const phone = callback.phone || callback.phone_number || null;
    const item = {
        id: row.id,
        email: row.email,
        success: true,
        accountId,
        oauthMode,
        phone,
        proxySource: finalOauthProxy?.proxy ? (finalOauthProxy.sourceKey || 'proxy') : 'direct',
        proxyReused: Boolean(finalOauthProxy?.reused),
        proxyReusedInBatch: Boolean(finalOauthProxy?.reused),
        proxyLabel: describeSub2ApiOAuthProxyPick(finalOauthProxy),
        fingerprintId: finalOauthFingerprint?.profileId || '',
        message: accountId ? `已通过 ${oauthMode} 提交到 ${targetLabel}，account_id=${accountId}` : `已通过 ${oauthMode} 提交到 ${targetLabel}`,
        oauthAttempts
    };
    item.metadata = {
        success: true,
        accountId,
        submitTarget,
        targetLabel,
        groupIdsText: submitTarget === 'codex2api' ? '' : storedConfig.groupIdsText,
        name: accountName,
        priority: submitTarget === 'codex2api' ? 0 : storedConfig.priority,
        concurrency: submitTarget === 'codex2api' ? 0 : storedConfig.concurrency,
        oauthMode,
        phone,
        proxySource: item.proxySource,
        proxyReused: item.proxyReused,
        proxyReusedInBatch: item.proxyReusedInBatch,
        proxyLabel: item.proxyLabel,
        fingerprintId: item.fingerprintId,
        oauthAttempts
    };
    return item;
}
async function startSub2ApiSubmitTask({ sourceType = 'sub', ids = [], rows = [], reqBody = {} } = {}) {
    const normalizedSourceType = normalizeSub2ApiSubmitSourceType(sourceType);
    const accountLabel = getSub2ApiSubmitSourceLabel(normalizedSourceType);
    if (activeSub2ApiSubmitJob?.jobKey) {
        throw createAdminRouteError(409, `已有 Sub2API 提交任务正在运行：${activeSub2ApiSubmitJob.jobKey}`);
    }
    if (!rows.length) {
        throw createAdminRouteError(400, getSub2ApiSubmitEmptyMessage(normalizedSourceType));
    }
    const runtime = await loadSub2ApiSubmitRuntimeConfig(reqBody);
    const submitTarget = runtime.submitTarget || 'sub2api';
    const targetLabel = runtime.targetLabel || getSub2ApiSubmitTargetLabel(submitTarget);
    const requestedMap = new Set(rows.map((row) => Number(row.id)));
    const initialSkipped = ids.filter((id) => !requestedMap.has(Number(id))).length;
    const targetCount = rows.length;
    const cdkCode = `SUB2API_SUBMIT:${submitTarget}:${normalizedSourceType}:${targetCount}`;
    const task = await store.createTaskLog({
        tokenPreview: `${targetLabel}_SUBMIT`,
        cdkCode,
        status: 'running',
        progress: 0
    });
    const usedProxyKeys = new Set();
    const results = [];
    const startedAt = Date.now();
    let attemptCount = 0;
    let successCount = 0;
    let failedCount = 0;
    let skipped = initialSkipped;
    let activeCount = 0;
    let aborted = false;
    let lastError = '';

    const buildSummary = () => ({
        kind: 'sub2api_submit',
        sourceType: normalizedSourceType,
        submitTarget,
        targetLabel,
        accountLabel,
        targetCount,
        requestedCount: ids.length,
        attemptCount,
        successCount,
        failedCount,
        skipped,
        activeCount,
        aborted,
        oauthMode: runtime.oauthSubmitMode,
        oauthHeadful: runtime.oauthHeadful,
        usedProxyCount: usedProxyKeys.size,
        lastError,
        stats: buildSub2ApiSubmitStats({ startedAt, targetCount, attemptCount, successCount, failedCount, skipped, activeCount }),
        results
    });
    const updateProgress = async (message, progress = null, status = 'running') => {
        const completedCount = Math.max(0, successCount + failedCount + Math.max(0, skipped - initialSkipped));
        const computed = progress == null
            ? Math.max(1, Math.min(99, Math.round((completedCount / Math.max(1, targetCount)) * 100)))
            : Math.max(0, Math.min(100, Number(progress) || 0));
        const summary = buildSummary();
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        await store.updateTaskLog(task.jobKey, {
            status,
            message: String(message || '').slice(0, 255),
            progress: computed,
            cdkCode,
            rawOutput: JSON.stringify(summary)
        }).catch(() => { });
        broadcastToTask(task.jobKey, {
            jobKey: task.jobKey,
            status,
            message,
            progress: computed,
            cdkCode,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
    });
    activeSub2ApiSubmitJob = {
        jobKey: task.jobKey,
        stop: () => {
            aborted = true;
            requestAdminGenerationStop(task.jobKey);
        }
    };

    (async () => {
        try {
            logTask(task.jobKey, `${targetLabel} 后台提交任务启动：${accountLabel} ${targetCount} 个，模式 ${runtime.oauthSubmitMode}，每个账号独立指纹/代理会话`);
            await updateProgress(`${targetLabel} 后台提交任务已启动：${accountLabel} ${targetCount} 个`, 1, 'running');
            for (const row of rows) {
                if (aborted) {
                    break;
                }
                activeCount = 1;
                attemptCount += 1;
                await updateProgress(`${targetLabel} OAuth 提交中 (${attemptCount}/${targetCount})：${row.email}`);
                const itemBase = { id: row.id, email: row.email, success: false, message: '' };
                try {
                    const item = await submitOneAccountCredentialRowToSub2Api(row, {
                        ...runtime,
                        usedProxyKeys,
                        taskJobKey: task.jobKey,
                        taskLogPrefix: `[${accountLabel}] ${row.email}`
                    });
                    if (item.skipped) {
                        skipped += 1;
                        results.push(item);
                        logTask(task.jobKey, `[${accountLabel}] ${row.email} 已跳过：${item.message}`);
                    } else {
                        const metadata = item.metadata || {
                            success: true,
                            accountId: item.accountId,
                            submitTarget,
                            targetLabel,
                            groupIdsText: runtime.storedConfig.groupIdsText,
                            name: `${submitTarget === 'codex2api' ? (runtime.storedConfig.codex2NamePrefix || '') : (runtime.storedConfig.namePrefix || '')}${row.email}`,
                            priority: submitTarget === 'codex2api' ? 0 : runtime.storedConfig.priority,
                            concurrency: submitTarget === 'codex2api' ? 0 : runtime.storedConfig.concurrency,
                            oauthMode: item.oauthMode,
                            phone: item.phone,
                            proxySource: item.proxySource,
                            proxyReused: item.proxyReused,
                            fingerprintId: item.fingerprintId
                        };
                        if (normalizedSourceType === 'unverified') {
                            await store.markUnverifiedAccountSub2apiResult(row.id, metadata);
                        } else if (normalizedSourceType === 'unknown') {
                            await store.markUnknownAccountSub2apiResult(row.id, metadata);
                        } else if (normalizedSourceType === 'sub2') {
                            await store.markSub2AccountSub2apiResult(row.id, metadata);
                        } else {
                            await store.markSubAccountSub2apiResult(row.id, metadata);
                        }
                        successCount += 1;
                        results.push(item);
                        logTask(task.jobKey, `[${accountLabel}] ${row.email} 提交成功${item.accountId ? ` account_id=${item.accountId}` : ''}，proxy=${item.proxySource || 'direct'}，fingerprint=${item.fingerprintId || '-'}`);
                    }
                } catch (error) {
                    const message = redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || '')));
                    lastError = message;
                    const failedItem = { ...itemBase, success: false, message };
                    if (Array.isArray(error.oauthAttempts) && error.oauthAttempts.length) {
                        failedItem.oauthAttempts = error.oauthAttempts;
                    }
                    if (error.proxyLabel) failedItem.proxyLabel = error.proxyLabel;
                    if (error.fingerprintId) failedItem.fingerprintId = error.fingerprintId;
                    if (normalizedSourceType === 'unverified') {
                        await store.markUnverifiedAccountSub2apiResult(row.id, { success: false, error: message }).catch(() => { });
                    } else if (normalizedSourceType === 'unknown') {
                        await store.markUnknownAccountSub2apiResult(row.id, { success: false, error: message }).catch(() => { });
                    } else if (normalizedSourceType === 'sub2') {
                        await store.markSub2AccountSub2apiResult(row.id, { success: false, error: message }).catch(() => { });
                    } else {
                        await store.markSubAccountSub2apiResult(row.id, { success: false, error: message }).catch(() => { });
                    }
                    failedCount += 1;
                    results.push(failedItem);
                    const attemptBrief = Array.isArray(failedItem.oauthAttempts) && failedItem.oauthAttempts.length
                        ? `；attempts=${failedItem.oauthAttempts.map((attempt) => `${attempt.mode}/${attempt.proxy || 'direct'}/${attempt.fingerprintId || '-'}/${attempt.cleanStorageState ? 'clean' : (attempt.usedStorageState ? 'state' : '-')}`).join(' | ')}`
                        : '';
                    logTask(task.jobKey, `[${accountLabel}] ${row.email} 提交失败：${message}${attemptBrief}`, 'warn');
                } finally {
                    activeCount = 0;
                }
                await updateProgress(`${targetLabel} OAuth 提交进度：成功 ${successCount}，失败 ${failedCount}，跳过 ${skipped}`);
            }
            const finalStatus = aborted ? 'maintenance' : (successCount > 0 ? 'success' : 'failed');
            const finalMessage = aborted
                ? `${targetLabel} 提交任务已停止：成功 ${successCount} 个，失败 ${failedCount} 个，跳过 ${skipped} 个`
                : `${targetLabel} 提交完成：成功 ${successCount} 个，失败 ${failedCount} 个${skipped ? `，跳过 ${skipped} 个不可提交` : ''}`;
            await updateProgress(finalMessage, 100, finalStatus);
        } catch (error) {
            lastError = redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || '')));
            failedCount = failedCount || targetCount;
            activeCount = 0;
            await updateProgress(`${targetLabel} 提交任务异常：${lastError}`, 100, 'failed');
            logTask(task.jobKey, `${targetLabel} 提交任务异常：${lastError}`, 'error');
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            if (activeSub2ApiSubmitJob?.jobKey === task.jobKey) {
                activeSub2ApiSubmitJob = null;
            }
        }
    })().catch((error) => {
        console.error(`[Sub2API Submit ${task.jobKey}] background loop crashed:`, error);
    });

    return {
        task,
        sourceType: normalizedSourceType,
        submitTarget,
        targetLabel,
        targetCount,
        skipped: initialSkipped,
        oauthMode: runtime.oauthSubmitMode
    };
}


function runSubAccountSessionFetchHttpChild(flowConfig = {}) {
    return new Promise((resolve, reject) => {
        const scriptPath = path.join(__dirname, 'chatgpt_http_session_fetch.py');
        const runDir = path.join(__dirname, 'logs', 'sub_account_session_fetch');
        fs.mkdirSync(runDir, { recursive: true });
        const fileName = `http_session_flow_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`;
        const resultFileName = `http_session_result_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.json`;
        const configPath = path.join(runDir, fileName);
        const resultPath = flowConfig.resultPath || path.join(runDir, resultFileName);
        const toolRoot = String(flowConfig.toolRoot || process.env.SUB_ACCOUNT_SESSION_FETCH_HTTP_TOOL_ROOT || process.env.HTTP_REGISTER_TOOL_ROOT || path.join(__dirname, 'docker', 'http_auth_tool')).trim();
        const configPayload = {
            ...flowConfig,
            mode: 'http_session_fetch',
            toolRoot,
            resultPath
        };
        fs.writeFileSync(configPath, JSON.stringify(configPayload, null, 2), 'utf8');
        const pythonBin = process.env.PYTHON_BIN || process.env.PYTHON || 'python3';
        const child = spawn(pythonBin, [scriptPath, '--config', configPath], {
            cwd: __dirname,
            env: {
                ...process.env,
                PYTHONUTF8: '1',
                PYTHONIOENCODING: 'utf-8',
                LANG: process.env.LANG || 'C.UTF-8',
                HTTP_REGISTER_TOOL_ROOT: toolRoot,
                AIO_API_PROXY: String(flowConfig.proxy || '').trim() || 'direct',
                AIO_CODEX_OAUTH_HTTP_FINGERPRINT_FLOW: String(flowConfig.fingerprintFlow || flowConfig.fingerprint?.flowName || '').trim(),
                AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK: '0',
                AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE: process.env.AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE || 'chrome136'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        activeProcesses.add(child);
        let settled = false;
        let output = '';
        let stdoutBuffer = '';
        let stderrBuffer = '';
        let resultPayload = null;
        let errorMessage = '';
        let timedOut = false;
        const timeoutMs = Math.max(60000, Number(flowConfig.timeoutMs || 8 * 60 * 1000) || 8 * 60 * 1000);
        const marker = '__CHATGPT_HTTP_SESSION_FETCH_RESULT__';
        const appendOutput = (text) => {
            output += String(text || '');
            if (output.length > 30000) {
                output = output.slice(-30000);
            }
        };
        const killChildTree = (signal = 'SIGTERM') => {
            const pid = Number(child.pid || 0);
            if (pid > 0) {
                try {
                    execFileSync('sh', ['-lc', `pkill -${signal.replace(/^SIG/, '')} -P ${pid} 2>/dev/null || true`], { stdio: 'ignore' });
                } catch (_) { }
            }
            try { child.kill(signal); } catch (_) { }
        };
        const timer = setTimeout(() => {
            if (settled) return;
            timedOut = true;
            errorMessage = 'Session/AT HTTP 子进程超时';
            killChildTree('SIGTERM');
            setTimeout(() => killChildTree('SIGKILL'), 10000).unref?.();
        }, timeoutMs + 30000);
        timer.unref?.();
        const handleLine = (line) => {
            const raw = String(line || '').trimEnd();
            if (!raw) return;
            if (raw.startsWith(marker)) {
                try {
                    resultPayload = JSON.parse(raw.slice(marker.length));
                    if (resultPayload && resultPayload.success === false) {
                        errorMessage = String(resultPayload.message || resultPayload.error || '').trim();
                    }
                } catch (error) {
                    errorMessage = `Session/AT HTTP 结果解析失败: ${error.message}`;
                }
                return;
            }
            appendOutput(`${raw}\n`);
        };
        const consume = (chunk, source) => {
            if (source === 'stderr') {
                stderrBuffer += String(chunk || '');
                const lines = stderrBuffer.split(/\r?\n/);
                stderrBuffer = lines.pop() || '';
                lines.forEach(handleLine);
                return;
            }
            stdoutBuffer += String(chunk || '');
            const lines = stdoutBuffer.split(/\r?\n/);
            stdoutBuffer = lines.pop() || '';
            lines.forEach(handleLine);
        };
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            activeProcesses.delete(child);
            try { fs.unlinkSync(configPath); } catch (_) { }
            fn(value);
        };
        child.stdout?.on('data', (chunk) => consume(chunk, 'stdout'));
        child.stderr?.on('data', (chunk) => consume(chunk, 'stderr'));
        child.on('error', (error) => {
            errorMessage = error.message || String(error || '');
        });
        child.on('close', (code, signal) => {
            if (stdoutBuffer) handleLine(stdoutBuffer);
            if (stderrBuffer) handleLine(stderrBuffer);
            if (!resultPayload) {
                try {
                    if (fs.existsSync(resultPath)) {
                        resultPayload = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
                    }
                } catch (_) { }
            }
            if (code === 0 && resultPayload?.success && resultPayload?.accessToken) {
                finish(resolve, { result: resultPayload, output, resultPath });
                return;
            }
            const detail = timedOut
                ? 'Session/AT HTTP 子进程超时'
                : (errorMessage || resultPayload?.message || resultPayload?.error || output.split(/\r?\n/).filter(Boolean).slice(-4).join(' | ') || `exit=${code} signal=${signal || ''}`);
            finish(reject, new Error(redactTigerSmsSecret(redactMotherBatchLog(detail))));
        });
    });
}


async function loadSubAccountSessionFetchRuntimeConfig(reqBody = {}) {
    const tigerConfig = await getStoredTigerSmsConfig();
    const oauthTimeoutMs = Math.max(60000, Number(reqBody?.timeoutMs || reqBody?.timeout_ms || 8 * 60 * 1000) || 8 * 60 * 1000);
    const oauthHeadful = String(reqBody?.headful || '').trim() === '1' || reqBody?.headful === true;
    return { tigerConfig, oauthTimeoutMs, oauthHeadful };
}

function dateFromJwtNumeric(value) {
    const n = Number(value || 0);
    if (!Number.isFinite(n) || n <= 0) return null;
    return new Date(n > 20000000000 ? n : n * 1000);
}

function parseSessionJsonText(value) {
    const text = String(value || '').trim();
    if (!text) return null;
    try { return JSON.parse(text); } catch (_) { return null; }
}

async function fetchOneSubAccountSession(row, context = {}) {
    if (!row || !row.email) {
        throw new Error('账号行为空，无法取 Session/AT');
    }
    const oauthProxy = await getSub2ApiOAuthSubmitProxy(context.usedProxyKeys || new Set());
    const oauthFingerprint = createSub2ApiOAuthFingerprint({ email: row.email, id: row.id });
    const sessionArtifactPath = getSubAccountSessionFetchArtifactPath(row.email);
    const storageStatePath = getSubAccountSessionFetchStorageStatePath(row.email) || getSub2ApiOAuthStorageStatePath(row.email);
    const tracePath = getSubAccountSessionFetchTracePath(row.email);
    const flowConfig = {
        mode: 'http_session_fetch',
        email: row.email,
        password: row.password,
        mfaLink: row.mfaLink,
        mfaSecret: row.mfaLink,
        codeUrl: row.codeUrl || row.code_url || '',
        storageStatePath,
        sessionArtifactPath,
        tracePath,
        proxy: oauthProxy.proxy,
        proxySourceKey: oauthProxy.sourceKey,
        proxyReusedInBatch: oauthProxy.reused,
        fingerprint: oauthFingerprint,
        fingerprintFlow: oauthFingerprint.flowName,
        timeoutMs: context.oauthTimeoutMs,
        otpTimeoutSeconds: context.otpTimeoutSeconds || 180,
        otpIntervalSeconds: context.otpIntervalSeconds || 2
    };
    const childResult = await runSubAccountSessionFetchHttpChild(flowConfig);
    const result = childResult.result || {};
    let sessionData = result.sessionData || result.session || null;
    if (!sessionData && result.sessionArtifactPath) {
        const artifact = readJsonFileSafe(result.sessionArtifactPath);
        sessionData = getSessionPayloadFromArtifact(artifact);
    }
    if (!sessionData && sessionArtifactPath) {
        const artifact = readJsonFileSafe(sessionArtifactPath);
        sessionData = getSessionPayloadFromArtifact(artifact);
    }
    const accessToken = firstNonEmptyString(
        result.accessToken,
        result.access_token,
        extractAccessTokenFromSessionArtifact(sessionData || {}),
        extractAccessTokenFromSessionArtifact(readJsonFileSafe(result.sessionArtifactPath || sessionArtifactPath) || {})
    );
    if (!sessionData || typeof sessionData !== 'object') {
        throw new Error('Session/AT 获取成功标记异常：未读取到完整 session JSON');
    }
    if (!accessToken) {
        throw new Error('Session/AT 获取失败：session 中未找到 access token');
    }
    const jwtPayload = decodeJwtPayload(accessToken);
    return {
        id: row.id,
        email: row.email,
        success: true,
        message: '已获取 Session 和 AccessToken',
        sessionData,
        accessToken,
        accessTokenIssuedAt: dateFromJwtNumeric(jwtPayload.iat),
        accessTokenExpiresAt: dateFromJwtNumeric(jwtPayload.exp),
        storageStatePath: result.storageStatePath || storageStatePath,
        sessionArtifactPath: result.sessionArtifactPath || sessionArtifactPath,
        proxySource: oauthProxy.proxy ? (oauthProxy.sourceKey || 'proxy') : 'direct',
        proxyReused: Boolean(oauthProxy.reused),
        proxyReusedInBatch: Boolean(oauthProxy.reused),
        fingerprintId: oauthFingerprint.profileId,
        tokenLength: accessToken.length,
        sessionLength: JSON.stringify(sessionData).length
    };
}

async function startSubAccountSessionFetchTask({ ids = [], rows = [], reqBody = {} } = {}) {
    if (activeSubAccountSessionFetchJob?.jobKey) {
        throw createAdminRouteError(409, `已有 Session/AT 获取任务正在运行：${activeSubAccountSessionFetchJob.jobKey}`);
    }
    if (!rows.length) {
        throw createAdminRouteError(400, '选中的月限账号里没有可取 Session/AT 的账号；需要已验登且保存密码和 MFA');
    }
    const runtime = await loadSubAccountSessionFetchRuntimeConfig(reqBody);
    const requestedMap = new Set(rows.map((row) => Number(row.id)));
    const initialSkipped = ids.filter((id) => !requestedMap.has(Number(id))).length;
    const targetCount = rows.length;
    const cdkCode = `SUB_ACCOUNT_SESSION_FETCH:${targetCount}`;
    const task = await store.createTaskLog({
        tokenPreview: 'SUB_ACCOUNT_SESSION_FETCH',
        cdkCode,
        status: 'running',
        progress: 0
    });
    const usedProxyKeys = new Set();
    const results = [];
    const startedAt = Date.now();
    let attemptCount = 0;
    let successCount = 0;
    let failedCount = 0;
    let skipped = initialSkipped;
    let activeCount = 0;
    let aborted = false;
    let lastError = '';

    const buildSummary = () => ({
        kind: 'sub_account_session_fetch',
        targetCount,
        requestedCount: ids.length,
        attemptCount,
        successCount,
        failedCount,
        skipped,
        activeCount,
        aborted,
        oauthHeadful: runtime.oauthHeadful,
        usedProxyCount: usedProxyKeys.size,
        lastError,
        stats: buildSub2ApiSubmitStats({ startedAt, targetCount, attemptCount, successCount, failedCount, skipped, activeCount }),
        results
    });
    const updateProgress = async (message, progress = null, status = 'running') => {
        const completedCount = Math.max(0, successCount + failedCount + Math.max(0, skipped - initialSkipped));
        const computed = progress == null
            ? Math.max(1, Math.min(99, Math.round((completedCount / Math.max(1, targetCount)) * 100)))
            : Math.max(0, Math.min(100, Number(progress) || 0));
        const summary = buildSummary();
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        await store.updateTaskLog(task.jobKey, {
            status,
            message: String(message || '').slice(0, 255),
            progress: computed,
            cdkCode,
            rawOutput: JSON.stringify(summary)
        }).catch(() => { });
        broadcastToTask(task.jobKey, {
            jobKey: task.jobKey,
            status,
            message,
            progress: computed,
            cdkCode,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    };

    registerAdminGenerationStop(task.jobKey, () => { aborted = true; });
    activeSubAccountSessionFetchJob = {
        jobKey: task.jobKey,
        stop: () => {
            aborted = true;
            requestAdminGenerationStop(task.jobKey);
        }
    };

    (async () => {
        try {
            logTask(task.jobKey, `Session/AT 获取任务启动：月限账号 ${targetCount} 个，每个账号使用纯 HTTP 登录工具 + 独立代理会话`);
            await updateProgress(`Session/AT 获取任务已启动：月限账号 ${targetCount} 个（纯 HTTP 登录）`, 1, 'running');
            for (const row of rows) {
                if (aborted) break;
                activeCount = 1;
                attemptCount += 1;
                await updateProgress(`Session/AT 获取中 (${attemptCount}/${targetCount})：${row.email}`);
                try {
                    const item = await fetchOneSubAccountSession(row, { ...runtime, usedProxyKeys });
                    await store.moveSubAccountToSessionPool(row.id, item);
                    successCount += 1;
                    results.push({
                        id: item.id,
                        email: item.email,
                        success: true,
                        message: item.message,
                        tokenLength: item.tokenLength,
                        sessionLength: item.sessionLength,
                        proxySource: item.proxySource,
                        proxyReused: item.proxyReused,
                        fingerprintId: item.fingerprintId,
                        sessionArtifactPath: item.sessionArtifactPath,
                        storageStatePath: item.storageStatePath
                    });
                    logTask(task.jobKey, `[Session/AT] ${row.email} 获取成功，tokenLength=${item.tokenLength}，proxy=${item.proxySource || 'direct'}，fingerprint=${item.fingerprintId || '-'}`);
                } catch (error) {
                    const message = redactTigerSmsSecret(error.message || String(error || ''));
                    lastError = message;
                    await store.markSubAccountSessionFetchFailure(row.id, message).catch(() => { });
                    failedCount += 1;
                    results.push({ id: row.id, email: row.email, success: false, message });
                    logTask(task.jobKey, `[Session/AT] ${row.email} 获取失败：${message}`, 'warn');
                } finally {
                    activeCount = 0;
                }
                await updateProgress(`Session/AT 获取进度：成功 ${successCount}，失败 ${failedCount}，跳过 ${skipped}`);
            }
            const finalStatus = aborted ? 'maintenance' : (successCount > 0 ? 'success' : 'failed');
            const finalMessage = aborted
                ? `Session/AT 获取任务已停止：成功 ${successCount} 个，失败 ${failedCount} 个，跳过 ${skipped} 个`
                : `Session/AT 获取完成：成功 ${successCount} 个，失败 ${failedCount} 个${skipped ? `，跳过 ${skipped} 个不可获取` : ''}`;
            await updateProgress(finalMessage, 100, finalStatus);
        } catch (error) {
            lastError = redactTigerSmsSecret(error.message || String(error || ''));
            failedCount = failedCount || targetCount;
            activeCount = 0;
            await updateProgress(`Session/AT 获取任务异常：${lastError}`, 100, 'failed');
            logTask(task.jobKey, `Session/AT 获取任务异常：${lastError}`, 'error');
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            if (activeSubAccountSessionFetchJob?.jobKey === task.jobKey) {
                activeSubAccountSessionFetchJob = null;
            }
        }
    })().catch((error) => {
        console.error(`[Session/AT Fetch ${task.jobKey}] background loop crashed:`, error);
    });

    return {
        task,
        targetCount,
        skipped: initialSkipped,
        headful: runtime.oauthHeadful
    };
}

function sendSubAccountSessionExport(res, rows = [], { requestedCount = 0, exportType = 'session', markedCount = null } = {}) {
    const type = String(exportType || 'session').trim().toLowerCase();
    let contentType = 'text/plain; charset=utf-8';
    let suffix = '完整Session';
    let lines = [];
    if (type === 'at') {
        suffix = 'AccessToken';
        lines = rows.map((row) => row.accessToken || '').filter(Boolean);
    } else if (type === 'email_at') {
        suffix = '邮箱-AccessToken';
        lines = rows.map((row) => row.accessToken ? `${row.email}--${row.accessToken}` : '').filter(Boolean);
    } else {
        suffix = '完整Session_JSONL';
        contentType = 'application/x-ndjson; charset=utf-8';
        lines = rows.map((row) => {
            const parsed = parseSessionJsonText(row.sessionJson);
            return JSON.stringify({
                email: row.email,
                password: row.password,
                mfaLink: row.mfaLink || '',
                accessToken: row.accessToken || '',
                accessTokenIssuedAt: formatSub2SubmittedExportDate(row.accessTokenIssuedAt),
                accessTokenExpiresAt: formatSub2SubmittedExportDate(row.accessTokenExpiresAt),
                fetchedAt: formatSub2SubmittedExportDate(row.fetchedAt),
                session: parsed || row.sessionJson || ''
            });
        });
    }
    const fileName = `月限SessionAT_${suffix}_${new Date().toISOString().slice(0, 10)}_${Date.now()}.${type === 'session' ? 'jsonl' : 'txt'}`;
    const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
    res.setHeader('X-PPlus-Exported-Count', String(rows.length));
    res.setHeader('X-PPlus-Requested-Count', String(requestedCount || rows.length));
    res.setHeader('X-PPlus-Skipped-Count', String(Math.max(0, Number(requestedCount || rows.length) - rows.length)));
    if (markedCount != null) {
        res.setHeader('X-PPlus-Marked-Exported', String(markedCount));
    }
    res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
    res.setHeader('Content-Type', contentType);
    res.send(fileBuffer);
}


app.get('/api/admin/unverified-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const options = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listUnverifiedAccounts(options);
        return sendAccountPoolListResponse(res, result, options);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});


app.post('/api/admin/unverified-accounts/reverify-start', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        if (activeUnverifiedReverifyJob?.jobKey) {
            return res.status(409).json({
                success: false,
                jobKey: activeUnverifiedReverifyJob.jobKey,
                message: '已有未验登补验登任务正在运行'
            });
        }
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要补验登的未验登账号' });
        }
        const concurrency = Math.max(1, Math.min(10, Math.floor(Number(req.body?.concurrency || 1) || 1)));
        await store.setAppConfigValue('unverified_reverify_concurrency', String(concurrency));
        const launched = await startUnverifiedReverifyTask({ ids, concurrency });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            targetCount: launched.targetCount,
            concurrency: launched.concurrency,
            skipped: launched.skipped,
            message: `未验登补验登后台任务已启动：${launched.targetCount} 个账号，并发 ${launched.concurrency}${launched.skipped ? `，跳过 ${launched.skipped} 个不可补验登账号` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/unverified-accounts/reverify-active', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        let jobKey = String(activeUnverifiedReverifyJob?.jobKey || '').trim();
        let task = jobKey ? await store.getTaskStatus(jobKey).catch(() => null) : null;
        if (!task || TERMINAL_TASK_STATUSES.has(String(task.status || ''))) {
            const latest = await store.getLatestUnverifiedReverifyTask({ runningOnly: true }).catch(() => null);
            if (latest?.job_key || latest?.jobKey) {
                jobKey = String(latest.job_key || latest.jobKey || '').trim();
                task = latest;
            }
        }
        if (!jobKey || !task || String(task.status || '') !== 'running') {
            return res.json({ success: true, active: false, message: '当前没有运行中的未验登补验登任务' });
        }
        const summary = parseTaskSummaryByKind(task, 'unverified_reverify');
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        return res.json({
            success: true,
            active: true,
            jobKey,
            canStop: activeUnverifiedReverifyJob?.jobKey === jobKey,
            status: task.status || 'running',
            message: task.message || '未验登补验登任务运行中',
            progress: Number(task.progress || 0),
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unverified-accounts/reverify-stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || activeUnverifiedReverifyJob?.jobKey || '').trim();
        if (!jobKey) {
            return res.json({ success: true, stopped: 0, message: '当前没有运行中的未验登补验登任务' });
        }
        const ok = requestAdminGenerationStop(jobKey);
        if (activeUnverifiedReverifyJob?.jobKey === jobKey && typeof activeUnverifiedReverifyJob.stop === 'function') {
            activeUnverifiedReverifyJob.stop();
        }
        res.json({
            success: true,
            stopped: ok ? 1 : 0,
            jobKey,
            message: ok ? '已发送停止未验登补验登任务指令' : '未找到运行中的未验登补验登任务'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unverified-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listUnverifiedAccountCredentialExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll
                    ? '未验登号池里没有可导出的账号；需要注册/MFA 已完成并保存随机密码和 MFA'
                    : '选中的账号里没有可导出的未验登账号；需要注册/MFA 已完成并保存随机密码和 MFA'
            });
        }
        const markedCount = await store.markUnverifiedAccountCredentialsExported(rows.map((row) => row.id));
        sendCredentialPoolExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '未验登',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unverified-accounts/sub2api-export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all';
        if (!ids.length && !exportAll) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要导出的已提交 Sub2 未验登账号，或选择导出全部已提交'
            });
        }
        const rows = await store.listUnverifiedAccountSub2apiSubmittedExportRows(ids, { all: exportAll });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: '没有可导出的已提交 Sub2 未验登账号'
            });
        }
        sendSub2SubmittedAccountExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '未验登'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unverified-accounts/sub2api-submit', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要提交的未验登账号' });
        }
        const rows = await store.listUnverifiedAccountCredentialExportRows(ids);
        const launched = await startSub2ApiSubmitTask({
            sourceType: 'unverified',
            ids,
            rows,
            reqBody: req.body || {}
        });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            sourceType: launched.sourceType,
            requested: ids.length,
            matched: rows.length,
            skipped: launched.skipped,
            targetCount: launched.targetCount,
            oauthMode: launched.oauthMode,
            submitTarget: launched.submitTarget,
            targetLabel: launched.targetLabel,
            message: `${launched.targetLabel || 'Sub2API'} 后台提交任务已启动：未验登账号 ${launched.targetCount} 个${launched.skipped ? `，跳过 ${launched.skipped} 个不可提交` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});


app.post('/api/admin/sub-accounts/session-fetch', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要取 Session/AT 的月限账号' });
        }
        const rows = await store.listSubAccountSessionFetchRows(ids);
        const launched = await startSubAccountSessionFetchTask({ ids, rows, reqBody: req.body || {} });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            requested: ids.length,
            matched: rows.length,
            skipped: launched.skipped,
            targetCount: launched.targetCount,
            headful: launched.headful,
            message: `Session/AT 获取后台任务已启动：月限账号 ${launched.targetCount} 个${launched.skipped ? `，跳过 ${launched.skipped} 个不可获取账号` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: redactTigerSmsSecret(error.message || String(error || '')) });
    }
});

app.get('/api/admin/sub-account-session-fetch-active', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        let jobKey = String(activeSubAccountSessionFetchJob?.jobKey || '').trim();
        let task = jobKey ? await store.getTaskStatus(jobKey).catch(() => null) : null;
        if (!task || TERMINAL_TASK_STATUSES.has(String(task.status || ''))) {
            const latest = await store.getLatestSubAccountSessionFetchTask({ runningOnly: true }).catch(() => null);
            if (latest?.job_key || latest?.jobKey) {
                jobKey = String(latest.job_key || latest.jobKey || '').trim();
                task = latest;
            }
        }
        if (!jobKey || !task || String(task.status || '') !== 'running') {
            return res.json({ success: true, active: false, message: '当前没有运行中的 Session/AT 获取任务' });
        }
        const summary = parseTaskSummaryByKind(task, 'sub_account_session_fetch');
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        return res.json({
            success: true,
            active: true,
            jobKey,
            canStop: activeSubAccountSessionFetchJob?.jobKey === jobKey,
            status: task.status || 'running',
            message: task.message || 'Session/AT 获取任务运行中',
            progress: Number(task.progress || 0),
            cdkCode: task.cdk_code || null,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactTigerSmsSecret(error.message || String(error || '')) });
    }
});

app.post('/api/admin/sub-account-session-fetch-stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || activeSubAccountSessionFetchJob?.jobKey || '').trim();
        if (!jobKey) {
            return res.json({ success: true, stopped: 0, message: '当前没有运行中的 Session/AT 获取任务' });
        }
        const ok = requestAdminGenerationStop(jobKey);
        if (activeSubAccountSessionFetchJob?.jobKey === jobKey && typeof activeSubAccountSessionFetchJob.stop === 'function') {
            activeSubAccountSessionFetchJob.stop();
        }
        res.json({
            success: true,
            stopped: ok ? 1 : 0,
            jobKey,
            message: ok ? '已发送停止 Session/AT 获取任务指令；当前账号执行完后会停止后续账号' : '未找到运行中的 Session/AT 获取任务'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactTigerSmsSecret(error.message || String(error || '')) });
    }
});

app.get('/api/admin/sub-account-sessions', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const options = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listSubAccountSessions(options);
        return sendAccountPoolListResponse(res, result, options);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/sub-account-sessions/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportType = ['at', 'email_at'].includes(String(req.body?.exportType || req.body?.export_type || '').trim().toLowerCase())
            ? String(req.body?.exportType || req.body?.export_type).trim().toLowerCase()
            : 'session';
        const scope = String(req.body?.scope || '').trim().toLowerCase();
        const exportAll = req.body?.all === true || scope === 'all';
        if (!ids.length && !exportAll) {
            return res.status(400).json({ success: false, message: '请先勾选要导出的 Session/AT 记录，或选择导出全部' });
        }
        const rows = await store.listSubAccountSessionExportRows(ids, {
            all: exportAll,
            allowEmptyAll: exportAll,
            exportType,
            status: req.body?.status || 'all',
            keyword: req.body?.keyword || ''
        });
        if (!rows.length) {
            return res.status(400).json({ success: false, message: exportType === 'session' ? '没有可导出的完整 Session' : '没有可导出的 AccessToken' });
        }
        const markedCount = await store.markSubAccountSessionsExported(rows.map((row) => row.id), exportType);
        sendSubAccountSessionExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            exportType,
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/sub-account-sessions', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的 Session/AT 记录' });
        }
        const result = await store.deleteSubAccountSessions(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0 ? `已删除 ${result.deleted} 条 Session/AT 记录` : '没有匹配到可删除的 Session/AT 记录'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/sub2api-submit-active', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        let jobKey = String(activeSub2ApiSubmitJob?.jobKey || '').trim();
        let task = jobKey ? await store.getTaskStatus(jobKey).catch(() => null) : null;
        if (!task || TERMINAL_TASK_STATUSES.has(String(task.status || ''))) {
            const latest = await store.getLatestSub2ApiSubmitTask({ runningOnly: true }).catch(() => null);
            if (latest?.job_key || latest?.jobKey) {
                jobKey = String(latest.job_key || latest.jobKey || '').trim();
                task = latest;
            }
        }
        if (!jobKey || !task || String(task.status || '') !== 'running') {
            return res.json({
                success: true,
                active: false,
                message: '当前没有运行中的提交任务'
            });
        }
        const summary = parseTaskSummaryByKind(task, 'sub2api_submit');
        const transportSummary = prepareMotherBatchSummaryForTransport(summary);
        return res.json({
            success: true,
            active: true,
            jobKey,
            canStop: activeSub2ApiSubmitJob?.jobKey === jobKey,
            status: task.status || 'running',
            message: task.message || `${summary.targetLabel || 'Sub2API'} 提交任务运行中`,
            progress: Number(task.progress || 0),
            cdkCode: task.cdk_code || null,
            summary: transportSummary,
            stats: transportSummary?.stats || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});

app.post('/api/admin/sub2api-submit-stop', authenticateAdmin, async (req, res) => {
    try {
        const jobKey = String(req.body?.jobKey || activeSub2ApiSubmitJob?.jobKey || '').trim();
        if (!jobKey) {
            return res.json({ success: true, stopped: 0, message: '当前没有运行中的提交任务' });
        }
        const ok = requestAdminGenerationStop(jobKey);
        if (activeSub2ApiSubmitJob?.jobKey === jobKey && typeof activeSub2ApiSubmitJob.stop === 'function') {
            activeSub2ApiSubmitJob.stop();
        }
        res.json({
            success: true,
            stopped: ok ? 1 : 0,
            jobKey,
            message: ok ? '已发送停止提交任务指令；当前账号执行完后会停止后续账号' : '未找到运行中的提交任务'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});

app.get('/api/admin/sub2-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const options = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listSub2Accounts(options);
        return sendAccountPoolListResponse(res, result, options);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/sub2-accounts/sub2api-submit', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要补登/重新授权的 Sub2 账号' });
        }
        const rows = await store.listSub2AccountCredentialExportRows(ids, { allowEmptyAll: false });
        const launched = await startSub2ApiSubmitTask({
            sourceType: 'sub2',
            ids,
            rows,
            reqBody: { ...(req.body || {}), resubmit: true }
        });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            sourceType: launched.sourceType,
            requested: ids.length,
            matched: rows.length,
            skipped: launched.skipped,
            targetCount: launched.targetCount,
            oauthMode: launched.oauthMode,
            submitTarget: launched.submitTarget,
            targetLabel: launched.targetLabel,
            message: `${launched.targetLabel || 'Sub2API'} 补登/重新授权后台任务已启动：${launched.targetCount} 个账号${launched.skipped ? `，跳过 ${launched.skipped} 个不可补登账号` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});

app.post('/api/admin/sub2-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const scope = String(req.body?.scope || '').trim().toLowerCase();
        const exportAll = req.body?.all === true || scope === 'all';
        const exportUnexported = req.body?.unexported === true || scope === 'unexported';
        if (!ids.length && !exportAll && !exportUnexported) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要导出的 Sub2 账号，或选择导出全部/未导出'
            });
        }
        const options = {
            all: exportAll || exportUnexported,
            allowEmptyAll: exportAll || exportUnexported,
            status: exportUnexported ? 'unexported' : (req.body?.status || 'all'),
            sourceType: req.body?.sourceType || req.body?.source || 'all',
            keyword: req.body?.keyword || ''
        };
        const rows = await store.listSub2AccountCredentialExportRows(ids, options);
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: '没有可导出的 Sub2 账号'
            });
        }
        const markedCount = await store.markSub2AccountsExported(rows.map((row) => row.id));
        sendSub2SubmittedAccountExport(res, rows, {
            requestedCount: exportAll || exportUnexported ? rows.length : ids.length,
            label: exportUnexported ? 'Sub2号池未导出' : 'Sub2号池',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/sub2-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的 Sub2 账号' });
        }
        const result = await store.deleteSub2Accounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个 Sub2 账号`
                : '没有匹配到可删除的 Sub2 账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/unverified-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的未验登账号' });
        }
        const result = await store.deleteUnverifiedAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个未验登账号`
                : '没有匹配到可删除的未验登账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/unknown-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const options = normalizeAdminAccountListOptions(req.query || {});
        const result = await store.listUnknownAccounts(options);
        return sendAccountPoolListResponse(res, result, options);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unknown-accounts/export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all' || !ids.length;
        const rows = await store.listUnknownAccountCredentialExportRows(ids, { all: exportAll, allowEmptyAll: true });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: exportAll
                    ? '未知号池里没有可导出的账号；需要账号已完成密码、MFA，并通过全新登录验证'
                    : '选中的账号里没有可导出的未知号池账号；需要账号已完成密码、MFA，并通过全新登录验证'
            });
        }
        const markedCount = await store.markUnknownAccountCredentialsExported(rows.map((row) => row.id));
        sendCredentialPoolExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '未知号池',
            markedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unknown-accounts/sub2api-export', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        const exportAll = req.body?.all === true || String(req.body?.scope || '').trim().toLowerCase() === 'all';
        if (!ids.length && !exportAll) {
            return res.status(400).json({
                success: false,
                message: '请先勾选要导出的已提交 Sub2 未知号池账号，或选择导出全部已提交'
            });
        }
        const rows = await store.listUnknownAccountSub2apiSubmittedExportRows(ids, { all: exportAll });
        if (!rows.length) {
            return res.status(400).json({
                success: false,
                message: '没有可导出的已提交 Sub2 未知号池账号'
            });
        }
        sendSub2SubmittedAccountExport(res, rows, {
            requestedCount: exportAll ? rows.length : ids.length,
            label: '未知号池'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/unknown-accounts/sub2api-submit', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = normalizeAdminNumericIds(req.body?.ids);
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要提交的未知号池账号' });
        }
        const rows = await store.listUnknownAccountCredentialExportRows(ids);
        const launched = await startSub2ApiSubmitTask({
            sourceType: 'unknown',
            ids,
            rows,
            reqBody: req.body || {}
        });
        res.json({
            success: true,
            jobKey: launched.task.jobKey,
            sourceType: launched.sourceType,
            requested: ids.length,
            matched: rows.length,
            skipped: launched.skipped,
            targetCount: launched.targetCount,
            oauthMode: launched.oauthMode,
            submitTarget: launched.submitTarget,
            targetLabel: launched.targetLabel,
            message: `${launched.targetLabel || 'Sub2API'} 后台提交任务已启动：未知号池账号 ${launched.targetCount} 个${launched.skipped ? `，跳过 ${launched.skipped} 个不可提交` : ''}`
        });
    } catch (error) {
        const statusCode = Math.max(400, Math.min(599, Number(error.statusCode || 500) || 500));
        res.status(statusCode).json({ success: false, message: redactSub2ApiSecret(redactTigerSmsSecret(error.message || String(error || ''))) });
    }
});

app.delete('/api/admin/unknown-accounts', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids)
            ? Array.from(new Set(req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)))
            : [];
        if (!ids.length) {
            return res.status(400).json({ success: false, message: '请先勾选要删除的未知号池账号' });
        }
        const result = await store.deleteUnknownAccounts(ids);
        res.json({
            success: true,
            ...result,
            message: result.deleted > 0
                ? `已删除 ${result.deleted} 个未知号池账号`
                : '没有匹配到可删除的未知号池账号'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.use('/api/admin', authenticateAdmin);

app.get('/api/public/runtime', async (req, res) => {
    try {
        await ensureStoreReady();
        const maxConcurrentActivations = await store.getMaxConcurrentActivations();
        return res.json({
            success: true,
            runtime: {
                active_foreground_jobs: activeForegroundJobs.size,
                max_foreground_jobs: Math.max(1, Number(maxConcurrentActivations || 1))
            }
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/session', (req, res) => {
    const age = Date.now() - Number(req.admin.iat || 0);
    const shouldRefresh = age >= ADMIN_REFRESH_AFTER_MS;
    let refreshedToken = null;
    let payload = req.admin;

    if (shouldRefresh) {
        const refreshed = issueAdminToken(req.admin.pv);
        refreshedToken = refreshed.token;
        payload = refreshed.payload;
    }

    return res.json({
        success: true,
        refreshed: shouldRefresh,
        token: refreshedToken,
        expiresAt: payload.exp,
        issuedAt: payload.iat,
        permissions: payload.permissions
    });
});

app.get('/api/admin/update/status', async (_req, res) => {
    try {
        await ensureStoreReady();
        const update = await getAdminUpdateStatus();
        const blockers = await getUpdateBlockers();
        return res.json({ success: true, update, blockers });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/update/check', async (_req, res) => {
    try {
        const update = await callUpdater('/check', { method: 'POST', timeoutMs: 30000 });
        if (!update.success) {
            return res.status(502).json({ success: false, message: update.lastError || '检查更新失败', update });
        }
        return res.json({ success: true, update });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/update/start', async (req, res) => {
    try {
        await ensureStoreReady();
        const blockers = await getUpdateBlockers();
        if (blockers.length > 0) {
            return res.status(409).json({
                success: false,
                message: '当前有运行中任务，请等待任务结束后再更新',
                blockers
            });
        }
        const tag = String(req.body?.tag || '').trim();
        const update = await callUpdater('/update', {
            method: 'POST',
            body: tag ? { tag } : {},
            timeoutMs: 30000
        });
        if (!update.success) {
            return res.status(502).json({ success: false, message: update.lastError || update.message || '更新启动失败', update });
        }
        return res.json({ success: true, message: update.message || '更新任务已启动', update });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/update/rollback', async (_req, res) => {
    try {
        await ensureStoreReady();
        const blockers = await getUpdateBlockers();
        if (blockers.length > 0) {
            return res.status(409).json({
                success: false,
                message: '当前有运行中任务，请等待任务结束后再回滚',
                blockers
            });
        }
        const update = await callUpdater('/rollback', { method: 'POST', timeoutMs: 30000 });
        if (!update.success) {
            return res.status(502).json({ success: false, message: update.lastError || update.message || '回滚启动失败', update });
        }
        return res.json({ success: true, message: update.message || '回滚任务已启动', update });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/update/logs', async (req, res) => {
    try {
        const limit = Math.max(1, Math.min(500, Number(req.query.limit || 200) || 200));
        const update = await callUpdater(`/logs?limit=${limit}`, { timeoutMs: 5000 });
        if (!update.success) {
            return res.status(502).json({ success: false, message: update.lastError || '更新日志读取失败', events: [] });
        }
        return res.json({ success: true, events: Array.isArray(update.events) ? update.events : [] });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/data', async (req, res) => {
    try {
        await ensureStoreReady();
        await syncAccessDeactivatedProductStatuses();
        const data = await store.getAdminData();
        const system = await getSystemMetrics();
        data.update = await getAdminUpdateStatus();
        data.updateBlockers = await getUpdateBlockers();
        data.runtime = {
            active_activation_jobs: getTotalActiveJobs(),
            active_background_jobs: activeBackgroundJobs.size,
            active_foreground_jobs: activeForegroundJobs.size,
            system
        };
        res.json(data);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/error-screenshots', async (req, res) => {
    try {
        const { items, flows } = listDebugScreenshots({
            flow: req.query.flow,
            start_date: req.query.start_date,
            end_date: req.query.end_date
        });
        res.json({
            success: true,
            items,
            flows,
            total: items.length
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/error-screenshots/:id/image', (req, res) => {
    try {
        const filePath = resolveDebugScreenshotPath(req.params.id);
        if (!fs.existsSync(filePath)) {
            return res.status(404).json({ success: false, message: '截图不存在或已删除' });
        }
        res.setHeader('Cache-Control', 'private, max-age=60');
        res.type('png');
        return res.sendFile(filePath);
    } catch (error) {
        return res.status(400).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/error-screenshots', async (req, res) => {
    try {
        const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
        const uniqueIds = [...new Set(ids.map((id) => String(id || '').trim()).filter(Boolean))];
        if (!uniqueIds.length) {
            return res.status(400).json({ success: false, message: '请先选择要删除的截图' });
        }
        let deleted = 0;
        const failed = [];
        for (const id of uniqueIds) {
            try {
                const filePath = resolveDebugScreenshotPath(id);
                if (fs.existsSync(filePath)) {
                    await fs.promises.unlink(filePath);
                    deleted += 1;
                }
            } catch (error) {
                failed.push({ id, message: error.message });
            }
        }
        res.json({
            success: true,
            deleted,
            failed,
            message: failed.length
                ? `已删除 ${deleted} 张，${failed.length} 张删除失败`
                : `已删除 ${deleted} 张截图`
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/task-logs/:jobKey', async (req, res) => {
    try {
        await ensureStoreReady();
        const jobKey = decodeURIComponent(String(req.params.jobKey || '').trim());
        if (!jobKey) {
            return res.status(400).json({ success: false, message: '缺少任务标识' });
        }
        const { deleted } = await store.deleteTaskLogByJobKey(jobKey);
        if (!deleted) {
            return res.status(404).json({ success: false, message: '未找到该任务记录' });
        }
        return res.json({ success: true, message: '任务记录已删除' });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/task-logs/:jobKey/events', async (req, res) => {
    try {
        await ensureStoreReady();
        const jobKey = decodeURIComponent(String(req.params.jobKey || '').trim());
        if (!jobKey) {
            return res.status(400).json({ success: false, message: '缺少任务标识' });
        }
        const result = await store.listTaskEventLogs(jobKey, {
            afterId: req.query.after,
            limit: req.query.limit,
            tail: String(req.query.tail || '') === '1' || String(req.query.tail || '') === 'true'
        });
        return res.json({ success: true, ...result });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/config', async (req, res) => {
    try {
        await ensureStoreReady();
        const nextConfig = { ...(req.body || {}) };
        if (nextConfig.maintenance_mode) {
            nextConfig.maintenance_mode_drain = getTotalActiveJobs() > 0;
        } else {
            nextConfig.maintenance_mode_drain = false;
        }
        await store.saveConfig(nextConfig);
        ensureCliproxyChainProxy({ quiet: true }).catch((error) => {
            console.warn(`[Cliproxy] 配置保存后检查失败: ${error.message}`);
        });
        res.json({ success: true, message: '所有资产配置已保存' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/mail-router/gmail-watch', async (req, res) => {
    try {
        await ensureStoreReady();
        const data = await mailRouter.renewGmailWatch();
        return res.json({
            success: true,
            historyId: data.historyId || '',
            expiration: data.expiration || '',
            message: data.expiration
                ? `Gmail Watch 已续订，过期时间 ${new Date(Number(data.expiration)).toLocaleString()}`
                : 'Gmail Watch 已续订'
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message || String(error) });
    }
});

app.put('/api/admin/phones/:phone/status', async (req, res) => {
    try {
        await ensureStoreReady();
        const rawPhone = String(req.params.phone || '').trim();
        let phone = rawPhone;
        try {
            phone = decodeURIComponent(rawPhone).trim();
        } catch (_) {
            phone = rawPhone;
        }

        if (!phone) {
            return res.status(400).json({ success: false, message: '缺少手机号' });
        }

        const hasIsActive = Object.prototype.hasOwnProperty.call(req.body || {}, 'is_active');
        const hasActive = Object.prototype.hasOwnProperty.call(req.body || {}, 'active');
        if (!hasIsActive && !hasActive) {
            return res.status(400).json({ success: false, message: '缺少目标状态' });
        }

        const rawActive = hasIsActive ? req.body.is_active : req.body.active;
        const isActive = rawActive === true
            || rawActive === 1
            || rawActive === '1'
            || String(rawActive).toLowerCase() === 'true';

        const result = await store.updatePhoneAssetStatus(phone, isActive);
        if (!result.updated) {
            return res.status(404).json({ success: false, message: '未找到该手机号，请先同步手机号池到数据库' });
        }

        return res.json({
            success: true,
            message: isActive ? '手机号已恢复' : '手机号已作废',
            phone: result.phone,
            is_active: result.is_active,
            status: isActive ? 'normal' : result.status
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/change-password', async (req, res) => {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '').trim();

    if (!currentPassword) {
        return res.status(400).json({ success: false, message: '请输入原密码' });
    }

    if (newPassword.length < 6) {
        return res.status(400).json({ success: false, message: '新密码至少 6 位' });
    }

    try {
        await ensureStoreReady();
        const authConfig = await store.getAdminAuthConfig();

        if (!verifyPassword(currentPassword, authConfig.passwordHash)) {
            return res.status(400).json({ success: false, message: '原密码错误' });
        }

        if (verifyPassword(newPassword, authConfig.passwordHash)) {
            return res.status(400).json({ success: false, message: '新密码不能与原密码相同' });
        }

        await store.updateAdminPassword(newPassword);
        return res.json({ success: true, message: '密码修改成功，请重新登录' });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/cdks', async (req, res) => {
    try {
        await ensureStoreReady();
        res.json(await store.listCdks());
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/cdks/generate', async (req, res) => {
    try {
        await ensureStoreReady();
        const count = Math.max(1, Math.min(Number(req.body?.count) || 1, 100));
        const type = String(req.body?.type || '自助').trim() === '成品' ? '成品' : '自助';
        await Promise.all([
            store.setAppConfigValue('cdk_count', String(count)),
            store.setAppConfigValue('cdk_generate_type', type)
        ]);
        const newCdks = createCdks(count);
        const result = await store.insertCdks(newCdks, { type });
        res.json({
            success: true,
            message: `成功生成 ${newCdks.length} 个 ${type} CDK (数据库写入: ${result.insertedCount})`,
            cdks: newCdks,
            insertedCount: result.insertedCount
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/cdks/import', async (req, res) => {
    const cdks = Array.isArray(req.body?.cdks) ? req.body.cdks : [];
    if (cdks.length === 0) {
        return res.status(400).json({ success: false, message: '请提供要导入的卡密' });
    }

    try {
        await ensureStoreReady();
        const summary = await store.insertCdks(cdks);
        res.json({
            success: true,
            message: `导入完成，新增 ${summary.insertedCount} 个，重复 ${summary.duplicateCount} 个`,
            ...summary
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/cdks/:cdk/ship', async (req, res) => {
    try {
        await ensureStoreReady();
        const updated = await store.markCdkShipped(req.params.cdk);
        if (!updated) {
            return res.status(404).json({ success: false, message: 'CDK 不存在' });
        }
        res.json({ success: true, message: 'CDK 已标记出库' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/cdks/:cdk', async (req, res) => {
    try {
        await ensureStoreReady();
        await store.deleteCdk(req.params.cdk);
        res.json({ success: true, message: 'CDK 已删除' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 成品号管理
app.get('/api/admin/products', async (req, res) => {
    try {
        await ensureStoreReady();
        await syncAccessDeactivatedProductStatuses();
        res.json(await store.listProducts());
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/products/:id', async (req, res) => {
    try {
        await ensureStoreReady();
        await store.deleteProduct(req.params.id);
        res.json({ success: true, message: '成品号已删除' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.put('/api/admin/products/:id/status', async (req, res) => {
    try {
        await ensureStoreReady();
        const { status } = req.body;
        if (!['正常', '封禁'].includes(status)) {
            return res.status(400).json({ success: false, message: '无效的状态' });
        }
        await store.updateProductStatus(req.params.id, status);
        res.json({ success: true, message: '状态已更新', status });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.put('/api/admin/products/:id/shipped', async (req, res) => {
    try {
        await ensureStoreReady();
        const id = Number(req.params.id);
        if (!Number.isFinite(id) || id <= 0) {
            return res.status(400).json({ success: false, message: '无效的成品号 ID' });
        }
        const shipped = Boolean(req.body?.shipped);
        await store.markProductShipped(id, shipped ? 1 : 0);
        res.json({
            success: true,
            message: shipped ? '已标记为已出库' : '已标记为未出库',
            shipped
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

function getProductEmailApiExportUrl(row) {
    const emailApiUrl = String(row?.emailApiUrl || row?.email_api_url || '').trim();
    if (emailApiUrl) {
        return emailApiUrl;
    }

    const imapKey = String(row?.imapKey || row?.imap_key || '').trim();
    if (imapKey) {
        return `https://imap.chiyiyi.cloud/?key=${encodeURIComponent(imapKey)}`;
    }

    return '';
}

function buildProductProtocolInboxBundle(product) {
    const emailApiUrl = String(product?.emailApiUrl || product?.email_api_url || '').trim();
    if (emailApiUrl) {
        return {
            emailSource: 'pool',
            poolEmailApiUrl: emailApiUrl
        };
    }
    if (product?.isPoolEmail || product?.is_pool_email) {
        return {
            emailSource: 'pool'
        };
    }
    return {};
}

function getProtocolResultFilePath(result) {
    return String(result?.sub2apiPath || result?.sub2apiFile || result?.filePath || '').trim();
}

function isProtocolAddPhoneError(error) {
    const text = String(error?.message || error || '');
    return text.includes('当前账号触发手机号验证')
        || text.toLowerCase().includes('/add-phone')
        || text.toLowerCase().includes('add-phone');
}

async function markProductReadyFromStoredProtocolCredentials(product, onProgress = () => { }) {
    const refreshToken = String(product?.refreshToken || product?.refresh_token || '').trim();
    const sessionToken = String(product?.sessionToken || product?.session_token || '').trim();
    const sessionFilePath = String(product?.sessionFilePath || product?.session_file_path || '').trim();
    const fallbackFilePath = String(product?.filePath || product?.file_path || '').trim();
    const finalFilePath = sessionFilePath || fallbackFilePath;

    if (!finalFilePath || (!refreshToken && !sessionToken)) {
        return null;
    }

    onProgress({ progress: 95, message: '已找到数据库内保存的协议凭证，正在直接升级成品状态...' });
    await store.markProductReadyByEmail(product.email, finalFilePath, product.imapKey || product.imap_key || null);
    return {
        ok: true,
        path: 'stored-credentials',
        finalFilePath,
        result: {
            filePath: finalFilePath,
            sub2apiPath: finalFilePath,
            sub2apiFile: finalFilePath,
            refreshToken,
            sessionToken
        }
    };
}

async function extractProductProtocolCredentialsViaHttp(product, onProgress = () => { }) {
    const password = String(product?.password || '').trim();
    if (!password) {
        return { ok: false, error: '账号未保存密码，无法走 HTTP 协议提取' };
    }

    const email = String(product?.email || '').trim();
    const emailApiUrl = String(product?.emailApiUrl || product?.email_api_url || '').trim();
    const proxy = await store.getActiveProxy('proxy').catch(() => '');
    const { extractProtocolViaHttp } = require('./protocol-http-bridge');

    onProgress({ progress: 86, message: '正在通过 HTTP 协议提取凭证...' });
    const httpResult = await extractProtocolViaHttp({
        email,
        password,
        proxy: proxy || '',
        otpApiUrl: emailApiUrl
    }, (payload = {}) => {
        const detail = String(payload.message || payload.stage || '').trim();
        onProgress({
            progress: 88,
            message: detail ? `HTTP 协议提取：${detail}` : 'HTTP 协议提取中...'
        });
    });

    if (!httpResult.ok) {
        return httpResult;
    }

    const finalFilePath = String(
        httpResult.sessionFilePath
        || httpResult.credentialFilePath
        || httpResult.rawSuccessPath
        || ''
    ).trim();
    if (!finalFilePath) {
        return { ...httpResult, ok: false, error: 'HTTP 协议提取成功但未返回登录态文件路径' };
    }

    await store.upsertPendingProduct(email, httpResult.accessToken, {
        password,
        refreshToken: httpResult.refreshToken,
        sessionFilePath: httpResult.sessionFilePath
    });
    await store.markProductReadyByEmail(email, finalFilePath, product.imapKey || product.imap_key || null);

    return {
        ok: true,
        path: 'http',
        finalFilePath,
        result: {
            ...httpResult,
            filePath: finalFilePath,
            sub2apiPath: finalFilePath,
            sub2apiFile: finalFilePath
        }
    };
}

async function repairProductProtocolCredentials(product, onProgress = () => { }, runtimeJobKey = '', runtimeOptions = {}) {
    try {
        const storedResult = await markProductReadyFromStoredProtocolCredentials(product, onProgress);
        if (storedResult?.ok) {
            return {
                result: storedResult.result,
                finalFilePath: storedResult.finalFilePath,
                path: storedResult.path
            };
        }

        let httpError = '';
        try {
            const httpResult = await extractProductProtocolCredentialsViaHttp(product, onProgress);
            if (httpResult.ok) {
                return {
                    result: httpResult.result,
                    finalFilePath: httpResult.finalFilePath,
                    path: 'http'
                };
            }
            httpError = httpResult.error || 'HTTP 协议提取未返回结果';
        } catch (httpErr) {
            httpError = `HTTP 协议提取异常: ${httpErr.message || httpErr}`;
        }

        const fallbackEnabled = String(await store.getAppConfigValue('protocol_browser_fallback', '0')) === '1';
        if (!fallbackEnabled) {
            throw new Error(`HTTP 协议提取失败：${httpError}。浏览器兜底开关已关闭，未启动浏览器。`);
        }

        onProgress({ progress: 86, message: `HTTP 协议提取失败，正在启用浏览器兜底：${httpError}` });
        const { runProtocolProcess } = require('./product_activator');
        const inboxBundle = buildProductProtocolInboxBundle(product);
        const result = await runProtocolProcess(product.email, onProgress, runtimeJobKey, inboxBundle, runtimeOptions);
        const finalFilePath = getProtocolResultFilePath(result);
        if (!finalFilePath) {
            throw new Error('协议提取未返回有效结果');
        }
        await store.markProductReadyByEmail(product.email, finalFilePath, product.imapKey || product.imap_key || null);
        return { result, finalFilePath, path: 'browser-fallback' };
    } catch (error) {
        if (isProtocolAddPhoneError(error)) {
            await store.updateProductStatusByEmail(product.email, PRODUCT_STATUS_ADD_PHONE).catch(() => { });
            error.productAddPhoneRequired = true;
            error.message = `${error.message || '当前账号触发手机号验证'}，已标记为「${PRODUCT_STATUS_ADD_PHONE}」`;
        }
        throw error;
    }
}

// 手动补 RT：优先走 HTTP 协议提取（spawn Python http_auth_tool）；失败时受「protocol_browser_fallback」
// 兜底开关控制是否退到浏览器版 oauth_login。默认开关关闭 —— 浏览器仅作为兜底，需手动启用。
app.post('/api/admin/products/:id/retry-protocol', authenticateAdmin, async (req, res) => {
    try {
        await ensureStoreReady();

        const products = await store.listProductProtocolRepairTargets([req.params.id]);
        const product = products[0] || await store.getProductById(req.params.id);
        if (!product) {
            return res.status(404).json({ success: false, message: '成品不存在' });
        }
        if (!productNeedsProtocolRepair(product)) {
            return res.status(400).json({
                success: false,
                message: `成品当前状态为「${product.status}」，无需补 RT`
            });
        }

        const { finalFilePath, path: repairPath } = await repairProductProtocolCredentials(product, () => { }, '');
        return res.json({
            success: true,
            message: repairPath === 'http'
                ? 'HTTP 协议提取成功，已升级为「正常」'
                : '浏览器兜底协议提取成功，已升级为「正常」',
            email: product.email,
            filePath: finalFilePath,
            path: repairPath
        });
    } catch (error) {
        console.error('[admin/retry-protocol] 失败:', error.message);
        const statusCode = /浏览器兜底开关已关闭|无法走 HTTP 协议提取/.test(String(error.message || '')) ? 502 : 500;
        return res.status(statusCode).json({ success: false, message: error.message });
    }
});

function sanitizeExportFileName(name) {
    return String(name || '')
        .replace(/[\\/:*?"<>|]/g, '_')
        .replace(/\s+/g, ' ')
        .trim();
}

function buildCpaProductFileName(email, planType, accountId) {
    const safePlanType = String(planType || 'plus').trim() || 'plus';
    const safeEmail = String(email || '').trim();
    const hashAccountId = accountId
        ? crypto.createHash('sha256').update(String(accountId)).digest('hex').slice(0, 8)
        : '';

    return hashAccountId
        ? `${safeEmail}-${safePlanType}-${hashAccountId}.json`
        : `${safeEmail}-${safePlanType}.json`;
}

function resolveArtifactAbsolutePath(filePathValue) {
    if (!filePathValue) {
        return '';
    }
    return path.isAbsolute(filePathValue)
        ? filePathValue
        : path.join(__dirname, filePathValue);
}

function resolveNamedArtifactPath(kind, filename) {
    const normalizedFileName = String(filename || '').trim();
    if (!normalizedFileName) {
        return '';
    }

    const preferredDir = path.join(__dirname, 'product_files', kind);
    const preferredPath = path.join(preferredDir, normalizedFileName);
    if (fs.existsSync(preferredPath)) {
        return preferredPath;
    }

    const legacyRootPath = path.join(__dirname, 'product_files', normalizedFileName);
    if (fs.existsSync(legacyRootPath)) {
        return legacyRootPath;
    }

    return preferredPath;
}

function resolveProductArtifactInfo(downloadInfo) {
    const sub2apiPath = resolveArtifactAbsolutePath(downloadInfo?.filePath || '');
    const artifactInfo = {
        email: String(downloadInfo?.email || '').trim(),
        sub2apiPath: '',
        sub2apiFileName: null,
        cpaPath: '',
        cpaFileName: null
    };

    if (!sub2apiPath || !fs.existsSync(sub2apiPath)) {
        return artifactInfo;
    }

    artifactInfo.sub2apiPath = sub2apiPath;
    artifactInfo.sub2apiFileName = path.basename(sub2apiPath);

    try {
        const payload = JSON.parse(fs.readFileSync(sub2apiPath, 'utf8'));
        const entry = Array.isArray(payload?.accounts) ? payload.accounts[0] : null;
        const email = artifactInfo.email || String(entry?.name || entry?.extra?.email || '').trim();
        const planType = String(entry?.plan_type || 'plus').trim() || 'plus';
        const accountId = String(entry?.credentials?.chatgpt_account_id || '').trim();
        const cpaFileName = email ? `${email}.json` : '';
        let cpaPath = cpaFileName ? path.join(__dirname, 'product_files', 'cpa', cpaFileName) : '';

        if (cpaPath && !fs.existsSync(cpaPath) && email) {
            const legacyCpaFileName = buildCpaProductFileName(email, planType, accountId);
            cpaPath = path.join(__dirname, 'product_files', legacyCpaFileName);
        }

        artifactInfo.email = email;
        if (cpaPath && fs.existsSync(cpaPath)) {
            artifactInfo.cpaPath = cpaPath;
            artifactInfo.cpaFileName = path.basename(cpaPath);
        }
    } catch (_) { }

    return artifactInfo;
}

function sendJsonFileDownload(res, fullPath) {
    const fileName = path.basename(fullPath);
    res.setHeader('Content-Disposition', `attachment; filename=${fileName}`);
    res.setHeader('Content-Type', 'application/json');
    fs.createReadStream(fullPath).pipe(res);
}

function resolveProductCpaPath(product) {
    const email = String(product?.email || '').trim();
    if (email) {
        const directPath = path.join(__dirname, 'product_files', 'cpa', `${email}.json`);
        if (fs.existsSync(directPath)) {
            return directPath;
        }
    }

    const filePath = product?.filePath || product?.file_path || '';
    const artifactInfo = resolveProductArtifactInfo({ email, filePath });
    return artifactInfo.cpaPath || '';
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

function sanitizeSessionArtifactFileName(value) {
    return String(value || 'artifact')
        .trim()
        .replace(/[\\/:*?"<>|]/g, '_')
        .replace(/\s+/g, '_')
        .slice(0, 180) || 'artifact';
}

function readJsonFileSafe(filePath) {
    const target = String(filePath || '').trim();
    if (!target || !fs.existsSync(target)) {
        return null;
    }
    try {
        return JSON.parse(fs.readFileSync(target, 'utf8'));
    } catch (_) {
        return null;
    }
}

function resolveProductSessionArtifactPath(product) {
    const candidates = [];
    const storedPath = String(product?.sessionFilePath || product?.session_file_path || '').trim();
    if (storedPath) {
        candidates.push(path.isAbsolute(storedPath) ? storedPath : path.join(__dirname, storedPath));
    }
    const email = String(product?.email || '').trim();
    if (email) {
        candidates.push(path.join(__dirname, 'product_files', 'session', `${sanitizeSessionArtifactFileName(email)}.json`));
        candidates.push(path.join(__dirname, 'product_files', 'session', `${email}.json`));
    }
    return candidates.find((candidate, index) => candidate && candidates.indexOf(candidate) === index && fs.existsSync(candidate)) || '';
}

function loadProductSessionArtifact(product) {
    const artifactPath = resolveProductSessionArtifactPath(product);
    if (!artifactPath) {
        return null;
    }
    return readJsonFileSafe(artifactPath);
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

function findCookieValueRecursive(value, names) {
    if (!value || typeof value !== 'object') {
        return '';
    }
    if (Array.isArray(value)) {
        for (const child of value) {
            const token = findCookieValueRecursive(child, names);
            if (token) return token;
        }
        return '';
    }
    const cookieName = String(value.name || '').trim();
    if (cookieName && names.includes(cookieName)) {
        const token = String(value.value || '').trim();
        if (token) return token;
    }
    for (const child of Object.values(value)) {
        const token = findCookieValueRecursive(child, names);
        if (token) return token;
    }
    return '';
}

function getSessionPayloadFromArtifact(artifact) {
    if (!artifact || typeof artifact !== 'object') {
        return {};
    }
    return artifact.session && typeof artifact.session === 'object' ? artifact.session : artifact;
}

function extractAccessTokenFromSessionArtifact(artifact) {
    const session = getSessionPayloadFromArtifact(artifact);
    return firstNonEmptyString(
        session.accessToken,
        session.access_token,
        artifact?.accessToken,
        artifact?.access_token,
        findTokenFieldRecursive(artifact, [
            'activation_account_token',
            'chatgpt_session_access_token',
            'at',
            'tk',
            'acctk',
            'accessToken',
            'access_token'
        ])
    );
}

function extractRefreshTokenFromSessionArtifact(artifact) {
    const session = getSessionPayloadFromArtifact(artifact);
    return firstNonEmptyString(
        session.sessionToken,
        session.session_token,
        session['__Secure-next-auth.session-token'],
        session.chatgpt_session_token,
        session.refresh_token,
        artifact?.session_token,
        artifact?.chatgpt_session_token,
        artifact?.['__Secure-next-auth.session-token'],
        artifact?.refresh_token,
        findCookieValueRecursive(artifact, ['__Secure-next-auth.session-token']),
        findTokenFieldRecursive(artifact, [
            'refresh_token',
            'sessionToken',
            'session_token',
            'chatgpt_session_token',
            '__Secure-next-auth.session-token'
        ])
    );
}

function extractAccountIdFromSessionArtifact(artifact) {
    const session = getSessionPayloadFromArtifact(artifact);
    const account = session?.account && typeof session.account === 'object' ? session.account : {};
    return firstNonEmptyString(
        artifact?.account_id,
        artifact?.accountId,
        session.account_id,
        session.accountId,
        account.id,
        account.account_id,
        account.accountId,
        findTokenFieldRecursive(artifact, ['chatgpt_account_id', 'account_id', 'accountId'])
    );
}

function makeSupplementCpaError(product, code, message) {
    const error = new Error(message);
    error.code = code;
    error.email = String(product?.email || '').trim();
    return error;
}

function buildSupplementCpaCredential(product) {
    const sessionArtifact = loadProductSessionArtifact(product);
    const accessToken = firstNonEmptyString(
        extractAccessTokenFromSessionArtifact(sessionArtifact),
        product?.token
    );
    if (!accessToken) {
        throw makeSupplementCpaError(product, 'missing_access_token', `成品号 ${product.email} 缺少 AccessToken，无法导出补充凭证`);
    }

    const payload = decodeJwtPayload(accessToken);
    const authInfo = payload?.['https://api.openai.com/auth'] || {};
    const profileInfo = payload?.['https://api.openai.com/profile'] || {};
    const email = String(product?.email || profileInfo.email || '').trim();
    const accountId = firstNonEmptyString(
        product?.accountId,
        product?.account_id,
        authInfo.chatgpt_account_id,
        payload.chatgpt_account_id,
        extractAccountIdFromSessionArtifact(sessionArtifact)
    );
    if (!accountId) {
        throw makeSupplementCpaError(product, 'missing_account_id', `成品号 ${email || product?.id || ''} 缺少 account_id，无法生成标准 CPA`);
    }

    const exp = toPositiveInteger(product?.tokenExpiresAt || product?.token_expires_at)
        || toPositiveInteger(payload?.exp)
        || Math.floor(Date.now() / 1000) + 3600;
    const iat = toPositiveInteger(product?.tokenIssuedAt || product?.token_issued_at)
        || toPositiveInteger(payload?.iat)
        || Math.floor(Date.now() / 1000);
    const refreshToken = firstNonEmptyString(
        extractRefreshTokenFromSessionArtifact(sessionArtifact),
        product?.sessionToken,
        product?.session_token,
        product?.refreshToken,
        product?.refresh_token,
        accessToken
    );

    return {
        id_token: accessToken,
        access_token: accessToken,
        refresh_token: refreshToken,
        account_id: accountId,
        last_refresh: formatUtcTimestamp(iat * 1000),
        email,
        type: 'codex',
        expired: formatUtcTimestamp(exp * 1000),
        oai_password: '',
        outlook_email: email
    };
}

let zipCrc32Table = null;

function getZipCrc32Table() {
    if (zipCrc32Table) {
        return zipCrc32Table;
    }
    zipCrc32Table = new Uint32Array(256);
    for (let i = 0; i < 256; i += 1) {
        let c = i;
        for (let j = 0; j < 8; j += 1) {
            c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        zipCrc32Table[i] = c >>> 0;
    }
    return zipCrc32Table;
}

function crc32Buffer(buffer) {
    const table = getZipCrc32Table();
    let crc = 0xffffffff;
    for (const byte of buffer) {
        crc = table[(crc ^ byte) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
}

function getZipDosDateTime(dateValue = new Date()) {
    const date = dateValue instanceof Date && !Number.isNaN(dateValue.getTime()) ? dateValue : new Date();
    const year = Math.max(1980, date.getFullYear());
    const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | Math.floor(date.getSeconds() / 2);
    const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
    return { dosTime, dosDate };
}

function makeZipEntryName(fileName, usedNames) {
    const parsed = path.parse(sanitizeExportFileName(fileName || `credential_${Date.now()}.json`));
    const base = parsed.name || 'credential';
    const ext = parsed.ext || '.json';
    let candidate = `${base}${ext}`;
    let suffix = 2;
    while (usedNames.has(candidate.toLowerCase())) {
        candidate = `${base}_${suffix}${ext}`;
        suffix += 1;
    }
    usedNames.add(candidate.toLowerCase());
    return candidate;
}

function buildZipBuffer(files) {
    const localParts = [];
    const centralParts = [];
    const entries = [];
    let offset = 0;

    for (const file of files) {
        const nameBuffer = Buffer.from(file.name, 'utf8');
        const rawBuffer = Buffer.isBuffer(file.buffer) ? file.buffer : Buffer.from(String(file.buffer || ''), 'utf8');
        const dataBuffer = zlib.deflateRawSync(rawBuffer);
        const crc = crc32Buffer(rawBuffer);
        const { dosTime, dosDate } = getZipDosDateTime(file.mtime || new Date());

        const localHeader = Buffer.alloc(30);
        localHeader.writeUInt32LE(0x04034b50, 0);
        localHeader.writeUInt16LE(20, 4);
        localHeader.writeUInt16LE(0x0800, 6);
        localHeader.writeUInt16LE(8, 8);
        localHeader.writeUInt16LE(dosTime, 10);
        localHeader.writeUInt16LE(dosDate, 12);
        localHeader.writeUInt32LE(crc, 14);
        localHeader.writeUInt32LE(dataBuffer.length, 18);
        localHeader.writeUInt32LE(rawBuffer.length, 22);
        localHeader.writeUInt16LE(nameBuffer.length, 26);
        localHeader.writeUInt16LE(0, 28);

        localParts.push(localHeader, nameBuffer, dataBuffer);
        entries.push({
            nameBuffer,
            crc,
            compressedSize: dataBuffer.length,
            uncompressedSize: rawBuffer.length,
            dosTime,
            dosDate,
            offset
        });
        offset += localHeader.length + nameBuffer.length + dataBuffer.length;
    }

    const centralStart = offset;
    for (const entry of entries) {
        const centralHeader = Buffer.alloc(46);
        centralHeader.writeUInt32LE(0x02014b50, 0);
        centralHeader.writeUInt16LE(20, 4);
        centralHeader.writeUInt16LE(20, 6);
        centralHeader.writeUInt16LE(0x0800, 8);
        centralHeader.writeUInt16LE(8, 10);
        centralHeader.writeUInt16LE(entry.dosTime, 12);
        centralHeader.writeUInt16LE(entry.dosDate, 14);
        centralHeader.writeUInt32LE(entry.crc, 16);
        centralHeader.writeUInt32LE(entry.compressedSize, 20);
        centralHeader.writeUInt32LE(entry.uncompressedSize, 24);
        centralHeader.writeUInt16LE(entry.nameBuffer.length, 28);
        centralHeader.writeUInt16LE(0, 30);
        centralHeader.writeUInt16LE(0, 32);
        centralHeader.writeUInt16LE(0, 34);
        centralHeader.writeUInt16LE(0, 36);
        centralHeader.writeUInt32LE(0, 38);
        centralHeader.writeUInt32LE(entry.offset, 42);
        centralParts.push(centralHeader, entry.nameBuffer);
        offset += centralHeader.length + entry.nameBuffer.length;
    }

    const centralSize = offset - centralStart;
    const endRecord = Buffer.alloc(22);
    endRecord.writeUInt32LE(0x06054b50, 0);
    endRecord.writeUInt16LE(0, 4);
    endRecord.writeUInt16LE(0, 6);
    endRecord.writeUInt16LE(entries.length, 8);
    endRecord.writeUInt16LE(entries.length, 10);
    endRecord.writeUInt32LE(centralSize, 12);
    endRecord.writeUInt32LE(centralStart, 16);
    endRecord.writeUInt16LE(0, 20);

    return Buffer.concat([...localParts, ...centralParts, endRecord]);
}

async function buildProductCpaExportFile(products, options = {}) {
    const supplementMode = Boolean(options.supplementMode);
    const exported = [];
    const cpaFiles = [];
    const usedNames = new Set();

    for (const product of products) {
        if (supplementMode) {
            const credential = product.__supplementCpaCredential || buildSupplementCpaCredential(product);
            exported.push(credential);
            const fileName = makeZipEntryName(`${credential.email || product.email || `credential_${product.id}`}.json`, usedNames);
            cpaFiles.push({
                name: fileName,
                buffer: Buffer.from(JSON.stringify(credential, null, 2), 'utf8'),
                mtime: new Date()
            });
            continue;
        }

        const cpaPath = resolveProductCpaPath(product);
        if (cpaPath && fs.existsSync(cpaPath)) {
            const fileName = makeZipEntryName(`${product.email || path.basename(cpaPath, '.json')}.json`, usedNames);
            cpaFiles.push({
                name: fileName,
                buffer: fs.readFileSync(cpaPath),
                mtime: fs.statSync(cpaPath).mtime
            });
            continue;
        }

        let rebuiltCredential;
        try {
            rebuiltCredential = buildSupplementCpaCredential(product);
        } catch (rebuildError) {
            throw new Error(`成品号 ${product.email} 缺少 CPA 文件且无法从数据库重建：${rebuildError.message || rebuildError}`);
        }
        const fileName = makeZipEntryName(`${product.email || `credential_${product.id}`}.json`, usedNames);
        cpaFiles.push({
            name: fileName,
            buffer: Buffer.from(JSON.stringify(rebuiltCredential, null, 2), 'utf8'),
            mtime: new Date()
        });
    }

    if (!supplementMode) {
        return {
            fileName: `成品CPA凭证包_${Date.now()}.zip`,
            fileBuffer: buildZipBuffer(cpaFiles),
            contentType: 'application/zip',
            exportedCount: cpaFiles.length
        };
    }

    return {
        fileName: `成品AT补RT凭证包_${Date.now()}.zip`,
        fileBuffer: buildZipBuffer(cpaFiles),
        contentType: 'application/zip',
        exportedCount: cpaFiles.length
    };
}

function normalizeSub2apiAccountPlanType(account) {
    if (!account || typeof account !== 'object') {
        return account;
    }
    const normalized = String(account.plan_type || '').trim().toLowerCase();
    return {
        ...account,
        plan_type: (!normalized || normalized === 'free') ? 'plus' : normalized
    };
}

async function buildProductExportFile(products, exportPrefix, options = {}) {
    const mergedAccounts = [];

    for (const product of products) {
        const productFilePath = product.file_path || product.filePath || '';
        if (!productFilePath) {
            throw new Error(`成品号 ${product.email} 缺少配置文件`);
        }

        const fullPath = path.isAbsolute(productFilePath)
            ? productFilePath
            : path.join(__dirname, productFilePath);

        if (!fs.existsSync(fullPath)) {
            throw new Error(`成品号 ${product.email} 的配置文件不存在`);
        }

        const raw = fs.readFileSync(fullPath, 'utf8');
        const payload = JSON.parse(raw);
        const accounts = Array.isArray(payload?.accounts) ? payload.accounts : [];
        mergedAccounts.push(...accounts.map(normalizeSub2apiAccountPlanType));
    }

    const explicitFileName = String(options.fileName || '').trim();
    const fileName = explicitFileName
        ? sanitizeExportFileName(explicitFileName)
        : `${sanitizeExportFileName(exportPrefix)}_${Date.now()}.json`;

    return {
        fileName,
        fileBuffer: Buffer.from(JSON.stringify({
            exported_at: new Date().toISOString(),
            proxies: [],
            accounts: mergedAccounts
        }, null, 2), 'utf8')
    };
}

function normalizeSupplierWarehouseBaseUrl(raw) {
    const value = String(raw || '').trim().replace(/\/+$/, '');
    if (!value) {
        throw new Error('请先配置供应商仓库地址');
    }
    let parsed;
    try {
        parsed = new URL(value);
    } catch (_) {
        throw new Error('供应商仓库地址格式不正确');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Error('供应商仓库地址必须以 http:// 或 https:// 开头');
    }
    return value;
}

async function getSupplierWarehouseConfig() {
    const [
        baseUrl,
        username,
        password,
        autoUpload,
        accessToken,
        tokenExpiresAt
    ] = await Promise.all([
        store.getAppConfigValue('supplier_warehouse_base_url', ''),
        store.getAppConfigValue('supplier_warehouse_username', ''),
        store.getAppConfigValue('supplier_warehouse_password', ''),
        store.getAppConfigValue('supplier_warehouse_auto_upload', '0'),
        store.getAppConfigValue('supplier_warehouse_access_token', ''),
        store.getAppConfigValue('supplier_warehouse_token_expires_at', '')
    ]);

    return {
        baseUrl: String(baseUrl || '').trim().replace(/\/+$/, ''),
        username: String(username || '').trim(),
        password: String(password || '').trim(),
        autoUpload: String(autoUpload || '0') === '1',
        accessToken: String(accessToken || '').trim(),
        tokenExpiresAt: Number(tokenExpiresAt || 0)
    };
}

async function readSupplierJsonResponse(response) {
    const text = await response.text();
    if (!text.trim()) {
        return {};
    }
    try {
        return JSON.parse(text);
    } catch (_) {
        return { message: text.slice(0, 500) };
    }
}

async function loginSupplierWarehouse(config, options = {}) {
    const baseUrl = normalizeSupplierWarehouseBaseUrl(config.baseUrl);
    const username = String(config.username || '').trim();
    const password = String(config.password || '').trim();
    if (!username || !password) {
        throw new Error('请先配置供应商仓库账号和密码');
    }

    if (!options.force && config.accessToken && config.tokenExpiresAt > Date.now() + 60 * 1000) {
        return config.accessToken;
    }

    const response = await fetch(`${baseUrl}/api/supplier/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });
    const data = await readSupplierJsonResponse(response);
    if (!response.ok || !data.ok || !data.access_token) {
        throw new Error(data.detail || data.message || `供应商仓库登录失败 (HTTP ${response.status})`);
    }

    const expiresInMs = Math.max(60, Number(data.expires_in || 2592000)) * 1000;
    const expiresAt = Date.now() + Math.max(60 * 1000, expiresInMs - 5 * 60 * 1000);
    await Promise.all([
        store.setAppConfigValue('supplier_warehouse_access_token', data.access_token),
        store.setAppConfigValue('supplier_warehouse_token_expires_at', String(expiresAt))
    ]);
    return String(data.access_token);
}

async function postSupplierWarehouseUpload(config, fileName, fileBuffer, options = {}) {
    const baseUrl = normalizeSupplierWarehouseBaseUrl(config.baseUrl);
    let token = await loginSupplierWarehouse(config, { force: Boolean(options.forceLogin) });

    const sendOnce = async (bearerToken) => {
        const form = new FormData();
        form.append('files', new Blob([fileBuffer], { type: 'application/json' }), fileName);
        for (const extraFile of (Array.isArray(options.extraFiles) ? options.extraFiles : [])) {
            if (!extraFile?.fileName || !extraFile?.fileBuffer) {
                continue;
            }
            const contentType = String(extraFile.contentType || 'application/octet-stream').trim();
            form.append('files', new Blob([extraFile.fileBuffer], { type: contentType }), extraFile.fileName);
        }
        const response = await fetch(`${baseUrl}/api/supplier/upload`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${bearerToken}` },
            body: form
        });
        const data = await readSupplierJsonResponse(response);
        return { response, data };
    };

    let { response, data } = await sendOnce(token);
    if (response.status === 401 && !options.forceLogin) {
        await store.setAppConfigValue('supplier_warehouse_access_token', '');
        await store.setAppConfigValue('supplier_warehouse_token_expires_at', '');
        token = await loginSupplierWarehouse(config, { force: true });
        ({ response, data } = await sendOnce(token));
    }

    if (!response.ok || !data.ok) {
        throw new Error(data.detail || data.message || `供应商仓库上传失败 (HTTP ${response.status})`);
    }
    return data;
}

function formatSupplierUploadMessage(data, productCount, skippedCount = 0) {
    const created = Number(data?.created_count || 0);
    const duplicates = Number(data?.duplicate_count || 0);
    const skippedText = skippedCount > 0 ? `，跳过 ${skippedCount} 个` : '';
    const mailCode = data?.mail_code || {};
    const mailEntryCount = Number(mailCode.entry_count || 0);
    const mailMatchedCount = Number(mailCode.matched_count || 0);
    const mailText = mailEntryCount > 0 ? `，接码 ${mailEntryCount} 条，匹配 ${mailMatchedCount} 条` : '';
    return `仓库上传完成：提交 ${productCount} 个，新增 ${created} 个，重复 ${duplicates} 个${skippedText}${mailText}`;
}

function buildSupplierWarehouseMailCodeFile(products) {
    const seenEmails = new Set();
    const lines = [];

    for (const product of (Array.isArray(products) ? products : [])) {
        const email = String(product?.email || '').trim();
        if (!email || seenEmails.has(email.toLowerCase())) {
            continue;
        }
        const apiUrl = getProductEmailApiExportUrl(product);
        if (!apiUrl) {
            continue;
        }
        seenEmails.add(email.toLowerCase());
        lines.push(`${email}----${apiUrl}`);
    }

    if (!lines.length) {
        return null;
    }

    return {
        fileName: `mail-code_${Date.now()}.txt`,
        fileBuffer: Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8'),
        contentType: 'text/plain; charset=utf-8',
        entryCount: lines.length
    };
}

function buildUniqueProductShippingTargets(products) {
    const idSet = new Set();
    const emailMap = new Map();

    for (const product of Array.isArray(products) ? products : []) {
        const id = Number(product?.id);
        if (Number.isFinite(id) && id > 0) {
            idSet.add(id);
            continue;
        }

        const email = String(product?.email || '').trim();
        if (email) {
            const key = email.toLowerCase();
            if (!emailMap.has(key)) {
                emailMap.set(key, email);
            }
        }
    }

    return {
        ids: Array.from(idSet),
        emails: Array.from(emailMap.values())
    };
}

async function markExportedProductsShipped(products, actionLabel = '成品号导出') {
    const targets = buildUniqueProductShippingTargets(products);
    const requestedCount = targets.ids.length + targets.emails.length;
    if (requestedCount === 0) {
        return 0;
    }

    for (const id of targets.ids) {
        await store.markProductShipped(id);
    }
    for (const email of targets.emails) {
        await store.markProductShippedByEmail(email);
    }

    let verifiedCount = 0;
    if (targets.ids.length > 0) {
        const rows = await store.listProductCredentialExportRows(targets.ids);
        verifiedCount += rows.filter((row) => row.shipped).length;
    }
    for (const email of targets.emails) {
        const product = await store.getProductByEmail(email);
        if (product?.shipped) {
            verifiedCount += 1;
        }
    }

    if (verifiedCount < requestedCount) {
        throw new Error(`${actionLabel}已生成文件，但出库标记未全部落库 (${verifiedCount}/${requestedCount})，请刷新后台后重试`);
    }

    return verifiedCount;
}

async function uploadProductsToSupplierWarehouse(products, options = {}) {
    const config = await getSupplierWarehouseConfig();
    if (options.requireAutoEnabled && !config.autoUpload) {
        return { skipped: true, message: '自动上传仓库未开启' };
    }

    const selectedProducts = (Array.isArray(products) ? products : [])
        .filter(Boolean)
        .filter((product) => options.includeShipped || !product.shipped);
    const skippedCount = Math.max(0, (products || []).length - selectedProducts.length);
    if (selectedProducts.length === 0) {
        throw new Error(skippedCount > 0 ? '选中的成品号均已出库，未重复上传' : '没有可上传的成品号');
    }

    const { fileName, fileBuffer } = await buildProductExportFile(
        selectedProducts,
        '供应商仓库上传',
        { fileName: `供应商仓库上传_${Date.now()}.json` }
    );
    const mailCodeFile = buildSupplierWarehouseMailCodeFile(selectedProducts);
    const response = await postSupplierWarehouseUpload(config, fileName, fileBuffer, {
        extraFiles: mailCodeFile ? [mailCodeFile] : []
    });

    if (options.markShipped !== false) {
        await markExportedProductsShipped(selectedProducts, '上传仓库');
    }

    return {
        success: true,
        uploadedProductCount: selectedProducts.length,
        skippedCount,
        uploadedMailCodeCount: mailCodeFile?.entryCount || 0,
        supplier: response,
        message: formatSupplierUploadMessage(response, selectedProducts.length, skippedCount)
    };
}

app.post('/api/admin/products/upload-warehouse', async (req, res) => {
    try {
        await ensureStoreReady();
        const normalizedIds = [...new Set(
            (Array.isArray(req.body?.ids) ? req.body.ids : [])
                .map((item) => Number(item))
                .filter((item) => Number.isFinite(item) && item > 0)
        )];
        if (normalizedIds.length === 0) {
            return res.status(400).json({ success: false, message: '请先选择要上传仓库的成品号' });
        }

        const products = await store.listProductCredentialExportRows(normalizedIds);
        if (products.length !== normalizedIds.length) {
            return res.status(404).json({ success: false, message: '部分成品号不存在或已被删除' });
        }

        const result = await uploadProductsToSupplierWarehouse(products, {
            includeShipped: false,
            markShipped: true
        });

        return res.json({
            success: true,
            message: result.message,
            uploadedProductCount: result.uploadedProductCount,
            skippedCount: result.skippedCount,
            uploadedMailCodeCount: result.uploadedMailCodeCount || 0,
            supplier: {
                created_count: Number(result.supplier?.created_count || 0),
                duplicate_count: Number(result.supplier?.duplicate_count || 0),
                batch_id: result.supplier?.batch_id || null,
                mail_code: result.supplier?.mail_code || null,
                duplicates: Array.isArray(result.supplier?.duplicates) ? result.supplier.duplicates.slice(0, 50) : []
            }
        });
    } catch (error) {
        const message = error.message || '上传仓库失败';
        const isClientError = /请先|没有可上传|均已出库|缺少|不存在|格式不正确|账号和密码/.test(message);
        return res.status(isClientError ? 400 : 500).json({ success: false, message });
    }
});

app.post('/api/admin/products/export-email-api', async (req, res) => {
    try {
        await ensureStoreReady();
        const { ids } = req.body || {};
        if (!Array.isArray(ids) || ids.length === 0) {
            return res.status(400).json({ success: false, message: '请先选择要导出的成品号' });
        }

        const rows = await store.listProductEmailApiExportRows(ids);
        if (rows.length !== ids.length) {
            return res.status(404).json({ success: false, message: '部分成品号不存在或已被删除' });
        }

        const missing = [];
        const lines = [];
        for (const row of rows) {
            const apiUrl = getProductEmailApiExportUrl(row);
            if (!apiUrl) {
                missing.push(row.email);
                continue;
            }
            lines.push(`${row.email}----${apiUrl}`);
        }

        if (missing.length > 0) {
            const suffix = missing.length > 5 ? ` 等 ${missing.length} 个` : '';
            return res.status(400).json({
                success: false,
                message: `以下成品号缺少邮箱/接码 API，无法导出：${missing.slice(0, 5).join(', ')}${suffix}`
            });
        }

        const fileName = `成品邮箱接码API_${Date.now()}.txt`;
        const fileBuffer = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/export-cpa', async (req, res) => {
    try {
        await ensureStoreReady();
        const { ids } = req.body || {};
        const mode = String(req.body?.mode || 'cpa').trim().toLowerCase();
        const supplementMode = mode === 'supplement';

        if ((!Array.isArray(ids) || ids.length === 0) && !supplementMode) {
            return res.status(400).json({ success: false, message: '请先选择要导出 CPA 的成品号' });
        }

        const products = await store.listProductCredentialExportRows(
            Array.isArray(ids) ? ids : [],
            supplementMode ? { status: PRODUCT_STATUS_ADD_PHONE } : {}
        );
        if (Array.isArray(ids) && ids.length > 0 && products.length !== ids.length) {
            return res.status(supplementMode ? 400 : 404).json({
                success: false,
                message: supplementMode
                    ? `选中的成品号里有部分不是「${PRODUCT_STATUS_ADD_PHONE}」或已被删除`
                    : '部分成品号不存在或已被删除'
            });
        }
        if (supplementMode && products.length === 0) {
            return res.status(400).json({
                success: false,
                message: Array.isArray(ids) && ids.length > 0
                    ? '选中的成品号没有可导出的补充凭证'
                    : `当前没有「${PRODUCT_STATUS_ADD_PHONE}」成品号可导出`
            });
        }

        const supplementPrepared = supplementMode
            ? products.map((product) => {
                try {
                    return {
                        product,
                        credential: buildSupplementCpaCredential(product),
                        error: null
                    };
                } catch (error) {
                    return {
                        product,
                        credential: null,
                        error,
                        reason: error?.code || 'build_failed'
                    };
                }
            })
            : [];
        const missingAccessTokenProducts = supplementPrepared
            .filter((item) => item.reason === 'missing_access_token')
            .map((item) => item.product);
        const missingAccountIdProducts = supplementPrepared
            .filter((item) => item.reason === 'missing_account_id')
            .map((item) => item.product);
        const failedSupplementProducts = supplementPrepared
            .filter((item) => item.error && !['missing_access_token', 'missing_account_id'].includes(item.reason))
            .map((item) => item.product);
        const exportProducts = supplementMode
            ? supplementPrepared
                .filter((item) => item.credential)
                .map((item) => ({
                    ...item.product,
                    __supplementCpaCredential: item.credential
                }))
            : products;

        if (supplementMode && exportProducts.length === 0) {
            const missingList = [
                ...missingAccessTokenProducts,
                ...missingAccountIdProducts,
                ...failedSupplementProducts
            ].map((product) => product.email).filter(Boolean);
            const suffix = missingList.length > 5 ? ` 等 ${missingList.length} 个` : '';
            const reasonText = missingAccessTokenProducts.length > 0
                ? '缺少 AccessToken'
                : missingAccountIdProducts.length > 0
                ? '缺少 account_id'
                : '凭证解析失败';
            return res.status(400).json({
                success: false,
                message: missingList.length
                    ? `这些成品号${reasonText}，无法导出补充凭证：${missingList.slice(0, 5).join(', ')}${suffix}`
                    : '没有可导出的补充凭证'
            });
        }

        const { fileName, fileBuffer, contentType, exportedCount } = await buildProductCpaExportFile(exportProducts, { supplementMode });
        const markedShippedCount = await markExportedProductsShipped(
            exportProducts,
            supplementMode ? '补凭证导出' : 'CPA 导出'
        );
        res.setHeader('X-PPlus-Marked-Shipped', String(markedShippedCount));
        if (!supplementMode) {
            res.setHeader('X-PPlus-Exported-Count', String(exportedCount || exportProducts.length));
        }
        if (supplementMode) {
            const fallbackRefreshCount = exportProducts.filter((product) => {
                const credential = product.__supplementCpaCredential || {};
                return credential.access_token && credential.refresh_token === credential.access_token;
            }).length;
            res.setHeader('X-PPlus-Exported-Count', String(exportedCount || exportProducts.length));
            res.setHeader('X-PPlus-Skipped-Missing-AT', String(missingAccessTokenProducts.length));
            res.setHeader('X-PPlus-Skipped-Missing-Account', String(missingAccountIdProducts.length));
            res.setHeader('X-PPlus-RefreshToken-Fallback-AT', String(fallbackRefreshCount));
            if (missingAccessTokenProducts.length > 0) {
                res.setHeader(
                    'X-PPlus-Skipped-Missing-AT-Emails',
                    encodeURIComponent(missingAccessTokenProducts.map((product) => product.email).filter(Boolean).slice(0, 20).join(', '))
                );
            }
            if (missingAccountIdProducts.length > 0) {
                res.setHeader(
                    'X-PPlus-Skipped-Missing-Account-Emails',
                    encodeURIComponent(missingAccountIdProducts.map((product) => product.email).filter(Boolean).slice(0, 20).join(', '))
                );
            }
        }
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', contentType || 'application/octet-stream');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/export', async (req, res) => {
    try {
        await ensureStoreReady();
        const { ids } = req.body || {};
        if (!Array.isArray(ids) || ids.length === 0) {
            return res.status(400).json({ success: false, message: '请先选择要出库的成品号' });
        }

        const products = await store.listProducts();
        const selectedProducts = ids
            .map((id) => products.find((item) => String(item.id) === String(id)))
            .filter(Boolean);

        if (selectedProducts.length !== ids.length) {
            return res.status(404).json({ success: false, message: '部分成品号不存在或已被删除' });
        }

        const { fileName, fileBuffer } = await buildProductExportFile(selectedProducts, '成品号批量出库');
        const markedShippedCount = await markExportedProductsShipped(selectedProducts, '成品号批量出库');

        res.setHeader('X-PPlus-Marked-Shipped', String(markedShippedCount));
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/admin/products/:id/export', async (req, res) => {
    try {
        await ensureStoreReady();
        const targetId = String(req.params.id || '').trim();
        if (!targetId) {
            return res.status(400).send('Missing product id');
        }

        const products = await store.listProducts();
        const product = products.find((item) => String(item.id) === targetId);
        if (!product) {
            return res.status(404).send('Product not found');
        }

        const { fileName, fileBuffer } = await buildProductExportFile(
            [product],
            `成品号出库_${product.email}`,
            { fileName: `${product.email}.json` }
        );
        const markedShippedCount = await markExportedProductsShipped([product], '单个成品号出库');

        res.setHeader('X-PPlus-Marked-Shipped', String(markedShippedCount));
        res.setHeader('Content-Disposition', `attachment; filename=${encodeURIComponent(fileName)}`);
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.send(fileBuffer);
    } catch (error) {
        res.status(500).send(error.message);
    }
});

function buildProductProtocolRepairSummary(state) {
    return JSON.stringify({
        kind: 'product_protocol_repair',
        automatic: Boolean(state.automatic),
        targetCount: state.targetCount,
        workerCount: state.workerCount,
        activeCount: state.activeCount,
        completedCount: state.completedCount,
        successCount: state.successCount,
        failedCount: state.failedCount,
        skippedCount: state.skippedCount,
        aborted: Boolean(state.aborted),
        lastError: state.lastError || ''
    });
}

function clampProductProtocolRepairWorkerCount(rawValue, targetCount = 1) {
    const configuredMax = Math.max(1, Math.min(16, Number(process.env.PPLUS_MAX_PROTOCOL_REPAIR_WORKERS || 8) || 8));
    const requested = Math.floor(Number(rawValue) || 1);
    return Math.max(1, Math.min(configuredMax, Math.max(1, Number(targetCount) || 1), requested));
}

async function startProductProtocolRepairTask(ids = [], options = {}) {
    if (activeProductProtocolRepairJob) {
        return {
            alreadyRunning: true,
            task: { jobKey: activeProductProtocolRepairJob.jobKey },
            targetCount: activeProductProtocolRepairJob.targetCount || 0,
            workerCount: activeProductProtocolRepairJob.workerCount || 1,
            skippedCount: 0
        };
    }

    const candidates = await store.listProductProtocolRepairTargets(ids);
    const targets = candidates.filter((product) => product.status === '待协议' || !product.filePath);
    const skippedCount = Math.max(0, candidates.length - targets.length);
    if (targets.length === 0) {
        throw new Error(Array.isArray(ids) && ids.length > 0
            ? '选中的成品号里没有需要补协议凭证的账号'
            : '当前没有待协议的成品号需要补凭证');
    }

    const targetCount = targets.length;
    const workerCount = clampProductProtocolRepairWorkerCount(options.workerCount, targetCount);
    const automatic = Boolean(options.automatic);
    const protocolTaskPrefix = automatic ? 'PRODUCT_PROTOCOL_AUTO' : 'PRODUCT_PROTOCOL';
    const task = await store.createTaskLog({
        tokenPreview: automatic ? 'PRODUCT_PROTOCOL_AUTO' : 'PRODUCT_PROTOCOL',
        cdkCode: `${protocolTaskPrefix}:${targetCount}:W${workerCount}`,
        status: 'running',
        progress: 1
    });

    const state = {
        targetCount,
        workerCount,
        activeCount: 0,
        completedCount: 0,
        successCount: 0,
        failedCount: 0,
        skippedCount,
        aborted: false,
        automatic,
        lastError: '',
        itemProgressByIndex: new Map()
    };

    let lastPublishedProgress = 1;
    let publishQueue = Promise.resolve();

    const calculateBatchProgress = () => {
        let total = state.successCount * 100;
        for (const value of state.itemProgressByIndex.values()) {
            total += Math.max(0, Math.min(99, Number(value) || 0));
        }
        return Math.min(99, total / targetCount);
    };

    const publishNow = async (message, progress, status = 'running') => {
        const safeProgress = Math.max(1, Math.min(100, Math.floor(Number(progress) || 1)));
        const monotonicProgress = status === 'running'
            ? Math.max(lastPublishedProgress, Math.min(99, safeProgress))
            : safeProgress;
        lastPublishedProgress = monotonicProgress;
        await store.updateTaskLog(task.jobKey, {
            status,
            message,
            rawOutput: buildProductProtocolRepairSummary(state),
            cdkCode: `${protocolTaskPrefix}:${targetCount}:W${workerCount}`,
            progress: monotonicProgress
        });
        broadcastToTask(task.jobKey, {
            type: status === 'running' ? 'progress' : 'status',
            jobKey: task.jobKey,
            progress: monotonicProgress,
            status,
            message
        });
    };

    const publish = (message, progress, status = 'running') => {
        publishQueue = publishQueue
            .catch(() => { })
            .then(() => publishNow(message, progress, status));
        return publishQueue;
    };

    const requestStop = () => {
        if (state.aborted) {
            return 0;
        }
        state.aborted = true;
        state.lastError = '管理员已请求停止协议补凭证任务';
        const killed = stopProductCreation(task.jobKey);
        logTask(
            task.jobKey,
            killed > 0
                ? `管理员请求停止协议补凭证：已终止 ${killed} 个当前子进程，本批次不再处理后续账号`
                : '管理员请求停止协议补凭证：本批次不再处理后续账号',
            'warn'
        );
        publish('已请求停止协议补凭证任务，当前子进程退出后会结束...', calculateBatchProgress()).catch(() => { });
        return killed;
    };

    activeProductProtocolRepairJob = {
        jobKey: task.jobKey,
        targetCount,
        workerCount,
        stop: requestStop
    };
    registerAdminGenerationStop(task.jobKey, requestStop);

    logTask(task.jobKey, `🔑 ${automatic ? '自动' : '一键'}协议登录补凭证启动  count=${targetCount}  workerCount=${workerCount}${skippedCount ? `  skipped=${skippedCount}` : ''}`);
    publish(`${automatic ? '自动' : '协议'}补凭证任务已启动，共 ${targetCount} 个账号，线程数 ${workerCount}`, 1).catch(() => { });

    (async () => {
        let nextIndex = 0;

        const takeNextTarget = () => {
            if (state.aborted) {
                return null;
            }
            if (nextIndex >= targets.length) {
                return null;
            }
            const index = nextIndex;
            nextIndex += 1;
            return { index, product: targets[index] };
        };

        const runWorker = async (workerIndex) => {
            const workerName = `protocol-${workerIndex}`;
            while (true) {
                if (state.aborted) {
                    return;
                }
                const item = takeNextTarget();
                if (!item) {
                    return;
                }

                const { index, product } = item;
                const itemNo = index + 1;
                state.activeCount += 1;
                state.itemProgressByIndex.set(index, 1);

                const updateItemProgress = (payload = {}) => {
                    const currentProgress = state.itemProgressByIndex.get(index) || 1;
                    const nextProgress = Math.max(currentProgress, Math.max(1, Math.min(99, Number(payload.progress) || 1)));
                    state.itemProgressByIndex.set(index, nextProgress);
                    const message = payload.message || `正在补协议凭证：${product.email}`;
                    publish(`线程 ${workerIndex}/${workerCount} · 第 ${itemNo}/${targetCount} 个: ${message}`, calculateBatchProgress()).catch(() => { });
                };

                try {
                    if (state.aborted) {
                        return;
                    }
                    logTask(task.jobKey, `🔑 [协议补凭证][${workerName}] 开始 ${itemNo}/${targetCount} ${product.email}`);
                    await publish(`线程 ${workerIndex}/${workerCount} 正在补协议凭证 ${itemNo}/${targetCount}: ${product.email}`, calculateBatchProgress());
                    const { finalFilePath } = await repairProductProtocolCredentials(
                        product,
                        updateItemProgress,
                        task.jobKey,
                        {
                            workerIndex,
                            workerName,
                            isolationKey: `${task.jobKey}-${workerName}`
                        }
                    );
                    state.successCount += 1;
                    logTask(task.jobKey, `✅ [协议补凭证][${workerName}] 成功 ${product.email} file=${finalFilePath}`);
                } catch (error) {
                    state.lastError = error.message || '未知错误';
                    if (state.aborted || state.lastError === '任务已停止') {
                        state.aborted = true;
                        state.lastError = '任务已停止';
                        logTask(task.jobKey, `🛑 [协议补凭证][${workerName}] 已停止 ${product.email}`, 'warn');
                    } else {
                        state.failedCount += 1;
                        logTask(task.jobKey, `❌ [协议补凭证][${workerName}] 失败 ${product.email}: ${state.lastError}`, 'error');
                    }
                } finally {
                    state.itemProgressByIndex.delete(index);
                    state.completedCount += 1;
                    state.activeCount = Math.max(0, state.activeCount - 1);
                    await publish(
                        state.aborted
                            ? '协议补凭证正在停止...'
                            : state.completedCount >= targetCount
                            ? state.successCount >= targetCount
                                ? '协议补凭证任务收尾中...'
                                : '协议补凭证候选账号已处理完，正在写入未达目标结果...'
                            : `成功 ${state.successCount}/${targetCount}，已处理 ${state.completedCount}/${targetCount}，线程 ${workerIndex} 继续取下一个账号...`,
                        calculateBatchProgress()
                    );
                }
            }
        };

        try {
            await Promise.all(Array.from({ length: workerCount }, (_, index) => runWorker(index + 1)));

            const finalStatus = state.aborted || state.successCount < targetCount ? 'failed' : 'success';
            const finalMessage = state.aborted
                ? `协议补凭证已停止：成功 ${state.successCount} 个，已处理 ${state.completedCount}/${targetCount}，线程数 ${workerCount}`
                : state.successCount < targetCount
                ? `协议补凭证未达目标：成功 ${state.successCount}/${targetCount} 个，失败 ${state.failedCount} 个，已处理 ${state.completedCount}/${targetCount}，线程数 ${workerCount}${state.lastError ? `，最后错误：${state.lastError}` : ''}`
                : `协议补凭证完成：成功 ${state.successCount}/${targetCount} 个，线程数 ${workerCount}`;
            const finalProgress = state.successCount >= targetCount
                ? 100
                : Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / targetCount)));
            await publish(finalMessage, finalProgress, finalStatus);
        } catch (error) {
            state.lastError = error.message || state.lastError || '未知错误';
            const finalProgress = Math.max(1, Math.min(99, Math.floor((state.successCount * 100) / targetCount)));
            await publish(`协议补凭证任务异常：成功 ${state.successCount}/${targetCount}，已处理 ${state.completedCount}/${targetCount}，${state.lastError}`, finalProgress, 'failed').catch(() => { });
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
            activeProductProtocolRepairJob = null;
        }
    })();

    return { task, targetCount, skippedCount, workerCount };
}

function productNeedsProtocolRepair(product = {}) {
    const status = String(product.status || '').trim();
    const filePath = String(product.filePath || product.file_path || '').trim();
    return status === '待协议' || !filePath;
}

async function isAutoProductProtocolRepairEnabled() {
    try {
        return String(await store.getAppConfigValue('auto_product_protocol_repair', '0') || '0') === '1';
    } catch (_) {
        return false;
    }
}

async function getAutoProductProtocolRepairWorkerCount(targetCount = 1) {
    try {
        const rawValue = await store.getAppConfigValue('auto_product_protocol_repair_workers', '1');
        return clampProductProtocolRepairWorkerCount(rawValue, targetCount);
    } catch (_) {
        return clampProductProtocolRepairWorkerCount(1, targetCount);
    }
}

function scheduleAutoProductProtocolRepairDrain(delayMs = 0) {
    if (autoProductProtocolRepairTimer) {
        return;
    }
    autoProductProtocolRepairTimer = setTimeout(() => {
        autoProductProtocolRepairTimer = null;
        drainAutoProductProtocolRepairQueue().catch((error) => {
            console.error('[auto-product-protocol-repair] drain failed:', error.message);
        });
    }, Math.max(0, Number(delayMs) || 0));
}

async function maybeQueueAutoProductProtocolRepair(product, sourceJobKey = '') {
    if (!product?.id || !productNeedsProtocolRepair(product)) {
        return false;
    }
    if (!await isAutoProductProtocolRepairEnabled()) {
        return false;
    }

    const queueKey = String(product.id);
    autoProductProtocolRepairQueue.set(queueKey, {
        id: Number(product.id),
        email: String(product.email || '').trim(),
        sourceJobKey: String(sourceJobKey || '').trim()
    });

    if (sourceJobKey) {
        logTask(sourceJobKey, `🔑 [自动补凭证] 已加入后台队列 email=${product.email || product.id}`);
    }
    scheduleAutoProductProtocolRepairDrain(1000);
    return true;
}

async function waitForProductProtocolRepairJobToFinish(jobKey) {
    const targetJobKey = String(jobKey || '').trim();
    while (
        activeProductProtocolRepairJob
        && (!targetJobKey || activeProductProtocolRepairJob.jobKey === targetJobKey)
    ) {
        await sleep(2000);
    }
}

async function drainAutoProductProtocolRepairQueue() {
    if (autoProductProtocolRepairDraining) {
        return;
    }
    autoProductProtocolRepairDraining = true;

    try {
        while (autoProductProtocolRepairQueue.size > 0) {
            if (activeProductProtocolRepairJob) {
                scheduleAutoProductProtocolRepairDrain(AUTO_PRODUCT_PROTOCOL_REPAIR_RETRY_MS);
                return;
            }

            const batch = Array.from(autoProductProtocolRepairQueue.values())
                .slice(0, AUTO_PRODUCT_PROTOCOL_REPAIR_BATCH_SIZE);
            const ids = batch.map((item) => Number(item.id)).filter((id) => Number.isFinite(id) && id > 0);
            for (const id of ids) {
                autoProductProtocolRepairQueue.delete(String(id));
            }

            if (ids.length === 0) {
                continue;
            }

            const sourceJobKeys = [...new Set(batch.map((item) => item.sourceJobKey).filter(Boolean))];
            try {
                const workerCount = await getAutoProductProtocolRepairWorkerCount(ids.length);
                const launched = await startProductProtocolRepairTask(ids, { workerCount, automatic: true });
                if (launched.alreadyRunning) {
                    for (const item of batch) {
                        autoProductProtocolRepairQueue.set(String(item.id), item);
                    }
                    scheduleAutoProductProtocolRepairDrain(AUTO_PRODUCT_PROTOCOL_REPAIR_RETRY_MS);
                    return;
                }

                for (const jobKey of sourceJobKeys) {
                    logTask(jobKey, `🔑 [自动补凭证] 已在后台处理，数量 ${launched.targetCount}，线程数 ${launched.workerCount}`);
                }
                await waitForProductProtocolRepairJobToFinish(launched.task.jobKey);
            } catch (error) {
                const message = error.message || '自动补凭证任务启动失败';
                const noWork = /没有需要补协议凭证|没有待协议的成品号/.test(message);
                for (const jobKey of sourceJobKeys) {
                    logTask(
                        jobKey,
                        noWork
                            ? `🔑 [自动补凭证] 跳过：${message}`
                            : `🔑 [自动补凭证] 启动失败：${message}`,
                        noWork ? 'warn' : 'error'
                    );
                }
            }
        }
    } finally {
        autoProductProtocolRepairDraining = false;
        if (autoProductProtocolRepairQueue.size > 0) {
            scheduleAutoProductProtocolRepairDrain(AUTO_PRODUCT_PROTOCOL_REPAIR_RETRY_MS);
        }
    }
}

app.post('/api/admin/products/protocol-repair', async (req, res) => {
    try {
        await ensureStoreReady();
        const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
        const workerCount = clampProductProtocolRepairWorkerCount(req.body?.workerCount || req.body?.workers || 1, Number.MAX_SAFE_INTEGER);
        await store.setAppConfigValue('product_protocol_repair_workers', String(workerCount));
        const launched = await startProductProtocolRepairTask(ids, { workerCount });
        if (launched.alreadyRunning) {
            return res.status(409).json({
                success: false,
                jobKey: launched.task.jobKey,
                workerCount: launched.workerCount,
                message: `已有协议补凭证任务正在运行，当前线程数 ${launched.workerCount || 1}，请等当前任务结束`
            });
        }

        return res.json({
            success: true,
            jobKey: launched.task.jobKey,
            count: launched.targetCount,
            workerCount: launched.workerCount,
            skippedCount: launched.skippedCount,
            message: `协议补凭证任务已启动，共 ${launched.targetCount} 个账号，线程数 ${launched.workerCount}`
        });
    } catch (error) {
        const message = String(error.message || '');
        const statusCode = /没有需要补协议凭证|没有待协议的成品号/.test(message) ? 400 : 500;
        return res.status(statusCode).json({ success: false, message });
    }
});

app.post('/api/admin/products/protocol-repair-stop', async (req, res) => {
    try {
        await ensureStoreReady();
        const requestedJobKey = String(req.body?.jobKey || '').trim();
        const activeJob = activeProductProtocolRepairJob;
        if (!activeJob) {
            return res.json({
                success: true,
                stopped: 0,
                message: '当前没有正在运行的协议补凭证任务'
            });
        }

        if (requestedJobKey && requestedJobKey !== activeJob.jobKey) {
            return res.status(404).json({
                success: false,
                stopped: 0,
                message: '指定的协议补凭证任务不是当前运行任务'
            });
        }

        const killed = typeof activeJob.stop === 'function'
            ? activeJob.stop()
            : (requestAdminGenerationStop(activeJob.jobKey) ? 1 : 0);

        return res.json({
            success: true,
            stopped: 1,
            killed,
            jobKey: activeJob.jobKey,
            message: killed > 0
                ? `已停止协议补凭证任务，并终止 ${killed} 个当前子进程`
                : '已向协议补凭证任务发送停止指令'
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

const {
    startProductCreation,
    stopProductCreation,
    prepareProductAccountCandidate,
    decorateProxyWithSession
} = require('./product_activator');

async function startProductCandidatePreparationTask(count, options = {}) {
    const targetCount = Math.max(1, Math.min(Number(count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));
    const maxTotalAttempts = Math.max(
        targetCount,
        Number(options.maxTotalAttempts || process.env.PRODUCT_CANDIDATE_PREP_MAX_TOTAL_ATTEMPTS || targetCount * 5) || targetCount * 5
    );
    const amountPrecheck = options.amountPrecheck == null
        ? String(process.env.PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED || '1').trim() !== '0'
        : Boolean(options.amountPrecheck);
    const task = await store.createTaskLog({
        tokenPreview: 'PRODUCT_CANDIDATE_PREP',
        cdkCode: `PRODUCT_CANDIDATE_PREP:${targetCount}`,
        status: 'running',
        progress: 1
    });
    if (typeof options.onTaskCreated === 'function') {
        options.onTaskCreated(task);
    }

    let preparedCount = 0;
    let failedCount = 0;
    let attemptCount = 0;
    let lastError = '';
    let aborted = false;
    const skippedPoolEmailIds = new Set();

    const buildSummary = () => JSON.stringify({
        kind: 'product_candidate_preparation',
        targetCount,
        preparedCount,
        failedCount,
        attemptCount,
        maxTotalAttempts,
        amountPrecheck,
        aborted,
        lastError
    });

    const publishProgress = async (message, itemProgress = 0) => {
        const activeItemProgress = preparedCount >= targetCount
            ? 0
            : Math.max(0, Math.min(99, Number(itemProgress) || 0));
        const progress = Math.max(1, Math.min(99, Math.floor(((preparedCount * 100) + activeItemProgress) / targetCount)));
        await store.updateTaskLog(task.jobKey, {
            status: 'running',
            message: `候选库存 ${preparedCount}/${targetCount}，失败 ${failedCount}，尝试 ${attemptCount}/${maxTotalAttempts}｜${message}`,
            rawOutput: buildSummary(),
            cdkCode: `PRODUCT_CANDIDATE_PREP:${targetCount}`,
            progress
        });
        broadcastToTask(task.jobKey, {
            type: 'progress',
            jobKey: task.jobKey,
            progress,
            status: 'running',
            message: `候选库存 ${preparedCount}/${targetCount}，失败 ${failedCount}，尝试 ${attemptCount}/${maxTotalAttempts}｜${message}`,
            productSuccessCount: preparedCount,
            productTargetCount: targetCount,
            productFailedCount: failedCount
        });
    };
    const publishProgressFromCallback = (payload = {}) => {
        publishProgress(payload.message || '候选账号准备中...', payload.progress)
            .catch((error) => {
                logTask(task.jobKey, `候选预热进度写入失败: ${error.message || error}`, 'warn');
            });
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        const killed = stopProductCreation(task.jobKey);
        logTask(
            task.jobKey,
            killed > 0
                ? `管理员请求停止：已终止 ${killed} 个候选预热子进程`
                : '管理员请求停止：候选预热不再启动新的账号准备',
            'warn'
        );
        return killed > 0;
    });

    const runPromise = (async () => {
        logTask(task.jobKey, `🎬 候选账号预热启动 count=${targetCount} amountPrecheck=${amountPrecheck ? 'on' : 'off'}`);
        try {
            while (!aborted && preparedCount < targetCount && attemptCount < maxTotalAttempts) {
                attemptCount += 1;
                await publishProgress(`正在准备候选账号 ${preparedCount + 1}/${targetCount}`, 5);
                try {
                    const result = await prepareProductAccountCandidate(publishProgressFromCallback, {
                        jobKey: task.jobKey,
                        amountPrecheck,
                        excludedPoolEmailIds: skippedPoolEmailIds
                    });
                    preparedCount += 1;
                    logTask(task.jobKey, `✅ 候选账号已入库 ${preparedCount}/${targetCount} email=${result.email} amountPrecheck=${result.amountPrechecked ? 'yes' : 'no'}`);
                    await publishProgress(`候选账号已入库 ${preparedCount}/${targetCount}`, 0);
                } catch (error) {
                    lastError = error.message || '候选账号准备失败';
                    failedCount += 1;
                    if (isAmountValidationFailureError(error)) {
                        const noPromoPoolEmailId = Number(error?.poolEmailId || 0);
                        if (noPromoPoolEmailId > 0) {
                            skippedPoolEmailIds.add(noPromoPoolEmailId);
                        }
                        logTask(task.jobKey, `候选账号无 0 元资格，已跳过并继续预热: ${lastError}`, 'warn');
                        await publishProgress(`账号无 0 元资格，继续准备下一个候选账号`, 5);
                        await sleep(500);
                        continue;
                    }
                    if (shouldAbortAdminProductGeneration(error)) {
                        aborted = true;
                        throw error;
                    }
                    logTask(task.jobKey, `候选账号准备失败，继续下一个: ${lastError}`, 'warn');
                    await sleep(ADMIN_PRODUCT_RETRY_DELAY_MS);
                }
            }

            const finalStatus = !aborted && preparedCount >= targetCount ? 'success' : 'failed';
            const finalMessage = finalStatus === 'success'
                ? `候选账号预热完成：库存新增 ${preparedCount}/${targetCount}，失败 ${failedCount}`
                : `候选账号预热未达目标：库存新增 ${preparedCount}/${targetCount}，失败 ${failedCount}${lastError ? `，最后错误：${lastError}` : ''}`;
            await store.updateTaskLog(task.jobKey, {
                status: finalStatus,
                message: finalMessage,
                rawOutput: buildSummary(),
                cdkCode: `PRODUCT_CANDIDATE_PREP:${targetCount}`,
                progress: finalStatus === 'success' ? 100 : Math.max(1, Math.floor((preparedCount * 100) / targetCount))
            });
            broadcastToTask(task.jobKey, {
                type: 'status',
                jobKey: task.jobKey,
                progress: finalStatus === 'success' ? 100 : Math.max(1, Math.floor((preparedCount * 100) / targetCount)),
                status: finalStatus,
                message: finalMessage,
                productSuccessCount: preparedCount,
                productTargetCount: targetCount,
                productFailedCount: failedCount
            });
            logTask(task.jobKey, finalMessage, finalStatus === 'success' ? 'log' : 'warn');
        } catch (error) {
            lastError = error.message || lastError || '候选账号预热异常';
            await store.updateTaskLog(task.jobKey, {
                status: 'failed',
                message: `候选账号预热异常：库存新增 ${preparedCount}/${targetCount}，失败 ${failedCount}，${lastError}`,
                rawOutput: buildSummary(),
                cdkCode: `PRODUCT_CANDIDATE_PREP:${targetCount}`,
                progress: Math.max(1, Math.floor((preparedCount * 100) / targetCount))
            });
            broadcastToTask(task.jobKey, {
                type: 'status',
                jobKey: task.jobKey,
                progress: Math.max(1, Math.floor((preparedCount * 100) / targetCount)),
                status: 'failed',
                message: `候选账号预热异常：${lastError}`,
                productSuccessCount: preparedCount,
                productTargetCount: targetCount,
                productFailedCount: failedCount
            });
        } finally {
            unregisterAdminGenerationStop(task.jobKey);
        }
    })();

    if (options.awaitCompletion) {
        await runPromise;
    }

    return {
        task,
        targetCount,
        workerCount: 1,
        amountPrecheck
    };
}

function normalizeProductStockControllerMode(value) {
    const mode = String(value || '').trim().toLowerCase();
    return mode === 'continuous' ? 'continuous' : 'refill';
}

function normalizeProductStockCountingMode(value) {
    return store.normalizeProductStockCountingMode
        ? store.normalizeProductStockCountingMode(value)
        : (['strict', 'balanced', 'loose'].includes(String(value || '').trim().toLowerCase())
            ? String(value || '').trim().toLowerCase()
            : 'balanced');
}

function normalizeBooleanOption(value, fallback = true) {
    if (value == null || value === '') {
        return Boolean(fallback);
    }
    if (typeof value === 'boolean') {
        return value;
    }
    return !['0', 'false', 'off', 'no'].includes(String(value).trim().toLowerCase());
}

function normalizeProductStockControllerInput(input = {}) {
    const mode = normalizeProductStockControllerMode(input.mode);
    const targetReady = Math.max(1, Math.min(
        Number(input.targetReady || input.target_ready || input.target || 0) || 0,
        ADMIN_PRODUCT_GENERATION_MAX_COUNT
    ));
    const candidateTarget = Math.max(0, Math.min(
        Number(input.candidateTarget || input.candidate_target || input.candidateBuffer || input.candidate_buffer || 0) || 0,
        ADMIN_PRODUCT_GENERATION_MAX_COUNT
    ));
    const pendingCreditTtlMs = Math.max(
        60 * 1000,
        Number(input.pendingCreditTtlMs || input.pending_credit_ttl_ms || process.env.PRODUCT_STOCK_PENDING_CREDIT_TTL_MS || 30 * 60 * 1000) || 30 * 60 * 1000
    );
    const checkIntervalMs = Math.max(
        5000,
        Number(input.checkIntervalMs || input.check_interval_ms || PRODUCT_STOCK_CONTROLLER_INTERVAL_MS) || PRODUCT_STOCK_CONTROLLER_INTERVAL_MS
    );
    return {
        mode,
        targetReady,
        candidateTarget,
        stockCountingMode: normalizeProductStockCountingMode(input.stockCountingMode || input.stock_counting_mode || process.env.PRODUCT_STOCK_COUNTING_MODE || 'balanced'),
        autoPrepareCandidates: normalizeBooleanOption(input.autoPrepareCandidates ?? input.auto_prepare_candidates, true),
        autoGenerate: normalizeBooleanOption(input.autoGenerate ?? input.auto_generate, true),
        pendingCreditTtlMs,
        checkIntervalMs,
        maxCycles: Math.max(
            1,
            Number(input.maxCycles || input.max_cycles || PRODUCT_STOCK_CONTROLLER_MAX_CYCLES) || PRODUCT_STOCK_CONTROLLER_MAX_CYCLES
        )
    };
}

function normalizeProductStockControllerConfigInput(input = {}) {
    const targetReady = Math.max(0, Math.min(
        Number(input.targetReady ?? input.target_ready ?? input.target ?? 0) || 0,
        ADMIN_PRODUCT_GENERATION_MAX_COUNT
    ));
    const candidateTarget = Math.max(0, Math.min(
        Number(input.candidateTarget ?? input.candidate_target ?? input.candidateBuffer ?? input.candidate_buffer ?? 0) || 0,
        ADMIN_PRODUCT_GENERATION_MAX_COUNT
    ));
    return {
        targetReady,
        candidateTarget,
        stockCountingMode: normalizeProductStockCountingMode(input.stockCountingMode ?? input.stock_counting_mode ?? process.env.PRODUCT_STOCK_COUNTING_MODE ?? 'balanced'),
        autoPrepareCandidates: normalizeBooleanOption(input.autoPrepareCandidates ?? input.auto_prepare_candidates, true),
        autoGenerate: normalizeBooleanOption(input.autoGenerate ?? input.auto_generate, true)
    };
}

async function getProductStockControllerSnapshot(settings) {
    const [stockStats, candidateStats] = await Promise.all([
        store.getProductStockStats({
            pendingCreditTtlMs: settings.pendingCreditTtlMs,
            stockCountingMode: settings.stockCountingMode
        }),
        store.getProductAccountCandidateStats()
    ]);
    const readyStock = Number(stockStats.ready || 0);
    const pendingProtocol = Number(stockStats.pendingProtocol || 0);
    const pendingProtocolRecent = Number(stockStats.pendingProtocolRecent || 0);
    const pendingProtocolCredited = Number(stockStats.pendingProtocolCredited || 0);
    const productShipped = Number(stockStats.shipped || 0);
    const effectiveReady = readyStock + pendingProtocolCredited;
    const candidatePrepared = Number(candidateStats.prepared || 0);
    return {
        readyStock,
        pendingProtocol,
        pendingProtocolRecent,
        pendingProtocolCredited,
        productShipped,
        effectiveReady,
        stockCountingMode: stockStats.stockCountingMode || settings.stockCountingMode,
        candidatePrepared,
        candidateFailed: Number(candidateStats.failed || 0),
        productDeficit: Math.max(0, Number(settings.targetReady || 0) - effectiveReady),
        candidateDeficit: Math.max(0, Number(settings.candidateTarget || 0) - candidatePrepared)
    };
}

function formatProductStockControllerSnapshot(snapshot, settings) {
    return `可交付 ${snapshot.readyStock}/${settings.targetReady}｜有效库存 ${snapshot.effectiveReady}/${settings.targetReady}｜待补协议临时抵扣 ${snapshot.pendingProtocolCredited}/${snapshot.pendingProtocol}｜已出库 ${snapshot.productShipped}｜候选可用 ${snapshot.candidatePrepared}/${settings.candidateTarget}`;
}

async function startProductStockControllerTask(input = {}, options = {}) {
    if (activeProductStockControllerJob) {
        return {
            alreadyRunning: true,
            task: { jobKey: activeProductStockControllerJob.jobKey },
            settings: activeProductStockControllerJob.settings
        };
    }

    const settings = normalizeProductStockControllerInput(input);
    if (!settings.targetReady) {
        throw new Error('成品目标库存必须大于 0');
    }
    if (!settings.autoPrepareCandidates && !settings.autoGenerate) {
        throw new Error('补库存调度至少需要开启自动预热或自动生产');
    }

    await Promise.all([
        store.setAppConfigValue('product_stock_controller_mode', settings.mode),
        store.setAppConfigValue('product_stock_counting_mode', settings.stockCountingMode),
        store.setAppConfigValue('product_stock_target_ready', String(settings.targetReady)),
        store.setAppConfigValue('product_candidate_target_prepared', String(settings.candidateTarget)),
        store.setAppConfigValue('product_stock_auto_prepare_candidates', settings.autoPrepareCandidates ? '1' : '0'),
        store.setAppConfigValue('product_stock_auto_generate', settings.autoGenerate ? '1' : '0'),
        store.setAppConfigValue('product_stock_pending_credit_ttl_ms', String(settings.pendingCreditTtlMs)),
        store.setAppConfigValue('product_candidate_pool_enabled', '1'),
        store.setAppConfigValue('product_candidate_amount_precheck_enabled', '1')
    ]);

    const task = await store.createTaskLog({
        tokenPreview: 'PRODUCT_STOCK_CTL',
        cdkCode: `PRODUCT_STOCK_CTL:${settings.targetReady}`,
        status: 'running',
        progress: 1
    });

    let aborted = false;
    let cycleCount = 0;
    let preparedBatchCount = 0;
    let generatedBatchCount = 0;
    let failureCount = 0;
    let lastError = '';
    let currentChildJobKey = '';
    let currentChildKind = '';
    let lastSnapshot = {
        readyStock: 0,
        pendingProtocol: 0,
        pendingProtocolRecent: 0,
        pendingProtocolCredited: 0,
        productShipped: 0,
        effectiveReady: 0,
        stockCountingMode: settings.stockCountingMode,
        candidatePrepared: 0,
        candidateFailed: 0,
        productDeficit: settings.targetReady,
        candidateDeficit: settings.candidateTarget
    };

    const buildSummary = () => JSON.stringify({
        kind: 'product_stock_controller',
        mode: settings.mode,
        targetReady: settings.targetReady,
        candidateTarget: settings.candidateTarget,
        autoPrepareCandidates: settings.autoPrepareCandidates,
        autoGenerate: settings.autoGenerate,
        stockCountingMode: settings.stockCountingMode,
        pendingCreditTtlMs: settings.pendingCreditTtlMs,
        checkIntervalMs: settings.checkIntervalMs,
        cycleCount,
        preparedBatchCount,
        generatedBatchCount,
        failureCount,
        readyStock: lastSnapshot.readyStock,
        pendingProtocol: lastSnapshot.pendingProtocol,
        pendingProtocolRecent: lastSnapshot.pendingProtocolRecent,
        pendingProtocolCredited: lastSnapshot.pendingProtocolCredited,
        productShipped: lastSnapshot.productShipped,
        effectiveReady: lastSnapshot.effectiveReady,
        stockCountingMode: lastSnapshot.stockCountingMode || settings.stockCountingMode,
        candidatePrepared: lastSnapshot.candidatePrepared,
        productDeficit: lastSnapshot.productDeficit,
        candidateDeficit: lastSnapshot.candidateDeficit,
        currentChildJobKey,
        currentChildKind,
        aborted,
        lastError
    });

    const computeProgress = () => {
        if (settings.mode === 'continuous') {
            return lastSnapshot.productDeficit <= 0 ? 99 : Math.max(1, Math.min(98, Math.floor((lastSnapshot.effectiveReady * 100) / settings.targetReady)));
        }
        if (lastSnapshot.productDeficit <= 0) {
            return 100;
        }
        return Math.max(1, Math.min(99, Math.floor((lastSnapshot.effectiveReady * 100) / settings.targetReady)));
    };

    const publish = async (message, status = 'running') => {
        const progress = status === 'success' ? 100 : computeProgress();
        const displayMessage = `${formatProductStockControllerSnapshot(lastSnapshot, settings)}｜${message}`;
        await store.updateTaskLog(task.jobKey, {
            status,
            message: displayMessage,
            rawOutput: buildSummary(),
            cdkCode: `PRODUCT_STOCK_CTL:${settings.targetReady}`,
            progress
        });
        broadcastToTask(task.jobKey, {
            type: TERMINAL_TASK_STATUSES.has(status) ? 'status' : 'progress',
            jobKey: task.jobKey,
            progress,
            status,
            message: displayMessage,
            productSuccessCount: lastSnapshot.effectiveReady,
            productTargetCount: settings.targetReady,
            productCompletedCount: cycleCount,
            productFailedCount: failureCount
        });
    };
    const sleepControllerInterval = async (ms) => {
        const deadline = Date.now() + Math.max(0, Number(ms) || 0);
        while (!aborted && Date.now() < deadline) {
            await sleep(Math.min(500, Math.max(0, deadline - Date.now())));
        }
    };

    registerAdminGenerationStop(task.jobKey, () => {
        aborted = true;
        let stopped = false;
        if (currentChildJobKey) {
            stopped = requestAdminGenerationStop(currentChildJobKey);
        }
        logTask(
            task.jobKey,
            stopped
                ? `管理员请求停止库存调度：已向子任务 ${currentChildJobKey} 发送停止指令`
                : '管理员请求停止库存调度：不再启动新的预热/生产任务',
            'warn'
        );
        return stopped;
    });

    activeProductStockControllerJob = {
        jobKey: task.jobKey,
        settings,
        stop: () => requestAdminGenerationStop(task.jobKey)
    };

    const runChildTask = async (kind, count) => {
        currentChildKind = kind;
        currentChildJobKey = '';
        try {
            if (kind === 'candidate') {
                const launched = await startProductCandidatePreparationTask(count, {
                    amountPrecheck: true,
                    awaitCompletion: true,
                    onTaskCreated: (childTask) => {
                        currentChildJobKey = childTask.jobKey;
                    }
                });
                currentChildJobKey = launched.task.jobKey;
                const childStatus = await store.getTaskStatus(launched.task.jobKey).catch(() => null);
                if (childStatus && childStatus.status !== 'success') {
                    failureCount += 1;
                    lastError = childStatus.message || '候选预热未达目标';
                }
                preparedBatchCount += 1;
                return childStatus;
            }

            const launched = await startAdminProductGenerationTask(count, {
                onTaskCreated: (childTask) => {
                    currentChildJobKey = childTask.jobKey;
                }
            });
            currentChildJobKey = launched.task.jobKey;
            const childStatus = await waitForTaskLogTerminalStatus(launched.task.jobKey, () => aborted)
                .catch((error) => {
                    lastError = error.message || '成品生产子任务等待失败';
                    return null;
                });
            if (!childStatus) {
                failureCount += 1;
                lastError = lastError || '成品生产子任务等待失败';
            } else if (childStatus.status !== 'success') {
                failureCount += 1;
                lastError = childStatus.message || '成品生产未达目标';
            }
            generatedBatchCount += 1;
            return childStatus;
        } finally {
            currentChildJobKey = '';
            currentChildKind = '';
        }
    };

    const runPromise = (async () => {
        logTask(task.jobKey, `🎛️ 库存调度启动 mode=${settings.mode} stockCountingMode=${settings.stockCountingMode} targetReady=${settings.targetReady} candidateTarget=${settings.candidateTarget}`);
        try {
            while (!aborted) {
                cycleCount += 1;
                lastSnapshot = await getProductStockControllerSnapshot(settings);
                await publish(`第 ${cycleCount} 轮检查库存`);

                const maintenanceModeState = await store.getMaintenanceModeState().catch(() => ({ enabled: false }));
                if (maintenanceModeState.enabled) {
                    if (settings.mode !== 'continuous') {
                        throw new Error('系统维护中，补库存调度已停止');
                    }
                    await publish('系统维护中，持续运行等待下一轮检查');
                    await sleepControllerInterval(settings.checkIntervalMs);
                    continue;
                }

                if (lastSnapshot.productDeficit <= 0) {
                    if (settings.mode === 'refill') {
                        await publish('目标库存已达标，补库存任务完成', 'success');
                        return;
                    }
                    await publish('目标库存已达标，持续运行等待下一轮检查');
                    await sleepControllerInterval(settings.checkIntervalMs);
                    continue;
                }

                let didWork = false;
                if (settings.autoPrepareCandidates && lastSnapshot.candidateDeficit > 0) {
                    const prepareCount = Math.min(lastSnapshot.candidateDeficit, ADMIN_PRODUCT_GENERATION_MAX_COUNT);
                    await publish(`候选库存不足，开始预热 ${prepareCount} 个候选账号`);
                    await runChildTask('candidate', prepareCount);
                    didWork = true;
                    if (aborted) break;
                    lastSnapshot = await getProductStockControllerSnapshot(settings);
                    await publish('候选预热子任务结束，重新计算库存');
                }

                if (settings.autoGenerate) {
                    lastSnapshot = await getProductStockControllerSnapshot(settings);
                    if (lastSnapshot.productDeficit > 0) {
                        const generateCount = Math.min(lastSnapshot.productDeficit, ADMIN_PRODUCT_GENERATION_MAX_COUNT);
                        await publish(`有效库存缺口 ${lastSnapshot.productDeficit}，开始生产 ${generateCount} 个成品号`);
                        await runChildTask('generation', generateCount);
                        didWork = true;
                        if (aborted) break;
                        lastSnapshot = await getProductStockControllerSnapshot(settings);
                        await publish('成品生产子任务结束，重新计算库存');
                    }
                }

                lastSnapshot = await getProductStockControllerSnapshot(settings);
                if (settings.mode === 'refill' && lastSnapshot.productDeficit <= 0) {
                    await publish('目标库存已达标，补库存任务完成', 'success');
                    return;
                }

                if (settings.mode === 'refill' && cycleCount >= settings.maxCycles) {
                    throw new Error(`补库存调度达到最大检查轮次 ${settings.maxCycles}，仍未达标`);
                }

                if (!didWork && settings.mode === 'refill') {
                    throw new Error('补库存调度未能启动预热或生产子任务，请检查开关和资源池');
                }

                const waitMessage = settings.mode === 'continuous'
                    ? '持续运行等待下一轮检查'
                    : '等待下一轮补库存检查';
                await publish(waitMessage);
                await sleepControllerInterval(settings.mode === 'continuous' ? settings.checkIntervalMs : Math.min(settings.checkIntervalMs, 5000));
            }

            lastSnapshot = await getProductStockControllerSnapshot(settings).catch(() => lastSnapshot);
            await publish(`库存调度已停止${lastError ? `：${lastError}` : ''}`, 'failed');
        } catch (error) {
            lastError = error.message || '库存调度异常';
            lastSnapshot = await getProductStockControllerSnapshot(settings).catch(() => lastSnapshot);
            await publish(`库存调度异常：${lastError}`, 'failed');
            logTask(task.jobKey, `库存调度异常: ${lastError}`, 'error');
        } finally {
            await store.setAppConfigValue('product_stock_controller_mode', aborted ? 'off' : settings.mode).catch(() => { });
            unregisterAdminGenerationStop(task.jobKey);
            if (activeProductStockControllerJob?.jobKey === task.jobKey) {
                activeProductStockControllerJob = null;
            }
        }
    })();

    if (options.awaitCompletion) {
        await runPromise;
    }

    return {
        task,
        settings,
        targetCount: settings.targetReady,
        workerCount: 1
    };
}

async function resumeContinuousProductStockControllerIfConfigured() {
    const mode = String(await store.getAppConfigValue('product_stock_controller_mode', 'off')).trim().toLowerCase();
    if (mode !== 'continuous') {
        return null;
    }
    const targetReady = Math.max(0, Number(await store.getAppConfigValue('product_stock_target_ready', '0')) || 0);
    if (!targetReady) {
        console.warn('[ProductStock] continuous mode is configured but target stock is 0; resume skipped');
        return null;
    }
    const candidateTargetRaw = await store.getAppConfigValue('product_candidate_target_prepared', '3');
    const candidateTargetParsed = Number(candidateTargetRaw);
    const candidateTarget = Number.isFinite(candidateTargetParsed) ? Math.max(0, candidateTargetParsed) : 3;
    const autoPrepareCandidates = String(await store.getAppConfigValue('product_stock_auto_prepare_candidates', '1')) !== '0';
    const autoGenerate = String(await store.getAppConfigValue('product_stock_auto_generate', '1')) !== '0';
    const stockCountingMode = normalizeProductStockCountingMode(
        await store.getAppConfigValue('product_stock_counting_mode', process.env.PRODUCT_STOCK_COUNTING_MODE || 'balanced')
    );
    const pendingCreditTtlMs = Math.max(
        60 * 1000,
        Number(await store.getAppConfigValue('product_stock_pending_credit_ttl_ms', String(30 * 60 * 1000))) || 30 * 60 * 1000
    );
    const launched = await startProductStockControllerTask({
        mode: 'continuous',
        targetReady,
        candidateTarget,
        stockCountingMode,
        autoPrepareCandidates,
        autoGenerate,
        pendingCreditTtlMs
    }, { resumed: true });
    logTask(launched.task.jobKey, '服务重启后已自动恢复持续补库存调度');
    return launched;
}

app.post('/api/admin/products/generate', async (req, res) => {
    const count = Math.max(1, Math.min(Number(req.body?.count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));

    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        await store.setAppConfigValue('product_gen_count', String(count));
        const launched = await startAdminProductGenerationTask(count);

        return res.json({
            success: true,
            jobKey: launched.task.jobKey,
            workerCount: launched.workerCount,
            message: `后台成品生产任务已启动，并发上限 ${launched.workerCount}`
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/candidates/prepare', async (req, res) => {
    const count = Math.max(1, Math.min(Number(req.body?.count) || 1, ADMIN_PRODUCT_GENERATION_MAX_COUNT));
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        await Promise.all([
            store.setAppConfigValue('product_candidate_pool_enabled', '1'),
            store.setAppConfigValue('product_candidate_amount_precheck_enabled', '1'),
            store.setAppConfigValue('product_candidate_prepare_count', String(count))
        ]);
        const launched = await startProductCandidatePreparationTask(count, {
            amountPrecheck: true
        });
        return res.json({
            success: true,
            jobKey: launched.task.jobKey,
            workerCount: launched.workerCount,
            count: launched.targetCount,
            amountPrecheck: launched.amountPrecheck,
            message: `候选账号预热已启动，目标 ${launched.targetCount} 个，已启用 0 元预筛`
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/stock-controller/config', async (req, res) => {
    try {
        await ensureStoreReady();
        const settings = normalizeProductStockControllerConfigInput(req.body || {});
        await Promise.all([
            store.setAppConfigValue('product_stock_target_ready', String(settings.targetReady)),
            store.setAppConfigValue('product_stock_counting_mode', settings.stockCountingMode),
            store.setAppConfigValue('product_candidate_target_prepared', String(settings.candidateTarget)),
            store.setAppConfigValue('product_stock_auto_prepare_candidates', settings.autoPrepareCandidates ? '1' : '0'),
            store.setAppConfigValue('product_stock_auto_generate', settings.autoGenerate ? '1' : '0')
        ]);
        return res.json({
            success: true,
            config: settings,
            message: '库存设置已保存'
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/stock-controller/start', async (req, res) => {
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        const launched = await startProductStockControllerTask(req.body || {});
        if (launched.alreadyRunning) {
            return res.status(409).json({
                success: false,
                jobKey: launched.task.jobKey,
                message: '已有库存调度任务正在运行，请先停止当前任务'
            });
        }
        return res.json({
            success: true,
            jobKey: launched.task.jobKey,
            workerCount: launched.workerCount,
            mode: launched.settings.mode,
            stockCountingMode: launched.settings.stockCountingMode,
            targetReady: launched.settings.targetReady,
            candidateTarget: launched.settings.candidateTarget,
            message: launched.settings.mode === 'continuous'
                ? `持续补库存已启动：成品目标 ${launched.settings.targetReady}，候选缓冲 ${launched.settings.candidateTarget}`
                : `补库存任务已启动：成品目标 ${launched.settings.targetReady}，候选缓冲 ${launched.settings.candidateTarget}`
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/admin/products/resume', async (req, res) => {
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }

        const resumableTask = await store.getResumableAdminProductGeneration();
        if (!resumableTask || resumableTask.remainingCount <= 0) {
            return res.status(400).json({ success: false, message: '当前没有可继续生产的中断任务' });
        }

        const launched = await startAdminProductGenerationTask(resumableTask.remainingCount, {
            resumeFrom: resumableTask
        });

        return res.json({
            success: true,
            jobKey: launched.task.jobKey,
            workerCount: launched.workerCount,
            resumedCount: resumableTask.remainingCount,
            message: `已继续生产剩余 ${resumableTask.remainingCount} 个成品号`
        });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/redeem-product', async (req, res) => {
    const cdk = String(req.body?.cdk || '').trim();
    if (!cdk) {
        return res.status(400).json({ success: false, message: '缺少 CDK' });
    }

    let launchSlotKey = null;
    let cdkLocked = false;
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        const maxConcurrentActivations = await store.getMaxConcurrentActivations();
        if (activeForegroundJobs.size >= maxConcurrentActivations) {
            return res.status(429).json({ success: false, message: '当前任务过多，请稍后再试' });
        }
        const assetCapacity = await getRuntimeAssetLaunchCapacity(maxConcurrentActivations);
        if (!assetCapacity.canStart) {
            return res.status(assetCapacity.totalPairs <= 0 ? 503 : 429).json({
                success: false,
                message: buildRuntimeAssetBusyMessage(assetCapacity)
            });
        }

        // 验证 CDK 是否有效
        const cdkDetails = await store.verifyCdkDetails(cdk);
        if (!cdkDetails || cdkDetails.used_at || cdkDetails.type !== '成品') {
            return res.status(403).json({ success: false, message: 'CDK 无效、已使用或非成品激活码' });
        }

        // 检查冷静期 (冷却时间)
        if (cdkDetails.cooldown_until) {
            const cooldownDate = new Date(cdkDetails.cooldown_until);
            if (cooldownDate > new Date()) {
                const diffMin = Math.ceil((cooldownDate - new Date()) / 60000);
                return res.status(403).json({
                    success: false,
                    message: `该卡密连续尝试失败过多，请冷静 ${diffMin} 分钟后再试`
                });
            }
        }

        const latestAssetCapacity = await getRuntimeAssetLaunchCapacity(maxConcurrentActivations);
        launchSlotKey = tryReserveForegroundLaunchSlot(latestAssetCapacity);
        if (!launchSlotKey) {
            return res.status(latestAssetCapacity.totalPairs <= 0 ? 503 : 429).json({
                success: false,
                message: buildRuntimeAssetBusyMessage(latestAssetCapacity)
            });
        }

        // 锁定 CDK
        const lockSuccess = await store.markCdkUsed(cdk);
        if (!lockSuccess) {
            releaseForegroundSlot(launchSlotKey);
            launchSlotKey = null;
            return res.status(403).json({ success: false, message: 'CDK 正在被他人使用' });
        }
        cdkLocked = true;

        // 创建任务日志
        const task = await store.createTaskLog({
            tokenPreview: 'Auto-Register',
            cdkCode: cdk,
            status: 'running',
            progress: 5
        });

        replaceForegroundSlot(launchSlotKey, task.jobKey);
        launchSlotKey = null;
        logTask(task.jobKey, `成品号创建流程启动, CDK=${cdk}`);

        // 异步启动流程
        (async () => {
            let shouldRollbackCdk = true;
            try {
                let lastProgress = 5;
                const loggedRuntimeAssets = new Set();
                const result = await startProductCreation(cdk, async (progressData) => {
                    const nextProgress = Math.max(lastProgress, Math.min(100, Math.round(Number(progressData.progress) || 0)));
                    lastProgress = nextProgress;
                    if (progressData.phone && (progressData.cardNumber || progressData.cardLast4)) {
                        const cardForLog = progressData.cardNumber || progressData.cardLast4;
                        const assetLogKey = `${progressData.phone}:${cardForLog}`;
                        if (!loggedRuntimeAssets.has(assetLogKey)) {
                            loggedRuntimeAssets.add(assetLogKey);
                            const isInlinePhoneSwitch = String(progressData.message || '').includes('PayPal 当前页面已切换手机号');
                            logTask(
                                task.jobKey,
                                isInlinePhoneSwitch
                                    ? `PayPal当前页面已切换手机号=${progressData.phone} 银行卡号=${cardForLog}`
                                    : `使用手机号=${progressData.phone} 银行卡号=${cardForLog}`
                            );
                        }
                    }
                    await store.updateTaskLog(task.jobKey, {
                        status: 'running',
                        message: progressData.message || '成品号创建中',
                        progress: nextProgress,
                        phone: progressData.phone || null,
                        cardLast4: progressData.cardLast4 || null
                    });
                    broadcastToTask(task.jobKey, {
                        type: 'progress',
                        jobKey: task.jobKey,
                        progress: nextProgress,
                        message: progressData.message,
                        status: 'running',
                        phone: progressData.phone || null,
                        cardLast4: progressData.cardLast4 || null,
                        cardExpiry: progressData.cardExpiry || null
                    });
                }, { jobKey: task.jobKey });

                if (result.success) {
                    shouldRollbackCdk = false;
                    await store.resetCdkFailure(cdk); // 成功则重置失败计数和冷却
                    await store.updateProductClaimedCdkByEmail(result.email, cdk);
                    await store.markProductShippedByEmail(result.email, 1);
                    await store.updateTaskLog(task.jobKey, {
                        status: 'success',
                        message: `成品号创建成功: ${result.email}`,
                        progress: 100,
                        rawOutput: JSON.stringify(result),
                        phone: result.phone || null,
                        cardLast4: result.cardLast4 || null
                    });
                    broadcastToTask(task.jobKey, {
                        type: 'progress',
                        jobKey: task.jobKey,
                        progress: 100,
                        status: 'success',
                        message: '成品号创建完成！',
                        phone: result.phone || null,
                        cardLast4: result.cardLast4 || null,
                        cardExpiry: result.cardExpiry || null,
                        result: result
                    });
                }
            } catch (error) {
                console.error(`[ProductTask] Error:`, error);

                if (shouldRollbackCdk) {
                    await store.markCdkUnused(cdk);
                    console.log(`[ProductTask] CDK ${cdk} 已回滚为未使用`);
                }

                // 如果是“无激活权限”导致的失败，记录失败次数
                if (error.message.includes('无激活权限')) {
                    const cooledDown = await store.recordCdkFailure(cdk);
                    if (cooledDown) {
                        console.log(`[ProductTask] CDK ${cdk} 已进入 10 分钟冷静期`);
                    }
                }

                await store.updateTaskLog(task.jobKey, {
                    status: 'failed',
                    message: `创建失败: ${error.message}`,
                    progress: 100
                });
                broadcastToTask(task.jobKey, {
                    type: 'progress',
                    jobKey: task.jobKey,
                    progress: 100,
                    status: 'failed',
                    message: `创建失败: ${error.message}`
                });
            } finally {
                releaseForegroundSlot(task.jobKey);
            }
        })();

        cdkLocked = false;
        return res.json({
            success: true,
            message: '成品号创建任务已启动',
            jobKey: task.jobKey
        });
    } catch (error) {
        if (launchSlotKey) {
            releaseForegroundSlot(launchSlotKey);
        }
        if (cdkLocked) {
            try { await store.markCdkUnused(cdk); } catch (_) { }
        }
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/download-sub2api/:filename', async (req, res) => {
    const filename = req.params.filename;
    if (!filename || !/^[a-zA-Z0-9.@_-]+\.json$/.test(filename)) {
        return res.status(400).send('Invalid filename');
    }

    const filePath = resolveNamedArtifactPath('sub2api', filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).send('File not found');
    }

    sendJsonFileDownload(res, filePath);
});

app.get('/api/download-cpa/:filename', async (req, res) => {
    const filename = req.params.filename;
    if (!filename || !/^[a-zA-Z0-9.@_-]+\.json$/.test(filename)) {
        return res.status(400).send('Invalid filename');
    }

    const filePath = resolveNamedArtifactPath('cpa', filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).send('File not found');
    }

    sendJsonFileDownload(res, filePath);
});

app.post('/api/run-process', async (req, res) => {
    const token = String(req.body?.token || '').trim();
    const cdk = String(req.body?.cdk || '').trim();
    const clientIp = getClientIp(req);
    if (!token) {
        return res.status(400).json({ success: false, message: '缺少 AccessToken' });
    }
    if (!cdk) {
        return res.status(400).json({ success: false, message: '缺少 CDK' });
    }
    const tokenCheck = validateAccessToken(token);
    if (!tokenCheck.valid) {
        return res.status(400).json({ success: false, message: tokenCheck.message });
    }

    let launchSlotKey = null;
    try {
        await ensureStoreReady();
        const maintenanceModeState = await store.getMaintenanceModeState();
        if (maintenanceModeState.enabled) {
            return res.status(503).json({ success: false, message: '系统维护中，请稍后再试' });
        }
        const maxConcurrentActivations = await store.getMaxConcurrentActivations();
        if (activeForegroundJobs.size >= maxConcurrentActivations) {
            return res.status(429).json({ success: false, message: '当前任务过多，请稍后再试' });
        }
        const assetCapacity = await getRuntimeAssetLaunchCapacity(maxConcurrentActivations);
        if (!assetCapacity.canStart) {
            return res.status(assetCapacity.totalPairs <= 0 ? 503 : 429).json({
                success: false,
                message: buildRuntimeAssetBusyMessage(assetCapacity)
            });
        }

        const cdkDetails = await store.verifyCdkDetails(cdk);
        const runningTask = cdkDetails ? await store.getRunningTaskByCdk(cdk) : null;
        if (runningTask) {
            return res.json({
                success: true,
                jobKey: runningTask.job_key,
                message: runningTask.message || '该 CDK 正在开通中，已为您恢复等待进度'
            });
        }
        if (!cdkDetails || cdkDetails.used_at || cdkDetails.type !== '自助') {
            return res.status(403).json({ success: false, message: 'CDK 无效、已使用或非自助激活码' });
        }

        const cdkCooldownMinutes = getRemainingCooldownMinutes(cdkDetails.cooldown_until);
        if (cdkCooldownMinutes > 0) {
            return res.status(403).json({
                success: false,
                message: `该卡密连续无资格尝试过多，请冷静 ${cdkCooldownMinutes} 分钟后再试`
            });
        }

        if (clientIp) {
            const ipAttemptLimit = await store.getActivationAttemptLimit('ip', clientIp);
            const ipCooldownMinutes = getRemainingCooldownMinutes(ipAttemptLimit?.cooldown_until);
            if (ipCooldownMinutes > 0) {
                return res.status(403).json({
                    success: false,
                    message: `当前 IP 连续无资格尝试过多，请冷静 ${ipCooldownMinutes} 分钟后再试`
                });
            }
        }

        const latestAssetCapacity = await getRuntimeAssetLaunchCapacity(maxConcurrentActivations);
        launchSlotKey = tryReserveForegroundLaunchSlot(latestAssetCapacity);
        if (!launchSlotKey) {
            return res.status(latestAssetCapacity.totalPairs <= 0 ? 503 : 429).json({
                success: false,
                message: buildRuntimeAssetBusyMessage(latestAssetCapacity)
            });
        }

        const lockSuccess = await store.markCdkUsed(cdk);
        if (!lockSuccess) {
            releaseForegroundSlot(launchSlotKey);
            launchSlotKey = null;
            return res.status(403).json({ success: false, message: 'CDK 不可用或正在被他人使用' });
        }

        const task = await store.createTaskLog({
            tokenPreview: `${token.slice(0, 15)}...`,
            cdkCode: cdk,
            phone: null,
            cardLast4: null,
            status: 'running',
            progress: 3
        });

        logTask(task.jobKey, `任务已创建，CDK=${cdk}`);
        replaceForegroundSlot(launchSlotKey, task.jobKey);
        launchSlotKey = null;

        // 异步执行，不阻塞响应
        (async () => {
            const checkoutScript = path.join(__dirname, 'index.js');
            let finalRun = null;
            let finalAssets = null;
            const allOutputs = [];
            let shouldRollbackCdk = true;
            const excludedPhoneAssetIds = new Set();
            const excludedCardAssetIds = new Set();

            try {
                let lastProgress = 0;
                for (let attempt = 1; attempt <= MAX_PROCESS_ATTEMPTS; attempt += 1) {
                    logTask(task.jobKey, `开始第 ${attempt}/${MAX_PROCESS_ATTEMPTS} 次尝试`);

                    // 重置进度条显示
                    const attemptProgress = normalizeTaskProgress(attempt > 1 ? 1 : 3, 'running', lastProgress);
                    broadcastToTask(task.jobKey, {
                        type: 'progress',
                        jobKey: task.jobKey,
                        progress: attemptProgress,
                        status: 'running',
                        message: `正在进行第 ${attempt} 次尝试...`,
                        cdkCode: cdk
                    });
                    // 排队抢一个未占用的手机号 + 银行卡，最多等 5 分钟
                    let assets = null;
                    const reserveDeadline = Date.now() + 5 * 60 * 1000;
                    while (Date.now() < reserveDeadline) {
                        assets = await store.reserveRuntimeAssets(`self:${task.jobKey}:${attempt}`, {
                            excludedPhoneAssetIds: [...excludedPhoneAssetIds],
                            excludedCardAssetIds: [...excludedCardAssetIds]
                        });
                        const reservedPaymentNetworkMode = await getPaymentNetworkModeEnv(assets.proxy || '');
                        const paymentProxyReady = reservedPaymentNetworkMode !== 'proxy' || Boolean(assets.proxy);
                        if (assets.available
                            && assets.phone.phone
                            && assets.phone.phone !== '未配置'
                            && assets.card.number
                            && paymentProxyReady) {
                            break;
                        }
                        await store.releaseRuntimeAssets({
                            phoneAssetId: assets.phoneAssetId,
                            cardAssetId: assets.cardAssetId
                        });
                        assets = null;
                        broadcastToTask(task.jobKey, {
                            type: 'progress',
                            jobKey: task.jobKey,
                            progress: attemptProgress,
                            status: 'running',
                            message: paymentProxyReady
                                ? '资产池暂时被占用，正在排队等待空闲手机号/银行卡...'
                                : '支付代理均处于冷却期，正在等待可用付款环境...',
                            cdkCode: cdk
                        });
                        await sleep(ASSET_RESERVE_RETRY_MS);
                    }

                    if (!assets) {
                        logTask(task.jobKey, '手机号/银行卡池均无可用资源，任务转为维护状态', 'warn');
                        finalRun = {
                            attempt,
                            output: allOutputs.join('\n'),
                            analysis: buildRuntimeFailure('系统维护中,请联系管理员修复', 'ASSET_POOL_EXHAUSTED', 'maintenance')
                        };
                        break;
                    }

                    const paymentNetworkMode = await getPaymentNetworkModeEnv(assets.proxy);
                    const activePaymentProxy = paymentNetworkMode === 'proxy' ? assets.proxy : '';
                    // Billing address must come from the internal US tax-free whitelist.
                    // Card assets may contain dirty address fragments, so only the payer name is reused.
                    const billing = await buildBillingFromProxy({
                        name: assets.card.name || process.env.BILLING_NAME,
                        country: 'US'
                    }, activePaymentProxy);
                    const billingCurrency = 'USD';
                    const browserHeadful = await getBrowserHeadfulEnv();
                    const orderProxyExpectedCountry = await getOrderProxyExpectedCountryEnv();
                    const paypalSignupEmailStrategy = await getPaypalSignupEmailStrategyEnv();
                    const paymentProxyWithSession = paymentNetworkMode === 'proxy'
                        ? decorateProxyWithSession(activePaymentProxy, `${cdk || 'cdk'}-${task.jobKey || 'task'}-${attempt}`)
                        : '';
                    const runtimeEnv = {
                        ...process.env,
                        HEADFUL: browserHeadful,
                        CHATGPT_TOKEN: token,
                        SMS_API_KEY: assets.phone.key,
                        BILLING_PHONE: assets.phone.phone,
                        PHONE_ASSET_ID: String(assets.phoneAssetId || ''),
                        PHONE_EXCLUDED_ASSET_IDS: [...excludedPhoneAssetIds].join(','),
                        PHONE_SWITCH_OWNER_KEY: `self:${task.jobKey}:${attempt}:phone-swap`,
                        RUNTIME_JOB_KEY: task.jobKey,
                        PAYMENT_NETWORK_MODE: paymentNetworkMode,
                        REQUIRE_PAYMENT_PROXY_COUNTRY: 'US',
                        PAYPAL_INLINE_PHONE_SWITCH_LIMIT: String(Math.max(1, Number(process.env.PAYPAL_INLINE_PHONE_SWITCH_LIMIT || 20) || 20)),
                        PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD: String(Math.max(1, Number(process.env.PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD || 10) || 10)),
                        // 给 chain 注入任务级 sid，每个 cdk + 重试一组用独立 cliproxy session，避免 sticky 冲突
                        PROXY: paymentProxyWithSession,
                        ORDER_PROXY: await store.getActiveProxy('order_proxy').catch(() => ''),
                        REQUIRE_ORDER_PROXY_COUNTRY: orderProxyExpectedCountry,
                        ORDER_PROXY_EXPECT_COUNTRY: orderProxyExpectedCountry,
                        PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
                        PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY: paypalSignupEmailStrategy,
                        PAYPAL_PASSWORD: getPaypalPasswordForRun(),
                        CARD_NUMBER: assets.card.number,
                        CARD_EXPIRY: assets.card.expiry,
                        CARD_CVC: assets.card.cvc,
                        BILLING_NAME: billing.name,
                        BILLING_ADDRESS: billing.address,
                        BILLING_CITY: billing.city,
                        BILLING_STATE: billing.state,
                        BILLING_ZIP: billing.zip,
                        BILLING_COUNTRY: billing.country,
                        BILLING_CURRENCY: billingCurrency
                    };
                    finalAssets = assets;
                    const inlinePhoneSwitchAssetIds = new Set();
                    const applyInlinePhoneSwitch = (text) => {
                        const phoneSwitchMatch = String(text || '').match(/PHONE_ASSET_SWITCHED\s+phone=(\d+)\s+phoneAssetId=(\d+)/);
                        if (!phoneSwitchMatch) {
                            return;
                        }
                        const nextPhoneAssetId = Number(phoneSwitchMatch[2]);
                        if (!nextPhoneAssetId || inlinePhoneSwitchAssetIds.has(nextPhoneAssetId)) {
                            return;
                        }
                        inlinePhoneSwitchAssetIds.add(nextPhoneAssetId);
                        const previousPhoneAssetId = Number(assets.phoneAssetId || 0);
                        if (previousPhoneAssetId) {
                            excludedPhoneAssetIds.add(previousPhoneAssetId);
                        }
                        assets.phoneAssetId = nextPhoneAssetId;
                        assets.phone.phone = phoneSwitchMatch[1];
                        finalAssets = assets;
                        logTask(task.jobKey, `PayPal 当前页面已切换手机号=${assets.phone.phone}`);
                    };

                    logTask(
                        task.jobKey,
                        `尝试 ${attempt} 使用手机号=${assets.phone.phone} 银行卡号=${assets.card.number} proxy=${assets.proxy ? 'yes' : 'no'}`
                    );

                    let run;
                    try {
                    run = await runCheckoutScript(task.jobKey, checkoutScript, runtimeEnv, attempt, async (progress, event = {}) => {
                        if (event.text) {
                            applyInlinePhoneSwitch(event.text);
                        }
                        if (progress > 0) {
                            const runningProgress = normalizeTaskProgress(progress, 'running', lastProgress);
                            lastProgress = runningProgress;
                            await store.updateTaskLog(task.jobKey, {
                                status: 'running',
                                message: '正在开通中',
                                rawOutput: null,
                                cdkCode: cdk,
                                progress: runningProgress
                            });
                            broadcastToTask(task.jobKey, {
                                type: 'progress',
                                jobKey: task.jobKey,
                                progress: runningProgress,
                                status: 'running',
                                message: '正在开通中',
                                cdkCode: cdk
                            });
                        }
                    });
                    applyInlinePhoneSwitch(run.output);
                    allOutputs.push(`===== ATTEMPT ${attempt} | PHONE ${assets.phone.phone} | CARD ${assets.card.number.slice(-4)} =====\n${run.output}`);
                    finalRun = { ...run, output: allOutputs.join('\n\n') };

                    const currentStatus = run.analysis.status === 'success' ? 'success' : 'running';
                    const currentProgress = normalizeTaskProgress(
                        getCheckoutProgress(run.output, currentStatus),
                        currentStatus,
                        lastProgress
                    );
                    lastProgress = currentProgress;
                    await store.updateTaskLog(task.jobKey, {
                        status: currentStatus,
                        message: currentStatus === 'success' ? '激活成功' : '正在开通中',
                        rawOutput: finalRun.output,
                        progress: currentProgress,
                        cdkCode: cdk,
                        phone: assets.phone.phone,
                        cardLast4: assets.card.number.slice(-4)
                    });

                    broadcastToTask(task.jobKey, {
                        type: 'progress',
                        jobKey: task.jobKey,
                        progress: currentProgress,
                        status: currentStatus,
                        message: currentStatus === 'success' ? '激活成功' : '正在开通中',
                        cdkCode: cdk,
                        phone: assets.phone.phone,
                        cardLast4: assets.card.number.slice(-4)
                    });

                    if (run.analysis.paypalTerminalState || run.analysis.recoveryAction) {
                        logTask(
                            task.jobKey,
                            `PayPal恢复上下文: 出口国家=${run.analysis.paymentEgressCountry || 'unknown'} `
                            + `账单国家=${run.analysis.billingCountry || 'unknown'} `
                            + `checkout账单国家=${run.analysis.checkoutBillingCountry || 'unknown'} `
                            + `PayPal终态=${run.analysis.paypalTerminalState || 'unknown'} `
                            + `reason=${run.analysis.paypalTerminalReason || 'unknown'} `
                            + `errorCode=${run.analysis.paypalTerminalErrorCode || 'unknown'} `
                            + `下一步=${run.analysis.recoveryAction || 'unknown'}`,
                            'warn'
                        );
                    }

                    if (run.analysis.deletePhone) {
                        await store.deletePhoneAsset(assets.phone.phone);
                        logTask(task.jobKey, `🚫 [资产] 手机号 ${assets.phone.phone} 异常/被 PayPal 拒绝，已永久禁用 (status='已报废', is_active=0)`, 'warn');
                    }
                    if (run.analysis.skipPhoneForAccount && assets.phoneAssetId) {
                        excludedPhoneAssetIds.add(Number(assets.phoneAssetId));
                        if (run.analysis.phoneSmsNoCodeFailure) {
                            const noCodeState = await store.recordPhoneSmsNoCodeFailure(
                                assets.phone.phone,
                                SMS_NO_CODE_FAILURES_BEFORE_BAN
                            );
                            if (noCodeState.deactivated) {
                                logTask(task.jobKey, `🚫 [资产] 手机号 ${assets.phone.phone} 连续 ${noCodeState.count}/${noCodeState.threshold} 次接不到码，已永久禁用 (status='已报废', is_active=0)`, 'warn');
                            } else {
                                logTask(task.jobKey, `↪️ [资产] 手机号 ${assets.phone.phone} 接不到码 ${noCodeState.count}/${noCodeState.threshold}，本账号本轮跳过但不作废`, 'warn');
                            }
                        } else {
                            logTask(task.jobKey, `↪️ [资产] 手机号 ${assets.phone.phone} 本账号本轮跳过但不作废`, 'warn');
                        }
                    }
                    if (run.analysis.skipCardForAccount && assets.cardAssetId) {
                        excludedCardAssetIds.add(Number(assets.cardAssetId));
                    }
                    if (run.analysis.deleteCard) {
                        if (assets.cardAssetId) {
                            excludedCardAssetIds.add(Number(assets.cardAssetId));
                        }
                        await store.deleteCardAsset(assets.card.number);
                        logTask(task.jobKey, `🚫 [资产] 银行卡号 ${assets.card.number} 被 PayPal 最终审批拒绝，已永久禁用 (status='已报废', is_active=0)，准备换银行卡重试`, 'warn');
                    }
                    } finally {
                        // 释放资产，让出手机号/银行卡给其他并发任务
                        await store.releaseRuntimeAssets({
                            phoneAssetId: assets.phoneAssetId,
                            cardAssetId: assets.cardAssetId
                        }).catch((err) => logTask(task.jobKey, `释放资产失败: ${err.message}`, 'warn'));
                    }
                    if (!run.analysis.shouldRetry || attempt >= MAX_PROCESS_ATTEMPTS) {
                        logTask(task.jobKey, `尝试 ${attempt} 结束，status=${run.analysis.status} shouldRetry=${run.analysis.shouldRetry}`);
                        break;
                    }
                    const recoveryLabel = describeRecoveryAction(run.analysis.recoveryAction)
                        || (run.analysis.deleteCard ? '换银行卡' : '');
                    logTask(task.jobKey, `尝试 ${attempt} 失败，准备${recoveryLabel}重试`, 'warn');
                }

                const rawOutput = finalRun?.output || '';
                const normalizedAnalysis = finalRun?.analysis?.status === 'retry'
                    ? { ...finalRun.analysis, status: 'failed', message: String(finalRun.analysis.message || '激活失败').replace('，准备重试', '') }
                    : finalRun?.analysis;
                const finalStatus = normalizedAnalysis?.status || 'failed';

                const finalProgress = normalizeTaskProgress(finalStatus === 'success' ? 100 : lastProgress, finalStatus, lastProgress);
                await store.updateTaskLog(task.jobKey, {
                    status: finalStatus,
                    message: normalizedAnalysis?.message || null,
                    rawOutput,
                    cdkCode: cdk,
                    progress: finalProgress,
                    phone: finalAssets?.phone?.phone || null,
                    cardLast4: finalAssets?.card?.number ? finalAssets.card.number.slice(-4) : null
                });

                broadcastToTask(task.jobKey, {
                    type: 'status',
                    jobKey: task.jobKey,
                    status: finalStatus,
                    message: normalizedAnalysis?.message,
                    cdkCode: cdk,
                    progress: finalProgress
                });

                logTask(
                    task.jobKey,
                    `任务结束 status=${finalStatus} progress=${finalProgress} message=${normalizedAnalysis?.message || ''}`
                );

                if (finalStatus === 'success') {
                    shouldRollbackCdk = false;
                    await store.resetCdkFailure(cdk);
                    if (clientIp) {
                        await store.resetActivationAttemptFailure('ip', clientIp);
                    }
                }

                if (finalStatus === 'success' && finalAssets) {
                    await store.incrementAssetSuccessCount({
                        phoneAssetId: finalAssets.phoneAssetId,
                        cardAssetId: finalAssets.cardAssetId,
                        phone: finalAssets.phone?.phone,
                        cardNumber: finalAssets.card?.number
                    });
                    logTask(
                        task.jobKey,
                        `成功计数已更新 手机号=${finalAssets.phone?.phone || 'N/A'} 银行卡号=${finalAssets.card?.number || 'N/A'}`
                    );
                }

                if (finalStatus !== 'success') {
                    await store.markCdkUnused(cdk);
                    logTask(task.jobKey, `CDK ${cdk} 已回滚为未使用`);
                }

                if (isNoActivationEligibilityMessage(normalizedAnalysis?.message)) {
                    const cdkCooledDown = await store.recordCdkFailure(cdk);
                    const ipCooledDown = clientIp
                        ? await store.recordActivationAttemptFailure('ip', clientIp)
                        : false;

                    if (cdkCooledDown || ipCooledDown) {
                        const cooldownParts = [];
                        if (cdkCooledDown) {
                            cooldownParts.push('该 CDK 已冷却 10 分钟');
                            logTask(task.jobKey, `CDK ${cdk} 因连续无资格提交进入 10 分钟冷却`, 'warn');
                        }
                        if (ipCooledDown) {
                            cooldownParts.push(`IP ${clientIp} 已冷却 10 分钟`);
                            logTask(task.jobKey, `IP ${clientIp} 因连续无资格提交进入 10 分钟冷却`, 'warn');
                        }
                        const cooldownMessage = `${normalizedAnalysis?.message || '该账号无激活权限,请更换账号重试'}（${cooldownParts.join('，')}）`;
                        await store.updateTaskLog(task.jobKey, {
                            status: finalStatus,
                            message: cooldownMessage,
                            rawOutput,
                            cdkCode: cdk,
                            progress: finalProgress
                        });
                        broadcastToTask(task.jobKey, {
                            type: 'status',
                            jobKey: task.jobKey,
                            status: finalStatus,
                            message: cooldownMessage,
                            cdkCode: cdk,
                            progress: finalProgress
                        });
                    }
                }
            } catch (bgError) {
                console.error(`[Background Task Error] ${task.jobKey}:`, bgError);
                logTask(task.jobKey, `后台任务异常: ${bgError.message}`, 'error');
                await store.updateTaskLog(task.jobKey, {
                    status: 'failed',
                    message: bgError.message,
                    rawOutput: bgError.message,
                    cdkCode: cdk,
                    progress: normalizeTaskProgress(lastProgress, 'failed', lastProgress)
                });
                broadcastToTask(task.jobKey, {
                    type: 'status',
                    jobKey: task.jobKey,
                    status: 'failed',
                    message: bgError.message,
                    cdkCode: cdk,
                    progress: normalizeTaskProgress(lastProgress, 'failed', lastProgress)
                });
                if (shouldRollbackCdk) {
                    await store.markCdkUnused(cdk);
                    logTask(task.jobKey, `CDK ${cdk} 已回滚为未使用`);
                }
            } finally {
                releaseForegroundSlot(task.jobKey);
                if (getTotalActiveJobs() === 0) {
                    const maintenanceModeState = await store.getMaintenanceModeState();
                    if (maintenanceModeState.enabled && maintenanceModeState.drain) {
                        await store.setMaintenanceModeState(true, false);
                    }
                }
            }
        })();

        // 立刻返回 jobKey，前端通过 WebSocket 订阅实时状态
        return res.json({
            success: true,
            jobKey: task.jobKey,
            message: '任务已启动，正在为您开通中...'
        });
    } catch (error) {
        if (launchSlotKey) {
            releaseForegroundSlot(launchSlotKey);
        }
        try { await store.markCdkUnused(cdk); } catch (_) { }
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/verify-cdk', async (req, res) => {
    const cdk = String(req.body?.cdk || '').trim();
    const clientIp = getClientIp(req);
    if (!cdk) {
        return res.status(400).json({ success: false, message: '请输入 CDK' });
    }

    try {
        await ensureStoreReady();
        const cdkData = await store.verifyCdkDetails(cdk);
        const runningTask = cdkData ? await store.getRunningTaskByCdk(cdk) : null;
        if (cdkData && runningTask) {
            return res.json({
                success: true,
                data: {
                    type: cdkData.type || '自助',
                    status: 'processing',
                    jobKey: runningTask.job_key,
                    message: runningTask.message || '当前 CDK 正在开通中'
                }
            });
        }
        if (cdkData && !cdkData.used_at) {
            if (cdkData.type === '自助') {
                const cdkCooldownMinutes = getRemainingCooldownMinutes(cdkData.cooldown_until);
                if (cdkCooldownMinutes > 0) {
                    return res.status(403).json({
                        success: false,
                        message: `该卡密连续无资格尝试过多，请冷静 ${cdkCooldownMinutes} 分钟后再试`
                    });
                }
                if (clientIp) {
                    const ipAttemptLimit = await store.getActivationAttemptLimit('ip', clientIp);
                    const ipCooldownMinutes = getRemainingCooldownMinutes(ipAttemptLimit?.cooldown_until);
                    if (ipCooldownMinutes > 0) {
                        return res.status(403).json({
                            success: false,
                            message: `当前 IP 连续无资格尝试过多，请冷静 ${ipCooldownMinutes} 分钟后再试`
                        });
                    }
                }
            }
            return res.json({
                success: true,
                data: {
                    type: cdkData.type || '自助'
                }
            });
        }

        return res.status(403).json({ success: false, message: cdkData?.used_at ? '该 CDK 已使用' : '无效 CDK' });
    } catch (error) {
        return res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/cdk/query', async (req, res) => {
    const cdk = String(req.query.cdk || '').trim();
    if (!cdk) {
        return res.status(400).json({ success: false, message: '请输入查询激活码' });
    }

    try {
        await ensureStoreReady();
        const cdkData = await store.verifyCdkDetails(cdk);
        if (!cdkData) {
            return res.status(404).json({ success: false, message: '未找到该激活码记录' });
        }

        const runningTask = await store.getRunningTaskByCdk(cdk);
        const cdkStatus = runningTask
            ? '开通中'
            : (cdkData.used_at ? '已使用' : '未使用');

        const downloadInfo = cdkData.type === '成品' && cdkData.used_at
            ? await store.getClaimedProductDownloadInfo(cdk)
            : null;
        const artifactInfo = resolveProductArtifactInfo(downloadInfo);

        res.json({
            success: true,
            data: {
                status: cdkStatus,
                type: cdkData.type,
                createdAt: cdkData.created_at,
                jobKey: runningTask?.job_key || null,
                usedAt: cdkData.used_at
                    ? new Date(cdkData.used_at).toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-')
                    : null,
                imapKey: downloadInfo?.imapKey || null,
                downloadAvailable: Boolean(artifactInfo.sub2apiPath),
                downloadFileName: artifactInfo.sub2apiFileName,
                sub2apiAvailable: Boolean(artifactInfo.sub2apiPath),
                sub2apiFileName: artifactInfo.sub2apiFileName,
                cpaAvailable: Boolean(artifactInfo.cpaPath),
                cpaFileName: artifactInfo.cpaFileName
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/cdk/download', async (req, res) => {
    const cdk = String(req.query.cdk || '').trim();
    const kind = String(req.query.kind || 'sub2api').trim().toLowerCase();
    if (!cdk) {
        return res.status(400).send('Missing cdk');
    }
    if (!['sub2api', 'cpa'].includes(kind)) {
        return res.status(400).send('Invalid download kind');
    }

    try {
        await ensureStoreReady();
        const cdkData = await store.verifyCdkDetails(cdk);
        if (!cdkData || cdkData.type !== '成品' || !cdkData.used_at) {
            return res.status(403).send('CDK not eligible for download');
        }

        const downloadInfo = await store.getClaimedProductDownloadInfo(cdk);
        if (!downloadInfo?.filePath) {
            return res.status(404).send('Credential file not found');
        }

        const artifactInfo = resolveProductArtifactInfo(downloadInfo);
        const fullPath = kind === 'cpa' ? artifactInfo.cpaPath : artifactInfo.sub2apiPath;

        if (!fullPath || !fs.existsSync(fullPath)) {
            return res.status(404).send('Credential file missing');
        }

        sendJsonFileDownload(res, fullPath);
    } catch (error) {
        res.status(500).send(error.message);
    }
});

async function start() {
    await ensureStoreReady();

    // 启动时把所有遗留的 in_use 锁清空（避免上次崩溃残留的锁卡死整个池）
    try {
        await store.resetAllAssetLocks();
        console.log('🔓 [资产锁] 启动时已重置所有 in_use 标记');
    } catch (error) {
        console.error(`❌ [资产锁] 启动重置失败: ${error.message}`);
    }

    try {
        const failedTasks = await store.failRunningTasksAfterRestart();
        if (failedTasks > 0) {
            console.log(`🧹 [任务] 启动时已清理 ${failedTasks} 条遗留 running 任务`);
        }
    } catch (error) {
        console.error(`❌ [任务] 启动清理失败: ${error.message}`);
    }

    await mailRouter.start().catch((error) => {
        console.warn(`[mail-router] start skipped: ${error.message}`);
    });

    // 每 60 秒清理一次 SMSBower 超过 25 分钟有效期且未注册/失败冷却的邮箱。
    setInterval(async () => {
        try {
            const cleaned = await store.cleanupExpiredSmsbowerPoolEmails();
            if (Number(cleaned?.deleted || 0) > 0) {
                console.log(`🧹 [邮箱池] 已自动删除过期 SMSBower 邮箱 ${cleaned.deleted} 条`);
            }
        } catch (error) {
            console.warn(`⚠️  [邮箱池] SMSBower 过期清理失败: ${error.message}`);
        }
    }, 60 * 1000).unref();

    // 每 60 秒兜底回收一次"超过 15 分钟仍未释放"的锁（防进程崩溃）
    setInterval(async () => {
        try {
            const released = await store.releaseStaleAssetLocks();
            if (released.phoneReleased > 0 || released.cardReleased > 0 || released.poolReleased > 0) {
                console.log(`🧹 [资产锁] 兜底回收  phone=${released.phoneReleased}  card=${released.cardReleased}  pool_emails=${released.poolReleased}`);
            }
        } catch (error) {
            console.warn(`⚠️  [资产锁] 周期清理失败: ${error.message}`);
        }
    }, 60 * 1000).unref();

    const runScreenshotCleanup = (label) => {
        try {
            const result = pruneDebugScreenshots();
            if (result.byTtl > 0 || result.byQuota > 0 || result.errors > 0) {
                const mb = (bytes) => (bytes / 1024 / 1024).toFixed(1);
                console.log(`🧹 [截图] ${label}  ttl=${result.byTtl}  quota=${result.byQuota}  freed=${mb(result.bytesFreed)}MB  remain=${result.totalRemaining}(${mb(result.totalBytesRemaining)}MB)  err=${result.errors}`);
            }
        } catch (error) {
            console.warn(`⚠️  [截图] 清理失败: ${error.message}`);
        }
    };
    runScreenshotCleanup('启动清理');
    setInterval(() => runScreenshotCleanup('周期清理'), 60 * 60 * 1000).unref();

    if (isAccessDeactivatedSyncEnabled()) {
        try {
            await initializeImapAuth();
            await syncAccessDeactivatedProductStatuses(true);
            scheduleAccessDeactivatedSync();
        } catch (error) {
            console.error(`[IMAP] 项目启动预刷新失败: ${error.message}`);
            scheduleAccessDeactivatedSync();
        }
    } else {
        console.log('[IMAP] 未启用 AccessDeactivated 预扫描同步，跳过启动预刷新');
    }

    await ensureCliproxyChainProxy().catch((error) => {
        console.warn(`[Cliproxy] 账密链式代理启动检查失败: ${error.message}`);
    });
    startCliproxyWatchdog();

    await startAdminProductGenerationQueueWorkerIfEnabled().catch((error) => {
        const message = `Redis/BullMQ worker 启动失败: ${error.message || error}`;
        if (productGenerationQueue.isProductGenerationQueueRequired()) {
            throw new Error(message);
        }
        console.warn(`[ProductQueue] ${message}，后台成品生产将回退本进程执行`);
    });

    await resumeContinuousProductStockControllerIfConfigured().catch((error) => {
        console.error(`[ProductStock] 持续补库存自动恢复失败: ${error.message || error}`);
    });

    const server = app.listen(PORT, () => {
        const conn = store.connectionInfo;
        runtimeLog.push({
            jobKey: '',
            level: 'system',
            source: 'server',
            text: `✅ 服务就绪  http://localhost:${PORT}  ·  MySQL ${conn.user}@${conn.host}:${conn.port}/${conn.database}  ·  PID=${process.pid}`
        });
        console.log('数据库表检查完成');
        console.log(`http://localhost:${PORT}`);
        console.log(`MySQL => ${conn.user}@${conn.host}:${conn.port}/${conn.database}`);
    });

    // WebSocket Server Setup
    const wss = new WebSocket.Server({ server });
    wss.on('connection', (ws) => {
        let currentJobKey = null;

        ws.on('message', async (message) => {
            try {
                const data = JSON.parse(message);
                if (data.type === WS_HEARTBEAT_PING_TYPE) {
                    if (ws.readyState === WebSocket.OPEN) {
                        ws.send(JSON.stringify({
                            type: WS_HEARTBEAT_PONG_TYPE,
                            ts: Number(data.ts) || Date.now()
                        }));
                    }
                    return;
                }
                if (data.type === 'subscribe' && data.jobKey) {
                    if (currentJobKey && currentJobKey !== data.jobKey) {
                        unsubscribeTaskClient(currentJobKey, ws);
                    }
                    currentJobKey = data.jobKey;
                    if (!taskClients.has(currentJobKey)) {
                        taskClients.set(currentJobKey, new Set());
                    }
                    taskClients.get(currentJobKey).add(ws);
                    console.log(`Client subscribed to task: ${currentJobKey}`);
                    await sendTaskSnapshot(ws, currentJobKey);
                }
            } catch (e) {
                console.error('WebSocket message error:', e);
            }
        });

        ws.on('close', () => {
            unsubscribeTaskClient(currentJobKey, ws);
        });
    });
}

if (process.env.IS_PRODUCT_FLOW === 'true') {
    console.log('[系统] 检测到成品子流程环境，跳过 Web 服务监听。');
} else {
    start().catch((error) => {
        console.error('服务启动失败:', error.message);

        if (error && /ECONNREFUSED|connect/i.test(String(error.message || error))) {
            const conn = store.connectionInfo;
            console.error(
                `MySQL 连接配置 => ${conn.user}@${conn.host}:${conn.port}/${conn.database}`
            );
            console.error('排查建议:');
            console.error('1. 确认本机或远程 MySQL 已启动，并且监听了对应 host/port。');
            console.error(`2. 如果不是本机默认库，请先设置环境变量后再启动，例如:`);
            console.error(
                `   $env:DB_HOST='127.0.0.1'; $env:DB_PORT='3306'; $env:DB_USER='root'; $env:DB_PASSWORD='你的密码'; $env:DB_NAME='gpt'; node server.js`
            );
            console.error('3. 首次建库时，请先在 MySQL 中创建数据库，再启动服务自动建表。');
        }

        process.exit(1);
    });
}
