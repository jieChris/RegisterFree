const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const store = require('./mysql-store');
const inboxEmail = require('./inbox-email');
const emailApi = require('./email-api');
const cloudmailEmail = require('./cloudmail-email');
const { generateSafeAccountPassword } = require('./password-generator');
const {
    checkoutLinkKindLabel,
    createCheckoutLink,
    createCheckoutLinkFromRegistrationContext,
    isDirectProxy
} = require('./checkout-link-service');
const { serializeActivationErrorEvent } = require('./activation-error-codes');

const DEFAULT_HTTP_REGISTER_TOOL_ROOT = path.join(__dirname, 'docker', 'http_auth_tool');
const HTTP_STEP_DEBUG_DIR = String(process.env.PPLUS_HTTP_STEP_DEBUG_DIR || '/tmp/pplus-http-step').trim() || '/tmp/pplus-http-step';
let httpStepCounter = 0;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function isHttpStepDebugEnabled() {
    if (String(process.env.PPLUS_HTTP_STEP_DEBUG || '').trim() === '1') {
        return true;
    }
    try {
        return fs.existsSync(path.join(HTTP_STEP_DEBUG_DIR, 'enabled'));
    } catch (_) {
        return false;
    }
}

function maskEmailForStepLog(email) {
    const value = String(email || '').trim();
    const at = value.lastIndexOf('@');
    if (at <= 1) return value || '';
    const name = value.slice(0, at);
    const domain = value.slice(at);
    return `${name.slice(0, 2)}***${name.slice(-1)}${domain}`;
}

function writeStepDebugState(fileName, payload) {
    if (!isHttpStepDebugEnabled()) {
        return;
    }
    try {
        fs.mkdirSync(HTTP_STEP_DEBUG_DIR, { recursive: true });
        fs.writeFileSync(
            path.join(HTTP_STEP_DEBUG_DIR, fileName),
            `${JSON.stringify(payload, null, 2)}\n`
        );
    } catch (error) {
        console.warn(`⚠️ [HTTP单步] 写入状态失败: ${error.message}`);
    }
}

async function waitForHttpStepContinue(label, details = {}) {
    if (!isHttpStepDebugEnabled()) {
        return;
    }
    const stepId = `${Date.now()}-${process.pid}-${++httpStepCounter}`;
    const startedAt = new Date().toISOString();
    const payload = {
        stepId,
        pid: process.pid,
        label,
        details,
        startedAt,
        continueFile: path.join(HTTP_STEP_DEBUG_DIR, 'continue'),
        stopFile: path.join(HTTP_STEP_DEBUG_DIR, 'stop')
    };
    writeStepDebugState('current.json', payload);
    writeStepDebugState(`paused-${stepId}.json`, payload);

    console.log(`⏸️ [HTTP单步] 已暂停：${label}`);
    if (details.email) {
        console.log(`⏸️ [HTTP单步] 当前邮箱：${maskEmailForStepLog(details.email)}`);
    }
    console.log(`➡️ [HTTP单步] 等待继续信号：touch ${path.join(HTTP_STEP_DEBUG_DIR, 'continue')}`);

    let lastHeartbeat = Date.now();
    while (isHttpStepDebugEnabled()) {
        const continuePath = path.join(HTTP_STEP_DEBUG_DIR, 'continue');
        const stopPath = path.join(HTTP_STEP_DEBUG_DIR, 'stop');
        if (fs.existsSync(stopPath)) {
            try { fs.unlinkSync(stopPath); } catch (_) { }
            throw new Error(`HTTP 单步调试已停止：${label}`);
        }
        if (fs.existsSync(continuePath)) {
            try { fs.unlinkSync(continuePath); } catch (_) { }
            break;
        }
        if (Date.now() - lastHeartbeat >= 15000) {
            console.log(`⏸️ [HTTP单步] 仍在等待继续：${label}`);
            lastHeartbeat = Date.now();
        }
        await sleep(1000);
    }

    writeStepDebugState('last-resumed.json', {
        ...payload,
        resumedAt: new Date().toISOString()
    });
    console.log(`▶️ [HTTP单步] 继续执行：${label}`);
}

function shouldPauseForBridgeLine(line) {
    const text = String(line || '');
    if (!text.trim()) return false;
    if (text.startsWith('__HTTP_REGISTER_RESULT__')) return false;
    return [
        'starting pure HTTP',
        '开始纯 HTTP',
        '初始化注册会话完成',
        '检测到 OTP',
        '开始通过 IMAP 自动取码',
        'polling',
        'code received',
        '准备重新发送邮箱验证码',
        'profile step',
        'about-you 表单',
        '注册成功，已写入',
        'local storage_state accessToken loaded',
        'session refetch',
        'RESULT',
        'error',
        'failed'
    ].some((marker) => text.toLowerCase().includes(marker.toLowerCase()));
}

function sanitizeFileName(value) {
    return String(value || 'unknown')
        .replace(/[^a-zA-Z0-9._@+-]+/g, '_')
        .slice(0, 180) || 'unknown';
}

function generateRandomString(length) {
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < length; i += 1) {
        result += chars[Math.floor(Math.random() * chars.length)];
    }
    return result;
}

function normalizeCloudEmail(email) {
    return String(email || '').trim().toLowerCase();
}

function firstNonEmptyString(...values) {
    for (const value of values) {
        const text = String(value || '').trim();
        if (text) return text;
    }
    return '';
}

function resolveExistingAccountPasswordFromEnv() {
    return firstNonEmptyString(
        process.env.OPENAI_ACCOUNT_PASSWORD,
        process.env.CHATGPT_ACCOUNT_PASSWORD,
        process.env.PPLUS_ACCOUNT_PASSWORD,
        process.env.POOL_EMAIL_OPENAI_PASSWORD,
        process.env.POOL_ACCOUNT_PASSWORD,
        process.env.POOL_EMAIL_MOTHER_PASSWORD,
        process.env.MOTHER_ACCOUNT_PASSWORD,
        process.env.EXISTING_ACCOUNT_PASSWORD
    );
}

function resolveExistingAccountMfaLinkFromEnv() {
    return firstNonEmptyString(
        process.env.OPENAI_ACCOUNT_MFA_LINK,
        process.env.CHATGPT_ACCOUNT_MFA_LINK,
        process.env.PPLUS_ACCOUNT_MFA_LINK,
        process.env.POOL_EMAIL_MFA_LINK,
        process.env.POOL_EMAIL_MOTHER_MFA_LINK,
        process.env.MOTHER_ACCOUNT_MFA_LINK,
        process.env.MFA_LINK,
        process.env.MFA_TOTP_SECRET
    );
}

function emailDomain(email) {
    const value = normalizeCloudEmail(email);
    const at = value.lastIndexOf('@');
    return at >= 0 ? value.slice(at + 1) : '';
}

function warnIfMasterImapDomainLooksMismatched(masterEmail, targetEmail, options = {}) {
    const masterDomain = emailDomain(masterEmail);
    const targetDomain = emailDomain(targetEmail);
    if (masterDomain && targetDomain && masterDomain !== targetDomain) {
        if (options?.router) {
            console.log(`📮 [HTTP注册] 主邮箱路由跨域代收: ${masterDomain} -> ${targetDomain}（已按本地邮件路由分发）。`);
        } else {
            console.warn(`⚠️ [HTTP注册] 主邮箱 IMAP 域名与目标邮箱不同: ${masterDomain} -> ${targetDomain}，请确认目标邮箱已转发/代收到该主邮箱。`);
        }
    }
}

function getRandomEmailDomain() {
    return String(process.env.RANDOM_EMAIL_DOMAIN || 'chiyiyi.cloud')
        .trim()
        .replace(/^@/, '')
        .toLowerCase() || 'chiyiyi.cloud';
}

async function resolveRegisterProxy() {
    let proxyValue = '';
    try {
        proxyValue = await store.getActiveProxy('register_proxy');
    } catch (error) {
        console.warn(`⚠️  [HTTP注册] 无法从后端获取注册代理配置: ${error.message}`);
    }
    proxyValue = String(proxyValue || '').trim();
    if (!proxyValue || proxyValue.toLowerCase() === 'direct') {
        console.log('🌐 [HTTP注册] 注册走本机出口直连。');
        return '';
    }
    proxyValue = normalizeRegisterProxyForCurl(proxyValue);
    console.log('🌐 [HTTP注册] 注册代理已配置。');
    return proxyValue;
}

async function resolvePaymentLinkProxy() {
    let proxyValue = '';
    try {
        proxyValue = await store.getActiveProxy('order_proxy');
    } catch (error) {
        console.warn(`⚠️  [HTTP注册] 无法从后端获取支付长链专用代理配置: ${error.message}`);
    }
    proxyValue = String(proxyValue || '').trim();
    if (!proxyValue || proxyValue.toLowerCase() === 'direct') {
        console.log('🌐 [HTTP注册] 长链代理地址未配置。');
        return '';
    }
    console.log('🌐 [HTTP注册] 支付长链代理已配置。');
    return proxyValue;
}

function normalizeProxyForCurl(proxyValue) {
    const raw = String(proxyValue || '').trim();
    try {
        const parsed = new URL(raw);
        const host = parsed.hostname.toLowerCase();
        const isLocalClash = ['127.0.0.1', 'localhost', '::1'].includes(host);
        if (parsed.protocol === 'socks5:' && isLocalClash) {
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

function normalizeRegisterProxyForCurl(proxyValue) {
    return normalizeProxyForCurl(proxyValue);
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

function pickInboxDomain() {
    const list = String(process.env.INBOX_EMAIL_DOMAINS || '')
        .split(/[\n,;\s]+/)
        .map((d) => d.trim().replace(/^@/, '').toLowerCase())
        .filter(Boolean);
    if (list.length > 0) {
        return list[Math.floor(Math.random() * list.length)];
    }
    return String(process.env.INBOX_EMAIL_DOMAIN || '').trim().replace(/^@/, '').toLowerCase();
}

async function resolveEmailBundle() {
    const emailSource = String(process.env.EMAIL_SOURCE || 'random').toLowerCase();
    const poolEmailId = Number(process.env.POOL_EMAIL_ID || 0) || 0;
    const rawPoolEmail = normalizeCloudEmail(process.env.POOL_EMAIL || '');
    const poolEmailRegistered = String(process.env.POOL_EMAIL_REGISTERED || '').trim() === '1';
    const existingAccountPassword = resolveExistingAccountPasswordFromEnv();
    const existingAccountMfaLink = resolveExistingAccountMfaLinkFromEnv();
    const poolPassword = String(process.env.POOL_EMAIL_PASSWORD || '');
    const poolEmailApiEnabled = String(process.env.POOL_EMAIL_API_ENABLED || '1') !== '0';
    const poolEmailApiUrl = poolEmailApiEnabled && emailApi.isEmailApiUrl(poolPassword) ? poolPassword.trim() : '';
    const poolMasterImapEnabled = String(process.env.POOL_EMAIL_MASTER_IMAP_ENABLED || '0') === '1';
    const poolMasterImapUser = String(process.env.POOL_EMAIL_MASTER_IMAP_USER || '').trim();
    const poolMasterImapPassword = String(process.env.POOL_EMAIL_MASTER_IMAP_PASSWORD || '');
    const mailRouterUrl = String(process.env.MAIL_ROUTER_URL || '').trim();
    const cloudmailConfig = cloudmailEmail.getConfigFromEnv();

    if (emailSource === 'pool') {
        if (!poolEmailId || !rawPoolEmail) {
            throw new Error('HTTP 注册需要可用的邮箱池预留邮箱');
        }
        const poolMasterRouterReady = poolMasterImapEnabled && poolMasterImapUser && poolMasterImapPassword && mailRouterUrl;
        const existingPasswordMfaLoginReady = poolEmailRegistered && existingAccountPassword && existingAccountMfaLink;
        if (!poolEmailApiUrl && !poolMasterRouterReady && !existingPasswordMfaLoginReady) {
            throw new Error('HTTP 注册邮箱池需要邮箱 API URL，或开启主邮箱 IMAP 收件；已注册登录则需要账号密码 + MFA');
        }
        console.log(`📬 [HTTP注册] 使用邮箱池邮箱 ${rawPoolEmail}`);
        if (existingPasswordMfaLoginReady && !poolEmailApiUrl && !poolMasterRouterReady) {
            console.log('🔐 [HTTP注册] 已注册账号携带密码 + MFA，本轮不强制邮箱取码 API。');
        } else if (poolEmailApiUrl && poolMasterRouterReady) {
            console.log(`📡 [HTTP注册] 邮箱API + 主邮箱路由 ${poolMasterImapUser} -> ${rawPoolEmail}`);
        } else if (poolEmailApiUrl) {
            console.log('📡 [HTTP注册] 邮箱池认证 邮箱API');
        } else {
            console.log(`📡 [HTTP注册] 主邮箱路由收件 ${poolMasterImapUser} -> ${rawPoolEmail}`);
        }
        if (poolMasterRouterReady) {
            warnIfMasterImapDomainLooksMismatched(poolMasterImapUser, rawPoolEmail, { router: Boolean(mailRouterUrl) });
        }
        return {
            email: rawPoolEmail,
            emailSource,
            poolEmailId,
            poolEmailRegistered,
            poolEmailApiUrl,
            masterImapEnabled: false,
            masterImapHost: String(process.env.POOL_EMAIL_MASTER_IMAP_HOST || 'imap.mail.me.com').trim() || 'imap.mail.me.com',
            masterImapPort: Math.max(1, Math.min(65535, Number(process.env.POOL_EMAIL_MASTER_IMAP_PORT || 993) || 993)),
            masterImapUser: poolMasterImapUser,
            masterImapPassword: poolMasterImapPassword,
            masterImapFolder: String(process.env.POOL_EMAIL_MASTER_IMAP_FOLDER || 'INBOX').trim() || 'INBOX',
            masterImapLatestN: Math.max(10, Math.min(1000, Number(process.env.POOL_EMAIL_MASTER_IMAP_LATEST_N || 120) || 120)),
            mailRouterUrl,
            accountPassword: existingAccountPassword,
            mfaLink: existingAccountMfaLink,
            inboxJwt: '',
            inboxApiBase: ''
        };
    }

    if (emailSource === 'inbox') {
        const inboxApiBase = String(process.env.INBOX_API_BASE || 'https://temp-email-api.jzqkwl.com')
            .trim()
            .replace(/\/+$/, '') || 'https://temp-email-api.jzqkwl.com';
        const tryOrder = [pickInboxDomain(), ''].filter((value, index, arr) => arr.indexOf(value) === index);
        let lastError = null;
        for (const domain of tryOrder) {
            try {
                const created = await inboxEmail.createAddress({
                    baseUrl: inboxApiBase,
                    domain: domain || undefined
                });
                console.log(`📨 [HTTP注册] Inbox 临时邮箱已创建: ${created.address}${domain ? ` (@${domain})` : ''}`);
                return {
                    email: normalizeCloudEmail(created.address),
                    emailSource,
                    poolEmailId: 0,
                    poolEmailRegistered: false,
                    poolEmailApiUrl: '',
                    accountPassword: existingAccountPassword,
                    mfaLink: existingAccountMfaLink,
                    inboxJwt: created.jwt,
                    inboxApiBase
                };
            } catch (error) {
                lastError = error;
                console.warn(`⚠️ [HTTP注册] Inbox 域名 @${domain || '默认'} 创建失败: ${error.message}`);
            }
        }
        throw new Error(`HTTP 注册创建 Inbox 临时邮箱失败: ${lastError?.message || 'unknown'}`);
    }

    if (emailSource === 'cloudmail' || (emailSource === 'random' && cloudmailEmail.isEnabled(cloudmailConfig))) {
        const createdMailbox = await cloudmailEmail.createMailbox(cloudmailConfig);
        console.log(`📨 [HTTP注册] CloudMail 域名邮箱已创建: ${createdMailbox.email}`);
        return {
            email: normalizeCloudEmail(createdMailbox.email),
            emailSource: 'cloudmail',
            poolEmailId: 0,
            poolEmailRegistered: false,
            poolEmailApiUrl: '',
            accountPassword: existingAccountPassword,
            mfaLink: existingAccountMfaLink,
            inboxJwt: '',
            inboxApiBase: '',
            cloudmailBaseUrl: createdMailbox.baseUrl || cloudmailConfig.baseUrl || '',
            cloudmailToken: createdMailbox.token || cloudmailConfig.publicToken || cloudmailConfig.runtimeToken || ''
        };
    }

    const email = normalizeCloudEmail(`${generateRandomString(15)}@${getRandomEmailDomain()}`);
    throw new Error(`HTTP 注册不能使用随机邮箱 ${email}：当前 HTTP 分支需要邮箱池 API 或 Inbox 临时邮箱来取验证码`);
}

function runPythonBridge(args, env) {
    return new Promise((resolve, reject) => {
        const python = String(process.env.PYTHON || 'python');
        const child = spawn(python, args, {
            cwd: __dirname,
            env,
            windowsHide: true,
            stdio: ['ignore', 'pipe', 'pipe']
        });

        let resultPayload = null;
        let output = '';
        let settled = false;
        const bridgeStepDebugEnabled = isHttpStepDebugEnabled();
        let bridgePauseInProgress = false;
        const bridgeTimeoutSeconds = Math.max(0, Number(env?.PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS || 360) || 360);
        const wallTimeoutMs = bridgeStepDebugEnabled
            ? Math.max(24 * 60 * 60 * 1000, bridgeTimeoutSeconds * 1000 + 60000)
            : Math.max(1000, bridgeTimeoutSeconds * 1000 + 60000);
        let killTimer = setTimeout(() => {
            if (settled) {
                return;
            }
            console.error(`[HTTP注册] Python bridge wall timeout after ${Math.round(wallTimeoutMs / 1000)}s, sending SIGTERM`);
            try {
                child.kill('SIGTERM');
            } catch (_) { }
            setTimeout(() => {
                if (settled) {
                    return;
                }
                try {
                    child.kill('SIGKILL');
                } catch (_) { }
            }, 1000).unref?.();
        }, wallTimeoutMs);
        killTimer.unref?.();

        const finish = (kind, value) => {
            if (settled) {
                return;
            }
            settled = true;
            if (killTimer) {
                clearTimeout(killTimer);
                killTimer = null;
            }
            try {
                child.stdout?.destroy?.();
            } catch (_) { }
            try {
                child.stderr?.destroy?.();
            } catch (_) { }
            kind === 'resolve' ? resolve(value) : reject(value);
        };

        const pauseBridgeChild = async (line, isError = false) => {
            if (!bridgeStepDebugEnabled || bridgePauseInProgress || settled || !child.pid) {
                return;
            }
            bridgePauseInProgress = true;
            const label = `Python bridge 输出：${String(line || '').slice(0, 180)}`;
            try {
                if (process.platform !== 'win32') {
                    try {
                        child.kill('SIGSTOP');
                        console.log(`⏸️ [HTTP单步] 已冻结 Python 子进程 pid=${child.pid}`);
                    } catch (error) {
                        console.warn(`⚠️ [HTTP单步] 冻结 Python 子进程失败: ${error.message}`);
                    }
                }
                await waitForHttpStepContinue(label, { source: isError ? 'stderr' : 'stdout' });
                if (!settled && process.platform !== 'win32') {
                    try {
                        child.kill('SIGCONT');
                        console.log(`▶️ [HTTP单步] 已恢复 Python 子进程 pid=${child.pid}`);
                    } catch (error) {
                        console.warn(`⚠️ [HTTP单步] 恢复 Python 子进程失败: ${error.message}`);
                    }
                }
            } catch (error) {
                try {
                    child.kill('SIGKILL');
                } catch (_) { }
                finish('reject', error);
            } finally {
                bridgePauseInProgress = false;
            }
        };

        const consume = (chunk, isError = false) => {
            const text = String(chunk || '');
            output += text;
            for (const rawLine of text.split(/\r?\n/)) {
                const line = rawLine.trimEnd();
                if (!line) continue;
                const marker = '__HTTP_REGISTER_RESULT__';
                if (line.startsWith(marker)) {
                    try {
                        resultPayload = JSON.parse(line.slice(marker.length));
                    } catch (error) {
                        console.warn(`[HTTP注册] 结果 JSON 解析失败: ${error.message}`);
                    }
                    continue;
                }
                if (isError) {
                    console.error(line);
                } else {
                    console.log(line);
                }
                if (bridgeStepDebugEnabled && shouldPauseForBridgeLine(line)) {
                    pauseBridgeChild(line, isError);
                }
            }
        };

        child.stdout.on('data', (chunk) => consume(chunk, false));
        child.stderr.on('data', (chunk) => consume(chunk, true));
        child.on('error', (error) => finish('reject', error));
        child.on('close', (code, signal) => {
            if (resultPayload && resultPayload.success) {
                finish('resolve', resultPayload);
                return;
            }
            const message = resultPayload?.message
                || output.split(/\r?\n/).reverse().find(Boolean)
                || `HTTP 注册子进程退出 code=${code} signal=${signal || 'none'}`;
            const error = new Error(message);
            error.result = resultPayload;
            finish('reject', error);
        });
    });
}

async function runHttpRegistrationFlow() {
    const emailBundle = await resolveEmailBundle();
    await waitForHttpStepContinue('邮箱来源已确认 / 邮箱已预留', {
        email: emailBundle.email,
        emailSource: emailBundle.emailSource,
        poolEmailId: emailBundle.poolEmailId || 0,
        poolEmailRegistered: Boolean(emailBundle.poolEmailRegistered)
    });
    const proxy = await resolveRegisterProxy();
    await waitForHttpStepContinue('注册代理已解析', {
        email: emailBundle.email,
        proxyMode: proxy ? 'proxy' : 'direct'
    });
    const loginExisting = Boolean(emailBundle.poolEmailRegistered);
    const existingAccountPassword = firstNonEmptyString(emailBundle.accountPassword, resolveExistingAccountPasswordFromEnv());
    const existingAccountMfaLink = firstNonEmptyString(emailBundle.mfaLink, resolveExistingAccountMfaLinkFromEnv());
    if (loginExisting && !existingAccountPassword) {
        throw new Error('HTTP 登录流程缺少已注册 OpenAI 账号密码；当前策略不再自动尝试邮箱 OTP/passwordless 登录。');
    }
    const password = loginExisting ? existingAccountPassword : generateSafeAccountPassword(16);
    const safeEmail = sanitizeFileName(emailBundle.email);
    const runStamp = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const storageDir = path.join(__dirname, 'logs', 'http_register', 'state');
    const traceDir = path.join(__dirname, 'logs', 'http_register', 'trace');
    const resultDir = path.join(__dirname, 'logs', 'http_register', 'result');
    const sessionDir = path.join(__dirname, 'product_files', 'session');
    for (const dir of [storageDir, traceDir, resultDir, sessionDir]) {
        fs.mkdirSync(dir, { recursive: true });
    }

    const storageStatePath = path.join(storageDir, `${safeEmail}.json`);
    const tracePath = path.join(traceDir, `${safeEmail}_${runStamp}.jsonl`);
    const resultPath = path.join(resultDir, `${safeEmail}_${runStamp}.json`);
    const sessionArtifactPath = path.join(sessionDir, `${safeEmail}.json`);
    const checkoutCountry = String(process.env.CHECKOUT_BILLING_COUNTRY || process.env.BILLING_COUNTRY || 'US')
        .trim()
        .toUpperCase() || 'US';
    const checkoutCurrency = String(process.env.CHECKOUT_BILLING_CURRENCY || process.env.BILLING_CURRENCY || currencyForCountry(checkoutCountry))
        .trim()
        .toUpperCase() || currencyForCountry(checkoutCountry);
    const checkoutLinkKind = String(process.env.CHECKOUT_LINK_KIND || process.env.PPLUS_CHECKOUT_LINK_KIND || '')
        .trim()
        .toLowerCase();
    const saveSession = String(process.env.REGISTER_SESSION_ADDON_MODE || '').trim() === '1';
    const precreatePayUrl = String(process.env.PRECREATE_PAYPAL_URL || '').trim() === '1';

    console.log('🧪 [HTTP注册] 已选择纯 HTTP 模式，不启动浏览器。');
    if (loginExisting) {
        console.log(`🔑 [HTTP注册] 邮箱已标记为已注册，改用密码登录: ${emailBundle.email}${existingAccountMfaLink ? '（携带 MFA）' : ''}`);
    } else {
        console.log(`🔐 [HTTP注册] 正在注册 ${emailBundle.email}`);
    }
    await waitForHttpStepContinue(loginExisting ? '准备开始 HTTP 登录流程' : '准备开始 HTTP 注册流程', {
        email: emailBundle.email,
        mode: loginExisting ? 'login' : 'register'
    });

    const args = [
        path.join(__dirname, 'http_register_bridge.py'),
        '--flow', loginExisting ? 'login' : 'register',
        '--email', emailBundle.email,
        '--storage-state-path', storageStatePath,
        '--trace-path', tracePath,
        '--result-path', resultPath,
        '--country', checkoutCountry,
        '--currency', checkoutCurrency,
        '--checkout-link-kind', checkoutLinkKind
    ];
    if (password) args.push('--password', password);
    if (existingAccountMfaLink) args.push('--mfa-link', existingAccountMfaLink);
    if (proxy) args.push('--proxy', proxy);
    if (emailBundle.poolEmailApiUrl) args.push('--email-api-url', emailBundle.poolEmailApiUrl);
    if (emailBundle.mailRouterUrl) args.push('--mail-router-url', emailBundle.mailRouterUrl);
    if (emailBundle.masterImapEnabled) {
        args.push('--imap-host', emailBundle.masterImapHost || 'imap.mail.me.com');
        args.push('--imap-port', String(emailBundle.masterImapPort || 993));
        args.push('--imap-user', emailBundle.masterImapUser || '');
        args.push('--imap-pass', emailBundle.masterImapPassword || '');
        args.push('--imap-folder', emailBundle.masterImapFolder || 'INBOX');
        args.push('--imap-latest-n', String(emailBundle.masterImapLatestN || 120));
    }
    if (emailBundle.inboxApiBase) args.push('--inbox-api-base', emailBundle.inboxApiBase);
    if (emailBundle.inboxJwt) args.push('--inbox-jwt', emailBundle.inboxJwt);
    if (emailBundle.cloudmailBaseUrl) args.push('--cloudmail-base-url', emailBundle.cloudmailBaseUrl);
    if (emailBundle.cloudmailToken) args.push('--cloudmail-token', emailBundle.cloudmailToken);
    if (saveSession) args.push('--save-session', '--session-artifact-path', sessionArtifactPath);

    const env = {
        ...process.env,
        PYTHONUTF8: '1',
        PYTHONIOENCODING: 'utf-8',
        LANG: process.env.LANG || 'C.UTF-8',
        HTTP_REGISTER_TOOL_ROOT: process.env.HTTP_REGISTER_TOOL_ROOT
            || DEFAULT_HTTP_REGISTER_TOOL_ROOT,
        PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS: process.env.PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS || '360',
        PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS: process.env.PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS || '180',
        PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS: process.env.PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS || '2',
        PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_MIN_INTERVAL_SECONDS: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_MIN_INTERVAL_SECONDS || '2.5',
        PPLUS_HTTP_REGISTER_EMAIL_API_429_BACKOFF_SECONDS: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_429_BACKOFF_SECONDS || '15',
        PPLUS_HTTP_REGISTER_EMAIL_API_429_GLOBAL_BACKOFF: process.env.PPLUS_HTTP_REGISTER_EMAIL_API_429_GLOBAL_BACKOFF || '1',
        AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE: process.env.AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE
            || (proxy ? 'chrome136' : ''),
        OPENAI_HTTP_REGISTER_PROXY_URL: proxy || '',
        OAI_HTTP_REGISTER_PROXY_URL: proxy || ''
    };

    let result;
    try {
        await waitForHttpStepContinue('准备启动 HTTP Python bridge', {
            email: emailBundle.email,
            flow: loginExisting ? 'login' : 'register'
        });
        result = await runPythonBridge(args, env);
        await waitForHttpStepContinue('HTTP Python bridge 已返回结果', {
            email: emailBundle.email,
            hasAccessToken: Boolean(result?.accessToken),
            hasSessionArtifact: Boolean(result?.sessionArtifactPath)
        });
    } catch (error) {
        const errorCode = String(error?.result?.errorCode || '').trim();
        if (emailBundle.poolEmailId && errorCode === 'requires_identity_verification') {
            try {
                await store.markPoolEmailRegistered(emailBundle.poolEmailId);
                console.warn(`[邮箱池] HTTP 注册已创建账号但停在身份验证，已标记邮箱为已占用 id=${emailBundle.poolEmailId}`);
            } catch (markError) {
                console.warn(`[邮箱池] 标记身份验证占用邮箱失败: ${markError.message}`);
            }
        }
        throw error;
    }
    if (!result.accessToken) {
        throw new Error('HTTP 注册成功但未返回 accessToken');
    }

    if (emailBundle.poolEmailId) {
        try {
            await store.markPoolEmailRegistered(emailBundle.poolEmailId);
            console.log(`[邮箱池] 已标记为已注册 id=${emailBundle.poolEmailId}`);
            await waitForHttpStepContinue('邮箱池已标记为已注册', {
                email: emailBundle.email,
                poolEmailId: emailBundle.poolEmailId
            });
        } catch (error) {
            console.warn(`[邮箱池] 标记已注册失败: ${error.message}`);
        }
    }

    if (precreatePayUrl) {
        const payProxy = await resolvePaymentLinkProxy();
        const checkoutBilling = {
            country: checkoutCountry,
            currency: checkoutCurrency
        };
        const checkout = isDirectProxy(payProxy)
            ? await createCheckoutLinkFromRegistrationContext({
                token: result.accessToken,
                storageStatePath,
                billing: checkoutBilling,
                paymentBillingCountry: process.env.BILLING_COUNTRY || checkoutCountry,
                checkoutLinkKind,
                logger: console,
                logPrefix: '[HTTP注册][会话]',
                source: 'registration_context'
            })
            : await createCheckoutLink({
                token: result.accessToken,
                storageStatePath,
                orderProxy: payProxy,
                expectedCountry: process.env.REQUIRE_ORDER_PROXY_COUNTRY || process.env.ORDER_PROXY_EXPECT_COUNTRY || 'JP',
                billing: checkoutBilling,
                paymentBillingCountry: process.env.BILLING_COUNTRY || checkoutCountry,
                checkoutLinkKind,
                logger: console,
                logPrefix: '[HTTP注册][长链]',
                source: 'order_proxy'
            });
        result.prebuiltPayPalUrl = checkout.checkoutUrl;
        console.log(`[HTTP注册] project pay URL precreated (${checkout.source || 'unknown'}, ${checkoutCountry}/${checkoutCurrency}, ${checkoutLinkKindLabel(checkoutLinkKind)})`);
    } else {
        console.log('[HTTP注册] 已按配置跳过注册阶段额外步骤。');
    }

    await waitForHttpStepContinue(loginExisting ? 'HTTP 登录流程即将结束' : 'HTTP 注册流程即将结束', {
        email: emailBundle.email,
        hasAccessToken: Boolean(result?.accessToken)
    });
    console.log(loginExisting ? '🎉 [HTTP注册] 登录流程全部完成！' : '🎉 [HTTP注册] 注册流程全部完成！');
    return {
        email: emailBundle.email,
        // OpenAI 账号密码：注册时为本地生成；已注册登录时为上游传入，用于后续 HTTP 协议提取。
        password,
        accessToken: result.accessToken,
        prebuiltPayPalUrl: result.prebuiltPayPalUrl || '',
        sessionArtifactPath: result.sessionArtifactPath || '',
        sessionData: saveSession ? result.sessionData : undefined,
        emailSource: emailBundle.emailSource,
        cloudmailEnabled: emailBundle.emailSource === 'cloudmail',
        inboxJwt: emailBundle.inboxJwt || '',
        inboxApiBase: emailBundle.inboxApiBase || '',
        poolEmailApiUrl: emailBundle.poolEmailApiUrl || '',
        httpRegister: true
    };
}

if (require.main === module) {
    runHttpRegistrationFlow()
        .then((result) => {
            if (process.send) {
                process.send({ type: 'result', result });
            }
            process.exit(0);
        })
        .catch((error) => {
            const msg = String(error?.message || error || 'HTTP 注册失败');
            if (process.send) {
                process.send({ type: 'error', message: msg });
            }
            console.error(`❌ [HTTP注册] ${msg}`);
            if (error?.code) {
                const eventLine = serializeActivationErrorEvent({
                    code: error.code,
                    stage: error.stage || 'http_registration',
                    message: msg
                });
                if (eventLine) {
                    console.error(eventLine);
                }
            }
            process.exit(1);
        });
}

module.exports = { runHttpRegistrationFlow };
