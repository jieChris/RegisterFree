const axios = require('axios');

const DEFAULT_MAILBOX_PASSWORD_LENGTH = 14;

function trimBaseUrl(raw) {
    return String(raw || '').trim().replace(/\/+$/, '');
}

function normalizeDomain(raw) {
    return String(raw || '')
        .trim()
        .replace(/^@+/, '')
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .replace(/\s+/g, '')
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '');
}

function normalizeSubdomain(raw, domain = '') {
    let value = normalizeDomain(raw);
    const root = normalizeDomain(domain);
    if (root && value === root) {
        return '';
    }
    if (root && value.endsWith(`.${root}`)) {
        value = value.slice(0, -root.length - 1);
    }
    return value.replace(/\.+/g, '.').replace(/^\.+|\.+$/g, '');
}

function parseEnabled(raw) {
    return ['1', 'true', 'yes', 'on'].includes(String(raw || '').trim().toLowerCase());
}

function getConfigFromEnv(env = process.env) {
    const domain = normalizeDomain(env.CLOUDMAIL_DOMAIN || env.RANDOM_EMAIL_DOMAIN || '');
    return {
        enabled: parseEnabled(env.CLOUDMAIL_ENABLED),
        baseUrl: trimBaseUrl(env.CLOUDMAIL_BASE_URL),
        publicToken: String(env.CLOUDMAIL_PUBLIC_TOKEN || '').trim(),
        adminEmail: String(env.CLOUDMAIL_ADMIN_EMAIL || '').trim(),
        adminPassword: String(env.CLOUDMAIL_ADMIN_PASSWORD || ''),
        domain,
        subdomain: normalizeSubdomain(env.CLOUDMAIL_SUBDOMAIN || '', domain),
        runtimeToken: ''
    };
}

function isEnabled(config = getConfigFromEnv()) {
    return Boolean(config?.enabled);
}

function mailboxDomain(config) {
    const domain = normalizeDomain(config?.domain || process.env.RANDOM_EMAIL_DOMAIN || '');
    const subdomain = normalizeSubdomain(config?.subdomain || '', domain);
    return subdomain ? `${subdomain}.${domain}` : domain;
}

function validateRuntimeConfig(config) {
    const baseUrl = trimBaseUrl(config?.baseUrl);
    const domain = mailboxDomain(config);
    const hasToken = Boolean(String(config?.publicToken || config?.runtimeToken || '').trim());
    const hasAdmin = Boolean(String(config?.adminEmail || '').trim() && String(config?.adminPassword || '').trim());

    if (!baseUrl) {
        throw new Error('CloudMail 未配置访问域名');
    }
    if (!domain) {
        throw new Error('CloudMail 未配置收信域名');
    }
    if (!hasToken && !hasAdmin) {
        throw new Error('CloudMail 未配置永久 Token 或管理员账号密码');
    }
}

function randomChars(length, alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789') {
    let out = '';
    for (let i = 0; i < length; i += 1) {
        out += alphabet[Math.floor(Math.random() * alphabet.length)];
    }
    return out;
}

function generateMailboxPassword(length = DEFAULT_MAILBOX_PASSWORD_LENGTH) {
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const digits = '0123456789';
    const symbols = '!@#$%^&*';
    const all = `${lower}${upper}${digits}${symbols}`;
    const chars = [
        lower[Math.floor(Math.random() * lower.length)],
        upper[Math.floor(Math.random() * upper.length)],
        digits[Math.floor(Math.random() * digits.length)],
        symbols[Math.floor(Math.random() * symbols.length)]
    ];
    while (chars.length < Math.max(12, Number(length || DEFAULT_MAILBOX_PASSWORD_LENGTH))) {
        chars.push(all[Math.floor(Math.random() * all.length)]);
    }
    return chars.sort(() => Math.random() - 0.5).join('');
}

function generateEmail(config) {
    const domain = mailboxDomain(config);
    if (!domain) {
        throw new Error('CloudMail 未配置收信域名');
    }
    return `openai${Math.floor(Date.now() / 1000)}${randomChars(4, 'abcdefghijklmnopqrstuvwxyz')}@${domain}`.toLowerCase();
}

function stripHtmlForOtp(raw) {
    return String(raw || '')
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&#(\d+);/g, (_, code) => {
            const value = Number(code);
            return Number.isFinite(value) ? String.fromCharCode(value) : ' ';
        })
        .replace(/&[a-z]+;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function stringifyCandidate(value, depth = 0) {
    if (depth > 5) {
        return '';
    }
    if (typeof value === 'string') {
        return stripHtmlForOtp(value);
    }
    if (value == null) {
        return '';
    }
    if (Array.isArray(value)) {
        return value.map((item) => stringifyCandidate(item, depth + 1)).filter(Boolean).join('\n');
    }
    if (typeof value === 'object') {
        const preferred = [
            'from', 'fromEmail', 'sender', 'to', 'toEmail', 'recipient', 'subject',
            'code', 'verificationCode', 'content', 'html', 'body', 'text', 'raw',
            'message', 'msg', 'data', 'result'
        ];
        const parts = [];
        for (const key of preferred) {
            if (Object.prototype.hasOwnProperty.call(value, key)) {
                const text = stringifyCandidate(value[key], depth + 1);
                if (text) parts.push(text);
            }
        }
        if (parts.length === 0) {
            try {
                parts.push(JSON.stringify(value));
            } catch (_) {
                parts.push(String(value || ''));
            }
        }
        return stripHtmlForOtp(parts.join('\n'));
    }
    return stripHtmlForOtp(String(value || ''));
}

function extractSixDigitCodes(text) {
    const codes = [];
    const re = /(?<!#)\b(\d{6})\b/g;
    let match = re.exec(String(text || ''));
    while (match) {
        codes.push(match[1]);
        match = re.exec(String(text || ''));
    }
    return codes;
}

function buildExcludedCodeSet(excludeCode) {
    const values = excludeCode instanceof Set
        ? [...excludeCode]
        : Array.isArray(excludeCode)
            ? excludeCode
            : String(excludeCode || '').split(/[,\s]+/);
    return new Set(values.map((item) => String(item || '').trim()).filter(Boolean));
}

function looksLikeOpenAiVerification(message) {
    if (message && typeof message === 'object' && ['code', 'verificationCode', 'verifyCode', 'otp'].some((key) => Object.prototype.hasOwnProperty.call(message, key))) {
        return true;
    }
    const text = stringifyCandidate(message).toLowerCase();
    return /openai|chatgpt|verification|verify|验证码|認証|確認コード/.test(text);
}

function messageRecipients(message) {
    if (!message || typeof message !== 'object') {
        return '';
    }
    return stringifyCandidate([
        message.to,
        message.toEmail,
        message.targetEmail,
        message.recipient,
        message.recipients,
        message.email,
        message.mail
    ]).toLowerCase();
}

function normalizeTimestamp(message) {
    if (!message || typeof message !== 'object') {
        return 0;
    }
    const candidates = [
        message.createdAt,
        message.createTime,
        message.created_at,
        message.receivedAt,
        message.received_at,
        message.updatedAt,
        message.date,
        message.time,
        message.timestamp
    ];
    for (const value of candidates) {
        if (!value) continue;
        const asNumber = Number(value);
        if (Number.isFinite(asNumber) && asNumber > 0) {
            return asNumber > 10_000_000_000 ? asNumber : asNumber * 1000;
        }
        const asDate = new Date(value).getTime();
        if (!Number.isNaN(asDate)) {
            return asDate;
        }
    }
    return Number(message.id || message.mailId || 0);
}

function collectMessageCandidates(value, out = [], depth = 0) {
    if (depth > 5 || value == null) {
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) collectMessageCandidates(item, out, depth + 1);
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }

    const messageKeys = [
        'list', 'mailList', 'emailList', 'emails', 'messages', 'mails',
        'results', 'items', 'records', 'rows'
    ];
    let descended = false;
    for (const key of messageKeys) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
            collectMessageCandidates(value[key], out, depth + 1);
            descended = true;
        }
    }
    if (Object.prototype.hasOwnProperty.call(value, 'data') || Object.prototype.hasOwnProperty.call(value, 'result')) {
        collectMessageCandidates(value.data, out, depth + 1);
        collectMessageCandidates(value.result, out, depth + 1);
        descended = true;
    }

    const text = stringifyCandidate(value);
    const hasMessageShape = /openai|chatgpt|verification|verify|验证码|認証|確認コード|\b\d{6}\b/i.test(text)
        || ['subject', 'body', 'html', 'text', 'content', 'raw', 'code'].some((key) => Object.prototype.hasOwnProperty.call(value, key));
    if (!descended || hasMessageShape) {
        out.push(value);
    }
    return out;
}

function extractToken(data) {
    const queue = [data];
    const seen = new Set();
    const preferredKeys = [
        'token', 'publicToken', 'public_token', 'accessToken', 'access_token',
        'authorization', 'Authorization', 'jwt'
    ];

    while (queue.length > 0) {
        const item = queue.shift();
        if (!item || seen.has(item)) continue;
        if (typeof item === 'object') seen.add(item);

        if (typeof item === 'string') {
            const value = item.trim();
            if (value && value.length >= 12) {
                return value;
            }
            continue;
        }
        if (typeof item !== 'object') continue;

        for (const key of preferredKeys) {
            const value = item[key];
            if (typeof value === 'string' && value.trim()) {
                return value.trim();
            }
        }
        for (const value of Object.values(item)) {
            if (typeof value === 'object' && value) queue.push(value);
        }
    }
    return '';
}

async function generateToken(config) {
    const baseUrl = trimBaseUrl(config?.baseUrl);
    const adminEmail = String(config?.adminEmail || '').trim();
    const adminPassword = String(config?.adminPassword || '');
    if (!baseUrl || !adminEmail || !adminPassword) {
        return '';
    }

    const resp = await axios.post(`${baseUrl}/api/public/genToken`, {
        email: adminEmail,
        username: adminEmail,
        adminEmail,
        password: adminPassword,
        adminPassword
    }, {
        headers: { 'Content-Type': 'application/json' },
        timeout: 20000,
        validateStatus: () => true
    });

    if (resp.status < 200 || resp.status >= 300) {
        throw new Error(`CloudMail 生成 Token 失败: HTTP ${resp.status}`);
    }
    const token = extractToken(resp.data);
    if (!token) {
        throw new Error('CloudMail 生成 Token 失败：接口未返回 token');
    }
    config.runtimeToken = token;
    return token;
}

async function getToken(config) {
    const existing = String(config?.publicToken || config?.runtimeToken || '').trim();
    if (existing) {
        return existing;
    }
    return generateToken(config);
}

function tokenHeaderVariants(token) {
    const value = String(token || '').trim();
    if (!value) return [''];
    if (/^bearer\s+/i.test(value)) {
        return [value, value.replace(/^bearer\s+/i, '')];
    }
    return [value, `Bearer ${value}`];
}

async function postWithAuth(config, apiPath, body) {
    validateRuntimeConfig(config);
    const baseUrl = trimBaseUrl(config.baseUrl);
    let token = await getToken(config);
    let lastResp = null;

    for (let refreshAttempt = 0; refreshAttempt < 2; refreshAttempt += 1) {
        const variants = tokenHeaderVariants(token);
        for (const auth of variants) {
            const resp = await axios.post(`${baseUrl}${apiPath}`, body, {
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: auth
                },
                timeout: 20000,
                validateStatus: () => true
            });
            lastResp = resp;
            if (resp.status !== 401) {
                return resp;
            }
        }

        if (!config.adminEmail || !config.adminPassword) {
            break;
        }
        token = await generateToken(config);
    }

    return lastResp;
}

function assertCloudmailSuccess(resp, action) {
    if (!resp) {
        throw new Error(`CloudMail ${action}失败：无响应`);
    }
    if (resp.status < 200 || resp.status >= 300) {
        const body = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data || {});
        throw new Error(`CloudMail ${action}失败: HTTP ${resp.status} ${body.slice(0, 180)}`);
    }
    const data = resp.data;
    if (data && typeof data === 'object') {
        const code = String(data.code ?? data.statusCode ?? '').trim();
        const success = data.success ?? data.ok;
        if (success === false || (code && !['0', '200', 'success'].includes(code.toLowerCase()))) {
            const message = data.message || data.msg || JSON.stringify(data).slice(0, 180);
            throw new Error(`CloudMail ${action}失败: ${message}`);
        }
    }
}

async function createMailbox(config = getConfigFromEnv()) {
    validateRuntimeConfig(config);
    const email = generateEmail(config);
    const password = generateMailboxPassword();
    const resp = await postWithAuth(config, '/api/public/addUser', {
        list: [{ email, password }]
    });
    assertCloudmailSuccess(resp, '创建邮箱');
    return {
        email,
        password,
        token: String(config.runtimeToken || config.publicToken || '').trim(),
        baseUrl: trimBaseUrl(config.baseUrl)
    };
}

async function fetchLatestOpenAiOtp({
    config = getConfigFromEnv(),
    email,
    maxRetries = 24,
    excludeCode = '',
    onNoNewCodeFor30Seconds = null,
    onBeforePoll = null
} = {}) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail) {
        throw new Error('CloudMail 缺少目标邮箱');
    }
    validateRuntimeConfig(config);

    const excludedCodes = buildExcludedCodeSet(excludeCode);
    let lastResendAt = 0;
    const retries = Math.max(1, Number(maxRetries || 24));

    console.log(`📨 [CloudMail] 正在为 ${normalizedEmail} 获取验证码...`);

    for (let i = 0; i < retries; i += 1) {
        if (i === 0 || (i + 1) % 5 === 0 || i + 1 === retries) {
            console.log(`📨 [CloudMail] 轮询中 ${i + 1}/${retries}...`);
        }
        if (typeof onBeforePoll === 'function') {
            const recovered = await onBeforePoll(i + 1);
            if (recovered) {
                console.log('📨 [CloudMail] 页面已恢复，继续等待新验证码...');
            }
        }

        try {
            const resp = await postWithAuth(config, '/api/public/emailList', {
                toEmail: normalizedEmail,
                timeSort: 'desc'
            });
            if (!resp || resp.status < 200 || resp.status >= 300) {
                console.warn(`📨 [CloudMail] 拉取邮件 HTTP ${resp?.status || 0}，继续轮询...`);
            } else {
                const messages = collectMessageCandidates(resp.data)
                    .filter((msg) => {
                        const recipients = messageRecipients(msg);
                        return !recipients || recipients.includes(normalizedEmail);
                    })
                    .filter(looksLikeOpenAiVerification)
                    .sort((a, b) => normalizeTimestamp(b) - normalizeTimestamp(a));

                for (const message of messages) {
                    const codes = extractSixDigitCodes(stringifyCandidate(message));
                    const code = codes.find((item) => item && !excludedCodes.has(item));
                    if (code) {
                        console.log(`📨 [CloudMail] 成功获取验证码: ${code}`);
                        return code;
                    }
                }

                console.log('📨 [CloudMail] 暂未提取到新的 6 位验证码，继续轮询...');
            }
        } catch (error) {
            console.warn(`📨 [CloudMail] 本次轮询失败: ${error.message || error}`);
        }

        if (typeof onNoNewCodeFor30Seconds === 'function' && (i + 1) % 6 === 0) {
            const now = Date.now();
            if (now - lastResendAt >= 28000) {
                lastResendAt = now;
                await onNoNewCodeFor30Seconds();
            }
        }

        await new Promise((resolve) => setTimeout(resolve, 5000));
    }

    throw new Error('CloudMail 获取验证码超时');
}

module.exports = {
    getConfigFromEnv,
    isEnabled,
    mailboxDomain,
    generateEmail,
    createMailbox,
    fetchLatestOpenAiOtp
};
