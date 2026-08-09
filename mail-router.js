const crypto = require('crypto');
const axios = require('axios');
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
const { ProxyAgent } = require('proxy-agent');

const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';
const GMAIL_WATCH_RENEW_BEFORE_MS = Math.max(
    60 * 60 * 1000,
    Number(process.env.MAIL_ROUTER_GMAIL_WATCH_RENEW_BEFORE_MS || 24 * 60 * 60 * 1000) || 24 * 60 * 60 * 1000
);
const GMAIL_WATCH_RENEW_RETRY_MS = Math.max(
    5 * 60 * 1000,
    Number(process.env.MAIL_ROUTER_GMAIL_WATCH_RENEW_RETRY_MS || 30 * 60 * 1000) || 30 * 60 * 1000
);

function normalizeEmail(value) {
    return String(value || '').trim().toLowerCase();
}

function isDirectProxyValue(value) {
    const normalized = String(value || '').trim().toLowerCase();
    return !normalized || ['direct', 'none', 'local', 'localhost', '本机', '直连'].includes(normalized);
}

function normalizeMailProxyUrl(value) {
    const raw = String(value || '').trim();
    if (isDirectProxyValue(raw)) {
        return '';
    }
    if (/^(?:https?|socks|socks4|socks4a|socks5):\/\//i.test(raw)) {
        return raw;
    }

    const parts = raw.split(':');
    if (parts.length >= 4 && parts[0] && /^\d{1,5}$/.test(parts[1])) {
        const host = parts[0];
        const port = parts[1];
        const username = parts[2];
        const password = parts.slice(3).join(':');
        return `http://${encodeURIComponent(username)}:${encodeURIComponent(password)}@${host}:${port}`;
    }
    if (parts.length === 2 && parts[0] && /^\d{1,5}$/.test(parts[1])) {
        return `http://${parts[0]}:${parts[1]}`;
    }
    return raw;
}

function redactProxyUrl(value) {
    const raw = String(value || '').trim();
    if (!raw) {
        return '';
    }
    try {
        const parsed = new URL(raw);
        if (parsed.password) {
            parsed.password = '***';
        }
        if (parsed.username) {
            parsed.username = parsed.username ? '***' : '';
        }
        return parsed.toString();
    } catch (_) {
        return 'configured';
    }
}

function isGmailMailTarget(config = {}) {
    const host = String(config.host || '').toLowerCase();
    const user = String(config.user || config.gmailUser || '').toLowerCase();
    return host.includes('gmail.com')
        || host.includes('googlemail.com')
        || user.endsWith('@gmail.com')
        || user.endsWith('@googlemail.com')
        || config.masterMode === 'gmail_api';
}

function decodeBase64Url(value) {
    const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - normalized.length % 4) % 4), '=');
    return Buffer.from(padded, 'base64');
}

function addEmailMatches(value, out) {
    const re = /([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/ig;
    let match = re.exec(String(value || ''));
    while (match) {
        out.add(normalizeEmail(match[1]));
        match = re.exec(String(value || ''));
    }
}

function addIcloudBounceMatches(value, out) {
    const text = String(value || '');
    const patterns = [
        /\bbounces?\+\d+-[a-z0-9]+-([a-z0-9._%+\-]+)=([a-z0-9.\-]+\.[a-z]{2,})/ig,
        /\bbounces?\+[^<>"'\s]*?-([a-z0-9._%+\-]+)=([a-z0-9.\-]+\.[a-z]{2,})/ig
    ];
    for (const re of patterns) {
        let match = re.exec(text);
        while (match) {
            out.add(normalizeEmail(`${match[1]}@${match[2]}`));
            match = re.exec(text);
        }
    }
}

function addStructuredAddresses(value, out) {
    const list = Array.isArray(value)
        ? value
        : Array.isArray(value?.value)
            ? value.value
            : [];
    for (const item of list) {
        addEmailMatches(`${item?.address || ''} ${item?.name || ''}`, out);
    }
}

function headerValueToText(value) {
    if (!value) {
        return '';
    }
    if (Array.isArray(value)) {
        return value.map(headerValueToText).join('\n');
    }
    if (Buffer.isBuffer(value)) {
        return value.toString('utf8');
    }
    return String(value || '');
}

function collectRecipientEmails(parsed, rawHeaders = '', envelope = null) {
    const out = new Set();
    addStructuredAddresses(parsed?.to, out);
    addStructuredAddresses(parsed?.cc, out);
    addStructuredAddresses(parsed?.bcc, out);
    addStructuredAddresses(envelope?.to, out);
    addStructuredAddresses(envelope?.cc, out);
    addStructuredAddresses(envelope?.bcc, out);

    const headers = parsed?.headers;
    const names = [
        'to',
        'cc',
        'delivered-to',
        'envelope-to',
        'x-envelope-to',
        'x-original-to',
        'x-forwarded-to',
        'x-real-to',
        'x-rcpt-to',
        'original-recipient',
        'final-recipient',
        'received'
    ];
    if (headers && typeof headers.get === 'function') {
        for (const name of names) {
            addEmailMatches(headerValueToText(headers.get(name)), out);
            addIcloudBounceMatches(headerValueToText(headers.get(name)), out);
        }
    }
    addEmailMatches(rawHeaders, out);
    addIcloudBounceMatches(rawHeaders, out);
    return out;
}

function collectDirectRecipientEmails(parsed, rawHeaders = '', envelope = null) {
    const out = new Set();
    addStructuredAddresses(parsed?.to, out);
    addStructuredAddresses(parsed?.cc, out);
    addStructuredAddresses(parsed?.bcc, out);
    addStructuredAddresses(envelope?.to, out);
    addStructuredAddresses(envelope?.cc, out);
    addStructuredAddresses(envelope?.bcc, out);

    const headers = parsed?.headers;
    const names = [
        'to',
        'cc',
        'bcc',
        'delivered-to',
        'envelope-to',
        'x-envelope-to',
        'x-original-to',
        'x-forwarded-to',
        'x-real-to',
        'x-rcpt-to',
        'original-recipient',
        'final-recipient'
    ];
    if (headers && typeof headers.get === 'function') {
        for (const name of names) {
            addEmailMatches(headerValueToText(headers.get(name)), out);
        }
    }
    addEmailMatches(String(rawHeaders || '').match(/^to:.*$/im)?.[0] || '', out);
    return out;
}

function stripHtml(value) {
    return String(value || '')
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

function looksLikeOpenAiVerification(subject, bodyText) {
    return /openai|chatgpt|verification|verify|验证码/i.test(`${subject || ''}\n${bodyText || ''}`);
}

function extractSixDigitCodes(text) {
    const codes = [];
    const re = /\b(\d{6})\b/g;
    let match = re.exec(String(text || ''));
    while (match) {
        const before = String(text || '')[Math.max(0, match.index - 1)] || '';
        if (before !== '#' && String(match[1]).length === 6 && new Set(String(match[1])).size > 1) {
            codes.push(match[1]);
        }
        match = re.exec(String(text || ''));
    }
    return codes;
}

function isEmailApiUrl(value) {
    return /^https?:\/\//i.test(String(value || '').trim());
}

function stringifyApiResponseBody(body) {
    if (typeof body === 'string') {
        try {
            return stringifyApiResponseBody(JSON.parse(body));
        } catch (_) {
            return stripHtml(body);
        }
    }
    if (Buffer.isBuffer(body)) {
        return stringifyApiResponseBody(body.toString('utf8'));
    }
    if (body && typeof body === 'object') {
        const parts = [];
        const visit = (value, depth = 0) => {
            if (depth > 5 || value == null) {
                return;
            }
            if (typeof value === 'string') {
                if (value.trim()) {
                    parts.push(value);
                }
                return;
            }
            if (Array.isArray(value)) {
                for (const item of value) {
                    visit(item, depth + 1);
                }
                return;
            }
            if (typeof value === 'object') {
                for (const key of [
                    'code',
                    'verificationCode',
                    'verifyCode',
                    'otp',
                    'msg',
                    'message',
                    'subject',
                    'html',
                    'body',
                    'content',
                    'raw',
                    'data',
                    'result',
                    'text',
                    'list',
                    'items',
                    'rows',
                    'records',
                    'messages',
                    'mails',
                    'results'
                ]) {
                    if (Object.prototype.hasOwnProperty.call(value, key)) {
                        visit(value[key], depth + 1);
                    }
                }
            }
        };
        visit(body);
        if (parts.length > 0) {
            return stripHtml(parts.join('\n'));
        }
        try {
            return stripHtml(JSON.stringify(body));
        } catch (_) {
            return '';
        }
    }
    return stripHtml(String(body || ''));
}

function parseEmailApiTimestampMs(value) {
    if (!value || typeof value !== 'object') {
        return 0;
    }
    for (const key of [
        'received_at',
        'receivedAt',
        'received_time',
        'receivedTime',
        'date',
        'created_at',
        'createdAt',
        'time',
        'timestamp'
    ]) {
        const raw = value[key];
        if (raw == null || raw === '') {
            continue;
        }
        if (typeof raw === 'number') {
            return raw > 100000000000 ? raw : raw * 1000;
        }
        const text = String(raw || '').trim();
        if (!text) {
            continue;
        }
        if (/^\d+$/.test(text)) {
            const numeric = Number(text);
            return numeric > 100000000000 ? numeric : numeric * 1000;
        }
        const parsed = new Date(text.replace(/Z$/, '+00:00')).getTime();
        if (Number.isFinite(parsed) && parsed > 0) {
            return parsed;
        }
    }
    return 0;
}

function collectEmailApiMessageCandidates(value, out = [], depth = 0) {
    if (depth > 5 || value == null) {
        return out;
    }
    if (Array.isArray(value)) {
        for (const item of value) {
            collectEmailApiMessageCandidates(item, out, depth + 1);
        }
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }

    let descended = false;
    for (const key of ['list', 'mailList', 'emailList', 'emails', 'messages', 'mails', 'results', 'items', 'records', 'rows']) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
            collectEmailApiMessageCandidates(value[key], out, depth + 1);
            descended = true;
        }
    }
    for (const key of ['data', 'result']) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
            collectEmailApiMessageCandidates(value[key], out, depth + 1);
            descended = true;
        }
    }

    const text = stringifyApiResponseBody(value);
    const hasMessageShape = /\b\d{6}\b|openai|chatgpt|verification|verify|验证码|確認コード|認証/i.test(text)
        || ['subject', 'body', 'html', 'text', 'content', 'raw', 'code'].some((key) => Object.prototype.hasOwnProperty.call(value, key));
    if (!descended || hasMessageShape) {
        out.push(value);
    }
    return out;
}

function extractEmailApiCodeItems(body) {
    let parsed = body;
    if (typeof body === 'string') {
        try {
            parsed = JSON.parse(body);
        } catch (_) {
            parsed = null;
        }
    }

    const candidates = parsed && typeof parsed === 'object'
        ? collectEmailApiMessageCandidates(parsed)
        : [];
    const items = [];
    const seen = new Set();
    const addCodes = (text, receivedAtMs = 0) => {
        for (const code of extractSixDigitCodes(text)) {
            const key = `${code}:${receivedAtMs || 0}`;
            if (!seen.has(key)) {
                seen.add(key);
                items.push({ code, receivedAtMs: Number(receivedAtMs || 0) || 0 });
            }
        }
    };

    for (const candidate of candidates) {
        addCodes(stringifyApiResponseBody(candidate), parseEmailApiTimestampMs(candidate));
    }
    if (items.length === 0) {
        addCodes(stringifyApiResponseBody(body), parseEmailApiTimestampMs(parsed));
    }
    return items;
}

function buildExcludedCodeSet(values) {
    const raw = values instanceof Set
        ? [...values]
        : Array.isArray(values)
            ? values
            : String(values || '').split(/[,\s]+/);
    return new Set(raw.map((item) => String(item || '').trim()).filter(Boolean));
}

function messageTimestampMs(msg) {
    const candidates = [msg?.internalDate, msg?.envelope?.date];
    for (const candidate of candidates) {
        if (!candidate) {
            continue;
        }
        const t = new Date(candidate).getTime();
        if (!Number.isNaN(t) && t > 0) {
            return t;
        }
    }
    return 0;
}

async function refreshMailboxMessageCount(client, folder) {
    let exists = Number(client?.mailbox?.exists || 0);
    try {
        await client.noop();
        exists = Number(client?.mailbox?.exists || exists || 0);
    } catch (_) {
        // Some providers do not reliably update EXISTS via NOOP; STATUS below is the authoritative fallback.
    }
    try {
        const status = await client.status(folder, { messages: true });
        const messages = Number(status?.messages);
        if (Number.isFinite(messages) && messages >= 0) {
            exists = messages;
            if (client.mailbox) {
                client.mailbox.exists = messages;
            }
        }
    } catch (_) {
        // Keep the current mailbox count if STATUS is unavailable on the provider.
    }
    return exists;
}

function hashConfig(config) {
    const stableConfig = { ...(config || {}) };
    delete stableConfig.gmailWatchExpiration;
    return crypto
        .createHash('sha1')
        .update(JSON.stringify(stableConfig))
        .digest('hex');
}

class MailRouter {
    constructor({ store, log = console.log } = {}) {
        this.store = store;
        this.log = log;
        this.client = null;
        this.config = null;
        this.configHash = '';
        this.scanTimer = null;
        this.scanTimerDueAt = 0;
        this.scanInFlight = null;
        this.activeTargets = new Map();
        this.activeApiTargets = new Map();
        this.codeCache = new Map();
        this.checkedUidTargets = new Set();
        this.lastScanAt = 0;
        this.lastError = '';
        this.lastApiScanAt = 0;
        this.lastPreScanAt = 0;
        this.lastGmailScanAt = 0;
        this.lastGmailWatchAt = 0;
        this.lastGmailWatchAttemptAt = 0;
        this.lastConnectAt = 0;
        this.lastExistsAt = 0;
        this.imapPushEvents = 0;
        this.gmailPushEvents = 0;
        this.gmailAccessToken = '';
        this.gmailAccessTokenExpiresAt = 0;
        this.gmailProcessedMessageIds = new Set();
        this.apiGlobalNextPollAt = 0;
        this.started = false;
    }

    async start() {
        if (this.started) {
            return;
        }
        this.started = true;
        await this.reloadConfig(true).catch((error) => {
            this.lastError = error.message || String(error);
        });
        this.scheduleScan(0);
    }

    async stop() {
        this.started = false;
        if (this.scanTimer) {
            clearTimeout(this.scanTimer);
            this.scanTimer = null;
            this.scanTimerDueAt = 0;
        }
        for (const target of this.activeApiTargets.values()) {
            if (target.timer) {
                clearTimeout(target.timer);
            }
        }
        this.activeApiTargets.clear();
        await this.disconnect();
    }

    status() {
        let cachedCodes = 0;
        for (const list of this.codeCache.values()) {
            cachedCodes += Array.isArray(list) ? list.length : 0;
        }
        return {
            started: this.started,
            enabled: Boolean(this.config?.enabled),
            apiEnabled: Boolean(this.config?.apiEnabled),
            loginEmail: this.config?.user || '',
            host: this.config?.host || '',
            folder: this.config?.folder || '',
            activeTargets: this.activeTargets.size,
            activeApiTargets: this.activeApiTargets.size,
            cachedCodes,
            lastScanAt: this.lastScanAt,
            lastPreScanAt: this.lastPreScanAt,
            lastApiScanAt: this.lastApiScanAt,
            lastGmailScanAt: this.lastGmailScanAt,
            lastGmailWatchAt: this.lastGmailWatchAt,
            lastGmailWatchAttemptAt: this.lastGmailWatchAttemptAt,
            gmailWatchExpiration: this.config?.gmailWatchExpiration || '',
            lastConnectAt: this.lastConnectAt,
            lastExistsAt: this.lastExistsAt,
            imapPushEvents: this.imapPushEvents,
            gmailPushEvents: this.gmailPushEvents,
            masterMode: this.config?.masterMode || 'imap',
            gmailEnabled: Boolean(this.config?.enabled && this.config?.masterMode === 'gmail_api'),
            lastError: this.lastError
        };
    }

    scheduleScan(delayMs = 3000) {
        if (!this.started) {
            return;
        }
        const delay = Math.max(0, Number(delayMs) || 0);
        const dueAt = Date.now() + delay;
        if (this.scanTimer) {
            if (this.scanTimerDueAt && dueAt >= this.scanTimerDueAt - 25) {
                return;
            }
            clearTimeout(this.scanTimer);
            this.scanTimer = null;
        }
        this.scanTimerDueAt = dueAt;
        this.scanTimer = setTimeout(() => {
            this.scanTimer = null;
            this.scanTimerDueAt = 0;
            this.scanOnce()
                .catch((error) => {
                    this.lastError = error.message || String(error);
                })
                .finally(() => {
                    const hasWork = this.activeTargets.size > 0 || this.activeApiTargets.size > 0;
                    const fallbackMs = hasWork
                        ? Math.max(1000, Math.min(10000, Number(process.env.MAIL_ROUTER_ACTIVE_SCAN_INTERVAL_MS || 2000) || 2000))
                        : Math.max(5000, Math.min(120000, Number(process.env.MAIL_ROUTER_IDLE_SCAN_INTERVAL_MS || 15000) || 15000));
                    this.scheduleScan(fallbackMs);
                });
        }, delay);
        this.scanTimer.unref?.();
    }

    async reloadConfig(force = false) {
        if (!this.store) {
            throw new Error('mail router store missing');
        }
        const enabled = String(await this.store.getAppConfigValue('pool_email_master_imap_enabled', '0')) === '1';
        const masterMode = String(await this.store.getAppConfigValue('pool_email_master_mode', 'imap')).trim().toLowerCase() === 'gmail_api'
            ? 'gmail_api'
            : 'imap';
        const config = {
            enabled,
            masterMode,
            apiEnabled: String(await this.store.getAppConfigValue('pool_email_api_enabled', '1')) !== '0',
            host: String(await this.store.getAppConfigValue('pool_email_master_imap_host', 'imap.mail.me.com')).trim() || 'imap.mail.me.com',
            port: Math.max(1, Math.min(65535, Number(await this.store.getAppConfigValue('pool_email_master_imap_port', '993')) || 993)),
            user: String(await this.store.getAppConfigValue('pool_email_master_imap_user', '')).trim(),
            password: String(await this.store.getAppConfigValue('pool_email_master_imap_password', '')),
            folder: String(await this.store.getAppConfigValue('pool_email_master_imap_folder', 'INBOX')).trim() || 'INBOX',
            latestN: Math.max(10, Math.min(1000, Number(await this.store.getAppConfigValue('pool_email_master_imap_latest_n', '120')) || 120)),
            masterProxyRaw: String(await this.store.getAppConfigValue('pool_email_master_proxy', '')).trim(),
            registerProxyRaw: String(await this.store.getAppConfigValue('register_proxy', '')).trim(),
            globalProxyRaw: String(await this.store.getAppConfigValue('proxy', '')).trim(),
            gmailUser: String(await this.store.getAppConfigValue('pool_email_gmail_user', '')).trim(),
            gmailClientId: String(await this.store.getAppConfigValue('pool_email_gmail_client_id', '')).trim(),
            gmailClientSecret: String(await this.store.getAppConfigValue('pool_email_gmail_client_secret', '')),
            gmailRefreshToken: String(await this.store.getAppConfigValue('pool_email_gmail_refresh_token', '')),
            gmailQuery: String(await this.store.getAppConfigValue('pool_email_gmail_query', 'newer_than:7d')).trim() || 'newer_than:7d',
            gmailWatchTopic: String(await this.store.getAppConfigValue('pool_email_gmail_watch_topic', '')).trim(),
            gmailPubsubToken: String(await this.store.getAppConfigValue('pool_email_gmail_pubsub_token', '')),
            gmailWatchExpiration: String(await this.store.getAppConfigValue('pool_email_gmail_watch_expiration', '')).trim(),
            gmailIncludeSpamTrash: String(await this.store.getAppConfigValue('pool_email_include_junk', '1')) === '1'
        };
        const nextHash = hashConfig(config);
        if (force || nextHash !== this.configHash) {
            this.config = config;
            this.configHash = nextHash;
            this.checkedUidTargets.clear();
            this.gmailProcessedMessageIds.clear();
            this.gmailAccessToken = '';
            this.gmailAccessTokenExpiresAt = 0;
            await this.disconnect();
            if (config.enabled && config.masterMode === 'gmail_api' && config.gmailUser && config.gmailRefreshToken) {
                this.log(`[mail-router] configured Gmail API ${config.gmailUser}, latest=${config.latestN}`);
            } else if (config.enabled && config.user && config.password) {
                this.log(`[mail-router] configured ${config.user} @ ${config.host}:${config.port}/${config.folder}${this.shouldAutoUseProxy(config) ? ', proxy=auto' : ''}`);
            }
        } else if (this.config) {
            this.config.gmailWatchExpiration = config.gmailWatchExpiration;
        }
        return this.config;
    }

    shouldAutoUseProxy(config = {}) {
        return !isDirectProxyValue(config.masterProxyRaw)
            || (isGmailMailTarget(config) && (!isDirectProxyValue(config.registerProxyRaw) || !isDirectProxyValue(config.globalProxyRaw)));
    }

    async resolveMasterProxy(config = null) {
        const cfg = config || await this.reloadConfig();
        const dedicatedProxy = await this.store?.getActiveProxy?.('pool_email_master_proxy').catch(() => '');
        if (dedicatedProxy) {
            return normalizeMailProxyUrl(dedicatedProxy);
        }
        if (isGmailMailTarget(cfg)) {
            const registerProxy = await this.store?.getActiveProxy?.('register_proxy').catch(() => '');
            if (registerProxy) {
                return normalizeMailProxyUrl(registerProxy);
            }
            const globalProxy = await this.store?.getActiveProxy?.('proxy').catch(() => '');
            if (globalProxy) {
                return normalizeMailProxyUrl(globalProxy);
            }
        }
        return '';
    }

    async buildGmailAxiosTransport(config = null) {
        const proxyUrl = await this.resolveMasterProxy(config);
        if (!proxyUrl) {
            return {};
        }
        const agent = new ProxyAgent({ getProxyForUrl: () => proxyUrl });
        return {
            httpAgent: agent,
            httpsAgent: agent,
            proxy: false
        };
    }

    async ensureClient() {
        const config = await this.reloadConfig();
        if (config.masterMode !== 'imap') {
            throw new Error('mail router is not in IMAP mode');
        }
        if (!config.enabled || !config.user || !config.password) {
            throw new Error('mail router disabled or missing master IMAP credentials');
        }
        if (this.client) {
            return this.client;
        }
        const imapOptions = {
            host: config.host,
            port: config.port,
            secure: true,
            auth: {
                user: config.user,
                pass: config.password
            },
            logger: false,
            socketTimeout: 60000,
            greetingTimeout: 30000,
            connectionTimeout: 30000
        };
        const proxyUrl = await this.resolveMasterProxy(config);
        if (proxyUrl) {
            imapOptions.proxy = proxyUrl;
            this.log(`[mail-router] IMAP proxy enabled: ${redactProxyUrl(proxyUrl)}`);
        }
        const client = new ImapFlow(imapOptions);
        client.on('error', (error) => {
            this.lastError = error.message || String(error);
            if (this.client === client) {
                this.client = null;
                this.scheduleScan(1000);
            }
        });
        client.on('close', () => {
            if (this.client === client) {
                this.client = null;
                this.scheduleScan(1000);
            }
        });
        client.on('exists', (data) => {
            this.imapPushEvents += 1;
            this.lastExistsAt = Date.now();
            this.log(`[mail-router] IMAP new mail event ${data?.prevCount || 0}->${data?.count || 0}, scanning now`);
            this.scheduleScan(0);
        });
        await client.connect();
        await client.mailboxOpen(config.folder);
        this.lastConnectAt = Date.now();
        this.client = client;
        return client;
    }

    async disconnect() {
        const client = this.client;
        this.client = null;
        if (client) {
            await client.logout().catch(() => { });
        }
    }

    pruneTargets() {
        const now = Date.now();
        for (const [email, expiresAt] of this.activeTargets.entries()) {
            if (expiresAt <= now) {
                this.activeTargets.delete(email);
            }
        }
        for (const [email, target] of this.activeApiTargets.entries()) {
            if (Number(target.expiresAt || 0) <= now) {
                if (target.timer) {
                    clearTimeout(target.timer);
                }
                this.activeApiTargets.delete(email);
            }
        }
        for (const [email, items] of this.codeCache.entries()) {
            const fresh = items.filter((item) => now - Number(item.cachedAt || 0) < 30 * 60 * 1000);
            if (fresh.length) {
                this.codeCache.set(email, fresh);
            } else {
                this.codeCache.delete(email);
            }
        }
    }

    registerApiTarget(email, apiUrl, expiresAt, options = {}) {
        if (this.config && !this.config.apiEnabled) {
            return false;
        }
        const target = normalizeEmail(email);
        const url = String(apiUrl || '').trim();
        if (!target || !isEmailApiUrl(url)) {
            return false;
        }
        const existing = this.activeApiTargets.get(target) || {};
        const incomingNotBeforeMs = Math.max(0, Number(options.notBeforeMs || 0) || 0);
        const previousNotBeforeMs = Number(existing.notBeforeMs || 0) || 0;
        const startsNewOtpWindow = incomingNotBeforeMs > previousNotBeforeMs;
        const knownUntimedCodes = new Set(existing.knownUntimedCodes || []);
        const currentUntimedAcceptedCodes = startsNewOtpWindow
            ? new Set()
            : new Set(existing.currentUntimedAcceptedCodes || []);
        for (const cached of this.codeCache.get(target) || []) {
            if (String(cached?.source || '').trim().toLowerCase() === 'api' && cached?.code) {
                knownUntimedCodes.add(String(cached.code));
            }
        }
        for (const code of buildExcludedCodeSet(options.excludeCodes || '')) {
            knownUntimedCodes.add(String(code));
        }
        const notBeforeMs = Math.max(previousNotBeforeMs, incomingNotBeforeMs);
        const next = {
            ...existing,
            apiUrl: url,
            expiresAt: Math.max(Number(existing.expiresAt || 0), Number(expiresAt || 0), Date.now() + 30000),
            notBeforeMs,
            knownUntimedCodes,
            currentUntimedAcceptedCodes,
            pollIntervalMs: Math.max(500, Math.min(10000, Number(process.env.MAIL_ROUTER_API_POLL_INTERVAL_MS || 1000) || 1000)),
            requestTimeoutMs: Math.max(1500, Math.min(30000, Number(process.env.MAIL_ROUTER_API_REQUEST_TIMEOUT_MS || 6000) || 6000)),
            inFlight: Boolean(existing.inFlight),
            timer: existing.timer || null,
            lastStatus: Number(existing.lastStatus || 0),
            lastError: existing.lastError || '',
            lastPollAt: Number(existing.lastPollAt || 0),
            lastMissLogAt: Number(existing.lastMissLogAt || 0)
        };
        this.activeApiTargets.set(target, next);
        this.kickApiPolling(target, 0);
        return true;
    }

    kickApiPolling(email, delayMs = 0) {
        const target = normalizeEmail(email);
        const item = this.activeApiTargets.get(target);
        if (!this.started || !item || item.timer || Date.now() >= Number(item.expiresAt || 0)) {
            return;
        }
        item.timer = setTimeout(() => {
            item.timer = null;
            this.pollApiTarget(target).catch((error) => {
                const latest = this.activeApiTargets.get(target);
                if (latest) {
                    latest.lastError = error.message || String(error);
                }
                this.lastError = error.message || String(error);
            });
        }, Math.max(0, Number(delayMs) || 0));
        item.timer.unref?.();
    }

    async pollApiTarget(email) {
        const target = normalizeEmail(email);
        const item = this.activeApiTargets.get(target);
        if (!item || item.inFlight) {
            return;
        }
        if (Date.now() >= Number(item.expiresAt || 0)) {
            this.activeApiTargets.delete(target);
            return;
        }
        item.inFlight = true;
        if (!(item.knownUntimedCodes instanceof Set)) {
            item.knownUntimedCodes = new Set(item.knownUntimedCodes || []);
        }
        if (!(item.currentUntimedAcceptedCodes instanceof Set)) {
            item.currentUntimedAcceptedCodes = new Set(item.currentUntimedAcceptedCodes || []);
        }
        item.lastPollAt = Date.now();
        this.lastApiScanAt = item.lastPollAt;
        try {
            const minGapMs = Math.max(
                0,
                Math.min(30000, Number(process.env.MAIL_ROUTER_API_GLOBAL_MIN_INTERVAL_MS || 2500) || 2500)
            );
            const jitterMs = Math.max(
                0,
                Math.min(5000, Number(process.env.MAIL_ROUTER_API_GLOBAL_JITTER_MS || 500) || 500)
            );
            const waitMs = Math.max(0, Number(this.apiGlobalNextPollAt || 0) - Date.now());
            this.apiGlobalNextPollAt = Math.max(Number(this.apiGlobalNextPollAt || 0), Date.now()) + minGapMs + Math.floor(Math.random() * (jitterMs + 1));
            if (waitMs > 0) {
                await new Promise((resolve) => setTimeout(resolve, waitMs));
            }
            const response = await axios.get(item.apiUrl, {
                timeout: item.requestTimeoutMs,
                validateStatus: () => true,
                headers: {
                    accept: 'application/json, text/plain, text/html, */*',
                    'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
                    'cache-control': 'no-cache',
                    pragma: 'no-cache',
                    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'
                }
            });
            item.lastStatus = Number(response.status || 0);
            const bodyText = stringifyApiResponseBody(response.data);
            if (response.status >= 200 && response.status < 300) {
                const codeItems = extractEmailApiCodeItems(response.data);
                if (codeItems.length > 0) {
                    const acceptedCodes = [];
                    for (const codeItem of codeItems) {
                        const code = String(codeItem.code || '').trim();
                        if (!code) {
                            continue;
                        }
                        const receivedAtMs = Number(codeItem.receivedAtMs || 0) || 0;
                        if (receivedAtMs > 0 && Number(item.notBeforeMs || 0) > 0 && receivedAtMs < Number(item.notBeforeMs || 0)) {
                            item.knownUntimedCodes.add(code);
                            if (Date.now() - Number(item.lastMissLogAt || 0) > 5000) {
                                item.lastMissLogAt = Date.now();
                                this.log(`[mail-router] API skipped stale timed OTP for ${target}, receivedAt=${receivedAtMs}, floor=${item.notBeforeMs}`);
                            }
                            continue;
                        }
                        const acceptedUntimed = receivedAtMs <= 0 && Number(item.notBeforeMs || 0) > 0;
                        if (acceptedUntimed && item.knownUntimedCodes.has(code)) {
                            if (Date.now() - Number(item.lastMissLogAt || 0) > 5000) {
                                item.lastMissLogAt = Date.now();
                                this.log(`[mail-router] API skipped known untimed OTP for ${target}`);
                            }
                            continue;
                        }
                        this.rememberCode(target, code, {
                            uid: `api:${crypto.createHash('sha1').update(`${target}:${code}`).digest('hex').slice(0, 12)}`,
                            ts: receivedAtMs || Date.now(),
                            receivedAtMs,
                            acceptedUntimed,
                            subject: 'email-api',
                            source: 'api'
                        });
                        if (acceptedUntimed) {
                            item.currentUntimedAcceptedCodes.add(code);
                        }
                        item.knownUntimedCodes.add(code);
                        acceptedCodes.push(code);
                    }
                    item.lastError = acceptedCodes.length > 0 ? '' : 'stale_api_code';
                } else {
                    item.lastError = /no email found|暂无|没有|not found|empty|false/i.test(bodyText)
                        ? 'no_mail'
                        : 'no_code';
                }
            } else {
                item.lastError = `HTTP ${response.status}`;
                if (response.status === 429) {
                    const backoffMs = Math.max(
                        1000,
                        Math.min(60000, Number(process.env.MAIL_ROUTER_API_429_BACKOFF_MS || 15000) || 15000)
                    );
                    const backoffJitterMs = Math.max(
                        0,
                        Math.min(10000, Number(process.env.MAIL_ROUTER_API_429_JITTER_MS || 3000) || 3000)
                    );
                    this.apiGlobalNextPollAt = Math.max(this.apiGlobalNextPollAt, Date.now() + backoffMs + Math.floor(Math.random() * (backoffJitterMs + 1)));
                }
            }
        } catch (error) {
            item.lastError = error.message || String(error);
        } finally {
            item.inFlight = false;
            const delay = item.lastError ? item.pollIntervalMs : Math.max(500, Math.floor(item.pollIntervalMs / 2));
            this.kickApiPolling(target, delay);
        }
    }

    async getGmailAccessToken(config = null) {
        const cfg = config || await this.reloadConfig();
        if (this.gmailAccessToken && Date.now() < this.gmailAccessTokenExpiresAt - 60000) {
            return this.gmailAccessToken;
        }
        if (!cfg.gmailClientId || !cfg.gmailClientSecret || !cfg.gmailRefreshToken) {
            throw new Error('Gmail API 缺少 client_id / client_secret / refresh_token');
        }
        const params = new URLSearchParams();
        params.append('client_id', cfg.gmailClientId);
        params.append('client_secret', cfg.gmailClientSecret);
        params.append('refresh_token', cfg.gmailRefreshToken);
        params.append('grant_type', 'refresh_token');

        const response = await axios.post(GOOGLE_TOKEN_URL, params.toString(), {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            timeout: 20000,
            validateStatus: () => true,
            ...(await this.buildGmailAxiosTransport(cfg))
        });
        if (response.status !== 200 || !response.data?.access_token) {
            const message = response.data?.error_description || response.data?.error || `HTTP ${response.status}`;
            throw new Error(`刷新 Gmail access_token 失败: ${message}`);
        }
        this.gmailAccessToken = String(response.data.access_token || '');
        const expiresInMs = Math.max(60, Number(response.data.expires_in || 3600)) * 1000;
        this.gmailAccessTokenExpiresAt = Date.now() + expiresInMs;
        return this.gmailAccessToken;
    }

    async gmailRequest(config, method, path, options = {}) {
        const token = await this.getGmailAccessToken(config);
        const response = await axios({
            method,
            url: `${GMAIL_API_BASE}${path}`,
            timeout: Math.max(5000, Math.min(60000, Number(options.timeoutMs || 25000) || 25000)),
            params: options.params || undefined,
            data: options.data || undefined,
            headers: {
                authorization: `Bearer ${token}`,
                accept: 'application/json',
                ...(options.headers || {})
            },
            validateStatus: () => true,
            ...(await this.buildGmailAxiosTransport(config))
        });
        if (response.status < 200 || response.status >= 300) {
            const message = response.data?.error?.message || response.data?.error_description || response.data?.error || `HTTP ${response.status}`;
            throw new Error(`Gmail API ${method.toUpperCase()} ${path} 失败: ${message}`);
        }
        return response.data || {};
    }

    rememberGmailProcessedMessageId(id) {
        const value = String(id || '').trim();
        if (!value) {
            return;
        }
        this.gmailProcessedMessageIds.add(value);
        if (this.gmailProcessedMessageIds.size > 5000) {
            const keep = Array.from(this.gmailProcessedMessageIds).slice(-2500);
            this.gmailProcessedMessageIds = new Set(keep);
        }
    }

    decodeGmailPubSubData(body = {}) {
        const encoded = body?.message?.data || body?.data || '';
        if (!encoded) {
            return {};
        }
        try {
            return JSON.parse(decodeBase64Url(encoded).toString('utf8'));
        } catch (_) {
            return {};
        }
    }

    async handleGmailPubSubNotification(body = {}) {
        const config = await this.reloadConfig();
        const payload = this.decodeGmailPubSubData(body);
        const emailAddress = normalizeEmail(payload.emailAddress || '');
        const expected = normalizeEmail(config.gmailUser || '');
        if (expected && emailAddress && emailAddress !== expected) {
            return { accepted: false, message: `忽略其他邮箱推送: ${emailAddress}` };
        }
        this.gmailPushEvents += 1;
        this.lastExistsAt = Date.now();
        if (payload.historyId) {
            await this.store?.setAppConfigValue?.('pool_email_gmail_history_id', String(payload.historyId)).catch(() => { });
        }
        await this.store?.setAppConfigValue?.('pool_email_gmail_last_push_at', String(this.lastExistsAt)).catch(() => { });
        this.log(`[mail-router] Gmail Pub/Sub push ${emailAddress || 'unknown'} historyId=${payload.historyId || ''}, scanning now`);
        this.scheduleScan(0);
        return {
            accepted: true,
            emailAddress,
            historyId: payload.historyId || '',
            messageId: body?.message?.messageId || ''
        };
    }

    async renewGmailWatch(options = {}) {
        const config = options.config || await this.reloadConfig();
        if (!config.enabled || config.masterMode !== 'gmail_api') {
            throw new Error('请先启用主邮件路由并选择 Gmail API 模式');
        }
        if (!config.gmailWatchTopic) {
            throw new Error('缺少 Gmail Pub/Sub Topic');
        }
        const data = await this.gmailRequest(config, 'post', '/watch', {
            data: {
                topicName: config.gmailWatchTopic,
                labelIds: ['INBOX'],
                labelFilterBehavior: 'include'
            }
        });
        this.lastGmailWatchAt = Date.now();
        this.lastGmailWatchAttemptAt = this.lastGmailWatchAt;
        config.gmailWatchExpiration = String(data.expiration || '');
        if (this.config) {
            this.config.gmailWatchExpiration = config.gmailWatchExpiration;
        }
        await Promise.all([
            this.store?.setAppConfigValue?.('pool_email_gmail_history_id', String(data.historyId || '')).catch(() => { }),
            this.store?.setAppConfigValue?.('pool_email_gmail_watch_expiration', String(data.expiration || '')).catch(() => { }),
            this.store?.setAppConfigValue?.('pool_email_gmail_last_watch_at', String(this.lastGmailWatchAt)).catch(() => { })
        ]);
        this.scheduleScan(0);
        return data;
    }

    async maybeRenewGmailWatch(config = null) {
        const cfg = config || await this.reloadConfig();
        if (!cfg.enabled || cfg.masterMode !== 'gmail_api' || !cfg.gmailWatchTopic) {
            return { attempted: false, reason: 'not_configured' };
        }
        if (!cfg.gmailClientId || !cfg.gmailClientSecret || !cfg.gmailRefreshToken) {
            return { attempted: false, reason: 'missing_oauth' };
        }
        const now = Date.now();
        if (this.lastGmailWatchAttemptAt && now - this.lastGmailWatchAttemptAt < GMAIL_WATCH_RENEW_RETRY_MS) {
            return { attempted: false, reason: 'throttled' };
        }
        const expiration = Number(cfg.gmailWatchExpiration || 0);
        const needsRenew = !Number.isFinite(expiration) || expiration <= 0 || expiration - now <= GMAIL_WATCH_RENEW_BEFORE_MS;
        if (!needsRenew) {
            return { attempted: false, reason: 'fresh', expiration };
        }
        this.lastGmailWatchAttemptAt = now;
        try {
            const data = await this.renewGmailWatch({ config: cfg });
            this.log(`[mail-router] Gmail Watch renewed, expiration=${data.expiration || ''}`);
            return { attempted: true, data };
        } catch (error) {
            this.lastError = error.message || String(error);
            this.log(`[mail-router] Gmail Watch renew failed: ${this.lastError}`);
            return { attempted: true, error: this.lastError };
        }
    }

    rememberCode(email, code, meta = {}) {
        const target = normalizeEmail(email);
        if (!target || !code) {
            return;
        }
        const list = this.codeCache.get(target) || [];
        if (!list.some((item) => item.code === code && item.uid === meta.uid)) {
            list.unshift({
                code,
                uid: meta.uid || '',
                ts: Number(meta.ts || 0),
                receivedAtMs: Number(meta.receivedAtMs || 0),
                acceptedUntimed: Boolean(meta.acceptedUntimed),
                subject: meta.subject || '',
                source: meta.source || '',
                cachedAt: Date.now()
            });
        }
        this.codeCache.set(target, list.slice(0, 10));
    }

    findCodeItem(email, excludedCodes = new Set(), notBeforeMs = 0, options = {}) {
        const target = normalizeEmail(email);
        const excluded = buildExcludedCodeSet(excludedCodes);
        const floor = Number(notBeforeMs || 0);
        const source = String(options?.source || '').trim().toLowerCase();
        const knownUntimedCodes = buildExcludedCodeSet(options?.knownUntimedCodes || []);
        const currentUntimedAcceptedCodes = buildExcludedCodeSet(options?.currentUntimedAcceptedCodes || []);
        const allowSources = Array.isArray(options?.sources)
            ? new Set(options.sources.map((item) => String(item || '').trim().toLowerCase()).filter(Boolean))
            : null;
        const list = this.codeCache.get(target) || [];
        for (const item of list) {
            if (floor > 0 && Number(item.ts || 0) > 0 && Number(item.ts || 0) < floor) {
                continue;
            }
            if (floor > 0
                && String(item.source || '').trim().toLowerCase() === 'api'
                && !Number(item.receivedAtMs || 0)
                && !item.acceptedUntimed) {
                continue;
            }
            const itemSource = String(item.source || '').trim().toLowerCase();
            if (floor > 0
                && itemSource === 'api'
                && item.acceptedUntimed
                && knownUntimedCodes.has(String(item.code || ''))
                && !currentUntimedAcceptedCodes.has(String(item.code || ''))) {
                continue;
            }
            if (source && itemSource !== source) {
                continue;
            }
            if (allowSources && !allowSources.has(itemSource)) {
                continue;
            }
            if (!excluded.has(String(item.code || ''))) {
                return item;
            }
        }
        return null;
    }

    findCode(email, excludedCodes = new Set(), notBeforeMs = 0, options = {}) {
        return this.findCodeItem(email, excludedCodes, notBeforeMs, options)?.code || '';
    }

    async waitForOtp({ email, excludeCodes, timeoutMs = 120000, notBeforeMs = 0, apiUrl = '', preferImap = false } = {}) {
        const target = normalizeEmail(email);
        if (!target) {
            throw new Error('missing target email');
        }
        await this.reloadConfig();
        const deadline = Date.now() + Math.max(1000, Math.min(180000, Number(timeoutMs) || 120000));
        const startedAt = Date.now();
        this.activeTargets.set(target, deadline + 60000);
        const hasApiTarget = this.registerApiTarget(target, apiUrl, deadline + 60000, {
            notBeforeMs,
            excludeCodes
        });
        this.scheduleScan(250);
        const masterSources = this.config?.masterMode === 'gmail_api' ? ['gmail'] : ['imap'];
        const masterPreferred = Boolean(preferImap && this.config?.enabled && (
            this.config?.masterMode === 'gmail_api'
                ? this.config?.gmailRefreshToken
                : (this.config?.user && this.config?.password)
        ));
        const apiFallbackDelayMs = Math.max(0, Math.min(300000, Number(process.env.MAIL_ROUTER_API_FALLBACK_DELAY_MS || 180000) || 180000));

        while (Date.now() < deadline) {
            this.pruneTargets();
            const apiTarget = this.activeApiTargets.get(target) || {};
            const apiFreshnessOptions = {
                knownUntimedCodes: apiTarget.knownUntimedCodes || [],
                currentUntimedAcceptedCodes: apiTarget.currentUntimedAcceptedCodes || []
            };
            const masterItem = this.findCodeItem(target, excludeCodes, notBeforeMs, {
                sources: masterSources,
                ...apiFreshnessOptions
            });
            const item = masterItem || (
                masterPreferred && Date.now() - startedAt < apiFallbackDelayMs
                    ? null
                    : this.findCodeItem(target, excludeCodes, notBeforeMs, apiFreshnessOptions)
            );
            if (item?.code) {
                return {
                    code: item.code,
                    source: item.source === 'api'
                        ? 'mail-router-api-cache'
                        : item.source === 'imap'
                            ? 'mail-router-imap-cache'
                            : item.source === 'gmail'
                                ? 'mail-router-gmail-cache'
                            : hasApiTarget ? 'mail-router-cache' : 'mail-router-cache'
                };
            }
            if (hasApiTarget) {
                this.kickApiPolling(target, 0);
            }
            await new Promise((resolve) => setTimeout(resolve, 1000));
        }
        return { code: '', source: 'mail-router-timeout', lastError: this.lastError };
    }

    async scanOnce() {
        if (this.scanInFlight) {
            return this.scanInFlight;
        }
        this.scanInFlight = this._scanOnce()
            .catch(async (error) => {
                this.lastError = error.message || String(error);
                await this.disconnect();
                throw error;
            })
            .finally(() => {
                this.scanInFlight = null;
            });
        return this.scanInFlight;
    }

    async scanGmailOnce({ config, targets, preScanEnabled, hasActiveTargets }) {
        if (!config.gmailClientId || !config.gmailClientSecret || !config.gmailRefreshToken) {
            this.lastScanAt = Date.now();
            this.lastError = 'Gmail API 主路由缺少 OAuth 凭证';
            return;
        }
        const list = await this.gmailRequest(config, 'get', '/messages', {
            params: {
                maxResults: config.latestN,
                q: config.gmailQuery || 'newer_than:7d',
                includeSpamTrash: config.gmailIncludeSpamTrash ? 'true' : 'false'
            }
        });
        const messages = Array.isArray(list.messages) ? list.messages : [];
        const activeTargetList = [...targets];
        const masterEmail = normalizeEmail(config.gmailUser || '');

        for (const item of messages.slice().reverse()) {
            const id = String(item?.id || '').trim();
            if (!id || this.gmailProcessedMessageIds.has(id)) {
                continue;
            }

            let full;
            try {
                full = await this.gmailRequest(config, 'get', `/messages/${encodeURIComponent(id)}`, {
                    params: { format: 'raw' }
                });
            } catch (error) {
                this.lastError = error.message || String(error);
                continue;
            }

            let parsed;
            let rawBuffer;
            try {
                rawBuffer = decodeBase64Url(full.raw || '');
                parsed = await simpleParser(rawBuffer);
            } catch (_) {
                this.rememberGmailProcessedMessageId(id);
                continue;
            }

            const rawText = rawBuffer.toString('utf8');
            const rawHeaders = rawText.split(/\r?\n\r?\n/, 1)[0] || '';
            const recipients = collectRecipientEmails(parsed, rawHeaders, null);
            let matchedTargets = activeTargetList.filter((target) => recipients.has(target));
            if (matchedTargets.length === 0 && preScanEnabled) {
                matchedTargets = [...recipients].filter((target) => target && target !== masterEmail);
            }
            if (matchedTargets.length === 0 && preScanEnabled) {
                const directRecipients = collectDirectRecipientEmails(parsed, rawHeaders, null);
                matchedTargets = [...directRecipients].filter((target) => target && target !== masterEmail);
            }
            if (matchedTargets.length === 0) {
                this.rememberGmailProcessedMessageId(id);
                continue;
            }

            const subject = parsed.subject || '';
            const bodyText = [parsed.text || '', stripHtml(parsed.html || '')].join('\n');
            if (!looksLikeOpenAiVerification(subject, bodyText)) {
                this.rememberGmailProcessedMessageId(id);
                continue;
            }

            const ts = Number(full.internalDate || 0) || new Date(parsed.date || Date.now()).getTime() || Date.now();
            const codes = extractSixDigitCodes(`${subject}\n${bodyText}`);
            for (const target of matchedTargets) {
                for (const code of codes) {
                    this.rememberCode(target, code, { uid: `gmail:${id}`, ts, subject, source: 'gmail' });
                }
            }
            this.rememberGmailProcessedMessageId(id);
        }

        this.lastGmailScanAt = Date.now();
        this.lastScanAt = this.lastGmailScanAt;
        if (!hasActiveTargets) {
            this.lastPreScanAt = Date.now();
        }
        this.lastError = '';
    }

    async _scanOnce() {
        this.pruneTargets();
        const targets = new Set(this.activeTargets.keys());
        const preScanEnabled = String(process.env.MAIL_ROUTER_PRESCAN_ENABLED || '1').trim() !== '0';
        const preScanIntervalMs = Math.max(3000, Math.min(120000, Number(process.env.MAIL_ROUTER_PRESCAN_INTERVAL_MS || 5000) || 5000));
        const hasActiveTargets = targets.size > 0;
        const config = await this.reloadConfig();
        if (config.enabled && config.masterMode === 'gmail_api') {
            await this.maybeRenewGmailWatch(config);
        }
        if (!hasActiveTargets && (!preScanEnabled || Date.now() - this.lastPreScanAt < preScanIntervalMs)) {
            this.lastScanAt = Date.now();
            return;
        }

        if (!config.enabled) {
            this.lastScanAt = Date.now();
            return;
        }
        if (config.masterMode === 'gmail_api') {
            await this.scanGmailOnce({ config, targets, preScanEnabled, hasActiveTargets });
            return;
        }
        if (!config.user || !config.password) {
            this.lastScanAt = Date.now();
            return;
        }

        const client = await this.ensureClient();
        const lock = await client.getMailboxLock(config.folder);
        try {
            const exists = await refreshMailboxMessageCount(client, config.folder);
            if (!exists) {
                this.lastScanAt = Date.now();
                if (!hasActiveTargets) {
                    this.lastPreScanAt = Date.now();
                }
                return;
            }
            const span = Math.min(config.latestN, exists);
            const startSeq = Math.max(1, exists - span + 1);
            const candidates = [];

            for await (const msg of client.fetch(`${startSeq}:${exists}`, {
                uid: true,
                envelope: true,
                internalDate: true,
                headers: true
            })) {
                const rawHeaders = Buffer.isBuffer(msg.headers) ? msg.headers.toString('utf8') : String(msg.headers || '');
                let parsedHeaders = {};
                try {
                    parsedHeaders = await simpleParser(rawHeaders);
                } catch (_) {
                    parsedHeaders = {};
                }
                const recipients = collectRecipientEmails(parsedHeaders, rawHeaders, msg.envelope);
                let matchedTargets = [...targets].filter((target) => recipients.has(target));
                if (matchedTargets.length === 0 && preScanEnabled) {
                    const masterEmail = normalizeEmail(config.user);
                    matchedTargets = [...recipients].filter((target) => target && target !== masterEmail);
                }
                if (matchedTargets.length === 0 && preScanEnabled) {
                    const directRecipients = collectDirectRecipientEmails(parsedHeaders, rawHeaders, msg.envelope);
                    const masterEmail = normalizeEmail(config.user);
                    matchedTargets = [...directRecipients].filter((target) => target && target !== masterEmail);
                }
                if (matchedTargets.length === 0) {
                    continue;
                }

                const uid = String(msg.uid || '');
                const ts = messageTimestampMs(msg);
                const targetsToFetch = matchedTargets.filter((target) => !this.checkedUidTargets.has(`${uid}:${target}`));
                if (targetsToFetch.length === 0) {
                    continue;
                }
                candidates.push({
                    uid,
                    ts,
                    envelopeSubject: msg.envelope?.subject || '',
                    targets: targetsToFetch
                });
            }

            for (const candidate of candidates) {
                let full;
                try {
                    full = await client.fetchOne(candidate.uid, { uid: true, source: true }, { uid: true });
                } catch (error) {
                    this.lastError = error.message || String(error);
                    continue;
                }
                const source = full?.source;
                if (!source) {
                    continue;
                }
                let parsed;
                try {
                    parsed = await simpleParser(source);
                } catch (_) {
                    continue;
                }
                const subject = parsed.subject || candidate.envelopeSubject || '';
                const bodyText = [parsed.text || '', stripHtml(parsed.html || '')].join('\n');
                if (!looksLikeOpenAiVerification(subject, bodyText)) {
                    for (const target of candidate.targets) {
                        this.checkedUidTargets.add(`${candidate.uid}:${target}`);
                    }
                    continue;
                }
                const codes = extractSixDigitCodes(`${subject}\n${bodyText}`);
                for (const target of candidate.targets) {
                    this.checkedUidTargets.add(`${candidate.uid}:${target}`);
                    for (const code of codes) {
                        this.rememberCode(target, code, { uid: candidate.uid, ts: candidate.ts, subject, source: 'imap' });
                    }
                }
            }
            this.lastScanAt = Date.now();
            if (!hasActiveTargets) {
                this.lastPreScanAt = Date.now();
            }
            this.lastError = '';
        } finally {
            lock.release();
        }
    }
}

module.exports = {
    MailRouter,
    buildExcludedCodeSet,
    parseEmailApiTimestampMs,
    extractEmailApiCodeItems
};
