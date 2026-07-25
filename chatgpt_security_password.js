#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { chromium } = require('playwright');

function argValue(name, fallback = '') {
    const idx = process.argv.indexOf(name);
    if (idx >= 0 && idx + 1 < process.argv.length) return process.argv[idx + 1];
    return fallback;
}

function loadJson(file) {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function writeJson(file, payload) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(payload, null, 2), 'utf8');
}

function maskEmail(email = '') {
    const [local, domain = ''] = String(email || '').split('@');
    if (!domain) return '***';
    return `${local.slice(0, 2)}***${local.slice(-2)}@${domain}`;
}

function redact(text, cfg = {}) {
    let value = String(text || '');
    if (cfg.email) value = value.replaceAll(cfg.email, maskEmail(cfg.email));
    if (cfg.password) value = value.replaceAll(cfg.password, '[PASSWORD]');
    if (cfg.mfaTotpSecret) value = value.replaceAll(cfg.mfaTotpSecret, '[MFA_SECRET]');
    if (cfg.codeUrl) value = value.replaceAll(cfg.codeUrl, '[CODE_URL]');
    if (cfg.proxyUrl) value = value.replaceAll(cfg.proxyUrl, '[PROXY]');
    value = value.replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@');
    value = value.replace(/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[JWT]');
    value = value.replace(/([?&](?:token|s|uid|key|secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]');
    return value;
}

function log(message, cfg = {}) {
    console.log(redact(message, cfg));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeTotpSecret(secret = '') {
    return String(secret || '').replace(/[^A-Z2-7=]/gi, '').toUpperCase().replace(/=+$/g, '');
}

function playwrightProxyFromUrl(proxyUrl = '') {
    const raw = String(proxyUrl || '').trim();
    if (!raw || raw.toLowerCase() === 'direct') return null;
    try {
        const parsed = new URL(raw);
        if (parsed.protocol === 'socks5h:') parsed.protocol = 'socks5:';
        const username = parsed.username ? decodeURIComponent(parsed.username) : '';
        const password = parsed.password ? decodeURIComponent(parsed.password) : '';
        parsed.username = '';
        parsed.password = '';
        const proxy = { server: parsed.toString() };
        if (username) proxy.username = username;
        if (password) proxy.password = password;
        return proxy;
    } catch (_) {
        return { server: raw };
    }
}

function base32Decode(secret = '') {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = normalizeTotpSecret(secret);
    let bits = '';
    for (const ch of clean) {
        const idx = alphabet.indexOf(ch);
        if (idx < 0) continue;
        bits += idx.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(parseInt(bits.slice(i, i + 8), 2));
    }
    return Buffer.from(bytes);
}

function totpSecondsRemaining(step = 30) {
    const now = Math.floor(Date.now() / 1000);
    return step - (now % step);
}

async function generateTotpCode(secret, cfg = {}) {
    const normalized = normalizeTotpSecret(secret);
    if (!normalized) throw new Error('MFA_TOTP_SECRET_EMPTY');
    const remaining = totpSecondsRemaining(30);
    if (remaining <= 2) {
        log(`TOTP 即将轮换，等待 ${remaining + 1}s 后再生成。`, cfg);
        await sleep((remaining + 1) * 1000);
    }
    const counter = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const msg = Buffer.alloc(8);
    msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
    msg.writeUInt32BE(counter >>> 0, 4);
    const hmac = crypto.createHmac('sha1', base32Decode(normalized)).update(msg).digest();
    const offset = hmac[hmac.length - 1] & 0xf;
    const code = ((hmac[offset] & 0x7f) << 24)
        | ((hmac[offset + 1] & 0xff) << 16)
        | ((hmac[offset + 2] & 0xff) << 8)
        | (hmac[offset + 3] & 0xff);
    return String(code % 1000000).padStart(6, '0');
}

function looksLikeMfaPrompt(text = '') {
    const value = String(text || '');
    return /authenticator|authentication app|verification app|one[-\s]?time password application|preferred one[-\s]?time password|password application|two[-\s]?factor|multi[-\s]?factor|mfa|2fa|totp|身份验证器|认证器|验证器|两步|二步|双重|多重/i.test(value)
        && !/email|e-mail|mailbox|temporary verification code sent|sent.*code.*email|enter the verification code we just sent|didn['’]?t receive an email|邮箱|邮件|收件箱/i.test(value);
}

function isMfaTotpChallenge(page, text = '') {
    const url = String(page?.url?.() || '');
    if (/\/mfa-challenge\/email-otp/i.test(url)) {
        return false;
    }
    if (/\/mfa-challenge/i.test(url) && !/email|e-mail/i.test(String(text || ''))) {
        return true;
    }
    return looksLikeMfaPrompt(text);
}

function fetchText(url, timeoutMs = 25000, redirectCount = 0) {
    const target = String(url || '').trim();
    if (!target) return Promise.reject(new Error('empty url'));
    if (redirectCount > 8) return Promise.reject(new Error('too many redirects'));
    return new Promise((resolve, reject) => {
        let parsed;
        try {
            parsed = new URL(target);
        } catch (error) {
            reject(new Error(`invalid url: ${target}`));
            return;
        }
        const lib = parsed.protocol === 'https:' ? https : http;
        const req = lib.request(parsed, {
            method: 'GET',
            headers: {
                accept: 'application/json,text/plain,*/*',
                'user-agent': 'Mozilla/5.0',
            },
            timeout: timeoutMs,
        }, (res) => {
            const statusCode = Number(res.statusCode || 0);
            const location = String(res.headers.location || '').trim();
            if ([301, 302, 303, 307, 308].includes(statusCode) && location) {
                // hidemail / 部分邮箱网关会把 http 地址 301 到 https；不跟随会把 nginx HTML 当“暂无验证码”。
                res.resume();
                let nextUrl = '';
                try {
                    nextUrl = new URL(location, parsed).toString();
                } catch (_) {
                    reject(new Error(`bad redirect location: ${location}`));
                    return;
                }
                fetchText(nextUrl, timeoutMs, redirectCount + 1).then(resolve, reject);
                return;
            }
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
                const body = Buffer.concat(chunks).toString('utf8');
                if (statusCode >= 400) {
                    const err = new Error(`HTTP ${statusCode}: ${body.slice(0, 180)}`);
                    err.statusCode = statusCode;
                    err.body = body;
                    reject(err);
                    return;
                }
                resolve(body);
            });
        });
        req.on('timeout', () => {
            req.destroy(new Error('fetch timeout'));
        });
        req.on('error', reject);
        req.end();
    });
}

function fetchBufferDirect(url, options = {}, redirectCount = 0) {
    const target = String(url || '').trim();
    if (!target) return Promise.reject(new Error('empty url'));
    if (redirectCount > 8) return Promise.reject(new Error('too many redirects'));
    return new Promise((resolve, reject) => {
        let parsed;
        try {
            parsed = new URL(target);
        } catch (error) {
            reject(new Error(`invalid url: ${target}`));
            return;
        }
        const lib = parsed.protocol === 'https:' ? https : http;
        const req = lib.request(parsed, {
            method: 'GET',
            headers: {
                accept: String(options.accept || '*/*'),
                'accept-encoding': 'identity',
                'user-agent': String(options.userAgent || 'Mozilla/5.0'),
                referer: String(options.referer || `${parsed.protocol}//${parsed.host}/`),
            },
            timeout: Number(options.timeoutMs || 60000),
        }, (res) => {
            const statusCode = Number(res.statusCode || 0);
            const location = String(res.headers.location || '').trim();
            if ([301, 302, 303, 307, 308].includes(statusCode) && location) {
                res.resume();
                let nextUrl = '';
                try {
                    nextUrl = new URL(location, parsed).toString();
                } catch (_) {
                    reject(new Error(`bad redirect location: ${location}`));
                    return;
                }
                fetchBufferDirect(nextUrl, options, redirectCount + 1).then(resolve, reject);
                return;
            }
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
                resolve({
                    status: statusCode || 200,
                    headers: res.headers || {},
                    body: Buffer.concat(chunks),
                    url: target,
                });
            });
        });
        req.on('timeout', () => req.destroy(new Error('asset fetch timeout')));
        req.on('error', reject);
        req.end();
    });
}

function shouldDirectFetchStaticAsset(request) {
    let parsed;
    try {
        parsed = new URL(request.url());
    } catch (_) {
        return false;
    }
    const host = String(parsed.hostname || '').toLowerCase();
    const pathname = String(parsed.pathname || '');
    const type = String(request.resourceType?.() || '').toLowerCase();
    if (host === 'chatgpt.com' && pathname.startsWith('/cdn/assets/')) {
        return ['script', 'stylesheet', 'font', 'image'].includes(type) || /\.(?:js|css|woff2?|png|svg|ico)(?:$|\?)/i.test(pathname);
    }
    if (host === 'auth.openai.com' && !pathname.startsWith('/api/')) {
        return ['script', 'stylesheet', 'font', 'image'].includes(type) || /\.(?:js|css|woff2?|png|svg|ico)(?:$|\?)/i.test(pathname);
    }
    if (host === 'auth-cdn.oaistatic.com' || host === 'cdn.oaistatic.com') {
        return ['script', 'stylesheet', 'font', 'image'].includes(type) || /\.(?:js|css|woff2?|png|svg|ico)(?:$|\?)/i.test(pathname);
    }
    return false;
}

async function installDirectStaticAssetRoutes(context, cfg = {}) {
    if (/^(0|false|no|off)$/i.test(String(process.env.PPLUS_DIRECT_STATIC_ASSETS || '1').trim())) {
        return;
    }
    await context.route('**/*', async (route) => {
        const request = route.request();
        if (!shouldDirectFetchStaticAsset(request)) {
            await route.continue();
            return;
        }
        const url = request.url();
        let referer = 'https://chatgpt.com/';
        try {
            const host = new URL(url).hostname;
            referer = host === 'auth.openai.com' || /oaistatic\.com$/i.test(host) ? 'https://auth.openai.com/' : 'https://chatgpt.com/';
        } catch (_) { /* keep default */ }
        try {
            const asset = await fetchBufferDirect(url, { referer, timeoutMs: 60000, userAgent: cfg.userAgent || 'Mozilla/5.0' });
            if (Number(asset.status || 0) >= 400) {
                throw new Error(`asset HTTP ${asset.status}`);
            }
            const headers = {
                'access-control-allow-origin': '*',
                'cache-control': String(asset.headers['cache-control'] || 'public, max-age=31536000'),
            };
            if (asset.headers['content-type']) headers['content-type'] = String(asset.headers['content-type']);
            await route.fulfill({ status: asset.status, headers, body: asset.body });
        } catch (error) {
            log(`静态资源直连失败，回退代理加载：${url} ${error.message || error}`, cfg);
            await route.continue();
        }
    });
    log('已启用 ChatGPT/Auth 静态资源直连加载；主站/API 仍使用当前账号代理。', cfg);
}

function authNetworkLogUrl(raw = '') {
    try {
        const parsed = new URL(String(raw || ''));
        return `${parsed.origin}${parsed.pathname}`;
    } catch (_) {
        return String(raw || '').split('?')[0];
    }
}

function shouldLogAuthNetwork(raw = '', method = '') {
    let parsed;
    try {
        parsed = new URL(String(raw || ''));
    } catch (_) {
        return false;
    }
    const host = String(parsed.hostname || '').toLowerCase();
    const pathname = String(parsed.pathname || '');
    if (host !== 'auth.openai.com') return false;
    if (/\/api\/accounts\//i.test(pathname)) return true;
    if (/\/reset-password\//i.test(pathname)) return true;
    if (/\/email-verification\b/i.test(pathname)) return true;
    if (/\/mfa-challenge\b/i.test(pathname)) return true;
    return String(method || '').toUpperCase() !== 'GET' && /\/(password|mfa|email-otp|authorize)\b/i.test(pathname);
}

function installPageNetworkDebug(page, cfg = {}) {
    if (/^(0|false|no|off)$/i.test(String(process.env.PPLUS_AUTH_NETWORK_DEBUG || '1').trim())) return;
    page.on('request', (request) => {
        try {
            const method = String(request.method?.() || 'GET').toUpperCase();
            const url = request.url();
            if (!shouldLogAuthNetwork(url, method)) return;
            if (String(new URL(url).pathname || '').toLowerCase().includes('/api/accounts/password/add') && method === 'POST') {
                cfg.passwordAddRequestSeen = true;
                cfg.passwordAddRequestCount = Number(cfg.passwordAddRequestCount || 0) + 1;
                cfg.passwordAddRequestAt = Date.now();
                cfg.passwordAddLastError = '';
            }
            if (method === 'GET' && !/reset-password|email-verification|mfa-challenge/i.test(url)) return;
            log(`[Auth网络] --> ${method} ${authNetworkLogUrl(url)}`, cfg);
        } catch (_) { /* ignore debug */ }
    });
    page.on('response', (response) => {
        try {
            const request = response.request();
            const method = String(request.method?.() || 'GET').toUpperCase();
            const url = response.url();
            if (!shouldLogAuthNetwork(url, method)) return;
            if (String(new URL(url).pathname || '').toLowerCase().includes('/api/accounts/password/add') && method === 'POST') {
                cfg.passwordAddLastStatus = Number(response.status() || 0);
                cfg.passwordAddLastAt = Date.now();
            }
            log(`[Auth网络] <-- ${response.status()} ${method} ${authNetworkLogUrl(url)}`, cfg);
        } catch (_) { /* ignore debug */ }
    });
    page.on('requestfailed', (request) => {
        try {
            const method = String(request.method?.() || 'GET').toUpperCase();
            const url = request.url();
            if (!shouldLogAuthNetwork(url, method)) return;
            const failure = request.failure?.();
            if (String(new URL(url).pathname || '').toLowerCase().includes('/api/accounts/password/add') && method === 'POST') {
                cfg.passwordAddLastError = failure?.errorText || 'requestfailed';
                cfg.passwordAddLastAt = Date.now();
            }
            log(`[Auth网络] xx ${method} ${authNetworkLogUrl(url)} ${failure?.errorText || 'requestfailed'}`, cfg);
        } catch (_) { /* ignore debug */ }
    });
}

function buildSmsbowerSetStatusUrl(codeUrl, status = 5) {
    if (/^(0|false|no|off)$/i.test(String(process.env.PPLUS_SMSBOWER_AUTO_SET_STATUS || '1').trim())) {
        return '';
    }
    try {
        const url = new URL(String(codeUrl || '').trim());
        if (!/(^|\.)smsbower\./i.test(url.hostname || '')) {
            return '';
        }
        if (/getCodeBySignature/i.test(url.pathname || '')) {
            if (!url.searchParams.get('s')) {
                return '';
            }
            const nextUrl = new URL('/api/mail/setStatusBySignature', `${url.protocol}//${url.host}`);
            for (const [key, value] of url.searchParams.entries()) {
                if (String(key).toLowerCase() !== 'status') {
                    nextUrl.searchParams.append(key, value);
                }
            }
            nextUrl.searchParams.set('status', String(status));
            return nextUrl.toString();
        }
        const apiKey = url.searchParams.get('api_key') || url.searchParams.get('key') || '';
        const mailId = url.searchParams.get('mailId') || url.searchParams.get('mail_id') || url.searchParams.get('id') || '';
        if (!apiKey || !mailId) {
            return '';
        }
        const nextUrl = new URL('/api/mail/setStatus', `${url.protocol}//${url.host}`);
        nextUrl.searchParams.set('api_key', apiKey);
        nextUrl.searchParams.set('id', mailId);
        nextUrl.searchParams.set('status', String(status));
        return nextUrl.toString();
    } catch (_) {
        return '';
    }
}

async function markSmsbowerWaitingNextCode(codeUrl, cfg = {}) {
    const statusUrl = buildSmsbowerSetStatusUrl(codeUrl, 5);
    if (!statusUrl) return 'skipped';
    try {
        const text = await fetchText(statusUrl, 8000);
        if (/Maximum\s+number\s+of\s+codes\s+reached|最多.*验证码|代碼.*上限|code.*limit/i.test(text || '')) {
            log('SMSBower 当前 mailId 已达到可收验证码次数上限，无法再切换等待下一封。', cfg);
            return 'max';
        }
        let ok = false;
        try {
            const data = JSON.parse(text || '{}');
            ok = Number(data.status || 0) === 1 || data.success === true;
        } catch (_) {
            ok = /success|status["']?\s*[:=]\s*1/i.test(text || '');
        }
        if (ok) {
            log('SMSBower 已切换为等待下一封邮件。', cfg);
            return 'ok';
        } else {
            log(`SMSBower 切换等待下一封未确认: ${String(text || '').slice(0, 160)}`, cfg);
            return 'bad';
        }
    } catch (error) {
        log(`SMSBower 切换等待下一封失败: ${error.message}`, cfg);
        return 'error';
    }
}

function collectSixCodes(value, out = []) {
    if (value == null) return out;
    if (typeof value === 'object') {
        if (Array.isArray(value)) {
            value.forEach((item) => collectSixCodes(item, out));
        } else {
            for (const [key, item] of Object.entries(value)) {
                const keyText = String(key || '').toLowerCase();
                if (['code', 'otp', 'verification_code', 'verifycode', 'email_code', 'data', 'body', 'text', 'message'].includes(keyText)) {
                    collectSixCodes(item, out);
                } else if (typeof item === 'object') {
                    collectSixCodes(item, out);
                }
            }
        }
        return out;
    }
    const text = String(value || '');
    const patterns = [
        /"?(?:code|otp|verification_code|verifyCode|email_code|data)"?\s*:\s*"?(\d{6})"?/gi,
        /\b(\d{6})\b/g,
    ];
    for (const pattern of patterns) {
        let match;
        while ((match = pattern.exec(text))) {
            if (match[1]) out.push(match[1]);
        }
    }
    return out;
}

function extractCodes(raw) {
    const text = String(raw || '');
    const htmlCodes = extractCodesFromHtml(text);
    if (htmlCodes.length) return htmlCodes;
    const codes = [];
    try {
        collectSixCodes(JSON.parse(text), codes);
    } catch (_) {
        collectSixCodes(stripNoiseForCodeSearch(text), codes);
    }
    return Array.from(new Set(codes));
}

function stripNoiseForCodeSearch(raw = '') {
    return String(raw || '')
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
        .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ');
}

function decodeHtmlEntities(raw = '') {
    return String(raw || '')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;/g, "'")
        .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
        .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(parseInt(dec, 10)));
}

function collectCodeRegex(text = '', out = []) {
    const value = String(text || '');
    for (const pattern of [
        /验证码候选[^0-9]{0,80}(\d{6})/gi,
        /(?:temporary|verification|login|security)\s+(?:code|otp)[^0-9]{0,120}(\d{6})/gi,
        /enter\s+(?:this\s+)?(?:temporary\s+)?(?:verification\s+)?code[^0-9]{0,120}(\d{6})/gi,
        /(?<![#A-Za-z0-9])(\d{6})(?![A-Za-z0-9])/g,
    ]) {
        let match;
        while ((match = pattern.exec(value))) {
            if (match[1]) out.push(match[1]);
        }
    }
    return out;
}

function extractCodesFromHtml(raw = '') {
    const text = String(raw || '');
    if (!/<(?:html|body|pre|code|style|script)\b/i.test(text)) return [];
    const out = [];
    const withoutNoise = stripNoiseForCodeSearch(text);
    for (const match of withoutNoise.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi)) {
        collectCodeRegex(decodeHtmlEntities(match[1].replace(/<[^>]+>/g, ' ')), out);
    }
    for (const match of withoutNoise.matchAll(/验证码候选[\s\S]{0,240}?<code\b[^>]*>([\s\S]*?)<\/code>/gi)) {
        collectCodeRegex(decodeHtmlEntities(match[1].replace(/<[^>]+>/g, ' ')), out);
    }
    if (!out.length) {
        const bodyMatch = withoutNoise.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
        const body = bodyMatch ? bodyMatch[1] : withoutNoise;
        collectCodeRegex(decodeHtmlEntities(body.replace(/<[^>]+>/g, ' ')), out);
    }
    return Array.from(new Set(out));
}

async function fetchLatestCodes(codeUrl, cfg) {
    if (!codeUrl) return [];
    try {
        const text = await fetchText(codeUrl, 25000);
        return extractCodes(text);
    } catch (error) {
        log(`取码接口当前不可用: ${error.message}`, cfg);
        return [];
    }
}

function mailSnapshot(raw) {
    const value = {
        raw: String(raw || ''),
        signature: '',
        receivedAt: '',
        subject: '',
        codes: [],
    };
    value.codes = extractCodes(value.raw);
    try {
        const parsed = JSON.parse(value.raw);
        value.receivedAt = String(parsed.received_at || parsed.receivedAt || parsed.date || parsed.created_at || parsed.createdAt || '');
        value.subject = String(parsed.subject || '');
        const body = String(parsed.body || parsed.text || parsed.message || parsed.data || '').slice(0, 1200);
        value.signature = JSON.stringify({
            receivedAt: value.receivedAt,
            subject: value.subject,
            body,
            codes: value.codes,
        });
    } catch (_) {
        value.signature = value.raw.slice(0, 2000);
    }
    return value;
}

async function fetchLatestSnapshot(codeUrl, cfg) {
    if (!codeUrl) return mailSnapshot('');
    try {
        const text = await fetchText(codeUrl, 25000);
        return mailSnapshot(text);
    } catch (error) {
        log(`取码接口当前不可用: ${error.message}`, cfg);
        return mailSnapshot('');
    }
}

function recordUsedEmailCode(cfg, code) {
    const value = String(code || '').trim();
    if (!/^\d{6}$/.test(value)) return;
    if (!Array.isArray(cfg.usedEmailCodes)) cfg.usedEmailCodes = [];
    if (!cfg.usedEmailCodes.includes(value)) {
        cfg.usedEmailCodes.push(value);
        log(`记录添加密码阶段已使用邮箱验证码 ${value}`, cfg);
    }
}

async function waitForNewCode(codeUrl, blockedCodes, blockedSignatures, timeoutMs, intervalMs, cfg) {
    const deadline = Date.now() + timeoutMs;
    let lastHint = '';
    let lastSmsbowerPokeAt = 0;
    while (Date.now() < deadline) {
        try {
            const text = await fetchText(codeUrl, 25000);
            const snap = mailSnapshot(text);
            const codes = snap.codes;
            const code = codes.find((item) => !blockedCodes.has(item));
            if (code) {
                log('添加密码验证码获取成功', cfg);
                if (snap.signature) blockedSignatures.add(snap.signature);
                await markSmsbowerWaitingNextCode(codeUrl, cfg);
                return code;
            }
            if (codes.length && snap.signature && !blockedSignatures.has(snap.signature)) {
                log(`添加密码验证码获取成功：新邮件验证码数字与旧码相同 ${codes[0]}${snap.receivedAt ? ` received_at=${snap.receivedAt}` : ''}`, cfg);
                blockedSignatures.add(snap.signature);
                await markSmsbowerWaitingNextCode(codeUrl, cfg);
                return codes[0];
            }
            const hint = codes.length ? `只取到旧验证码 ${codes.join(',')}${snap.receivedAt ? ` received_at=${snap.receivedAt}` : ''}` : `暂无验证码: ${text.slice(0, 160)}`;
            if (hint !== lastHint) {
                log(hint, cfg);
                lastHint = hint;
            }
            if (codes.length && Date.now() - lastSmsbowerPokeAt >= 10000) {
                lastSmsbowerPokeAt = Date.now();
                const markResult = await markSmsbowerWaitingNextCode(codeUrl, cfg);
                if (markResult === 'max') {
                    throw new Error('SMSBOWER_CODE_LIMIT_REACHED');
                }
            }
        } catch (error) {
            if (/SMSBOWER_CODE_LIMIT_REACHED/.test(error.message || '')) {
                throw error;
            }
            const hint = `取码接口等待中: ${error.message}`;
            if (hint !== lastHint) {
                log(hint, cfg);
                lastHint = hint;
            }
        }
        await sleep(intervalMs);
    }
    throw new Error('ADD_PASSWORD_OTP_TIMEOUT');
}

async function visibleText(page) {
    try {
        return await page.locator('body').innerText({ timeout: 1500 });
    } catch (_) {
        return '';
    }
}

async function blockedPageReason(page, text = '') {
    let title = '';
    let url = '';
    let html = '';
    try { title = await page.title(); } catch (_) { }
    try { url = page.url(); } catch (_) { }
    try { html = await page.locator('body').evaluate((el) => String(el && (el.innerText || el.textContent || el.outerHTML) || '').slice(0, 2000), { timeout: 1200 }); } catch (_) { }
    const merged = `${url}
${title}
${text || ''}
${html}`;
    if (/__cf_chl|cf_chl|challenge-error-text|enable javascript and cookies to continue|verification successful\.\s*waiting for chatgpt\.com to respond|just a moment|cloudflare/i.test(merged)) {
        const compact = merged.replace(/\s+/g, ' ').trim().slice(0, 320);
        return compact || 'cloudflare_or_security_challenge';
    }
    return '';
}

async function throwIfBlockedPage(page, cfg, stage = 'page') {
    const text = await visibleText(page).catch(() => '');
    const reason = await blockedPageReason(page, text);
    if (reason) {
        log(`添加密码阶段命中 Cloudflare/安全验证页面（${stage}）：${reason}`, cfg);
        throw new Error(`ADD_PASSWORD_CHALLENGE_BLOCKED ${stage} ${reason}`);
    }
    return text;
}

async function hardTimeout(promise, timeoutMs, label = 'timeout') {
    let timer;
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(label)), timeoutMs);
    });
    // 给原 promise 挂 catch，避免 Promise.race 超时返回后原 promise 再 reject 造成未处理异常。
    promise.catch(() => { });
    try {
        return await Promise.race([promise, timeout]);
    } finally {
        clearTimeout(timer);
    }
}

async function clickLocatorFast(page, item, timeoutMs = 1500) {
    const budget = Math.max(800, Number(timeoutMs || 1500));
    try {
        await hardTimeout(item.scrollIntoViewIfNeeded({ timeout: Math.min(1000, budget) }), Math.min(1200, budget), 'scroll timeout');
    } catch (_) { }
    const box = await hardTimeout(item.boundingBox(), Math.min(1200, budget), 'boundingBox timeout').catch(() => null);
    if (box && box.width > 0 && box.height > 0) {
        await hardTimeout(page.mouse.click(box.x + box.width / 2, box.y + box.height / 2), budget, 'mouse click timeout');
        return true;
    }
    await hardTimeout(item.dispatchEvent('click'), budget, 'dispatch click timeout');
    return true;
}

async function clickByText(page, regex, timeoutMs = 1500) {
    const candidates = [
        page.getByRole('button', { name: regex }),
        page.getByText(regex).locator('xpath=ancestor-or-self::button[1]'),
        page.locator('button').filter({ hasText: regex }),
        page.locator('[role="button"]').filter({ hasText: regex }),
        page.locator('a').filter({ hasText: regex }),
    ];
    for (const loc of candidates) {
        try {
            const count = await hardTimeout(loc.count(), Math.min(1000, timeoutMs), 'count timeout');
            for (let i = 0; i < Math.min(count, 6); i += 1) {
                const item = loc.nth(i);
                if (await item.isVisible({ timeout: 300 }).catch(() => false)) {
                    await clickLocatorFast(page, item, timeoutMs);
                    return true;
                }
            }
        } catch (_) { }
    }
    return false;
}

async function clickButtonNearLabel(page, labelRegex, buttonRegex, cfg, timeoutMs = 2500) {
    const clicked = await page.evaluate(({ labelSource, labelFlags, buttonSource, buttonFlags }) => {
        const labelRe = new RegExp(labelSource, labelFlags);
        const buttonRe = new RegExp(buttonSource, buttonFlags);
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const textOf = (el) => norm(el.innerText || el.textContent || el.getAttribute('aria-label') || '');
        const labels = Array.from(document.querySelectorAll('body *'))
            .filter((el) => visible(el))
            .filter((el) => {
                const text = textOf(el);
                return text.length > 0 && text.length <= 80 && labelRe.test(text);
            });
        for (const label of labels) {
            let node = label.parentElement;
            for (let depth = 0; node && depth < 8; depth += 1, node = node.parentElement) {
                if (!visible(node)) continue;
                const candidates = Array.from(node.querySelectorAll('button,[role="button"],a'))
                    .filter((el) => visible(el))
                    .filter((el) => buttonRe.test(textOf(el)));
                if (candidates.length) {
                    candidates[0].click();
                    return true;
                }
            }
        }
        return false;
    }, {
        labelSource: labelRegex.source,
        labelFlags: labelRegex.flags,
        buttonSource: buttonRegex.source,
        buttonFlags: buttonRegex.flags,
    }).catch(() => false);
    if (clicked) {
        log('已点击 Password 行右侧 Add 按钮', cfg);
        await page.waitForTimeout(timeoutMs);
    }
    return clicked;
}

async function clickFirstExactText(page, textRegex, cfg, timeoutMs = 1500) {
    const candidates = await page.evaluate(({ textSource, textFlags }) => {
        const textRe = new RegExp(textSource, textFlags);
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const rows = [];
        for (const el of Array.from(document.querySelectorAll('body *'))) {
            if (!visible(el)) continue;
            const text = norm(el.innerText || el.textContent || el.getAttribute('aria-label') || '');
            if (!textRe.test(text)) continue;
            const rect = el.getBoundingClientRect();
            // 跳过明显的左侧导航；Security 设置内容区域的按钮在右侧。
            if (rect.x < 320) continue;
            rows.push({
                x: rect.x,
                y: rect.y,
                w: rect.width,
                h: rect.height,
                text,
                tag: el.tagName,
                cls: String(el.className || '').slice(0, 120),
                area: rect.width * rect.height,
            });
        }
        rows.sort((a, b) => (a.y - b.y) || (a.x - b.x) || (a.area - b.area));
        const deduped = [];
        for (const row of rows) {
            const cx = Math.round(row.x + row.w / 2);
            const cy = Math.round(row.y + row.h / 2);
            if (deduped.some((item) => Math.abs(item.cx - cx) < 8 && Math.abs(item.cy - cy) < 8)) continue;
            deduped.push({ ...row, cx, cy });
        }
        return deduped.slice(0, 8);
    }, {
        textSource: textRegex.source,
        textFlags: textRegex.flags,
    }).catch(() => []);
    if (!candidates.length) return false;
    const first = candidates[0];
    log(`直接点击第一个可见 ${first.text} 文本: x=${Math.round(first.x)} y=${Math.round(first.y)} w=${Math.round(first.w)} h=${Math.round(first.h)} tag=${first.tag}`, cfg);
    await page.mouse.click(first.cx, first.cy);
    await page.waitForTimeout(timeoutMs);
    return true;
}

async function dumpDebug(page, cfg, reason) {
    if (!cfg.resultPath) return;
    const base = String(cfg.resultPath).replace(/\.json$/i, '');
    const screenshotPath = `${base}.debug.png`;
    const domPath = `${base}.debug.json`;
    try {
        await page.screenshot({ path: screenshotPath, fullPage: false });
    } catch (_) { }
    try {
        const payload = await page.evaluate(() => {
            const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
            const visible = (el) => {
                if (!el) return false;
                const style = window.getComputedStyle(el);
                const rect = el.getBoundingClientRect();
                return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
            };
            const buttons = [];
            for (const el of Array.from(document.querySelectorAll('button,[role="button"],a,body *'))) {
                if (!visible(el)) continue;
                const text = norm(el.innerText || el.textContent || el.getAttribute('aria-label') || '');
                if (!text || text.length > 160) continue;
                if (!/(add|password|security|mfa|authenticator|continue|verify|save|添加|密码|验证|继续|保存)/i.test(text)) continue;
                const rect = el.getBoundingClientRect();
                buttons.push({
                    tag: el.tagName,
                    role: el.getAttribute('role') || '',
                    text,
                    aria: el.getAttribute('aria-label') || '',
                    x: Math.round(rect.x),
                    y: Math.round(rect.y),
                    w: Math.round(rect.width),
                    h: Math.round(rect.height),
                    cls: String(el.className || '').slice(0, 120),
                });
            }
            return {
                url: location.href,
                title: document.title,
                body: norm(document.body && document.body.innerText || '').slice(0, 3000),
                candidates: buttons.slice(0, 200),
            };
        });
        writeJson(domPath, { reason, savedAt: new Date().toISOString(), ...payload });
    } catch (error) {
        writeJson(domPath, { reason, savedAt: new Date().toISOString(), error: String(error && error.message || error) });
    }
    log(`已保存添加密码失败调试文件: ${screenshotPath} / ${domPath}`, cfg);
}

async function fillOtpCode(page, code) {
    const singleInputs = page.locator('input[autocomplete="one-time-code"], input[inputmode="numeric"], input[type="tel"], input[name*="code" i], input[id*="code" i]');
    const count = await singleInputs.count().catch(() => 0);
    const visible = [];
    for (let i = 0; i < count; i += 1) {
        const input = singleInputs.nth(i);
        if (await input.isVisible({ timeout: 200 }).catch(() => false)) visible.push(input);
    }
    if (!visible.length) return false;

    if (visible.length >= 6) {
        for (let i = 0; i < 6; i += 1) {
            await visible[i].fill(String(code)[i]);
        }
        return true;
    }
    await visible[0].fill(String(code));
    return true;
}

async function hasVisibleOtpInput(page) {
    return page.locator('input[autocomplete="one-time-code"], input[inputmode="numeric"], input[type="tel"], input[name*="code" i], input[id*="code" i]')
        .first()
        .isVisible({ timeout: 500 })
        .catch(() => false);
}

function looksLikeOtpFailure(text) {
    return /invalid|incorrect|wrong|expired|try again|couldn['’]?t verify|verification failed|code.*(invalid|incorrect|expired)|验证码.*(错误|无效|过期|不正确)|验证.*失败|代码.*(错误|无效|过期|不正确)/i
        .test(String(text || ''));
}

async function fillPasswordFields(page, password) {
    const inputs = page.locator('input[type="password"], input[name*="password" i], input[id*="password" i], input[autocomplete="new-password"]');
    const count = await inputs.count().catch(() => 0);
    let filled = 0;
    for (let i = 0; i < count; i += 1) {
        const input = inputs.nth(i);
        if (!(await input.isVisible({ timeout: 300 }).catch(() => false))) continue;
        const enabled = await input.isEnabled({ timeout: 300 }).catch(() => false);
        if (!enabled) continue;
        try {
            await input.fill(password, { timeout: 4000 });
            filled += 1;
        } catch (error) {
            // 提交后页面可能正在跳转，旧 input 会 disabled/detached；如果前面已填过字段，不再把它当失败。
            if (filled > 0) break;
        }
    }
    return filled;
}

async function fillChangePasswordFields(page, currentPassword, newPassword) {
    const inputs = page.locator('input[type="password"], input[name*="password" i], input[id*="password" i], input[autocomplete*="password" i]');
    const count = await inputs.count().catch(() => 0);
    const visible = [];
    for (let i = 0; i < count; i += 1) {
        const input = inputs.nth(i);
        if (!(await input.isVisible({ timeout: 300 }).catch(() => false))) continue;
        if (!(await input.isEnabled({ timeout: 300 }).catch(() => false))) continue;
        visible.push(input);
    }
    if (!visible.length) return 0;

    const values = [];
    if (visible.length >= 3 && currentPassword) {
        values.push(currentPassword, newPassword, newPassword);
    } else if (visible.length >= 2) {
        // 有些 recent-auth 后的改密弹窗只要求新密码 + 确认新密码。
        values.push(newPassword, newPassword);
    } else {
        values.push(newPassword);
    }

    let filled = 0;
    for (let i = 0; i < Math.min(visible.length, values.length); i += 1) {
        try {
            await visible[i].fill(values[i], { timeout: 4000 });
            filled += 1;
        } catch (error) {
            if (filled > 0) break;
        }
    }
    return filled;
}

async function waitForSecurityReady(page, cfg) {
    for (let i = 0; i < 24; i += 1) {
        const url = page.url();
        const text = await visibleText(page);
        const blockedReason = await blockedPageReason(page, text);
        if (blockedReason) {
            throw new Error(`ADD_PASSWORD_CHALLENGE_BLOCKED wait_security ${blockedReason}`);
        }
        if (/log in|sign up|welcome back|登录|注册/i.test(text) && /auth\.openai\.com|\/auth\/login|\/log-in/.test(url)) {
            throw new Error('NOT_LOGGED_IN_ON_SECURITY_PAGE');
        }
        if (/your session has expired|please log in again|session expired|登录状态.*失效|请重新登录/i.test(text)) {
            throw new Error('NOT_LOGGED_IN_ON_SECURITY_PAGE session_expired');
        }
        if (await isSecuritySettingsActive(page)) return true;
        await sleep(1000);
    }
    log('Security 页面可见文本未命中，继续尝试查找 Add password', cfg);
    return false;
}

async function clickAddPasswordEntry(page, cfg, pageText = '') {
    let currentText = pageText || await visibleText(page);
    if (/you['’]?re all set|you are all set|一切就绪/i.test(currentText)) {
        log('Add password 前仍有 You are all set 浮层，先点击 Continue。', cfg);
        await clickByText(page, /continue|继续/i, 2500).catch(() => false);
        await page.waitForTimeout(2500);
        currentText = await visibleText(page);
    }

    const addPasswordRegex = /add password|password\s+add|set password|create password|添加密码|密码\s*添加|设置密码|创建密码/i;
    let clickedAdd = await clickByText(page, addPasswordRegex, 2500);
    if (!clickedAdd) {
        clickedAdd = await clickButtonNearLabel(page, /^(Password|密码)(\s+(Add|添加))?$/i, /^(Add|添加)$|^(Password\s+Add|密码\s*添加)$/i, cfg, 1500);
    }
    if (!clickedAdd && /Password\s+Add|密码\s*添加/i.test(currentText)) {
        clickedAdd = await clickFirstExactText(page, /^(Add|添加)$/i, cfg, 1500);
    }
    if (!clickedAdd) {
        await clickByText(page, /settings|设置/i, 1500).catch(() => false);
        await page.waitForTimeout(1500);
        let retryText = await visibleText(page);
        if (/you['’]?re all set|you are all set|一切就绪/i.test(retryText)) {
            log('重试 Add password 前仍有 You are all set 浮层，先点击 Continue。', cfg);
            await clickByText(page, /continue|继续/i, 2500).catch(() => false);
            await page.waitForTimeout(2500);
            retryText = await visibleText(page);
        }
        clickedAdd = await clickByText(page, addPasswordRegex, 2500);
        if (!clickedAdd) {
            clickedAdd = await clickButtonNearLabel(page, /^(Password|密码)(\s+(Add|添加))?$/i, /^(Add|添加)$|^(Password\s+Add|密码\s*添加)$/i, cfg, 1500);
        }
        if (!clickedAdd && /Password\s+Add|密码\s*添加/i.test(retryText)) {
            clickedAdd = await clickFirstExactText(page, /^(Add|添加)$/i, cfg, 1500);
        }
    }
    return clickedAdd;
}

function hasExistingPasswordText(text = '') {
    const value = String(text || '');
    if (/change password|password\s+set|remove password|更改密码|修改密码/i.test(value) && !/add password|添加密码|set password|设置密码/i.test(value)) {
        return true;
    }
    // 新版 Security 页面常见展示：Password ******，没有显式 Change password 文案。
    return /Password\s*[*•]{2,}|Password\s+Security keys|Password\s+.+?Multi-factor authentication|密码\s*[*•]{2,}/is.test(value)
        && !/Add password|Password\s+Add|添加密码|密码\s*添加|Set password|设置密码/i.test(value);
}

async function clickExistingPasswordEntry(page, cfg, pageText = '') {
    const changeRegex = /change password|update password|edit password|password\s+change|更改密码|修改密码|更新密码/i;
    let clicked = await clickByText(page, changeRegex, 2500);
    if (clicked) return true;

    clicked = await page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const scoreNode = (node) => {
            const text = norm(node.innerText || node.textContent || node.getAttribute?.('aria-label') || '');
            let score = 0;
            if (/^password$/i.test(text)) score += 4;
            if (/password/i.test(text) && /[*•]{2,}/.test(text)) score += 6;
            if (/change|edit|update/i.test(text)) score += 3;
            const role = String(node.getAttribute?.('role') || '').toLowerCase();
            if (role === 'button' || role === 'menuitem') score += 2;
            if (node.tagName === 'BUTTON' || node.tagName === 'A') score += 2;
            return score;
        };
        const candidates = [];
        for (const el of Array.from(document.querySelectorAll('button,[role="button"],a,div,li,[tabindex]'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            if (rect.x < 300) continue;
            const text = norm(el.innerText || el.textContent || el.getAttribute('aria-label') || '');
            if (!/password/i.test(text)) continue;
            if (/add password|set password/i.test(text)) continue;
            const score = scoreNode(el);
            if (score <= 0) continue;
            candidates.push({ el, score, x: rect.x, y: rect.y, area: rect.width * rect.height, text });
        }
        candidates.sort((a, b) => (b.score - a.score) || (a.y - b.y) || (a.area - b.area));
        const target = candidates[0];
        if (!target) return false;
        target.el.click();
        return true;
    }).catch(() => false);
    if (clicked) {
        log('已点击已有 Password 行，准备改密。', cfg);
        await page.waitForTimeout(2500);
        return true;
    }

    // 最后一招：直接点内容区第一个 Password 文本附近。
    if (/password/i.test(String(pageText || await visibleText(page)))) {
        clicked = await clickFirstExactText(page, /^Password$|^密码$/i, cfg, 1800);
    }
    return clicked;
}

async function completeChatGptOnboardingIfPresent(page, cfg) {
    for (let i = 0; i < 8; i += 1) {
        const text = await visibleText(page);
        if (/what brings you to chatgpt|we['’]?ll use this information/i.test(text)) {
            log('检测到 ChatGPT 首次使用问卷，选择 Other 并继续。', cfg);
            await clickByText(page, /other|其他/i, 2500);
            await page.waitForTimeout(600);
            await clickByText(page, /next|continue|下一步|继续/i, 2500);
            await page.waitForTimeout(2500);
            continue;
        }
        if (/you['’]?re all set|you are all set|一切就绪/i.test(text)) {
            log('检测到 You are all set 中间页，点击 Continue。', cfg);
            await clickByText(page, /continue|继续/i, 2500);
            await page.waitForTimeout(3000);
            continue;
        }
        if (/tell us about yourself|how familiar are you|what do you do|what best describes/i.test(text)) {
            log('检测到 ChatGPT onboarding 后续页，尝试选择 Other/Skip 并继续。', cfg);
            await clickByText(page, /other|skip|personal|其他|跳过/i, 2000).catch(() => false);
            await page.waitForTimeout(600);
            await clickByText(page, /next|continue|done|finish|下一步|继续|完成/i, 2500);
            await page.waitForTimeout(2500);
            continue;
        }
        return false;
    }
    return true;
}

async function clickTopLeftChatGptMenu(page, cfg) {
    const clicked = await page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const candidates = [];
        for (const el of Array.from(document.querySelectorAll('button,[role="button"],a,[tabindex],[aria-haspopup]'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            if (rect.y > 96 || rect.x < 240 || rect.x > 560) continue;
            const text = norm(el.innerText || el.textContent || '');
            const aria = norm(el.getAttribute('aria-label') || el.getAttribute('title') || '');
            const label = `${text} ${aria}`.trim();
            if (!/chatgpt/i.test(label)) continue;
            let score = 0;
            if (/^chatgpt\b/i.test(text)) score += 10;
            if (/chatgpt/i.test(aria)) score += 4;
            if (el.tagName === 'BUTTON') score += 3;
            if (String(el.getAttribute('aria-haspopup') || '').trim()) score += 2;
            if (String(el.getAttribute('aria-expanded') || '').toLowerCase() === 'true') score -= 4;
            candidates.push({ el, score, x: rect.x, y: rect.y, area: rect.width * rect.height, label });
        }
        candidates.sort((a, b) => (b.score - a.score) || (a.y - b.y) || (a.x - b.x) || (b.area - a.area));
        const target = candidates[0];
        if (!target) return false;
        target.el.click();
        return true;
    }).catch(() => false);
    if (clicked) {
        log('已点击顶部 ChatGPT 菜单，准备打开 Settings。', cfg);
        await page.waitForTimeout(1200);
    }
    return clicked;
}

function looksLikeSecuritySettings(text = '') {
    const value = String(text || '');
    if (!/security|安全/i.test(value)) return false;
    if (/Settings\s+General\s+Notifications[\s\S]*General\s+Secure your account/i.test(value)
        && !/add password|change password|remove password|password\s+(add|set)|passkey|security keys|密码|通行密钥/i.test(value)) {
        return false;
    }
    return /add password|change password|remove password|password\s+(add|set)|passkey|security keys|密码|通行密钥/i.test(value);
}

async function isSecuritySettingsActive(page) {
    return page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const rightPieces = [];
        for (const el of Array.from(document.querySelectorAll('h1,h2,h3,[role="heading"],main,section,div'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            if (rect.x < 520 || rect.y < 100) continue;
            const text = norm(el.innerText || el.textContent || '');
            if (text) rightPieces.push(text);
        }
        const rightText = norm(rightPieces.join(' '));
        if (!rightText) return false;
        if (/^General\b/i.test(rightText) && !/add password|change password|remove password|password|passkey|security keys/i.test(rightText)) {
            return false;
        }
        const hasPasswordArea = /add password|change password|remove password|password\s+(add|set)|\bPassword\b|passkey|security keys|密码|通行密钥/i.test(rightText);
        const hasSecurityArea = /multi[-\s]?factor|two[-\s]?factor|authenticator|security keys|passkey|login|mfa|身份验证器|两步|二步|双重|多重|登录/i.test(rightText);
        return hasPasswordArea && hasSecurityArea;
    }).catch(() => false);
}

async function accountMenuLooksOpen(page) {
    const text = await visibleText(page).catch(() => '');
    return /settings|customize chatgpt|data controls|personalization|connected apps|log out|sign out|help\s*&\s*faq|设置|退出/i.test(text);
}

function summarizeClickCandidate(item = {}) {
    const text = String(item.text || item.aria || item.testid || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    const x = Math.round(Number(item.x || 0));
    const y = Math.round(Number(item.y || 0));
    const w = Math.round(Number(item.w || 0));
    const h = Math.round(Number(item.h || 0));
    const score = Math.round(Number(item.score || 0));
    return `score=${score} x=${x} y=${y} w=${w} h=${h} text=${text || '[empty]'}`;
}

async function collectAccountMenuCandidates(page) {
    return page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const clickableRoot = (el) => {
            let node = el;
            for (let depth = 0; node && depth < 8; depth += 1, node = node.parentElement) {
                if (!visible(node)) continue;
                const testid = String(node.getAttribute?.('data-testid') || '');
                const aria = String(node.getAttribute?.('aria-label') || '');
                const role = String(node.getAttribute?.('role') || '').toLowerCase();
                const hasPopup = String(node.getAttribute?.('aria-haspopup') || '').trim();
                if (node.tagName === 'BUTTON' || node.tagName === 'A' || role === 'button' || role === 'menuitem' || hasPopup
                    || /account|profile|user|menu|sidebar.*footer|workspace|settings/i.test(`${testid} ${aria}`)
                    || node.hasAttribute?.('tabindex')) {
                    return node;
                }
            }
            return el;
        };
        const vh = window.innerHeight || 900;
        const rows = [];
        const seen = new Set();
        for (const el of Array.from(document.querySelectorAll('button,[role="button"],[role="menuitem"],a,[tabindex],[aria-haspopup],[data-testid],div,span'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            const text = norm(el.innerText || el.textContent || '');
            const aria = norm(el.getAttribute?.('aria-label') || '');
            const title = norm(el.getAttribute?.('title') || '');
            const testid = norm(el.getAttribute?.('data-testid') || '');
            const allText = norm([text, aria, title, testid].filter(Boolean).join(' '));
            if (!allText) continue;
            // 账号入口几乎总在左下角；同时保留明确带 account/profile/user 的候选。
            const inBottomLeft = rect.x >= -5 && rect.x < 330 && rect.y > vh - 190 && rect.y < vh - 18;
            const explicitAccount = /account|profile|user|workspace|free|plus|team|pro|enterprise|@[a-z0-9._+-]+@?[a-z0-9.-]*|^[A-Z]{1,3}$/i.test(allText);
            if (!inBottomLeft && !explicitAccount) continue;
            if (/upgrade|new chat|chat history|images|library|plugins|projects|codex|more|skip to content|create an image|write or edit|look something up/i.test(allText)
                && !/account|profile|user|free|plus|team|pro|enterprise|workspace/i.test(allText)) {
                continue;
            }
            let score = 0;
            if (inBottomLeft) score += 8;
            if (/account|profile|user|workspace/i.test(allText)) score += 14;
            if (/free|plus|team|pro|enterprise/i.test(allText)) score += 12;
            if (/@[a-z0-9._+-]+/i.test(allText)) score += 8;
            if (/^[A-Z]{1,3}$/.test(allText)) score += 3;
            if (rect.x < 80) score += 3;
            if (rect.width >= 60) score += 2;
            if (rect.height >= 24 && rect.height <= 96) score += 3;
            if (rect.y > vh - 135 && rect.y < vh - 45) score += 6;
            if (/upgrade/i.test(allText)) score -= 20;
            if (/chatgpt|chat history|new chat|images|library|plugins|projects|codex|more/i.test(allText)) score -= 10;
            if (score <= 0) continue;
            const root = clickableRoot(el);
            const rr = root.getBoundingClientRect();
            const key = `${Math.round(rr.x)}:${Math.round(rr.y)}:${Math.round(rr.width)}:${Math.round(rr.height)}:${allText.slice(0, 40)}`;
            if (seen.has(key)) continue;
            seen.add(key);
            rows.push({
                score,
                x: rr.x,
                y: rr.y,
                w: rr.width,
                h: rr.height,
                cx: rr.x + Math.min(Math.max(24, rr.width / 2), Math.max(24, rr.width - 12)),
                cy: rr.y + Math.min(Math.max(16, rr.height / 2), Math.max(16, rr.height - 10)),
                text: allText.slice(0, 180),
                aria,
                title,
                testid,
                tag: root.tagName,
                role: root.getAttribute?.('role') || '',
                expanded: root.getAttribute?.('aria-expanded') || '',
                cls: String(root.className || '').slice(0, 120),
            });
        }
        rows.sort((a, b) => (b.score - a.score) || (b.y - a.y) || (a.x - b.x));
        return rows.slice(0, 12);
    }).catch(() => []);
}

async function clickBottomLeftAccountMenu(page, cfg) {
    await page.keyboard.press('Escape').catch(() => { });
    await page.waitForTimeout(250);

    const selectorClicked = await clickAccountMenuKnownSelector(page, cfg);
    if (selectorClicked) return true;

    const viewport = page.viewportSize() || { width: 1366, height: 900 };
    const vh = Number(viewport.height || 900);
    const candidates = await collectAccountMenuCandidates(page);
    const points = [];
    for (const item of candidates.slice(0, 6)) {
        const x = Math.max(8, Math.min(Number(item.cx || 0), Number(viewport.width || 1366) - 8));
        const y = Math.max(8, Math.min(Number(item.cy || 0), vh - 8));
        points.push({ x, y, source: `candidate:${summarizeClickCandidate(item)}` });
        // 有些新版侧栏点击头像/左侧图标比点击文字更稳定。
        if (Number(item.x || 0) < 120 && Number(item.w || 0) > 80) {
            points.push({ x: Math.max(12, Number(item.x || 0) + 24), y, source: `candidate-avatar:${summarizeClickCandidate(item)}` });
            points.push({ x: Math.max(12, Number(item.x || 0) + Math.min(92, Number(item.w || 92) - 16)), y, source: `candidate-name:${summarizeClickCandidate(item)}` });
        }
    }
    // 坐标兜底：覆盖左下账号行常见的头像、用户名、套餐文本位置；避开更靠下/靠右的 Upgrade。
    for (const [x, y, label] of [
        [42, vh - 112, 'static-avatar-high'],
        [92, vh - 112, 'static-name-high'],
        [156, vh - 112, 'static-plan-high'],
        [42, vh - 92, 'static-avatar'],
        [92, vh - 92, 'static-name'],
        [156, vh - 92, 'static-plan'],
        [42, vh - 72, 'static-avatar-low'],
        [92, vh - 72, 'static-name-low'],
        [156, vh - 72, 'static-plan-low'],
        [42, vh - 52, 'static-bottom-avatar'],
        [92, vh - 52, 'static-bottom-name'],
        [156, vh - 52, 'static-bottom-plan'],
    ]) {
        points.push({ x, y: Math.max(12, y), source: label });
    }
    const deduped = [];
    for (const point of points) {
        if (deduped.some((item) => Math.abs(item.x - point.x) < 4 && Math.abs(item.y - point.y) < 4)) continue;
        deduped.push(point);
    }

    if (candidates.length) {
        log(`账号菜单候选: ${candidates.slice(0, 4).map(summarizeClickCandidate).join(' | ')}`, cfg);
    } else {
        log('未从 DOM 中识别到账户菜单候选，改用左下角坐标兜底。', cfg);
    }

    for (const point of deduped.slice(0, 18)) {
        await page.mouse.click(point.x, point.y).catch(() => { });
        await page.waitForTimeout(850).catch(() => { });
        if (await accountMenuLooksOpen(page)) {
            log(`已打开左下角账号菜单（${point.source} @ ${Math.round(point.x)},${Math.round(point.y)}），准备打开 Settings。`, cfg);
            return true;
        }
        // 如果点到了可聚焦但没有弹出，尝试键盘确认一次。
        await page.keyboard.press('Enter').catch(() => { });
        await page.waitForTimeout(500).catch(() => { });
        if (await accountMenuLooksOpen(page)) {
            log(`已通过 Enter 打开左下角账号菜单（${point.source} @ ${Math.round(point.x)},${Math.round(point.y)}），准备打开 Settings。`, cfg);
            return true;
        }
        await page.keyboard.press('Escape').catch(() => { });
        await page.waitForTimeout(120).catch(() => { });
    }
    log('已尝试点击左下角账号菜单，但未检测到 Settings/Log out 菜单项。', cfg);
    return false;
}

async function clickAccountMenuKnownSelector(page, cfg) {
    const clicked = await page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const clickableRoot = (el) => {
            let node = el;
            for (let depth = 0; node && depth < 8; depth += 1, node = node.parentElement) {
                if (!visible(node)) continue;
                const role = String(node.getAttribute?.('role') || '').toLowerCase();
                const aria = norm(node.getAttribute?.('aria-label') || '');
                const testid = norm(node.getAttribute?.('data-testid') || '');
                if (node.tagName === 'BUTTON' || node.tagName === 'A' || role === 'button'
                    || /accounts-profile-button|profile menu|account menu|open profile/i.test(`${testid} ${aria}`)
                    || node.hasAttribute?.('aria-haspopup')) {
                    return node;
                }
            }
            return el;
        };
        const candidates = [];
        for (const el of Array.from(document.querySelectorAll('button,[role="button"],[aria-label],[data-testid],[aria-haspopup],[tabindex],div'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            const text = norm(el.innerText || el.textContent || '');
            const aria = norm(el.getAttribute?.('aria-label') || '');
            const testid = norm(el.getAttribute?.('data-testid') || '');
            const all = norm(`${text} ${aria} ${testid}`);
            const inBottomLeft = rect.x >= -5 && rect.x < 330 && rect.y > (window.innerHeight || 900) - 190;
            if (!/accounts-profile-button|open profile menu|profile menu|account menu/i.test(all)
                && !(inBottomLeft && /free|plus|team|pro|enterprise|account|profile|user/i.test(all))) {
                continue;
            }
            const root = clickableRoot(el);
            const rr = root.getBoundingClientRect();
            let score = 0;
            if (/accounts-profile-button/i.test(all)) score += 30;
            if (/open profile menu|profile menu|account menu/i.test(all)) score += 25;
            if (inBottomLeft || (rr.x >= -5 && rr.x < 330 && rr.y > (window.innerHeight || 900) - 190)) score += 12;
            if (root.tagName === 'BUTTON') score += 8;
            if (String(root.getAttribute?.('aria-haspopup') || '').trim()) score += 6;
            candidates.push({ root, score, x: rr.x, y: rr.y, text: all.slice(0, 160) });
        }
        candidates.sort((a, b) => (b.score - a.score) || (b.y - a.y) || (a.x - b.x));
        const target = candidates[0];
        if (!target) return false;
        try { target.root.scrollIntoView({ block: 'center', inline: 'center' }); } catch (_) { }
        for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
            try {
                const EventCtor = type.startsWith('pointer') ? PointerEvent : MouseEvent;
                target.root.dispatchEvent(new EventCtor(type, { bubbles: true, cancelable: true, button: 0, pointerType: 'mouse' }));
            } catch (_) { }
        }
        try { target.root.click(); } catch (_) { }
        return true;
    }).catch(() => false);
    if (!clicked) return false;
    await page.waitForTimeout(1200);
    if (await accountMenuLooksOpen(page)) {
        log('已通过账号菜单明确 selector 打开左下角账号菜单，准备打开 Settings。', cfg);
        return true;
    }
    await page.keyboard.press('Enter').catch(() => { });
    await page.waitForTimeout(700);
    if (await accountMenuLooksOpen(page)) {
        log('已通过账号菜单明确 selector + Enter 打开左下角账号菜单，准备打开 Settings。', cfg);
        return true;
    }
    await page.keyboard.press('Escape').catch(() => { });
    await page.waitForTimeout(150);
    return false;
}

async function openSettingsDialogFromUi(page, cfg) {
    await clickSettingsMenuItem(page, cfg).catch(() => false);
    if (/settings|security|安全|设置/i.test(await visibleText(page))) {
        await clickSecuritySettingsTab(page, cfg);
        if (await isSecuritySettingsActive(page)) return true;
    }

    for (let i = 1; i <= 3; i += 1) {
        if (await clickBottomLeftAccountMenu(page, cfg)) {
            if (await clickSettingsMenuItem(page, cfg)) {
                await clickSecuritySettingsTab(page, cfg);
                if (await isSecuritySettingsActive(page)) return true;
            }
        }
        await page.keyboard.press('Escape').catch(() => { });
        await page.waitForTimeout(500);
    }

    if (await clickTopLeftChatGptMenu(page, cfg)) {
        if (await clickSettingsMenuItem(page, cfg)) {
            await clickSecuritySettingsTab(page, cfg);
            if (await isSecuritySettingsActive(page)) return true;
        }
        await page.keyboard.press('Escape').catch(() => { });
        await page.waitForTimeout(500);
    }

    return false;
}

async function clickSettingsMenuItem(page, cfg) {
    let clicked = await clickByText(page, /^settings$|settings & beta|设置/i, 2500);
    if (!clicked) {
        clicked = await page.evaluate(() => {
            const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
            const visible = (el) => {
                if (!el) return false;
                const style = window.getComputedStyle(el);
                const rect = el.getBoundingClientRect();
                return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
            };
            const candidates = Array.from(document.querySelectorAll('button,[role="menuitem"],[role="button"],a,div[tabindex]'))
                .filter((el) => visible(el))
                .filter((el) => /^(settings|设置)(\s*&\s*beta)?$/i.test(norm(el.innerText || el.textContent || el.getAttribute('aria-label') || '')));
            if (!candidates.length) return false;
            candidates[0].click();
            return true;
        }).catch(() => false);
    }
    if (clicked) {
        log('已从账号菜单打开 Settings。', cfg);
        await page.waitForTimeout(2500);
    }
    return clicked;
}

async function clickSecuritySettingsTab(page, cfg) {
    let clicked = await page.evaluate(() => {
        const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
        const visible = (el) => {
            if (!el) return false;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
        };
        const clickableRoot = (el) => {
            let node = el;
            for (let depth = 0; node && depth < 6; depth += 1, node = node.parentElement) {
                if (!visible(node)) continue;
                const role = String(node.getAttribute?.('role') || '').toLowerCase();
                if (node.tagName === 'BUTTON' || node.tagName === 'A' || role === 'tab' || role === 'button' || node.hasAttribute?.('tabindex')) {
                    return node;
                }
            }
            return el;
        };
        const candidates = [];
        for (const el of Array.from(document.querySelectorAll('button,[role="tab"],[role="button"],a,[tabindex],div,span'))) {
            if (!visible(el)) continue;
            const rect = el.getBoundingClientRect();
            const text = norm(el.innerText || el.textContent || el.getAttribute?.('aria-label') || '');
            if (!/^(Security and login|Security|安全(与登录|和登录|及登录)?|安全)$/i.test(text)) continue;
            const root = clickableRoot(el);
            const rr = root.getBoundingClientRect();
            const rootText = norm(root.innerText || root.textContent || root.getAttribute?.('aria-label') || text);
            let score = 0;
            if (/^Security and login$/i.test(text) || /^Security and login$/i.test(rootText)) score += 20;
            if (/^Security$/i.test(text) || /^Security$/i.test(rootText)) score += 10;
            if (/安全/i.test(text) || /安全/i.test(rootText)) score += 10;
            const role = String(root.getAttribute?.('role') || '').toLowerCase();
            if (role === 'tab') score += 10;
            if (root.tagName === 'BUTTON') score += 8;
            if (rr.x >= 300 && rr.x <= 560) score += 8;
            if (rr.y >= 100 && rr.y <= 760) score += 4;
            if (/General|Notifications|Personalization|Billing|Data controls|Storage|Safety|Account|Keyboard/i.test(rootText)
                && !/Security/i.test(rootText)) score -= 20;
            candidates.push({ root, score, x: rr.x, y: rr.y, text: rootText });
        }
        candidates.sort((a, b) => (b.score - a.score) || (a.y - b.y) || (a.x - b.x));
        const target = candidates[0];
        if (!target) return false;
        target.root.click();
        return true;
    }).catch(() => false);
    if (!clicked) {
        clicked = await clickByText(page, /security\s+and\s+login|^security$|安全.*登录|安全/i, 2000);
    }
    if (!clicked) {
        clicked = await clickFirstExactText(page, /^Security and login$|^Security$|^安全.*登录$|^安全$/i, cfg, 1500);
    }
    if (clicked) {
        log('已点击 Security and login 设置页签。', cfg);
        for (let i = 0; i < 10; i += 1) {
            await page.waitForTimeout(700);
            if (await isSecuritySettingsActive(page)) {
                log('已确认切换到 Security and login 设置页。', cfg);
                return true;
            }
        }
        log('已点击 Security and login，但尚未确认右侧内容切换完成。', cfg);
    }
    return clicked;
}

async function openSecuritySettingsHash(page, cfg, label = '') {
    const suffix = label ? ` ${label}` : '';
    for (const hash of ['#settings', '#settings/Security']) {
        await page.goto(`https://chatgpt.com/${hash}`, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => { });
        await page.waitForTimeout(hash === '#settings' ? 3500 : 4500);
        await throwIfBlockedPage(page, cfg, `open_security_hash${suffix}_${hash.replace(/[^a-z0-9]+/gi, '_')}`);
        const text = await visibleText(page);
        if (!/settings|general|security\s+and\s+login|安全|设置/i.test(text)) {
            log(`hash ${hash} 未打开 Settings 面板，当前 URL=${page.url()}。`, cfg);
            continue;
        }
        log(`hash ${hash} 已打开 Settings 候选面板，尝试切换 Security and login。`, cfg);
        await clickSecuritySettingsTab(page, cfg).catch(() => false);
        if (await isSecuritySettingsActive(page)) {
            return true;
        }
    }
    return false;
}

async function openSecuritySettings(page, cfg) {
    for (let attempt = 1; attempt <= 6; attempt += 1) {
        if (attempt === 1) {
            await page.goto('https://chatgpt.com/', { waitUntil: 'domcontentloaded', timeout: 90000 });
            await page.waitForTimeout(2500);
            await throwIfBlockedPage(page, cfg, 'open_security_home_attempt_' + attempt);
            await completeChatGptOnboardingIfPresent(page, cfg);
            if (await openSecuritySettingsHash(page, cfg, `attempt_${attempt}`)) {
                return true;
            }
            if (await openSettingsDialogFromUi(page, cfg)) {
                return true;
            }
            await page.goto('https://chatgpt.com/#settings/Security', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => { });
            await page.waitForTimeout(4500);
            await throwIfBlockedPage(page, cfg, 'open_security_hash_attempt_' + attempt);
            await clickSecuritySettingsTab(page, cfg).catch(() => false);
            if (await isSecuritySettingsActive(page)) {
                return true;
            }
        } else {
            // 2026 新版 ChatGPT 首页经常只把 URL hash 改成 #settings/Security，
            // 但并不真正挂载 Settings 弹窗；优先走“顶部 ChatGPT 菜单/左下账号菜单 -> Settings -> Security”。
            await page.goto('https://chatgpt.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => { });
            await page.waitForTimeout(2500);
            await throwIfBlockedPage(page, cfg, 'open_security_home_attempt_' + attempt);
            await completeChatGptOnboardingIfPresent(page, cfg);
            if (await openSecuritySettingsHash(page, cfg, `attempt_${attempt}`)) {
                return true;
            }
            if (await openSettingsDialogFromUi(page, cfg)) {
                return true;
            }
            if (attempt <= 3) {
                // UI 菜单没打开时再用 hash 兜底触发一次路由。
                await page.goto('https://chatgpt.com/#settings/Security', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => { });
                await page.waitForTimeout(4500);
                await throwIfBlockedPage(page, cfg, 'open_security_hash_attempt_' + attempt);
                await clickSecuritySettingsTab(page, cfg).catch(() => false);
                if (await isSecuritySettingsActive(page)) {
                    return true;
                }
            }
        }

        await completeChatGptOnboardingIfPresent(page, cfg);
        if (attempt === 1 && !/#settings\/Security/i.test(page.url())) {
            await page.goto('https://chatgpt.com/#settings/Security', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => { });
            await page.waitForTimeout(3000);
            await throwIfBlockedPage(page, cfg, 'open_security_hash_retry_' + attempt);
            await clickSecuritySettingsTab(page, cfg).catch(() => false);
            if (await isSecuritySettingsActive(page)) {
                return true;
            }
        }
        if (await isSecuritySettingsActive(page)) {
            return true;
        }
        if (attempt >= 3) {
            await clickSecuritySettingsTab(page, cfg);
            if (await isSecuritySettingsActive(page)) {
                return true;
            }
        }
        log(`第 ${attempt} 次打开 Security 设置页未命中，当前 URL=${page.url()}，继续重试。`, cfg);
    }
    return false;
}

async function addPasswordFlow(page, cfg) {
    if (!Array.isArray(cfg.usedEmailCodes)) cfg.usedEmailCodes = [];
    const initialSnap = await fetchLatestSnapshot(cfg.codeUrl, cfg);
    const blockedCodes = new Set(initialSnap.codes);
    const blockedSignatures = new Set(initialSnap.signature ? [initialSnap.signature] : []);
    if (blockedCodes.size) log(`已预先屏蔽旧验证码 ${Array.from(blockedCodes).join(',')}`, cfg);

    await page.goto('https://chatgpt.com/', { waitUntil: 'domcontentloaded', timeout: 90000 });
    await page.waitForTimeout(2500);
    await throwIfBlockedPage(page, cfg, 'add_password_initial_home');
    await completeChatGptOnboardingIfPresent(page, cfg);
    await openSecuritySettings(page, cfg);
    await waitForSecurityReady(page, cfg);

    const initialText = await visibleText(page);
    let changePasswordMode = false;
    if (hasExistingPasswordText(initialText)) {
        if (cfg.currentPassword) {
            changePasswordMode = true;
            const clickedChange = await clickExistingPasswordEntry(page, cfg, initialText);
            if (!clickedChange) {
                await dumpDebug(page, cfg, 'CHANGE_PASSWORD_BUTTON_NOT_FOUND');
                throw new Error(`CHANGE_PASSWORD_BUTTON_NOT_FOUND ${initialText.slice(0, 800)}`);
            }
            log('Security 页面显示已有密码，已进入改密流程。', cfg);
        } else {
            log('Security 页面显示已有密码，但没有 currentPassword，无法修改为目标密码。', cfg);
            throw new Error(`EXISTING_PASSWORD_CURRENT_PASSWORD_MISSING ${initialText.slice(0, 800)}`);
        }
    }

    if (!changePasswordMode) {
        let clickedAdd = await clickAddPasswordEntry(page, cfg, initialText);
        if (!clickedAdd) {
            const text = await visibleText(page);
            if (hasExistingPasswordText(text) && cfg.currentPassword) {
                changePasswordMode = true;
                const clickedChange = await clickExistingPasswordEntry(page, cfg, text);
                if (clickedChange) {
                    log('未找到 Add password，但检测到已有密码，已切换为改密流程。', cfg);
                }
            }
        }
        if (!clickedAdd && !changePasswordMode) {
            const text = await visibleText(page);
            await dumpDebug(page, cfg, 'ADD_PASSWORD_BUTTON_NOT_FOUND');
            throw new Error(`ADD_PASSWORD_BUTTON_NOT_FOUND ${text.slice(0, 800)}`);
        }
        if (!changePasswordMode) log('已点击 Add password', cfg);
    }

    let otpSubmitted = false;
    let oldOtpTrialIndex = 0;
    let lastOtpSubmission = null;
    // Add password/re-auth 通常会新发验证码；盲试历史码容易触发 max_check_attempts。
    // 默认不试旧码，直接等“点击 Add password 后”的新邮件。必要时可临时开
    // PPLUS_ADD_PASSWORD_TRY_OLD_OTP=1，仅尝试最新一个历史码。
    const allowOldOtpTrial = /^(1|true|yes|on)$/i.test(String(process.env.PPLUS_ADD_PASSWORD_TRY_OLD_OTP || '').trim());
    const oldOtpTrialCodes = allowOldOtpTrial ? Array.from(blockedCodes).filter(Boolean).slice(-1).reverse() : [];
    let passwordSubmitted = false;
    let passwordSubmittedAt = 0;
    const pendingPasswordSubmitTimeoutMs = Math.max(30000, Number(process.env.PPLUS_ADD_PASSWORD_SUBMIT_PENDING_TIMEOUT_MS || 90000) || 90000);
    const maxPasswordSubmitRetries = Math.max(0, Math.min(5, Number(process.env.PPLUS_ADD_PASSWORD_SUBMIT_RETRIES || 2) || 0));
    let passwordSubmitRetryCount = 0;
    const deadline = Date.now() + Number(cfg.timeoutMs || 300000);
    while (Date.now() < deadline) {
        await page.waitForTimeout(1500);
        const text = await visibleText(page);
        const currentUrl = page.url();
        const passwordAddLastStatus = Number(cfg.passwordAddLastStatus || 0);
        const passwordAddLastAt = Number(cfg.passwordAddLastAt || cfg.passwordAddRequestAt || 0);
        if (cfg.passwordAddRequestSeen
            && passwordAddLastStatus >= 400
            && passwordSubmitRetryCount >= maxPasswordSubmitRetries
            && passwordAddLastAt > 0
            && Date.now() - passwordAddLastAt >= 5000) {
            await dumpDebug(page, cfg, 'ADD_PASSWORD_UNCONFIRMED_AFTER_PASSWORD_ADD_HTTP_ERROR').catch(() => { });
            throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT password_add_http_${passwordAddLastStatus}_unconfirmed url=${currentUrl} ${text.slice(0, 500)}`);
        }
        if (cfg.passwordAddRequestSeen
            && cfg.passwordAddLastError
            && passwordSubmitRetryCount >= maxPasswordSubmitRetries
            && passwordAddLastAt > 0
            && Date.now() - passwordAddLastAt >= 5000) {
            await dumpDebug(page, cfg, 'ADD_PASSWORD_UNCONFIRMED_AFTER_PASSWORD_ADD_REQUEST_FAILED').catch(() => { });
            throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT password_add_request_failed_unconfirmed ${String(cfg.passwordAddLastError || '').slice(0, 120)} url=${currentUrl} ${text.slice(0, 500)}`);
        }
        if (passwordSubmitted && /auth\.openai\.com\/reset-password\/new-password/i.test(currentUrl)
            && Date.now() - passwordSubmittedAt >= pendingPasswordSubmitTimeoutMs) {
            if (passwordSubmitRetryCount < maxPasswordSubmitRetries) {
                passwordSubmitRetryCount += 1;
                log(`密码提交请求超过 ${Math.round(pendingPasswordSubmitTimeoutMs / 1000)}s 未返回，reload 后重提第 ${passwordSubmitRetryCount}/${maxPasswordSubmitRetries} 次。`, cfg);
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 45000 }).catch((error) => {
                    log(`密码提交重试 reload 失败，继续尝试复用当前页面：${error.message || error}`, cfg);
                });
                await page.waitForTimeout(3500);
                passwordSubmitted = false;
                passwordSubmittedAt = 0;
                continue;
            }
            await dumpDebug(page, cfg, 'ADD_PASSWORD_PROXY_TIMEOUT_PENDING').catch(() => { });
            throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT pending_new_password_submit ${text.slice(0, 500)}`);
        }
        if (/auth\.openai\.com\/reset-password\/new-password/i.test(currentUrl)
            && /operation timed out|oops,\s*an error occurred|temporarily unavailable|network error|try again/i.test(text)) {
            if (passwordSubmitted && passwordSubmitRetryCount < maxPasswordSubmitRetries) {
                passwordSubmitRetryCount += 1;
                log(`密码提交返回可重试错误，尝试重新提交第 ${passwordSubmitRetryCount}/${maxPasswordSubmitRetries} 次。`, cfg);
                const clickedTryAgain = await clickByText(page, /try again|retry|continue|next|再试一次|重试|继续|下一步/i, 3500);
                if (!clickedTryAgain) {
                    await page.reload({ waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => { });
                }
                await page.waitForTimeout(3500);
                passwordSubmitted = false;
                passwordSubmittedAt = 0;
                continue;
            }
            throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT ${text.slice(0, 500)}`);
        }
        if (otpSubmitted && lastOtpSubmission) {
            const stillOtpInput = await hasVisibleOtpInput(page);
            const failed = looksLikeOtpFailure(text);
            const oldTrialLikelyRejected = lastOtpSubmission.isOld && stillOtpInput && Date.now() - lastOtpSubmission.submittedAt >= 5000;
            const nonMfaOtpStillPending = !lastOtpSubmission.isMfa && stillOtpInput && Date.now() - lastOtpSubmission.submittedAt >= 15000;
            if (failed || oldTrialLikelyRejected || nonMfaOtpStillPending) {
                log(`${lastOtpSubmission.isOld ? '旧验证码尝试未通过' : (nonMfaOtpStillPending ? '验证码提交后仍停留在验证页' : '验证码提交未通过')}，继续等待新验证码。`, cfg);
                otpSubmitted = false;
                lastOtpSubmission = null;
            }
        }
        if (/what brings you to chatgpt|we['’]?ll use this information|tell us about yourself|how familiar are you|what do you do|what best describes/i.test(text)) {
            await completeChatGptOnboardingIfPresent(page, cfg);
            await openSecuritySettings(page, cfg);
            await waitForSecurityReady(page, cfg);
            if (!passwordSubmitted) {
                const afterOnboardingText = await visibleText(page);
                const clickedAgain = changePasswordMode
                    ? await clickExistingPasswordEntry(page, cfg, afterOnboardingText)
                    : await clickAddPasswordEntry(page, cfg, afterOnboardingText);
                if (clickedAgain) {
                    log(`onboarding 后重新点击 ${changePasswordMode ? 'Password 改密入口' : 'Add password'}`, cfg);
                }
            }
            continue;
        }
        if (/you['’]?re all set|you are all set|一切就绪/i.test(text)) {
            log('检测到 You are all set 中间页，点击 Continue 后回到 Security 继续添加密码。', cfg);
            await clickByText(page, /continue|继续/i, 2500);
            await page.waitForTimeout(3500);
            await openSecuritySettings(page, cfg);
            await waitForSecurityReady(page, cfg);
            if (!passwordSubmitted) {
                const againText = await visibleText(page);
                if (!changePasswordMode && hasExistingPasswordText(againText)) {
                    if (cfg.currentPassword) {
                        changePasswordMode = true;
                        await clickExistingPasswordEntry(page, cfg, againText);
                        log('Continue 后 Security 页面显示已有密码，切换为改密流程。', cfg);
                    } else {
                        throw new Error(`EXISTING_PASSWORD_CURRENT_PASSWORD_MISSING ${againText.slice(0, 800)}`);
                    }
                }
                const clickedAgain = changePasswordMode
                    ? await clickExistingPasswordEntry(page, cfg, againText)
                    : await clickAddPasswordEntry(page, cfg, againText);
                if (clickedAgain) {
                    log(`Continue 后重新点击 ${changePasswordMode ? 'Password 改密入口' : 'Add password'}`, cfg);
                }
            }
            continue;
        }
        if (/password (has been )?(added|created|set)|密码.*(已|成功)|successfully/i.test(text) && passwordSubmitted) {
            return { success: true, alreadySet: false };
        }
        if (passwordSubmitted && /change password|更改密码|修改密码/i.test(text)) {
            return { success: true, alreadySet: false };
        }
        if (passwordSubmitted && /^https:\/\/chatgpt\.com\/?/.test(page.url()) && !/\/api\/auth\/callback/.test(page.url())) {
            log('密码提交后已回到 ChatGPT，判定添加密码成功。', cfg);
            return { success: true, alreadySet: false };
        }

        const passwordFields = changePasswordMode
            ? await fillChangePasswordFields(page, cfg.currentPassword || '', cfg.password)
            : await fillPasswordFields(page, cfg.password);
        if (passwordFields > 0) {
            // 前置 Add password 邮箱 OTP 通过后会进入密码输入页；提交密码后 OpenAI
            // 可能再跳到 /mfa-challenge/email-otp 做二次身份验证。此前的 otpSubmitted
            // 若保持 true，后续邮箱 OTP 页会被一直跳过，最终卡到 ADD_PASSWORD_TIMEOUT。
            if (otpSubmitted || lastOtpSubmission) {
                log('检测到密码输入页，重置验证码提交状态，准备处理提交密码后的二次验证。', cfg);
                otpSubmitted = false;
                lastOtpSubmission = null;
                oldOtpTrialIndex = oldOtpTrialCodes.length;
            }
            passwordSubmitted = true;
            passwordSubmittedAt = Date.now();
            log(`已填写${changePasswordMode ? '改密' : '密码'}字段 ${passwordFields} 个`, cfg);
            const clickedSubmit = await clickByText(page, /continue|save|submit|add password|set password|create password|change password|update password|done|next|继续|保存|提交|添加密码|设置密码|修改密码|更改密码|更新密码|完成|下一步/i, 2500);
            if (clickedSubmit) {
                log('已点击密码提交/继续按钮', cfg);
            } else {
                log('未找到密码提交按钮，尝试按 Enter 提交', cfg);
                await hardTimeout(page.keyboard.press('Enter'), 1500, 'enter submit timeout').catch(() => { });
            }
            continue;
        }

        const hasOtpInput = await hasVisibleOtpInput(page);
        if (hasOtpInput && !otpSubmitted) {
            let code = '';
            let isOldTrial = false;
            const useMfaTotp = cfg.mfaTotpSecret && isMfaTotpChallenge(page, text);
            if (useMfaTotp) {
                code = await generateTotpCode(cfg.mfaTotpSecret, cfg);
                log('检测到 Authenticator/MFA 验证，使用本轮 MFA TOTP。', cfg);
            } else if (oldOtpTrialIndex < oldOtpTrialCodes.length) {
                code = oldOtpTrialCodes[oldOtpTrialIndex];
                isOldTrial = true;
                oldOtpTrialIndex += 1;
                log(`添加密码阶段尝试历史验证码 ${code}（${oldOtpTrialIndex}/${oldOtpTrialCodes.length}），全部不通过后再等待新验证码。`, cfg);
                const markResult = await markSmsbowerWaitingNextCode(cfg.codeUrl, cfg);
                if (markResult === 'max') {
                    log('SMSBower 已到可收验证码次数上限，仍先提交旧验证码尝试；旧码不通过后再按取新码失败处理。', cfg);
                }
            } else {
                code = await waitForNewCode(cfg.codeUrl, blockedCodes, blockedSignatures, Number(cfg.otpTimeoutMs || 180000), Number(cfg.otpIntervalMs || 2000), cfg);
            }
            if (!useMfaTotp) {
                blockedCodes.add(code);
                recordUsedEmailCode(cfg, code);
            }
            await fillOtpCode(page, code);
            otpSubmitted = true;
            lastOtpSubmission = { code, isOld: isOldTrial, isMfa: Boolean(useMfaTotp), submittedAt: Date.now() };
            await clickByText(page, /continue|verify|submit|next|继续|验证|提交|下一步/i, 2500);
            continue;
        }

        if (/verify your email|verification code|temporary verification code|authenticator|authentication app|verification app|two[-\s]?factor|multi[-\s]?factor|mfa|2fa|totp|验证码|验证代码|身份验证器|认证器|验证器|两步|二步|双重|多重/i.test(text) && !otpSubmitted) {
            let code = '';
            let isOldTrial = false;
            const useMfaTotp = cfg.mfaTotpSecret && isMfaTotpChallenge(page, text);
            if (useMfaTotp) {
                code = await generateTotpCode(cfg.mfaTotpSecret, cfg);
                log('检测到 Authenticator/MFA 验证，使用本轮 MFA TOTP。', cfg);
            } else if (oldOtpTrialIndex < oldOtpTrialCodes.length) {
                code = oldOtpTrialCodes[oldOtpTrialIndex];
                isOldTrial = true;
                oldOtpTrialIndex += 1;
                log(`添加密码阶段尝试历史验证码 ${code}（${oldOtpTrialIndex}/${oldOtpTrialCodes.length}），全部不通过后再等待新验证码。`, cfg);
                const markResult = await markSmsbowerWaitingNextCode(cfg.codeUrl, cfg);
                if (markResult === 'max') {
                    log('SMSBower 已到可收验证码次数上限，仍先提交旧验证码尝试；旧码不通过后再按取新码失败处理。', cfg);
                }
            } else {
                code = await waitForNewCode(cfg.codeUrl, blockedCodes, blockedSignatures, Number(cfg.otpTimeoutMs || 180000), Number(cfg.otpIntervalMs || 2000), cfg);
            }
            if (!useMfaTotp) {
                blockedCodes.add(code);
                recordUsedEmailCode(cfg, code);
            }
            if (await fillOtpCode(page, code)) {
                otpSubmitted = true;
                lastOtpSubmission = { code, isOld: isOldTrial, isMfa: Boolean(useMfaTotp), submittedAt: Date.now() };
                await clickByText(page, /continue|verify|submit|next|继续|验证|提交|下一步/i, 2500);
                continue;
            }
        }

        if (/too many requests|rate limit|稍后再试/i.test(text)) {
            throw new Error(`ADD_PASSWORD_RATE_LIMIT ${text.slice(0, 500)}`);
        }
    }
    await dumpDebug(page, cfg, cfg.passwordAddRequestSeen ? 'ADD_PASSWORD_UNCONFIRMED_AFTER_PASSWORD_ADD_SUBMIT' : 'ADD_PASSWORD_TIMEOUT');
    if (cfg.passwordAddRequestSeen) {
        const text = await visibleText(page);
        throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT password_add_submit_unconfirmed status=${Number(cfg.passwordAddLastStatus || 0) || ''} error=${String(cfg.passwordAddLastError || '').slice(0, 120)} url=${page.url()} ${text.slice(0, 500)}`);
    }
    if (passwordSubmitted && /auth\.openai\.com\/reset-password\/new-password/i.test(page.url())) {
        const text = await visibleText(page);
        throw new Error(`ADD_PASSWORD_PROXY_TIMEOUT final_pending_new_password_submit ${text.slice(0, 500)}`);
    }
    throw new Error('ADD_PASSWORD_TIMEOUT');
}

async function main() {
    const configPath = argValue('--config');
    if (!configPath) throw new Error('missing --config');
    const cfg = loadJson(configPath);
    cfg.timeoutMs = Number(cfg.timeoutMs || 300000);
    cfg.otpTimeoutMs = Number(cfg.otpTimeoutMs || 180000);
    cfg.otpIntervalMs = Number(cfg.otpIntervalMs || 2000);
    cfg.usedEmailCodes = Array.isArray(cfg.usedEmailCodes) ? cfg.usedEmailCodes : [];
    const result = {
        success: false,
        email: cfg.email,
        alreadySet: false,
        storageStatePath: cfg.outputStorageStatePath || cfg.inputStorageStatePath || '',
        usedEmailCodes: [],
        savedAt: '',
    };
    let browser;
    let context;
    try {
        if (!cfg.inputStorageStatePath || !fs.existsSync(cfg.inputStorageStatePath)) {
            throw new Error('missing input storage state');
        }
        const headfulRequested = String(process.env.HEADFUL || '').trim() === '1';
        if (headfulRequested && !process.env.DISPLAY && process.env.BROWSER_VIEW_DISPLAY) {
            process.env.DISPLAY = process.env.BROWSER_VIEW_DISPLAY;
        }
        const canRunHeadful = headfulRequested && Boolean(process.env.DISPLAY);
        const launchOptions = {
            headless: !canRunHeadful,
            args: [
                '--no-sandbox',
                '--disable-dev-shm-usage',
                '--disable-blink-features=AutomationControlled',
                '--no-first-run',
                '--no-default-browser-check',
            ],
        };
        const pwProxy = playwrightProxyFromUrl(cfg.proxyUrl || process.env.MOTHER_BATCH_REGISTER_PROXY || process.env.OPENAI_HTTP_REGISTER_PROXY_URL || '');
        if (pwProxy) {
            launchOptions.proxy = pwProxy;
            log('Playwright 已启用当前账号全链路代理（register_proxy）。', cfg);
        }
        browser = await chromium.launch(launchOptions);
        context = await browser.newContext({
            storageState: cfg.inputStorageStatePath,
            viewport: { width: 1366, height: 900 },
            locale: 'en-US',
            timezoneId: 'UTC',
            userAgent: cfg.userAgent || undefined,
        });
        await installDirectStaticAssetRoutes(context, cfg);
        const page = await context.newPage();
        installPageNetworkDebug(page, cfg);
        const flowResult = await addPasswordFlow(page, cfg);
        const outputState = cfg.outputStorageStatePath || cfg.inputStorageStatePath;
        fs.mkdirSync(path.dirname(outputState), { recursive: true });
        await context.storageState({ path: outputState });
        result.success = true;
        result.alreadySet = Boolean(flowResult.alreadySet);
        result.storageStatePath = outputState;
        result.usedEmailCodes = Array.from(new Set(cfg.usedEmailCodes || []));
        result.savedAt = new Date().toISOString();
        if (cfg.resultPath) writeJson(cfg.resultPath, result);
        console.log('__PPLUS_PASSWORD_SET_RESULT__' + JSON.stringify(result));
        await context.close().catch(() => { });
        context = null;
    } catch (error) {
        if (context && result.storageStatePath) {
            try {
                fs.mkdirSync(path.dirname(result.storageStatePath), { recursive: true });
                await context.storageState({ path: result.storageStatePath });
            } catch (_) { /* ignore best-effort failure state save */ }
        }
        result.error = redact(error && (error.stack || error.message) || String(error), cfg);
        result.usedEmailCodes = Array.from(new Set(cfg.usedEmailCodes || []));
        result.savedAt = new Date().toISOString();
        if (cfg.resultPath) writeJson(cfg.resultPath, result);
        console.log('__PPLUS_PASSWORD_SET_RESULT__' + JSON.stringify(result));
        process.exitCode = 1;
    } finally {
        if (context) await context.close().catch(() => { });
        if (browser) await browser.close().catch(() => { });
    }
}

main().catch((error) => {
    console.error(error && (error.stack || error.message) || String(error));
    process.exit(1);
});
