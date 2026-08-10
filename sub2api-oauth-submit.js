#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const { spawn } = require('child_process');
const { chromium } = require('playwright-extra');
const stealth = require('puppeteer-extra-plugin-stealth')();
const {
    createTigerSmsClient,
    normalizeTigerSmsPhoneForPool,
    redactTigerSmsSecret
} = require('./tiger-sms-client');

chromium.use(stealth);

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function argValue(name, fallback = '') {
    const index = process.argv.indexOf(name);
    if (index >= 0 && index + 1 < process.argv.length) {
        return process.argv[index + 1];
    }
    return fallback;
}

function loadConfigFromArg() {
    const file = argValue('--config', '');
    if (file) {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    }
    const raw = process.env.SUB2API_OAUTH_FLOW_CONFIG || '';
    if (raw) {
        return JSON.parse(raw);
    }
    throw new Error('缺少 --config 配置文件');
}

function redact(text, cfg = {}) {
    let value = String(text || '');
    for (const secret of [
        cfg.password,
        cfg.mfaLink,
        cfg.mfaSecret,
        cfg.proxy,
        cfg.authUrl,
        cfg?.tiger?.apiKey
    ]) {
        const item = String(secret || '');
        if (item) {
            value = value.replaceAll(item, item.includes('@') ? '[EMAIL]' : '[SECRET]');
        }
    }
    value = redactTigerSmsSecret(value);
    value = value.replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@');
    value = value.replace(/([?&](?:code|state|session_id|token|key|api_key)=)[^&\s]+/gi, '$1[REDACTED]');
    return value;
}

function log(message, cfg = {}) {
    const line = redact(message, cfg);
    console.log(line);
    if (process.send) {
        process.send({ type: 'status', message: line });
    }
}


function isAuthenticatedSocksProxy(proxyValue) {
    const raw = String(proxyValue || '').trim();
    if (!raw || raw.toLowerCase() === 'direct') return false;
    try {
        const parsed = new URL(raw);
        const protocol = String(parsed.protocol || '').replace(/:$/, '').toLowerCase();
        return ['socks', 'socks5', 'socks5h'].includes(protocol) && Boolean(parsed.username || parsed.password);
    } catch (_) {
        return false;
    }
}

function findFreeLocalPort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.unref();
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            const port = Number(address && typeof address === 'object' ? address.port : 0);
            server.close((error) => {
                if (error) reject(error);
                else if (port > 0) resolve(port);
                else reject(new Error('未能分配本地代理端口'));
            });
        });
    });
}

function waitTcpPort(host, port, timeoutMs = 8000) {
    const deadline = Date.now() + Math.max(500, Number(timeoutMs) || 8000);
    return new Promise((resolve) => {
        const attempt = () => {
            const socket = net.createConnection({ host, port, timeout: 500 });
            let done = false;
            const finish = (ok) => {
                if (done) return;
                done = true;
                socket.destroy();
                if (ok) return resolve(true);
                if (Date.now() >= deadline) return resolve(false);
                setTimeout(attempt, 120);
            };
            socket.once('connect', () => finish(true));
            socket.once('timeout', () => finish(false));
            socket.once('error', () => finish(false));
        };
        attempt();
    });
}

function tailText(filePath, limit = 1600) {
    try {
        const text = fs.readFileSync(filePath, 'utf8');
        return text.slice(-Math.max(200, Number(limit) || 1600));
    } catch (_) {
        return '';
    }
}

async function startBrowserProxyBridgeIfNeeded(cfg = {}, rawProxy = '', label = 'Browser') {
    const upstream = String(rawProxy || '').trim();
    if (!isAuthenticatedSocksProxy(upstream)) {
        return null;
    }
    const script = path.join(__dirname, 'cliproxy-chain.js');
    if (!fs.existsSync(script)) {
        throw new Error('PROXY_BRIDGE_UNAVAILABLE cliproxy-chain.js not found');
    }
    const port = await findFreeLocalPort();
    const email = sanitizeSessionArtifactName(cfg.email || 'account');
    const flow = sanitizeSessionArtifactName(String(cfg.mode || cfg.flowType || cfg.flow_type || label || 'browser'));
    const stamp = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const logDir = path.join(__dirname, 'logs', 'proxy_bridge');
    fs.mkdirSync(logDir, { recursive: true });
    const logPath = path.join(logDir, `${flow}-${email}-${stamp}.log`);
    const out = fs.openSync(logPath, 'a');
    const env = {
        ...process.env,
        CLIPROXY_CHAIN_HOST: '127.0.0.1',
        CLIPROXY_CHAIN_PORT: String(port),
        CLIPROXY_UPSTREAM_PROXY: upstream,
        CLIPROXY_PRE_PROXY_URL: 'direct',
        CLIPROXY_CONNECT_RETRIES: process.env.CLIPROXY_CONNECT_RETRIES || '3'
    };
    const child = spawn(process.execPath, [script], {
        cwd: __dirname,
        env,
        stdio: ['ignore', out, out],
        detached: false
    });
    const bridge = {
        child,
        fd: out,
        port,
        localProxy: `http://127.0.0.1:${port}`,
        logPath,
        upstream
    };
    const ready = await waitTcpPort('127.0.0.1', port, 8000);
    if (!ready || child.exitCode != null) {
        await stopBrowserProxyBridge(bridge);
        throw new Error(`PROXY_BRIDGE_START_FAILED port=${port} code=${child.exitCode ?? ''} log=${redact(tailText(logPath), cfg)}`);
    }
    log(`当前浏览器代理：认证 SOCKS 上游已封装为本地 HTTP bridge ${bridge.localProxy}，本账号全链路复用同一上游。`, cfg);
    return bridge;
}

async function stopBrowserProxyBridge(bridge) {
    if (!bridge) return;
    const child = bridge.child;
    if (child && child.exitCode == null && !child.killed) {
        try { child.kill('SIGTERM'); } catch (_) { }
        await new Promise((resolve) => {
            const timer = setTimeout(() => {
                try { child.kill('SIGKILL'); } catch (_) { }
                resolve();
            }, 2500);
            child.once('exit', () => {
                clearTimeout(timer);
                resolve();
            });
        });
    }
    if (bridge.fd != null) {
        try { fs.closeSync(bridge.fd); } catch (_) { }
    }
}

function parseProxyUrl(proxyValue) {
    const raw = String(proxyValue || '').trim();
    if (!raw || raw.toLowerCase() === 'direct') {
        return null;
    }
    try {
        const parsed = new URL(raw);
        if (parsed.protocol === 'socks5h:') {
            parsed.protocol = 'socks5:';
        }
        const username = parsed.username ? decodeURIComponent(parsed.username) : '';
        const password = parsed.password ? decodeURIComponent(parsed.password) : '';
        parsed.username = '';
        parsed.password = '';
        const proxy = { server: parsed.toString().replace(/\/$/, '') };
        if (username) proxy.username = username;
        if (password) proxy.password = password;
        return proxy;
    } catch (_) {
        return { server: raw };
    }
}

function normalizeBrowserFingerprint(raw = {}) {
    const fp = raw && typeof raw === 'object' ? raw : {};
    const viewport = fp.viewport && typeof fp.viewport === 'object' ? fp.viewport : {};
    const screen = fp.screen && typeof fp.screen === 'object' ? fp.screen : {};
    const width = Number(viewport.width || screen.width || 0) || 0;
    const height = Number(viewport.height || screen.height || 0) || 0;
    const out = {};
    if (String(fp.userAgent || '').trim()) out.userAgent = String(fp.userAgent).trim();
    if (width > 0 && height > 0) out.viewport = { width, height };
    if (String(fp.locale || '').trim()) out.locale = String(fp.locale).trim();
    if (String(fp.timezoneId || fp.timezone || '').trim()) out.timezoneId = String(fp.timezoneId || fp.timezone).trim();
    if (Number(fp.deviceScaleFactor || 0) > 0) out.deviceScaleFactor = Number(fp.deviceScaleFactor);
    const headers = {};
    if (String(fp.acceptLanguage || '').trim()) headers['accept-language'] = String(fp.acceptLanguage).trim();
    if (String(fp.secChUa || '').trim()) headers['sec-ch-ua'] = String(fp.secChUa).trim();
    if (String(fp.secChUaPlatform || '').trim()) headers['sec-ch-ua-platform'] = String(fp.secChUaPlatform).trim();
    if (String(fp.deviceId || '').trim()) headers['oai-device-id'] = String(fp.deviceId).trim();
    if (Object.keys(headers).length) out.extraHTTPHeaders = headers;
    return out;
}

function normalizeTotpSecret(secret = '') {
    let text = String(secret || '').trim();
    if (!text) return '';
    if (/^otpauth:\/\//i.test(text)) {
        try {
            const parsed = new URL(text);
            text = parsed.searchParams.get('secret') || '';
        } catch (_) { }
    }
    const liveMatch = text.match(/(?:2fa\.live\/tok\/|\/tok\/)([A-Z2-7=]+)/i);
    if (liveMatch) {
        text = liveMatch[1];
    }
    const secretMatch = text.match(/secret=([A-Z2-7=]+)/i);
    if (secretMatch) {
        text = secretMatch[1];
    }
    return text.replace(/[^A-Z2-7=]/gi, '').toUpperCase().replace(/=+$/g, '');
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

async function generateTotpCode(secret) {
    const normalized = normalizeTotpSecret(secret);
    if (!normalized) {
        throw new Error('MFA Secret 为空，无法生成 TOTP');
    }
    const now = Math.floor(Date.now() / 1000);
    const remain = 30 - (now % 30);
    if (remain <= 2) {
        await sleep((remain + 1) * 1000);
    }
    const counter = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const msg = Buffer.alloc(8);
    msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
    msg.writeUInt32BE(counter >>> 0, 4);
    const hmac = crypto.createHmac('sha1', base32Decode(normalized)).update(msg).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary = ((hmac[offset] & 0x7f) << 24)
        | ((hmac[offset + 1] & 0xff) << 16)
        | ((hmac[offset + 2] & 0xff) << 8)
        | (hmac[offset + 3] & 0xff);
    return String(binary % 1000000).padStart(6, '0');
}

function extractOAuthCallback(url, redirectUri = '') {
    const raw = String(url || '');
    if (!raw) return null;
    let parsed;
    try {
        parsed = new URL(raw);
    } catch (_) {
        return null;
    }
    const code = parsed.searchParams.get('code') || '';
    const state = parsed.searchParams.get('state') || '';
    if (!code) return null;
    if (redirectUri) {
        try {
            const expected = new URL(redirectUri);
            if (parsed.hostname !== expected.hostname || parsed.pathname !== expected.pathname) {
                return null;
            }
        } catch (_) { }
    } else if (!/\/auth\/callback/i.test(parsed.pathname)) {
        return null;
    }
    return {
        code,
        state,
        callbackUrl: raw
    };
}

async function visibleText(page) {
    return String(await page.textContent('body', { timeout: 2000 }).catch(() => '') || '');
}

async function firstVisible(page, selectors, timeoutMs = 1000) {
    const deadline = Date.now() + Math.max(1, Number(timeoutMs || 1000));
    const list = Array.isArray(selectors) ? selectors : [selectors];
    while (Date.now() < deadline) {
        for (const selector of list) {
            const locator = page.locator(selector);
            const count = await locator.count().catch(() => 0);
            for (let i = 0; i < count; i += 1) {
                const item = locator.nth(i);
                if (await item.isVisible().catch(() => false)) {
                    const disabled = await item.evaluate((node) => Boolean(node.disabled || node.readOnly || node.getAttribute('aria-readonly') === 'true')).catch(() => false);
                    if (!disabled) {
                        return item;
                    }
                }
            }
        }
        await page.waitForTimeout(150);
    }
    return null;
}

async function fillInput(locator, value) {
    await locator.waitFor({ state: 'visible', timeout: 10000 });
    await locator.click({ clickCount: 3 }).catch(() => { });
    await locator.fill('');
    await locator.type(String(value || ''), { delay: 35 + Math.random() * 55 });
}

async function clickButtonByText(page, regex, timeoutMs = 2500) {
    const candidates = [
        page.getByRole('button', { name: regex }).first(),
        page.getByRole('link', { name: regex }).first(),
        page.locator('button, a, input[type="submit"]').filter({ hasText: regex }).first(),
        page.locator('button[type="submit"], input[type="submit"]').first()
    ];
    const deadline = Date.now() + Math.max(1, Number(timeoutMs || 2500));
    while (Date.now() < deadline) {
        for (const candidate of candidates) {
            if (await candidate.isVisible().catch(() => false)) {
                await candidate.click({ force: true }).catch(async () => {
                    await candidate.evaluate((node) => {
                        if (node instanceof HTMLElement) node.click();
                    }).catch(() => { });
                });
                await page.waitForTimeout(800);
                return true;
            }
        }
        await page.waitForTimeout(150);
    }
    return false;
}

async function submitForm(page) {
    const clicked = await clickButtonByText(
        page,
        /continue|next|submit|sign in|log in|verify|send|authorize|allow|accept|继续|下一步|提交|登录|验证|发送|授权|允许|同意/i,
        3000
    );
    if (!clicked) {
        await page.keyboard.press('Enter').catch(() => { });
        await page.waitForTimeout(1000);
    }
}

function isMfaPromptText(text = '', url = '') {
    if (/\/mfa-challenge\/email-otp/i.test(String(url || ''))) {
        return false;
    }
    return /authenticator|authentication app|verification app|one[-\s]?time password|two[-\s]?factor|multi[-\s]?factor|mfa|2fa|totp|身份验证器|认证器|验证器|两步|二步|双重|多重/i.test(String(text || ''))
        && !/email|e-mail|mailbox|temporary verification code sent|sent.*code.*email|邮箱|邮件|收件箱/i.test(String(text || ''));
}

async function findOtpInput(page, timeoutMs = 1000) {
    const notPhone = ':not([name*="phone" i]):not([id*="phone" i]):not([autocomplete="tel"]):not([autocomplete="tel-national"])';
    return firstVisible(page, [
        `input[autocomplete="one-time-code"]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`,
        `input[inputmode="numeric"]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`,
        `input[name*="otp" i]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`,
        `input[id*="otp" i]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`,
        `input[name*="code" i]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`,
        `input[id*="code" i]:not([type="email"]):not([type="password"]):not([type="tel"])${notPhone}`
    ], timeoutMs);
}

async function isPhoneVerificationPage(page) {
    const url = String(page.url() || '');
    const text = await visibleText(page);
    return /\/add-phone|phone-number|phone_number/i.test(url)
        || /phone number is required|add(?: a)? phone|verify(?: your)? phone|send.*code.*phone|text message|sms|电话号码|手机号|手机号码|短信/i.test(text);
}

function buildTigerGetNumberParams(tiger = {}) {
    const service = String(tiger.serviceCode || tiger.service_code || tiger.service || '').trim();
    if (!service) {
        throw new Error('Tiger SMS 服务 code 未配置');
    }
    const params = {
        service,
        country: String(tiger.country || '6').trim() || '6'
    };
    const maxPrice = String(tiger.maxPrice || tiger.max_price || '').trim();
    if (maxPrice) params.maxPrice = maxPrice;
    return params;
}

function formatActivationPhoneForOpenAI(activation) {
    const raw = String(activation?.phoneNumber || '').replace(/\D/g, '');
    const countryPhoneCode = String(activation?.countryPhoneCode || '').replace(/\D/g, '');
    let digits = raw;
    if (countryPhoneCode && digits && !digits.startsWith(countryPhoneCode)) {
        digits = `${countryPhoneCode}${digits}`;
    }
    return digits ? `+${digits}` : '';
}

function activationNationalPhone(activation) {
    const raw = String(activation?.phoneNumber || '').replace(/\D/g, '');
    const countryPhoneCode = String(activation?.countryPhoneCode || '').replace(/\D/g, '');
    if (countryPhoneCode && raw.startsWith(countryPhoneCode) && raw.length > countryPhoneCode.length + 4) {
        return raw.slice(countryPhoneCode.length);
    }
    return raw;
}

async function selectPhoneCountryIfPresent(page, activation, cfg = {}) {
    const countryPhoneCode = String(activation?.countryPhoneCode || '').replace(/\D/g, '');
    if (!countryPhoneCode) {
        return false;
    }
    const selects = page.locator('select');
    const count = await selects.count().catch(() => 0);
    for (let i = 0; i < count; i += 1) {
        const select = selects.nth(i);
        if (!(await select.isVisible().catch(() => false))) {
            continue;
        }
        const matchedValue = await select.evaluate((node, code) => {
            const options = Array.from(node.options || []);
            const wanted = `+${code}`;
            const match = options.find((option) => {
                const text = String(option.textContent || '').replace(/\s+/g, ' ');
                const value = String(option.value || '');
                return text.includes(wanted)
                    || value === code
                    || value === wanted
                    || value.includes(wanted)
                    || value.endsWith(`-${code}`);
            });
            return match ? match.value : '';
        }, countryPhoneCode).catch(() => '');
        if (matchedValue) {
            await select.selectOption(matchedValue).catch(async () => {
                await select.evaluate((node, value) => {
                    node.value = value;
                    node.dispatchEvent(new Event('input', { bubbles: true }));
                    node.dispatchEvent(new Event('change', { bubbles: true }));
                }, matchedValue).catch(() => { });
            });
            log(`📱 [TigerSMS] 已选择手机号国家码 +${countryPhoneCode}`, cfg);
            return true;
        }
    }
    return false;
}

async function pollTigerSmsCode(client, activationId, cfg = {}) {
    const timeoutMs = Math.max(30000, Number(cfg?.tiger?.smsTimeoutMs || cfg?.smsTimeoutMs || 180000) || 180000);
    const intervalMs = Math.max(1000, Number(cfg?.tiger?.smsIntervalMs || cfg?.smsIntervalMs || 3000) || 3000);
    const deadline = Date.now() + timeoutMs;
    let round = 0;
    while (Date.now() < deadline) {
        round += 1;
        const status = await client.getStatus(activationId, { v2: true }).catch(async (error) => {
            if (/BAD_ACTION/i.test(error?.code || error?.message || '')) {
                return client.getStatus(activationId, { v2: false });
            }
            throw error;
        });
        if (status.ready && status.code) {
            return status.code;
        }
        if (round === 1 || round % 5 === 0) {
            log(`📱 [TigerSMS] 等待短信验证码 ${round}...`, cfg);
        }
        await sleep(intervalMs);
    }
    throw new Error('Tiger SMS 等待短信验证码超时');
}

async function handlePhoneVerification(page, cfg = {}) {
    const tiger = cfg.tiger || {};
    const client = createTigerSmsClient({
        apiKey: tiger.apiKey,
        baseUrl: tiger.baseUrl
    });
    log('📱 [TigerSMS] 检测到手机号验证，正在请求号码...', cfg);
    const activation = await client.getNumber(buildTigerGetNumberParams(tiger), { v2: true, fallbackToV1: true });
    const activationId = activation.activationId;
    const phoneDisplay = formatActivationPhoneForOpenAI(activation);
    if (!phoneDisplay) {
        throw new Error('Tiger SMS 未返回可填写手机号');
    }
    try {
        const phoneInput = await firstVisible(page, [
            'input[type="tel"]',
            'input[name*="phone" i]',
            'input[id*="phone" i]',
            'input[autocomplete="tel"]'
        ], 25000);
        if (!phoneInput) {
            throw new Error('手机号验证页未找到手机号输入框');
        }
        log(`📱 [TigerSMS] 已获取号码 ${phoneDisplay.replace(/(\+\d{1,3})\d+(\d{4})$/, '$1***$2')}，正在填写...`, cfg);
        const countrySelected = await selectPhoneCountryIfPresent(page, activation, cfg);
        const phoneForInput = countrySelected ? activationNationalPhone(activation) : phoneDisplay;
        await fillInput(phoneInput, phoneForInput);
        await submitForm(page);
        await page.waitForTimeout(2500);

        const code = await pollTigerSmsCode(client, activationId, cfg);
        log('📱 [TigerSMS] 已收到短信验证码，正在提交...', cfg);
        const otpInput = await findOtpInput(page, 30000)
            || await firstVisible(page, [
                'input[type="tel"]:not([name*="phone" i]):not([id*="phone" i])',
                'input[type="text"]:not([type="email"]):not([type="password"])'
            ], 5000);
        if (!otpInput) {
            throw new Error('手机号验证码页未找到验证码输入框');
        }
        await fillInput(otpInput, code);
        await submitForm(page);
        await page.waitForTimeout(3500);
        await client.finish(activationId).catch(() => { });
        return {
            activationId,
            phone: normalizeTigerSmsPhoneForPool(activation.phoneNumber),
            statusUrl: activation.statusUrl || ''
        };
    } catch (error) {
        await client.cancel(activationId).catch(() => { });
        throw error;
    }
}

function sanitizeSessionArtifactName(value) {
    return String(value || 'artifact')
        .trim()
        .replace(/[\\/:*?"<>|]/g, '_')
        .replace(/\s+/g, '_')
        .slice(0, 180) || 'artifact';
}

function findTokenFieldRecursive(value, keys) {
    if (!value || typeof value !== 'object') return '';
    if (Array.isArray(value)) {
        for (const child of value) {
            const found = findTokenFieldRecursive(child, keys);
            if (found) return found;
        }
        return '';
    }
    for (const key of keys) {
        const token = value[key];
        if (typeof token === 'string' && token.trim()) return token.trim();
    }
    for (const child of Object.values(value)) {
        const found = findTokenFieldRecursive(child, keys);
        if (found) return found;
    }
    return '';
}

function extractAccessTokenFromSessionData(data) {
    return findTokenFieldRecursive(data, ['accessToken', 'access_token', 'chatgpt_session_access_token', 'activation_account_token', 'at', 'acctk']);
}

async function fetchChatGptSessionData(page) {
    try {
        const result = await page.evaluate(async () => {
            const resp = await fetch('https://chatgpt.com/api/auth/session', {
                credentials: 'include',
                cache: 'no-store'
            });
            const text = await resp.text();
            return { ok: resp.ok, status: resp.status, text };
        });
        let parsed = null;
        try { parsed = JSON.parse(String(result?.text || '{}')); } catch (_) { parsed = null; }
        return {
            ok: Boolean(result?.ok),
            status: Number(result?.status || 0),
            text: String(result?.text || ''),
            data: parsed
        };
    } catch (error) {
        return { ok: false, status: 0, text: '', data: null, error: error.message || String(error || '') };
    }
}

function writeSessionArtifact(cfg = {}, sessionData = {}, meta = {}) {
    const email = String(cfg.email || '').trim();
    const explicitPath = String(cfg.sessionArtifactPath || cfg.session_artifact_path || '').trim();
    const artifactDir = explicitPath
        ? path.dirname(explicitPath)
        : path.join(__dirname, 'logs', 'sub_account_sessions');
    fs.mkdirSync(artifactDir, { recursive: true });
    const artifactPath = explicitPath || path.join(artifactDir, `${sanitizeSessionArtifactName(email)}_${Date.now()}.json`);
    fs.writeFileSync(artifactPath, JSON.stringify({
        email,
        capturedAt: new Date().toISOString(),
        ...meta,
        session: sessionData || {}
    }, null, 2), 'utf8');
    return artifactPath;
}

async function runChatGptSessionFetchBrowserFlow(cfg = {}) {
    const email = String(cfg.email || '').trim();
    const password = String(cfg.password || '');
    if (!email) throw new Error('缺少登录邮箱');
    if (!password) throw new Error('缺少登录密码');
    const mfaSecret = normalizeTotpSecret(cfg.mfaSecret || cfg.mfa_secret || cfg.mfaLink || cfg.mfa_link || '');
    const timeoutMs = Math.max(60000, Number(cfg.timeoutMs || 5 * 60 * 1000) || 5 * 60 * 1000);
    const deadline = Date.now() + timeoutMs;
    let browser;
    let proxyBridge = null;

    const launchOptions = {
        headless: String(cfg.headful ?? process.env.HEADFUL ?? '').trim() !== '1'
    };
    const chromiumChannel = String(cfg.chromiumChannel || cfg.chromium_channel || process.env.CHROMIUM_CHANNEL || '').trim();
    if (chromiumChannel) launchOptions.channel = chromiumChannel;
    const rawProxy = String(cfg.proxy || cfg.proxyUrl || process.env.SUB_SESSION_FETCH_PROXY || process.env.SUB2API_OAUTH_PROXY || process.env.PROXY || '').trim();
    proxyBridge = await startBrowserProxyBridgeIfNeeded(cfg, rawProxy, 'Session');
    const proxy = parseProxyUrl(proxyBridge?.localProxy || rawProxy);
    if (proxy) launchOptions.proxy = proxy;
    const isolationDir = String(cfg.isolationDir || '').trim();
    if (isolationDir) {
        fs.mkdirSync(isolationDir, { recursive: true });
        launchOptions.downloadsPath = path.join(isolationDir, 'downloads');
        fs.mkdirSync(launchOptions.downloadsPath, { recursive: true });
    }

    try {
        log(`🎟️ [Session] 打开 ChatGPT 登录页，账号 ${email}`, cfg);
        browser = await chromium.launch(launchOptions);
        const context = await browser.newContext(normalizeBrowserFingerprint(cfg.fingerprint || {}));
        const page = await context.newPage();
        const startUrl = String(cfg.startUrl || cfg.start_url || 'https://chatgpt.com/auth/login').trim() || 'https://chatgpt.com/auth/login';
        await page.goto(startUrl, { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(async () => {
            await page.goto('https://chatgpt.com', { waitUntil: 'domcontentloaded', timeout: 45000 });
        });

        let emailSubmitted = false;
        let passwordSubmitted = false;
        let mfaSubmittedAt = 0;
        let lastBodyText = '';
        let lastSessionStatus = 0;
        let lastSessionText = '';

        while (Date.now() < deadline) {
            const url = String(page.url() || '');
            const text = await visibleText(page);
            lastBodyText = text;

            if (/continue on another device|scan the qr code|access to your camera/i.test(text)) {
                throw new Error('OpenAI 触发设备/二维码验证，需要换代理或人工处理');
            }

            if (await isPhoneVerificationPage(page)) {
                if (!cfg?.tiger?.apiKey) {
                    throw new Error('取 Session 时遇到手机号验证，但 Tiger SMS 未配置');
                }
                await handlePhoneVerification(page, cfg);
                continue;
            }

            if (/chatgpt\.com/i.test(url)) {
                const fetched = await fetchChatGptSessionData(page);
                lastSessionStatus = fetched.status;
                lastSessionText = fetched.text;
                const token = extractAccessTokenFromSessionData(fetched.data || {});
                if (token) {
                    const sessionArtifactPath = writeSessionArtifact(cfg, fetched.data, {
                        source: 'session_fetch_browser',
                        httpStatus: fetched.status,
                        proxySourceKey: cfg.proxySourceKey || '',
                        fingerprintFlow: cfg.fingerprintFlow || cfg?.fingerprint?.flowName || ''
                    });
                    let storageStatePath = String(cfg.storageStatePath || cfg.storage_state_path || '').trim();
                    if (storageStatePath) {
                        fs.mkdirSync(path.dirname(storageStatePath), { recursive: true });
                        const state = await context.storageState({ path: storageStatePath });
                        state._pplus_accessToken = token;
                        state._pplusEmail = email;
                        state._pplusCapturedAt = new Date().toISOString();
                        fs.writeFileSync(storageStatePath, JSON.stringify(state, null, 2), 'utf8');
                    }
                    log('✅ [Session] 已获取完整 Session 和 AccessToken', cfg);
                    return {
                        email,
                        accessToken: token,
                        sessionData: fetched.data,
                        sessionArtifactPath,
                        storageStatePath
                    };
                }
            }

            const emailInput = await firstVisible(page, [
                'input[type="email"]',
                'input[name="username"]',
                'input[name*="email" i]',
                'input[autocomplete="username"]'
            ], 800);
            if (emailInput && !emailSubmitted) {
                log('🔐 [Session] 填写邮箱...', cfg);
                await fillInput(emailInput, email);
                emailSubmitted = true;
                await submitForm(page);
                continue;
            }

            const passwordInput = await firstVisible(page, [
                'input[type="password"]',
                'input[name*="password" i]',
                'input[id*="password" i]',
                'input[autocomplete*="password" i]'
            ], 800);
            if (passwordInput && !passwordSubmitted) {
                log('🔐 [Session] 填写密码...', cfg);
                await fillInput(passwordInput, password);
                passwordSubmitted = true;
                await submitForm(page);
                continue;
            }

            const otpInput = await findOtpInput(page, 800);
            if (otpInput && mfaSecret && isMfaPromptText(text, url) && Date.now() - mfaSubmittedAt > 15000) {
                const code = await generateTotpCode(mfaSecret);
                log('🔐 [Session] 检测到 MFA，提交 TOTP...', cfg);
                await fillInput(otpInput, code);
                mfaSubmittedAt = Date.now();
                await submitForm(page);
                continue;
            }

            const emailStillVisible = await firstVisible(page, ['input[type="email"]'], 200);
            if (!emailStillVisible && emailSubmitted) emailSubmitted = false;
            const passwordStillVisible = await firstVisible(page, ['input[type="password"]'], 200);
            if (!passwordStillVisible && passwordSubmitted) passwordSubmitted = false;

            await page.waitForLoadState('domcontentloaded', { timeout: 1500 }).catch(() => { });
            await page.waitForTimeout(1000);
        }

        const sessionHint = lastSessionStatus ? `session status=${lastSessionStatus}, body=${String(lastSessionText || '').slice(0, 180)}` : '';
        throw new Error(`取 Session 浏览器流程超时，最后页面: ${String(lastBodyText || '').slice(0, 260)} ${sessionHint}`.trim());
    } finally {
        if (browser) await browser.close().catch(() => { });
        await stopBrowserProxyBridge(proxyBridge).catch(() => { });
    }
}

async function runSub2apiOAuthBrowserFlow(cfg = {}) {
    const authUrl = String(cfg.authUrl || cfg.auth_url || '').trim();
    if (!authUrl) throw new Error('缺少 Sub2API auth_url');
    const email = String(cfg.email || '').trim();
    const password = String(cfg.password || '');
    if (!email) throw new Error('缺少登录邮箱');
    if (!password) throw new Error('缺少登录密码');
    const redirectUri = String(cfg.redirectUri || cfg.redirect_uri || 'http://localhost:1455/auth/callback').trim();
    const mfaSecret = normalizeTotpSecret(cfg.mfaSecret || cfg.mfa_secret || cfg.mfaLink || cfg.mfa_link || '');
    const timeoutMs = Math.max(60000, Number(cfg.timeoutMs || 5 * 60 * 1000) || 5 * 60 * 1000);
    const deadline = Date.now() + timeoutMs;
    let browser;
    let proxyBridge = null;
    let callback = null;
    let phoneResult = null;

    const launchOptions = {
        headless: String(cfg.headful ?? process.env.HEADFUL ?? '').trim() !== '1'
    };
    const chromiumChannel = String(cfg.chromiumChannel || cfg.chromium_channel || process.env.CHROMIUM_CHANNEL || '').trim();
    if (chromiumChannel) {
        launchOptions.channel = chromiumChannel;
    }
    const rawProxy = String(cfg.proxy || cfg.proxyUrl || process.env.SUB2API_OAUTH_PROXY || process.env.PROXY || '').trim();
    proxyBridge = await startBrowserProxyBridgeIfNeeded(cfg, rawProxy, 'Sub2API OAuth');
    const proxy = parseProxyUrl(proxyBridge?.localProxy || rawProxy);
    if (proxy) {
        launchOptions.proxy = proxy;
    }
    const isolationDir = String(cfg.isolationDir || '').trim();
    if (isolationDir) {
        fs.mkdirSync(isolationDir, { recursive: true });
        launchOptions.downloadsPath = path.join(isolationDir, 'downloads');
        fs.mkdirSync(launchOptions.downloadsPath, { recursive: true });
    }

    try {
        log(`🔐 [Sub2API OAuth] 打开授权链接，账号 ${email}`, cfg);
        browser = await chromium.launch(launchOptions);
        const context = await browser.newContext(normalizeBrowserFingerprint(cfg.fingerprint || {}));
        const page = await context.newPage();
        page.on('request', (request) => {
            const found = extractOAuthCallback(request.url(), redirectUri);
            if (found && !callback) callback = found;
        });
        page.on('framenavigated', (frame) => {
            const found = extractOAuthCallback(frame.url(), redirectUri);
            if (found && !callback) callback = found;
        });

        await page.goto(authUrl, { waitUntil: 'domcontentloaded', timeout: 45000 });
        let emailSubmitted = false;
        let passwordSubmitted = false;
        let mfaSubmittedAt = 0;
        let authorizeClicks = 0;
        let lastBodyText = '';

        while (Date.now() < deadline) {
            const current = extractOAuthCallback(page.url(), redirectUri);
            if (current) callback = current;
            if (callback) {
                log('✅ [Sub2API OAuth] 已捕获 OpenAI OAuth 回调 code', cfg);
                return {
                    code: callback.code,
                    state: callback.state,
                    callbackUrl: callback.callbackUrl,
                    phone: phoneResult
                };
            }

            const text = await visibleText(page);
            lastBodyText = text;
            const url = String(page.url() || '');
            if (/continue on another device|scan the qr code|access to your camera/i.test(text)) {
                throw new Error('OpenAI 触发设备/二维码验证，需要换代理或人工处理');
            }

            if (await isPhoneVerificationPage(page)) {
                phoneResult = await handlePhoneVerification(page, cfg);
                continue;
            }

            const emailInput = await firstVisible(page, [
                'input[type="email"]',
                'input[name="username"]',
                'input[name*="email" i]',
                'input[autocomplete="username"]'
            ], 800);
            if (emailInput && !emailSubmitted) {
                log('🔐 [Sub2API OAuth] 填写邮箱...', cfg);
                await fillInput(emailInput, email);
                emailSubmitted = true;
                await submitForm(page);
                continue;
            }

            const passwordInput = await firstVisible(page, [
                'input[type="password"]',
                'input[name*="password" i]',
                'input[id*="password" i]',
                'input[autocomplete*="password" i]'
            ], 800);
            if (passwordInput && !passwordSubmitted) {
                log('🔐 [Sub2API OAuth] 填写密码...', cfg);
                await fillInput(passwordInput, password);
                passwordSubmitted = true;
                await submitForm(page);
                continue;
            }

            const otpInput = await findOtpInput(page, 800);
            if (otpInput && mfaSecret && isMfaPromptText(text, url) && Date.now() - mfaSubmittedAt > 15000) {
                const code = await generateTotpCode(mfaSecret);
                log('🔐 [Sub2API OAuth] 检测到 MFA，提交 TOTP...', cfg);
                await fillInput(otpInput, code);
                mfaSubmittedAt = Date.now();
                await submitForm(page);
                continue;
            }

            if (/authorize|allow|consent|grant access|continue to|授权|允许|同意|继续/i.test(text) && authorizeClicks < 5) {
                const clicked = await clickButtonByText(page, /authorize|allow|accept|continue|grant access|授权|允许|同意|继续/i, 1200);
                if (clicked) {
                    authorizeClicks += 1;
                    log(`✍️ [Sub2API OAuth] 已点击授权确认 (${authorizeClicks})`, cfg);
                    continue;
                }
            }

            const emailStillVisible = await firstVisible(page, ['input[type="email"]'], 200);
            if (!emailStillVisible && emailSubmitted) {
                emailSubmitted = false;
            }
            const passwordStillVisible = await firstVisible(page, ['input[type="password"]'], 200);
            if (!passwordStillVisible && passwordSubmitted) {
                passwordSubmitted = false;
            }

            await page.waitForLoadState('domcontentloaded', { timeout: 1500 }).catch(() => { });
            await page.waitForTimeout(1000);
        }

        throw new Error(`Sub2API OAuth 浏览器流程超时，最后页面: ${String(lastBodyText || '').slice(0, 300)}`);
    } finally {
        if (browser) {
            await browser.close().catch(() => { });
        }
        await stopBrowserProxyBridge(proxyBridge).catch(() => { });
    }
}

if (require.main === module) {
    let cfg = {};
    try {
        cfg = loadConfigFromArg();
        const runner = String(cfg.mode || cfg.flowType || cfg.flow_type || '').trim() === 'session_fetch'
            ? runChatGptSessionFetchBrowserFlow
            : runSub2apiOAuthBrowserFlow;
        runner(cfg)
            .then((result) => {
                if (process.send) {
                    process.send({ type: 'result', result });
                } else {
                    console.log(JSON.stringify({ success: true, result }, null, 2));
                }
                process.exit(0);
            })
            .catch((error) => {
                const message = redact(error.message || String(error || ''), cfg);
                if (process.send) {
                    process.send({ type: 'error', message });
                }
                console.error(message);
                process.exit(1);
            });
    } catch (error) {
        const message = redact(error.message || String(error || ''), cfg);
        if (process.send) {
            process.send({ type: 'error', message });
        }
        console.error(message);
        process.exit(1);
    }
}

module.exports = {
    normalizeTotpSecret,
    generateTotpCode,
    extractOAuthCallback,
    extractAccessTokenFromSessionData,
    runSub2apiOAuthBrowserFlow,
    runChatGptSessionFetchBrowserFlow
};
