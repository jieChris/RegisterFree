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

function truthyFlag(value, fallback = false) {
    if (value === true) return true;
    if (value === false) return false;
    const raw = String(value ?? '').trim().toLowerCase();
    if (!raw) return Boolean(fallback);
    if (['1', 'true', 'yes', 'y', 'on', 'headful', 'headed'].includes(raw)) return true;
    if (['0', 'false', 'no', 'n', 'off', 'headless'].includes(raw)) return false;
    return Boolean(fallback);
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

async function startXvfbIfNeeded(cfg = {}, headless = true) {
    if (headless || String(process.env.DISPLAY || '').trim()) return null;
    const xvfbPath = process.env.XVFB_BIN || 'Xvfb';
    const display = Number(process.env.PPLUS_XVFB_DISPLAY || 0) || (90 + crypto.randomInt(100));
    const child = spawn(xvfbPath, [`:${display}`, '-screen', '0', '1920x1080x24', '-nolisten', 'tcp'], {
        stdio: ['ignore', 'ignore', 'pipe'],
        detached: false
    });
    let stderr = '';
    child.stderr?.on('data', (chunk) => {
        stderr += String(chunk || '');
        if (stderr.length > 2000) stderr = stderr.slice(-2000);
    });
    await sleep(800);
    if (child.exitCode != null) {
        throw new Error(`XVFB_START_FAILED exit=${child.exitCode} ${redact(stderr, cfg)}`);
    }
    process.env.DISPLAY = `:${display}`;
    log(`🖥️ [Browser] 已启动 Xvfb DISPLAY=:${display}，使用 headed Chromium`, cfg);
    return child;
}

async function stopXvfb(child) {
    if (!child || child.exitCode != null || child.killed) return;
    try { child.kill('SIGTERM'); } catch (_) { }
    await new Promise((resolve) => {
        const timer = setTimeout(() => {
            try { child.kill('SIGKILL'); } catch (_) { }
            resolve();
        }, 1500);
        child.once('exit', () => {
            clearTimeout(timer);
            resolve();
        });
    });
}


async function launchBrowserContextWithOptionalProfile(cfg = {}, launchOptions = {}, contextOptions = {}, label = 'Browser') {
    const isolationDir = String(cfg.isolationDir || '').trim();
    if (isolationDir) {
        const profileDir = path.join(isolationDir, 'profile');
        const downloadsPath = path.join(isolationDir, 'downloads');
        fs.mkdirSync(profileDir, { recursive: true });
        fs.mkdirSync(downloadsPath, { recursive: true });
        const persistentOptions = {
            ...launchOptions,
            ...contextOptions,
            downloadsPath
        };
        const context = await chromium.launchPersistentContext(profileDir, persistentOptions);
        log(`🧩 [${label}] 使用持久化隔离 profile，后续同 isolationDir 可复用同一浏览器环境：${path.basename(isolationDir)}`, cfg);
        return { browser: null, context, persistent: true, profileDir, downloadsPath };
    }
    const browser = await chromium.launch(launchOptions);
    const context = await browser.newContext(contextOptions);
    return { browser, context, persistent: false, profileDir: '', downloadsPath: '' };
}

async function closeBrowserContextHandle(handle = {}) {
    if (handle?.context) {
        await handle.context.close().catch(() => { });
    }
    if (handle?.browser) {
        await handle.browser.close().catch(() => { });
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
    // 不能把 oai-device-id 作为全局 extraHTTPHeaders 注入。OAuth 页会从
    // auth-cdn.oaistatic.com 跨域加载前端脚本，自定义请求头会触发 CORS
    // preflight，而 CDN 不允许该 header，结果是 React/Router 代码加载失败，
    // 页面只剩 SSR 表单，Continue 后容易异常或停滞。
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
    try {
        return String(await page.evaluate(() => document.body?.innerText || document.body?.textContent || '') || '');
    } catch (_) {
        return String(await page.textContent('body', { timeout: 2000 }).catch(() => '') || '');
    }
}

function clipDiagText(value = '', limit = 360) {
    return String(value || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, Math.max(40, Number(limit) || 360));
}

async function collectPageDiagnostics(page, cfg = {}, reason = '') {
    const url = String(page.url() || '');
    const title = await page.title().catch(() => '');
    const text = await visibleText(page).catch(() => '');
    const inputs = await page.locator('input, textarea, select').evaluateAll((nodes) => nodes.slice(0, 80).map((node) => ({
        tag: String(node.tagName || '').toLowerCase(),
        type: String(node.getAttribute('type') || ''),
        name: String(node.getAttribute('name') || ''),
        id: String(node.getAttribute('id') || ''),
        autocomplete: String(node.getAttribute('autocomplete') || ''),
        placeholder: String(node.getAttribute('placeholder') || ''),
        ariaLabel: String(node.getAttribute('aria-label') || ''),
        text: String(node.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120),
        valueLength: 'value' in node ? String(node.value || '').length : 0,
        hasValue: 'value' in node ? Boolean(String(node.value || '')) : false
    }))).catch(() => []);
    const buttons = await page.locator('button, a, input[type="submit"], [role="button"]').evaluateAll((nodes) => nodes.slice(0, 80).map((node) => ({
        tag: String(node.tagName || '').toLowerCase(),
        type: String(node.getAttribute('type') || ''),
        href: String(node.getAttribute('href') || ''),
        role: String(node.getAttribute('role') || ''),
        ariaLabel: String(node.getAttribute('aria-label') || ''),
        text: String(node.innerText || node.textContent || node.getAttribute('value') || '').replace(/\s+/g, ' ').trim().slice(0, 160)
    }))).catch(() => []);
    const submitState = await inspectSubmitState(page, null).catch(() => null);
    return {
        email: String(cfg.email || ''),
        reason: String(reason || ''),
        capturedAt: new Date().toISOString(),
        url,
        title,
        textPreview: clipDiagText(text, 1200),
        inputs,
        buttons,
        submitState
    };
}

async function savePageDebugArtifact(page, cfg = {}, reason = '') {
    const email = sanitizeSessionArtifactName(cfg.email || 'account');
    const flow = sanitizeSessionArtifactName(String(cfg.mode || cfg.flowType || cfg.flow_type || 'sub2api_oauth'));
    const stamp = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const dir = path.join(__dirname, 'logs', 'sub2api_oauth', 'debug');
    fs.mkdirSync(dir, { recursive: true });
    const base = path.join(dir, `${flow}_${email}_${stamp}`);
    const screenshotPath = `${base}.png`;
    const htmlPath = `${base}.html`;
    const jsonPath = `${base}.json`;
    const diagnostics = await collectPageDiagnostics(page, cfg, reason);
    try {
        await page.screenshot({ path: screenshotPath, fullPage: true, timeout: 10000 });
        diagnostics.screenshotPath = screenshotPath;
    } catch (error) {
        diagnostics.screenshotError = error.message || String(error || '');
    }
    try {
        fs.writeFileSync(htmlPath, await page.content(), 'utf8');
        diagnostics.htmlPath = htmlPath;
    } catch (error) {
        diagnostics.htmlError = error.message || String(error || '');
    }
    try {
        fs.writeFileSync(jsonPath, JSON.stringify(diagnostics, null, 2), 'utf8');
        diagnostics.debugPath = jsonPath;
    } catch (error) {
        diagnostics.debugError = error.message || String(error || '');
    }
    return diagnostics;
}

async function buildPageDebugError(page, cfg = {}, message = '页面流程失败') {
    const diagnostics = await savePageDebugArtifact(page, cfg, message).catch((error) => ({
        debugError: error.message || String(error || ''),
        url: String(page.url() || ''),
        textPreview: ''
    }));
    const details = [
        message,
        diagnostics.url ? `url=${diagnostics.url}` : '',
        diagnostics.textPreview ? `页面=${clipDiagText(diagnostics.textPreview, 260)}` : '',
        diagnostics.screenshotPath ? `screenshot=${diagnostics.screenshotPath}` : '',
        diagnostics.debugPath ? `debug=${diagnostics.debugPath}` : '',
        diagnostics.debugError ? `debugError=${diagnostics.debugError}` : ''
    ].filter(Boolean).join('；');
    const error = new Error(details);
    error.pageDiagnostics = diagnostics;
    return error;
}

function isOAuthConsentPage(text = '', url = '') {
    const rawUrl = String(url || '');
    const bodyText = String(text || '').replace(/\s+/g, ' ').trim();
    // 登录页也会带 Codex/OAuth 的 Terms 文案，不能只靠正文里的 Continue/Terms 判断。
    // 授权确认页以 /sign-in-with-chatgpt/<app>/consent 或 authorize 为准。
    if (/\/sign-in-with-chatgpt\/(?:[^/?#]+\/)?(?:consent|authorize)(?:[/?#]|$)/i.test(rawUrl)) {
        return true;
    }
    // 兜底：明显的登录/注册页不能当成 OAuth consent，否则会在空邮箱页反复点 Continue。
    if (/welcome back|email address|email is required|don't have an account|sign up|continue with google|continue with apple|continue with microsoft|continue with phone|create account|log in/i.test(bodyText)) {
        return false;
    }
    return /\bcancel\b/i.test(bodyText)
        && /\bcontinue\b/i.test(bodyText)
        && /see what data .* receives|rate limits apply|can make mistakes/i.test(bodyText);
}

const CLOUDFLARE_CHALLENGE_SELECTOR = [
    '#challenge-form',
    '.cf-chl-widget',
    '[data-cf-chl-widget]',
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[title*="challenge" i]',
    'iframe[title*="Cloudflare" i]',
    'input[name="cf-turnstile-response"]',
    '.cf-turnstile',
    '[data-sitekey]',
    '[data-turnstile-widget-id]'
].join(', ');

async function hasVisibleCloudflareChallengeControl(page) {
    return await page.locator(CLOUDFLARE_CHALLENGE_SELECTOR).evaluateAll((nodes) => nodes.some((node) => {
        const style = window.getComputedStyle(node);
        const rect = node.getBoundingClientRect();
        return style.visibility !== 'hidden'
            && style.display !== 'none'
            && rect.width > 0
            && rect.height > 0;
    })).catch(() => false);
}

async function getCloudflareChallengeState(page, text = '', url = '') {
    const bodyText = String(text || '');
    const rawUrl = String(url || page.url() || '');
    if (isOAuthConsentPage(bodyText, rawUrl)) {
        return { isChallenge: false, hasControl: false, reason: 'oauth_consent' };
    }
    const normalAuthVisible = await firstVisible(page, [
        'input[type="email"]',
        'input[name="username"]',
        'input[autocomplete="username"]',
        'input[type="password"]'
    ], 150).catch(() => null);
    if (normalAuthVisible && /welcome back|email address|create account|sign up|log in|password|欢迎|邮箱|密码/i.test(bodyText)) {
        return { isChallenge: false, hasControl: false, reason: 'normal_auth' };
    }
    if (/\/mfa-challenge\//i.test(rawUrl) || isMfaPromptText(bodyText, rawUrl)) {
        return { isChallenge: false, hasControl: false, reason: 'mfa' };
    }
    if (isPhoneVerificationPromptText(bodyText, rawUrl)) {
        const phoneVisible = await firstVisible(page, [
            'input[type="tel"]',
            'input[name*="phone" i]',
            'input[id*="phone" i]',
            'input[autocomplete="tel"]',
            'input[autocomplete="tel-national"]'
        ], 150).catch(() => null);
        if (phoneVisible || /\/add-phone/i.test(rawUrl)) {
            return { isChallenge: false, hasControl: false, reason: 'phone' };
        }
    }
    const hasControl = await hasVisibleCloudflareChallengeControl(page);
    if (hasControl) {
        return { isChallenge: true, hasControl: true, reason: 'visible_control' };
    }
    if (/checking your browser|verify you are human|verifying you are human|just a moment|attention required|security check|human verification|sorry, you have been blocked|cloudflare.*(?:challenge|verification)|请稍候|正在验证|确认你是真人|验证你是真人|安全检查/i.test(bodyText)) {
        return { isChallenge: true, hasControl: false, reason: 'challenge_text' };
    }
    if (/\/cdn-cgi\/challenge-platform|challenges\.cloudflare\.com/i.test(rawUrl)) {
        return { isChallenge: true, hasControl: false, reason: 'challenge_url' };
    }
    return { isChallenge: false, hasControl: false, reason: 'none' };
}

async function isCloudflareChallengePage(page, text = '', url = '') {
    const state = await getCloudflareChallengeState(page, text, url);
    return Boolean(state.isChallenge);
}

async function waitForCloudflareResolution(page, cfg = {}, timeoutMs = 10000) {
    const deadline = Date.now() + Math.max(3000, Number(timeoutMs) || 10000);
    let logged = false;
    let lastState = { isChallenge: true, hasControl: false, reason: 'initial' };
    while (Date.now() < deadline) {
        if (!logged) {
            log(`🛡️ [Browser] 检测到 Cloudflare challenge，先等待最多 ${Math.ceil((deadline - Date.now()) / 1000)} 秒观察 checkbox/Turnstile 或自动放行`, cfg);
            logged = true;
        }
        await page.waitForTimeout(1000);
        const url = String(page.url() || '');
        const text = await visibleText(page).catch(() => '');
        if (isPhoneVerificationPromptText(text, url) || isMfaPromptText(text, url)) {
            log('✅ [Browser] Cloudflare challenge 已离开，进入手机号/MFA 页面', cfg);
            return { resolved: true, hasControl: false, reason: 'left_to_next_step' };
        }
        const state = await getCloudflareChallengeState(page, text, url);
        lastState = state;
        if (!state.isChallenge) {
            log('✅ [Browser] Cloudflare challenge 已自动完成，继续 OAuth 流程', cfg);
            return { resolved: true, hasControl: false, reason: 'auto_resolved' };
        }
        if (state.hasControl) {
            log('🛡️ [Browser] Cloudflare 已出现 checkbox/Turnstile 验证控件，继续等待页面验证结果', cfg);
            return { resolved: false, hasControl: true, reason: state.reason || 'visible_control' };
        }
    }
    log(`🛡️ [Browser] Cloudflare 等待 ${Math.ceil((Date.now() - (deadline - Math.max(3000, Number(timeoutMs) || 10000))) / 1000)} 秒后仍无 checkbox/Turnstile，准备换全新授权/代理/指纹环境重试`, cfg);
    return { resolved: false, hasControl: false, reason: lastState.reason || 'no_control_timeout' };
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

async function inputValue(locator) {
    return String(await locator.evaluate((node) => {
        if (!node) return '';
        if ('value' in node) return node.value || '';
        return node.textContent || '';
    }).catch(() => '') || '');
}

async function inspectSubmitState(page, locator = null) {
    return page.evaluate((node) => {
        const form = node?.form || node?.closest?.('form') || document.querySelector('form[action="/log-in"]');
        if (!form) {
            return {
                form: null,
                submitEvents: Array.isArray(window.__pplusSubmitEvents) ? window.__pplusSubmitEvents.slice(-10) : [],
                pendingForm: Boolean(window.__submitPendingForm)
            };
        }
        const submitters = Array.from(form.querySelectorAll('button, input[type="submit"], input[type="image"]')).map((item) => ({
            tag: item.tagName,
            type: item.getAttribute('type') || '',
            name: item.getAttribute('name') || '',
            value: item.getAttribute('value') || '',
            text: String(item.innerText || item.textContent || item.value || '').replace(/\s+/g, ' ').trim(),
            disabled: Boolean(item.disabled),
            ariaDisabled: item.getAttribute('aria-disabled') || '',
            connected: item.isConnected,
            rect: (() => {
                const r = item.getBoundingClientRect();
                return { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) };
            })()
        }));
        const input = form.querySelector('input[name="email"], input[type="email"], input[name="username"]');
        return {
            form: {
                action: form.getAttribute('action') || '',
                method: form.getAttribute('method') || '',
                id: form.id || '',
                noValidate: Boolean(form.noValidate),
                checkValidity: typeof form.checkValidity === 'function' ? form.checkValidity() : null,
                validationMessage: input?.validationMessage || '',
                inputValueLength: input && 'value' in input ? String(input.value || '').length : 0
            },
            submitters,
            submitEvents: Array.isArray(window.__pplusSubmitEvents) ? window.__pplusSubmitEvents.slice(-10) : [],
            clickEvents: Array.isArray(window.__pplusClickEvents) ? window.__pplusClickEvents.slice(-10) : [],
            pendingForm: Boolean(window.__submitPendingForm)
        };
    }, locator ? await locator.elementHandle().catch(() => null) : null).catch(() => ({
        form: null,
        submitEvents: [],
        clickEvents: [],
        pendingForm: false,
        error: 'evaluate_failed'
    }));
}

async function installSubmitDiagnostics(page) {
    await page.evaluate(() => {
        if (window.__pplusSubmitDiagnosticsInstalled) return;
        window.__pplusSubmitDiagnosticsInstalled = true;
        window.__pplusSubmitEvents = [];
        window.__pplusClickEvents = [];
        document.addEventListener('submit', (event) => {
            const form = event.target;
            if (!(form instanceof HTMLFormElement)) return;
            window.__pplusSubmitEvents.push({
                time: Date.now(),
                defaultPrevented: Boolean(event.defaultPrevented),
                action: form.getAttribute('action') || '',
                method: form.getAttribute('method') || '',
                submitter: event.submitter ? {
                    tag: event.submitter.tagName,
                    name: event.submitter.getAttribute('name') || '',
                    value: event.submitter.getAttribute('value') || '',
                    text: String(event.submitter.innerText || event.submitter.textContent || event.submitter.value || '').replace(/\s+/g, ' ').trim()
                } : null
            });
            if (window.__pplusSubmitEvents.length > 30) window.__pplusSubmitEvents.shift();
        }, true);
        document.addEventListener('click', (event) => {
            const element = event.target?.closest?.('button, input[type="submit"], input[type="image"]');
            if (!element) return;
            window.__pplusClickEvents.push({
                time: Date.now(),
                tag: element.tagName,
                type: element.getAttribute('type') || '',
                name: element.getAttribute('name') || '',
                value: element.getAttribute('value') || '',
                text: String(element.innerText || element.textContent || element.value || '').replace(/\s+/g, ' ').trim(),
                defaultPrevented: Boolean(event.defaultPrevented)
            });
            if (window.__pplusClickEvents.length > 30) window.__pplusClickEvents.shift();
        }, true);
    }).catch(() => { });
}

async function replayPendingNativeSubmit(page, locator, cfg = {}, label = '提交表单') {
    await installSubmitDiagnostics(page);
    const stateBefore = await inspectSubmitState(page, locator);
    const replayed = await page.evaluate((node) => {
        const form = node?.form || node?.closest?.('form') || document.querySelector('form[action="/log-in"]');
        if (!form) return { ok: false, reason: 'form_not_found' };
        const submitter = Array.from(form.querySelectorAll('button[type="submit"], input[type="submit"], input[type="image"]'))
            .find((item) => !item.disabled && item.getAttribute('aria-disabled') !== 'true' && /continue|next|submit|sign in|log in|继续|下一步|提交|登录/i.test(String(item.innerText || item.textContent || item.value || item.getAttribute('aria-label') || '')))
            || form.querySelector('button[type="submit"], input[type="submit"], input[type="image"]');
        try {
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(submitter || undefined);
            } else {
                form.dispatchEvent(new SubmitEvent('submit', {
                    bubbles: true,
                    cancelable: true,
                    submitter: submitter || undefined
                }));
            }
        } catch (error) {
            return { ok: false, reason: `requestSubmit:${error.message || String(error)}` };
        }
        // OpenAI's progressive-enhancement bootstrap temporarily intercepts
        // the submit event and exposes this replay hook. If the hydrated
        // handler does not call it, replaying here performs the real POST.
        if (typeof window.__submitPendingForm === 'function') {
            window.__submitPendingForm();
            return { ok: true, replayed: true };
        }
        return { ok: true, replayed: false };
    }, locator ? await locator.elementHandle().catch(() => null) : null).catch((error) => ({
        ok: false,
        reason: error.message || String(error)
    }));
    await page.waitForTimeout(350);
    const stateAfter = await inspectSubmitState(page, locator);
    const beforeSubmitCount = Array.isArray(stateBefore?.submitEvents) ? stateBefore.submitEvents.length : 0;
    const afterSubmitCount = Array.isArray(stateAfter?.submitEvents) ? stateAfter.submitEvents.length : 0;
    const afterClickCount = Array.isArray(stateAfter?.clickEvents) ? stateAfter.clickEvents.length : 0;
    log(`🧪 [Sub2API OAuth] ${label}：form=${stateBefore?.form ? `${stateBefore.form.method} ${stateBefore.form.action} valid=${stateBefore.form.checkValidity}` : 'none'}，requestSubmit=${replayed.ok ? 'ok' : replayed.reason}，replay=${replayed.replayed ? 'yes' : 'no'}，submitEvents=${beforeSubmitCount}->${afterSubmitCount}，clickEvents=${afterClickCount}`, cfg);
    return replayed;
}

async function fillInput(locator, value) {
    const wanted = String(value || '');
    await locator.waitFor({ state: 'visible', timeout: 10000 });
    const page = locator.page();
    for (let attempt = 1; attempt <= 4; attempt += 1) {
        await locator.scrollIntoViewIfNeeded().catch(() => { });
        await locator.focus().catch(async () => { await locator.click({ clickCount: 3, force: true }).catch(() => { }); });
        await page.keyboard.press(process.platform === 'darwin' ? 'Meta+A' : 'Control+A').catch(() => { });
        await page.keyboard.press('Backspace').catch(() => { });
        if (attempt === 1) {
            await page.keyboard.insertText(wanted).catch(async () => {
                await locator.type(wanted, { delay: 25 + Math.random() * 45 }).catch(() => { });
            });
        } else if (attempt === 2) {
            await locator.fill(wanted, { timeout: 5000 }).catch(async () => {
                await page.keyboard.insertText(wanted).catch(() => { });
            });
        } else {
            await locator.evaluate((node, val) => {
                if (!node || !('value' in node)) return;
                const proto = Object.getPrototypeOf(node);
                const desc = Object.getOwnPropertyDescriptor(proto, 'value') || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
                if (desc && desc.set) desc.set.call(node, val);
                else node.value = val;
                node.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: val }));
                node.dispatchEvent(new Event('change', { bubbles: true }));
            }, wanted).catch(() => { });
        }
        await page.waitForTimeout(250);
        const current = await inputValue(locator);
        if (current === wanted) return true;
    }
    return false;
}

async function clickNearbySubmit(locator, page, regex = /continue|next|submit|sign in|log in|verify|send|authorize|allow|accept|继续|下一步|提交|登录|验证|发送|授权|允许|同意/i, cfg = {}) {
    const beforeUrl = String(page.url() || '');
    await installSubmitDiagnostics(page);
    const formSelector = await locator.getAttribute('form').catch(() => '');
    const candidates = [];
    if (formSelector) candidates.push(page.locator(`form#${String(formSelector).replace(/([\\.#:[\],])/g, '\\$1')}`).locator('button, input[type="submit"], [role="button"]'));
    candidates.push(page.locator('button[type="submit"], input[type="submit"], [role="button"]'));
    for (const group of candidates) {
        const count = await group.count().catch(() => 0);
        for (let i = 0; i < count; i += 1) {
            const candidate = group.nth(i);
            if (!(await candidate.isVisible().catch(() => false))) continue;
            const label = String(await candidate.innerText().catch(() => '') || await candidate.getAttribute('value').catch(() => '') || await candidate.getAttribute('aria-label').catch(() => '') || '');
            const disabled = await candidate.isDisabled().catch(() => false) || String(await candidate.getAttribute('aria-disabled').catch(() => '')).toLowerCase() === 'true';
            if (disabled || !regex.test(label)) continue;
            await candidate.scrollIntoViewIfNeeded().catch(() => { });
            await candidate.click({ force: true, noWaitAfter: true }).catch(() => { });
            const box = await candidate.boundingBox().catch(() => null);
            if (box && box.width > 0 && box.height > 0) {
                await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2).catch(() => { });
                await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2).catch(() => { });
            }
            await replayPendingNativeSubmit(page, locator, cfg, '鼠标点击 Continue 后补交');
            await page.waitForURL((url) => String(url) !== beforeUrl, { timeout: 4500 }).catch(() => { });
            await page.waitForLoadState('domcontentloaded', { timeout: 3500 }).catch(() => { });
            await page.waitForTimeout(1000);
            return true;
        }
    }
    const clicked = await locator.evaluate((node, patternText, patternFlags) => {
        const pattern = new RegExp(patternText, patternFlags);
        const form = node && node.form ? node.form : (node && node.closest ? node.closest('form') : null);
        if (!form) return false;
        const submitter = Array.from(form.querySelectorAll('button, input[type="submit"], [role="button"]')).find((el) => {
            const label = String(el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || el.getAttribute('data-dd-action-name') || '');
            return !(el.disabled || el.getAttribute('aria-disabled') === 'true') && pattern.test(label);
        }) || null;
        if (typeof form.requestSubmit === 'function') form.requestSubmit(submitter || undefined);
        else form.submit();
        return true;
    }, regex.source, regex.flags).catch(() => false);
    if (clicked) {
        await replayPendingNativeSubmit(page, locator, cfg, 'requestSubmit 后补交');
        await page.waitForURL((url) => String(url) !== beforeUrl, { timeout: 4500 }).catch(() => { });
        await page.waitForLoadState('domcontentloaded', { timeout: 3500 }).catch(() => { });
        await page.waitForTimeout(1000);
        return true;
    }
    return false;
}

async function clickButtonByText(page, regex = /continue|next|submit|sign in|log in|verify|send|authorize|allow|accept|继续|下一步|提交|登录|验证|发送|授权|允许|同意/i, timeoutMs = 3000) {
    const deadline = Date.now() + Math.max(300, Number(timeoutMs) || 3000);
    const selector = 'button, input[type="submit"], input[type="button"], a, [role="button"]';
    while (Date.now() < deadline) {
        const buttons = page.locator(selector);
        const count = await buttons.count().catch(() => 0);
        for (let i = 0; i < count; i += 1) {
            const item = buttons.nth(i);
            if (!(await item.isVisible().catch(() => false))) continue;
            const disabled = await item.evaluate((node) => Boolean(
                node.disabled
                || node.getAttribute('aria-disabled') === 'true'
                || node.getAttribute('disabled') != null
            )).catch(() => false);
            if (disabled) continue;
            const label = String(
                await item.innerText().catch(() => '')
                || await item.getAttribute('value').catch(() => '')
                || await item.getAttribute('aria-label').catch(() => '')
                || await item.getAttribute('data-dd-action-name').catch(() => '')
                || ''
            ).replace(/\s+/g, ' ').trim();
            if (!regex.test(label)) continue;
            await item.scrollIntoViewIfNeeded().catch(() => { });
            await item.click({ force: true, noWaitAfter: true }).catch(async () => {
                const box = await item.boundingBox().catch(() => null);
                if (box && box.width > 0 && box.height > 0) {
                    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2).catch(() => { });
                    await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2).catch(() => { });
                }
            });
            await page.waitForLoadState('domcontentloaded', { timeout: 2500 }).catch(() => { });
            await page.waitForTimeout(800);
            return true;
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

function isPhoneVerificationPromptText(text = '', url = '') {
    const haystack = `${String(url || '')}\n${String(text || '')}`;
    return /\/add-phone|phone-number|phone_number|phone-verification|phone_verification/i.test(haystack)
        || /phone number is required|add(?: a)? phone|verify(?: your)? phone|send.*code.*phone|text message|sms|电话号码|手机号|手机号码|短信/i.test(haystack);
}

function isLikelyCloudflareHtmlRouteError(text = '', url = '') {
    const haystack = `${String(url || '')}\n${String(text || '')}`;
    return /(?:Oops,\s*)?an error occurred|Route Error|Invalid content type:\s*text\/html|Just a moment|cf[-_\s]?challenge|Cloudflare/i.test(haystack)
        && /Invalid content type:\s*text\/html|text\/html;\s*charset=UTF-8|Just a moment|server responded with a status of 403|status\s*403|Route Error\s*\(400/i.test(haystack);
}

async function isPhoneVerificationPage(page, text = '', url = '') {
    const rawUrl = String(url || page.url() || '');
    const bodyText = text ? String(text || '') : await visibleText(page);
    if (/\/add-phone|phone-number|phone-verification|phone_verification/i.test(rawUrl)) {
        return true;
    }
    if (!isPhoneVerificationPromptText(bodyText, rawUrl)) {
        return false;
    }
    const phoneInput = await findPhoneInput(page, 250).catch(() => null);
    if (phoneInput) {
        return true;
    }
    return /phone number is required|add(?: a)? phone|verify(?: your)? phone|电话号码|手机号|手机号码/i.test(bodyText);
}

async function findPhoneInput(page, timeoutMs = 1000) {
    return firstVisible(page, [
        'input[type="tel"]',
        'input[name*="phone" i]',
        'input[id*="phone" i]',
        'input[autocomplete="tel"]',
        'input[autocomplete="tel-national"]',
        'input[inputmode="tel"]',
        'input[placeholder*="phone" i]',
        'input[aria-label*="phone" i]',
        'input[placeholder*="手机号" i]',
        'input[aria-label*="手机号" i]'
    ], timeoutMs);
}

async function waitForPhoneInputReady(page, cfg = {}, timeoutMs = 40000) {
    const deadline = Date.now() + Math.max(5000, Number(timeoutMs) || 40000);
    let clicks = 0;
    let lastText = '';
    while (Date.now() < deadline) {
        const phoneInput = await findPhoneInput(page, 1200);
        if (phoneInput) return phoneInput;
        const text = await visibleText(page).catch(() => '');
        lastText = text;
        const url = String(page.url() || '');
        if (isLikelyCloudflareHtmlRouteError(text, url)) {
            throw await buildPageDebugError(page, cfg, 'OpenAI Cloudflare challenge：手机号验证页返回 403/HTML Route Error');
        }
        if (await isCloudflareChallengePage(page, text, url)) {
            throw await buildPageDebugError(page, cfg, '浏览器兜底命中 Cloudflare challenge');
        }
        if (clicks < 5 && /phone|sms|text message|电话号码|手机号|手机号码|短信/i.test(`${url}\n${text}`)) {
            const clicked = await clickButtonByText(
                page,
                /continue|next|get started|start|add phone|verify phone|set up|send code|继续|下一步|开始|添加|验证|发送|确认/i,
                1800
            );
            if (clicked) {
                clicks += 1;
                log(`📱 [TigerSMS] 手机验证页尚无输入框，已点击继续/下一步 (${clicks})`, cfg);
                await page.waitForLoadState('domcontentloaded', { timeout: 3000 }).catch(() => { });
                await page.waitForTimeout(1200);
                continue;
            }
        }
        await page.waitForTimeout(800);
    }
    throw await buildPageDebugError(page, cfg, `手机号验证页未找到手机号输入框，最后文本: ${clipDiagText(lastText, 220)}`);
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
    let client = null;
    let activationId = '';
    try {
        log('📱 [TigerSMS] 检测到手机号验证，正在准备手机号输入页...', cfg);
        const phoneInput = await waitForPhoneInputReady(page, cfg, 45000);
        client = createTigerSmsClient({
            apiKey: tiger.apiKey,
            baseUrl: tiger.baseUrl
        });
        log('📱 [TigerSMS] 手机号输入框已就绪，正在请求号码...', cfg);
        const activation = await client.getNumber(buildTigerGetNumberParams(tiger), { v2: true, fallbackToV1: true });
        activationId = activation.activationId;
        const phoneDisplay = formatActivationPhoneForOpenAI(activation);
        if (!phoneDisplay) throw new Error('Tiger SMS 未返回可填写手机号');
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
            throw await buildPageDebugError(page, cfg, '手机号验证码页未找到验证码输入框');
        }
        await fillInput(otpInput, code);
        await submitForm(page);
        await page.waitForTimeout(3500);
        const afterOtpUrl = String(page.url() || '');
        const afterOtpText = await visibleText(page).catch(() => '');
        if (isLikelyCloudflareHtmlRouteError(afterOtpText, afterOtpUrl)) {
            throw await buildPageDebugError(page, cfg, 'OpenAI Cloudflare challenge：手机验证码提交后返回 403/HTML');
        }
        if (await isCloudflareChallengePage(page, afterOtpText, afterOtpUrl)) {
            throw await buildPageDebugError(page, cfg, 'OpenAI Cloudflare challenge：手机验证码提交后触发验证');
        }
        await client.finish(activationId).catch(() => { });
        return {
            activationId,
            phone: normalizeTigerSmsPhoneForPool(activation.phoneNumber),
            statusUrl: activation.statusUrl || ''
        };
    } catch (error) {
        if (client && activationId) await client.cancel(activationId).catch(() => { });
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
    let browserHandle = null;
    let proxyBridge = null;
    let xvfbProcess = null;

    const launchOptions = {
        headless: !truthyFlag(cfg.headful ?? process.env.HEADFUL ?? process.env.HEADED, false)
    };
    if (!launchOptions.headless) {
        launchOptions.args = ['--start-maximized'];
    }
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
        xvfbProcess = await startXvfbIfNeeded(cfg, launchOptions.headless);
        browserHandle = await launchBrowserContextWithOptionalProfile(cfg, launchOptions, normalizeBrowserFingerprint(cfg.fingerprint || {}), 'Session');
        const context = browserHandle.context;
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
            const mfaOtpInput = await findOtpInput(page, 800);
            if (mfaOtpInput && mfaSecret && isMfaPromptText(text, url) && Date.now() - mfaSubmittedAt > 15000) {
                const code = await generateTotpCode(mfaSecret);
                log('🔐 [Session] 检测到 MFA，提交 TOTP...', cfg);
                await fillInput(mfaOtpInput, code);
                mfaSubmittedAt = Date.now();
                await submitForm(page);
                continue;
            }

            if (await isPhoneVerificationPage(page, text, url)) {
                if (!cfg?.tiger?.apiKey) {
                    throw new Error('取 Session 时遇到手机号验证，但 Tiger SMS 未配置');
                }
                await handlePhoneVerification(page, cfg);
                continue;
            }

            if (await isCloudflareChallengePage(page, text, url)) {
                const resolved = await waitForCloudflareResolution(
                    page,
                    cfg,
                    Number(process.env.SUB2API_OAUTH_CF_WAIT_MS || 10000) || 10000
                );
                if (resolved === true || resolved?.resolved) continue;
                throw await buildPageDebugError(page, cfg, resolved?.hasControl ? 'OpenAI Cloudflare challenge 等待人工验证控件' : 'OpenAI Cloudflare challenge 10秒未出现checkbox');
            }
            if (/continue on another device|scan the qr code|access to your camera/i.test(text)) {
                throw await buildPageDebugError(page, cfg, 'OpenAI 触发设备/二维码验证，需要换代理或人工处理');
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
        throw await buildPageDebugError(page, cfg, `取 Session 浏览器流程超时，最后页面: ${String(lastBodyText || '').slice(0, 260)} ${sessionHint}`.trim());
    } finally {
        await closeBrowserContextHandle(browserHandle).catch(() => { });
        await stopXvfb(xvfbProcess).catch(() => { });
        await stopBrowserProxyBridge(proxyBridge).catch(() => { });
    }
}

function visibleTextFingerprint(text = '', url = '') {
    return `${String(url || '')}\n${String(text || '').replace(/\s+/g, ' ').trim().slice(0, 180)}`;
}

async function humanSubmitFromInput(locator, page, cfg = {}, label = '提交表单') {
    const beforeUrl = String(page.url() || '');
    const authPostPattern = /auth\.openai\.com\/(?:log-in|create-account|mfa|authorize|api\/)/i;
    await installSubmitDiagnostics(page);
    await locator.scrollIntoViewIfNeeded().catch(() => { });
    await locator.focus().catch(async () => { await locator.click({ force: true }).catch(() => { }); });
    await page.waitForTimeout(250);
    const activeTag = await page.evaluate(() => ({
        tag: document.activeElement?.tagName || '',
        name: document.activeElement?.getAttribute?.('name') || '',
        type: document.activeElement?.getAttribute?.('type') || '',
        valueLength: 'value' in (document.activeElement || {}) ? String(document.activeElement.value || '').length : 0
    })).catch(() => null);
    log(`🖱️ [Sub2API OAuth] ${label}：focus=${activeTag ? `${activeTag.tag}/${activeTag.name}/${activeTag.type}/len=${activeTag.valueLength}` : 'unknown'}，尝试 Enter 提交`, cfg);
    const keyboardSubmitRequest = page.waitForRequest((request) => (
        request.method() === 'POST' && authPostPattern.test(request.url())
    ), { timeout: 3500 }).then(() => true).catch(() => false);
    await page.keyboard.press('Enter').catch(() => { });
    const keyboardSubmitted = await keyboardSubmitRequest;
    await page.waitForURL((url) => String(url) !== beforeUrl, { timeout: 6000 }).catch(() => { });
    await page.waitForLoadState('domcontentloaded', { timeout: 4500 }).catch(() => { });
    await page.waitForTimeout(1200);
    if (String(page.url() || '') !== beforeUrl) return true;
    if (keyboardSubmitted) {
        log(`🧪 [Sub2API OAuth] ${label}：Enter 已触发 POST，等待页面处理结果，不重复提交`, cfg);
        return true;
    }
    await replayPendingNativeSubmit(page, locator, cfg, `${label} Enter 后补交`);
    const stillVisible = await locator.isVisible().catch(() => false);
    if (!stillVisible) return true;
    log(`🖱️ [Sub2API OAuth] ${label}：Enter 后页面未变，尝试 Tab/Enter 提交`, cfg);
    await locator.focus().catch(() => { });
    await page.keyboard.press('Tab').catch(() => { });
    await page.waitForTimeout(250);
    const focusedButton = await page.evaluate(() => ({
        tag: document.activeElement?.tagName || '',
        text: String(document.activeElement?.innerText || document.activeElement?.textContent || document.activeElement?.getAttribute?.('data-dd-action-name') || document.activeElement?.getAttribute?.('value') || '').replace(/\s+/g, ' ').trim(),
        type: document.activeElement?.getAttribute?.('type') || ''
    })).catch(() => null);
    log(`🖱️ [Sub2API OAuth] ${label}：Tab focus=${focusedButton ? `${focusedButton.tag}/${focusedButton.type}/${focusedButton.text}` : 'unknown'}`, cfg);
    const tabSubmitRequest = page.waitForRequest((request) => (
        request.method() === 'POST' && authPostPattern.test(request.url())
    ), { timeout: 3500 }).then(() => true).catch(() => false);
    await page.keyboard.press('Enter').catch(() => { });
    const tabSubmitted = await tabSubmitRequest;
    await page.waitForURL((url) => String(url) !== beforeUrl, { timeout: 6000 }).catch(() => { });
    await page.waitForLoadState('domcontentloaded', { timeout: 4500 }).catch(() => { });
    await page.waitForTimeout(1200);
    if (String(page.url() || '') !== beforeUrl) return true;
    if (tabSubmitted) {
        log(`🧪 [Sub2API OAuth] ${label}：Tab/Enter 已触发 POST，等待页面处理结果，不重复提交`, cfg);
        return true;
    }
    await replayPendingNativeSubmit(page, locator, cfg, `${label} Tab/Enter 后补交`);
    if (String(page.url() || '') !== beforeUrl) return true;
    return !(await locator.isVisible().catch(() => true));
}

async function handleCredentialStage(page, cfg, stage) {
    const { type, selectorList, value, submittedAt, attempts, maxAttempts, label, submitRegex } = stage;
    const locator = await firstVisible(page, selectorList, 800);
    if (!locator) return { acted: false, visible: false };
    const currentValue = await inputValue(locator);
    const now = Date.now();
    const shouldRetry = currentValue !== String(value || '') || !submittedAt || now - submittedAt > 8000;
    if (!shouldRetry) {
        return { acted: false, visible: true, submittedAt, attempts };
    }
    if (attempts >= maxAttempts) {
        throw await buildPageDebugError(page, cfg, `${label} 提交后页面未推进，已重试 ${attempts} 次`);
    }
    const nextAttempt = attempts + 1;
    log(`🔐 [Sub2API OAuth] ${label}... (${nextAttempt}/${maxAttempts})`, cfg);
    const filled = await fillInput(locator, value);
    const afterValue = await inputValue(locator);
    if (!filled || afterValue !== String(value || '')) {
        throw await buildPageDebugError(page, cfg, `${label} 输入框写入失败，当前长度=${afterValue.length}`);
    }
    const submittedByKeyboard = await humanSubmitFromInput(locator, page, cfg, label);
    if (!submittedByKeyboard) {
        const clicked = await clickNearbySubmit(locator, page, submitRegex, cfg);
        if (!clicked) {
            await submitForm(page);
        }
    }
    await page.waitForLoadState('domcontentloaded', { timeout: 2500 }).catch(() => { });
    await page.waitForTimeout(1200);
    return { acted: true, visible: true, submittedAt: Date.now(), attempts: nextAttempt };
}

function attachPageDiagnostics(page, cfg = {}) {
    const interesting = (url = '') => /auth\.openai\.com|auth-cdn\.oaistatic\.com|cdn-cgi/i.test(String(url || ''));
    const noisyTelemetry = (url = '') => /\/awe\/api\/v2\/rum|ddsource=browser|datadog/i.test(String(url || ''));
    page.on('request', (request) => {
        const url = request.url();
        if (noisyTelemetry(url)) return;
        const method = request.method();
        if (interesting(url) && (method !== 'GET' || /cdn-cgi|challenge|log-in|authorize/i.test(url))) {
            log(`🌐 [Browser HTTP] request ${method} ${url.replace(/([?&](?:code|state|session_id|token|key)=)[^&]+/gi, '$1[REDACTED]')}`, cfg);
        }
    });
    page.on('requestfailed', (request) => {
        const url = request.url();
        if (noisyTelemetry(url)) return;
        if (interesting(url)) {
            log(`🌐 [Browser HTTP] requestfailed ${request.method()} ${url}: ${request.failure()?.errorText || 'unknown'}`, cfg);
        }
    });
    page.on('response', async (response) => {
        const url = response.url();
        if (noisyTelemetry(url)) return;
        const request = response.request();
        if (!interesting(url)) return;
        if (request.method() !== 'GET' || /log-in|authorize|challenge|cdn-cgi/i.test(url) || response.status() >= 400) {
            const location = response.headers()['location'] || '';
            let bodyHint = '';
            if (request.method() !== 'GET' || response.status() >= 400) {
                bodyHint = await response.text().then((body) => clipDiagText(body, 220)).catch(() => '');
            }
            log(`🌐 [Browser HTTP] response ${response.status()} ${request.method()} ${url}${location ? ` location=${location}` : ''}${bodyHint ? ` body=${bodyHint}` : ''}`, cfg);
        }
    });
    page.on('pageerror', (error) => {
        log(`🧩 [Browser JS] pageerror ${error.message || String(error || '')}`, cfg);
    });
    page.on('console', (message) => {
        if (message.type() === 'error' || message.type() === 'warning') {
            log(`🧩 [Browser JS] console.${message.type()} ${message.text()}`, cfg);
        }
    });
}

async function waitForAuthPageReady(page, cfg = {}) {
    await page.waitForLoadState('domcontentloaded', { timeout: 10000 }).catch(() => { });
    await page.waitForTimeout(2500);
    await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => { });
    const cfHint = await page.evaluate(() => ({
        hasCfParams: Boolean(window.__CF$cv_params),
        hasCfJsDetection: Array.from(document.scripts || []).some((script) => /cdn-cgi\/challenge-platform\/scripts\/jsd/i.test(script.src || '') || /__CF\$cv_params/.test(script.textContent || '')),
        cookies: document.cookie.split(';').map((item) => item.trim().split('=')[0]).filter(Boolean).filter((name) => /cf|clearance|challenge/i.test(name)).slice(0, 10)
    })).catch(() => ({ hasCfParams: false, hasCfJsDetection: false, cookies: [] }));
    if (cfHint.hasCfParams || cfHint.hasCfJsDetection) {
        log(`🛡️ [Browser HTTP] 页面包含 Cloudflare JavaScript Detection，cookies=${cfHint.cookies.join(',') || 'none'}，已等待页面脚本完成`, cfg);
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
    let browserHandle = null;
    let proxyBridge = null;
    let xvfbProcess = null;
    let callback = null;
    let phoneResult = null;

    const launchOptions = {
        headless: !truthyFlag(cfg.headful ?? process.env.HEADFUL ?? process.env.HEADED, false)
    };
    if (!launchOptions.headless) {
        launchOptions.args = ['--start-maximized'];
    }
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
        xvfbProcess = await startXvfbIfNeeded(cfg, launchOptions.headless);
        browserHandle = await launchBrowserContextWithOptionalProfile(cfg, launchOptions, normalizeBrowserFingerprint(cfg.fingerprint || {}), 'Sub2API OAuth');
        const context = browserHandle.context;
        const page = await context.newPage();
        attachPageDiagnostics(page, cfg);
        page.on('request', (request) => {
            const found = extractOAuthCallback(request.url(), redirectUri);
            if (found && !callback) callback = found;
        });
        page.on('framenavigated', (frame) => {
            const found = extractOAuthCallback(frame.url(), redirectUri);
            if (found && !callback) callback = found;
        });

        await page.goto(authUrl, { waitUntil: 'domcontentloaded', timeout: 45000 });
        await waitForAuthPageReady(page, cfg);
        let emailStage = { submittedAt: 0, attempts: 0, maxAttempts: 2 };
        let passwordStage = { submittedAt: 0, attempts: 0, maxAttempts: 2 };
        let mfaSubmittedAt = 0;
        let mfaAttempts = 0;
        let authorizeClicks = 0;
        let lastBodyText = '';
        let lastStageFingerprint = '';
        let lastStageChangedAt = Date.now();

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
            const stageFingerprint = visibleTextFingerprint(text, url);
            if (stageFingerprint !== lastStageFingerprint) {
                lastStageFingerprint = stageFingerprint;
                lastStageChangedAt = Date.now();
                emailStage.submittedAt = 0;
                passwordStage.submittedAt = 0;
            }

            // OAuth consent 页也会加载 Cloudflare 的 JS detection 脚本，
            // 但它不是挑战页，必须先处理授权按钮。
            if (isOAuthConsentPage(text, url)) {
                if (authorizeClicks >= 2) {
                    throw await buildPageDebugError(page, cfg, 'OAuth 授权确认页重复出现，无法继续');
                }
                const clicked = await clickButtonByText(
                    page,
                    /^\s*(?:continue|authorize|allow|accept|同意|继续)(?:\s+.*)?$/i,
                    2500
                );
                if (!clicked) {
                    throw await buildPageDebugError(page, cfg, 'OAuth 授权确认页未找到 Continue 按钮');
                }
                authorizeClicks += 1;
                log(`✍️ [Sub2API OAuth] 已点击授权确认 (${authorizeClicks}/2)`, cfg);
                continue;
            }

            if (await isPhoneVerificationPage(page, text, url)) {
                phoneResult = await handlePhoneVerification(page, cfg);
                continue;
            }

            const mfaOtpInput = await findOtpInput(page, 800);
            if (mfaOtpInput && mfaSecret && isMfaPromptText(text, url) && Date.now() - mfaSubmittedAt > 15000) {
                if (mfaAttempts >= 5) {
                    throw await buildPageDebugError(page, cfg, 'MFA 提交后页面未推进，已重试 5 次');
                }
                const code = await generateTotpCode(mfaSecret);
                mfaAttempts += 1;
                log(`🔐 [Sub2API OAuth] 检测到 MFA，提交 TOTP... (${mfaAttempts}/5)`, cfg);
                const filled = await fillInput(mfaOtpInput, code);
                if (!filled) {
                    throw await buildPageDebugError(page, cfg, 'MFA 输入框写入失败');
                }
                mfaSubmittedAt = Date.now();
                const clicked = await clickNearbySubmit(mfaOtpInput, page, /continue|next|submit|verify|继续|下一步|提交|验证/i, cfg);
                if (!clicked) await submitForm(page);
                continue;
            }

            if (await isCloudflareChallengePage(page, text, url)) {
                const resolved = await waitForCloudflareResolution(
                    page,
                    cfg,
                    Number(process.env.SUB2API_OAUTH_CF_WAIT_MS || 10000) || 10000
                );
                if (resolved === true || resolved?.resolved) continue;
                throw await buildPageDebugError(page, cfg, resolved?.hasControl ? 'OpenAI Cloudflare challenge 等待人工验证控件' : 'OpenAI Cloudflare challenge 10秒未出现checkbox');
            }
            if (/continue on another device|scan the qr code|access to your camera/i.test(text)) {
                throw await buildPageDebugError(page, cfg, 'OpenAI 触发设备/二维码验证，需要换代理或人工处理');
            }

            const emailResult = await handleCredentialStage(page, cfg, {
                type: 'email',
                selectorList: [
                    'input[type="email"]',
                    'input[name="username"]',
                    'input[name*="email" i]',
                    'input[autocomplete="username"]',
                    'input[autocomplete="email"]'
                ],
                value: email,
                submittedAt: emailStage.submittedAt,
                attempts: emailStage.attempts,
                maxAttempts: emailStage.maxAttempts,
                label: '填写邮箱并点击 Continue',
                submitRegex: /continue|next|submit|sign in|log in|继续|下一步|提交|登录/i
            });
            if (emailResult.visible) {
                emailStage.submittedAt = emailResult.submittedAt || emailStage.submittedAt;
                emailStage.attempts = emailResult.attempts ?? emailStage.attempts;
                if (emailResult.acted) continue;
            } else {
                emailStage.submittedAt = 0;
            }

            const passwordResult = await handleCredentialStage(page, cfg, {
                type: 'password',
                selectorList: [
                    'input[type="password"]',
                    'input[name*="password" i]',
                    'input[id*="password" i]',
                    'input[autocomplete*="password" i]'
                ],
                value: password,
                submittedAt: passwordStage.submittedAt,
                attempts: passwordStage.attempts,
                maxAttempts: passwordStage.maxAttempts,
                label: '填写密码并提交',
                submitRegex: /continue|next|submit|sign in|log in|verify|继续|下一步|提交|登录|验证/i
            });
            if (passwordResult.visible) {
                passwordStage.submittedAt = passwordResult.submittedAt || passwordStage.submittedAt;
                passwordStage.attempts = passwordResult.attempts ?? passwordStage.attempts;
                if (passwordResult.acted) continue;
            } else {
                passwordStage.submittedAt = 0;
            }


            if (Date.now() - lastStageChangedAt > 90000 && (emailStage.attempts || passwordStage.attempts || mfaAttempts || authorizeClicks)) {
                throw await buildPageDebugError(page, cfg, `Sub2API OAuth 页面停滞超过 90s，最后阶段: ${clipDiagText(lastStageFingerprint, 240)}`);
            }

            await page.waitForLoadState('domcontentloaded', { timeout: 1500 }).catch(() => { });
            await page.waitForTimeout(1000);
        }

        throw await buildPageDebugError(page, cfg, `Sub2API OAuth 浏览器流程超时，最后页面: ${String(lastBodyText || '').slice(0, 300)}`);
    } finally {
        await closeBrowserContextHandle(browserHandle).catch(() => { });
        await stopXvfb(xvfbProcess).catch(() => { });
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
