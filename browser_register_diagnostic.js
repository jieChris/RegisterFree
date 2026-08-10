#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

function argValue(name, fallback = '') {
    const idx = process.argv.indexOf(name);
    if (idx >= 0 && idx + 1 < process.argv.length) return process.argv[idx + 1];
    return fallback;
}

function hasArg(name) {
    return process.argv.includes(name);
}

function ensureDir(dir) {
    fs.mkdirSync(dir, { recursive: true });
}

function safeFilePart(value = 'unknown') {
    return String(value || 'unknown')
        .replace(/[^a-zA-Z0-9._@+-]+/g, '_')
        .slice(0, 160) || 'unknown';
}

function maskEmail(email = '') {
    const value = String(email || '').trim();
    const at = value.lastIndexOf('@');
    if (at <= 1) return value ? '***' : '';
    const name = value.slice(0, at);
    return `${name.slice(0, 2)}***${name.slice(-2)}${value.slice(at)}`;
}

function redact(text, cfg = {}) {
    let value = String(text || '');
    for (const secret of [cfg.email, cfg.codeUrl, cfg.proxy]) {
        if (secret) value = value.split(String(secret)).join(secret === cfg.email ? maskEmail(secret) : '[REDACTED]');
    }
    value = value.replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@');
    value = value.replace(/([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]');
    value = value.replace(/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[JWT]');
    return value;
}


function isAuthenticatedSocksProxy(raw = '') {
    const value = String(raw || '').trim();
    if (!value) return false;
    try {
        const parsed = new URL(value);
        const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
        return ['socks', 'socks5', 'socks5h'].includes(scheme) && Boolean(parsed.username || parsed.password);
    } catch (_) {
        return false;
    }
}

function findFreePort() {
    return new Promise((resolve, reject) => {
        const server = require('net').createServer();
        server.listen(0, '127.0.0.1', () => {
            const port = Number(server.address()?.port || 0);
            server.close(() => port ? resolve(port) : reject(new Error('无法分配本地代理端口')));
        });
        server.on('error', reject);
    });
}

function waitTcp(host, port, timeoutMs = 8000) {
    return new Promise((resolve) => {
        const net = require('net');
        const deadline = Date.now() + timeoutMs;
        const once = () => {
            const socket = net.createConnection({ host, port, timeout: 500 }, () => {
                socket.destroy();
                resolve(true);
            });
            socket.on('error', () => {
                socket.destroy();
                if (Date.now() >= deadline) return resolve(false);
                setTimeout(once, 150);
            });
            socket.on('timeout', () => {
                socket.destroy();
                if (Date.now() >= deadline) return resolve(false);
                setTimeout(once, 150);
            });
        };
        once();
    });
}

async function getConfiguredRegisterProxy() {
    const explicit = String(process.env.DIAG_PROXY || process.env.BROWSER_REGISTER_PROXY || process.env.MOTHER_BATCH_REGISTER_PROXY || process.env.OPENAI_HTTP_REGISTER_PROXY_URL || '').trim();
    if (explicit) return explicit;
    try {
        const store = require('./mysql-store');
        await store.ensureReady();
        return String(await store.getActiveProxy('register_proxy') || '').trim();
    } catch (error) {
        console.warn(`[BrowserRegisterDiagnostic] 读取 register_proxy 失败，将直连：${error.message}`);
        return '';
    }
}

async function startProxyBridgeIfNeeded(proxy, cfg, diagDir, stamp) {
    const raw = String(proxy || '').trim();
    if (!isAuthenticatedSocksProxy(raw)) {
        return { proxy: raw, bridge: null };
    }
    const script = path.join(__dirname, 'cliproxy-chain.js');
    if (!fs.existsSync(script)) {
        throw new Error('认证 SOCKS 代理需要 cliproxy-chain.js，但文件不存在');
    }
    const port = await findFreePort();
    const logPath = path.join(diagDir, `browser_register_proxy_bridge_${stamp}.log`);
    const logStream = fs.createWriteStream(logPath, { flags: 'a' });
    const child = spawn(process.execPath, [script], {
        cwd: __dirname,
        env: {
            ...process.env,
            CLIPROXY_CHAIN_HOST: '127.0.0.1',
            CLIPROXY_CHAIN_PORT: String(port),
            CLIPROXY_UPSTREAM_PROXY: raw,
            CLIPROXY_PRE_PROXY_URL: 'direct',
            CLIPROXY_CONNECT_RETRIES: process.env.CLIPROXY_CONNECT_RETRIES || '3'
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.on('data', (chunk) => logStream.write(redact(String(chunk || ''), cfg)));
    child.stderr.on('data', (chunk) => logStream.write(redact(String(chunk || ''), cfg)));
    const ok = await waitTcp('127.0.0.1', port, 8000);
    if (!ok) {
        try { child.kill('SIGTERM'); } catch (_) { }
        logStream.end();
        throw new Error(`本地 SOCKS->HTTP 代理桥启动失败：${logPath}`);
    }
    const localProxy = `http://127.0.0.1:${port}`;
    console.log(`[BrowserRegisterDiagnostic] 认证 SOCKS 已封装为本地 HTTP 代理：${localProxy}，bridgeLog=${logPath}`);
    return { proxy: localProxy, bridge: { child, logStream, logPath } };
}

async function stopProxyBridge(bridge) {
    if (!bridge) return;
    try { bridge.child?.kill('SIGTERM'); } catch (_) { }
    await new Promise((resolve) => setTimeout(resolve, 300));
    try { if (bridge.child && bridge.child.exitCode === null) bridge.child.kill('SIGKILL'); } catch (_) { }
    try { bridge.logStream?.end(); } catch (_) { }
}

function usage(exitCode = 0) {
    const text = `浏览器注册诊断（单号测试，不走生产批量任务）\n\n用法：\n  node browser_register_diagnostic.js --email <邮箱> --code-url <接码/收件API链接> [--proxy <proxy>] [--headful|--headless] [--pause-ms 300000]\n\n常用环境变量也支持：\n  DIAG_EMAIL / POOL_EMAIL\n  DIAG_CODE_URL / POOL_EMAIL_PASSWORD\n  DIAG_PROXY / BROWSER_REGISTER_PROXY / MOTHER_BATCH_REGISTER_PROXY\n\n说明：\n  - 内部复用 register_openai.js 的真实 Playwright 浏览器链路。\n  - 默认设置 POOL_EMAIL_ID=-9007199254740991，只为让旧脚本使用指定邮箱，不会命中真实邮箱池记录。\n  - 失败时 register_openai.js 会在 debug_screenshots/注册 保存真实当场页面 PNG。\n  - 本脚本额外保存 stdout/stderr/meta 到 debug_screenshots/注册浏览器诊断。\n`;
    console.log(text);
    process.exit(exitCode);
}

async function main() {
    if (hasArg('--help') || hasArg('-h')) usage(0);

    const email = String(argValue('--email', process.env.DIAG_EMAIL || process.env.POOL_EMAIL || '')).trim().toLowerCase();
    const codeUrl = String(argValue('--code-url', process.env.DIAG_CODE_URL || process.env.POOL_EMAIL_PASSWORD || '')).trim();
    const cliProxy = String(argValue('--proxy', '')).trim();
    const proxyRaw = cliProxy || await getConfiguredRegisterProxy();
    const headlessForced = hasArg('--headless') || String(process.env.HEADLESS || '').trim() === '1';
    const headful = !headlessForced && (hasArg('--headful') || String(process.env.HEADFUL || '').trim() === '1');
    const pauseMs = Math.max(0, Number(argValue('--pause-ms', process.env.DEBUG_PAUSE_ON_ERROR_MS || (headful ? '300000' : '0'))) || 0);
    const timeoutMs = Math.max(60000, Number(argValue('--timeout-ms', process.env.BROWSER_REGISTER_DIAGNOSTIC_TIMEOUT_MS || '900000')) || 900000);

    if (!email || !email.includes('@')) {
        console.error('缺少 --email');
        usage(2);
    }
    if (!codeUrl) {
        console.error('缺少 --code-url');
        usage(2);
    }

    const startedAt = new Date();
    const stamp = `${Date.now()}_${safeFilePart(email)}`;
    const diagDir = path.join(__dirname, 'debug_screenshots', '注册浏览器诊断');
    ensureDir(diagDir);
    const metaPath = path.join(diagDir, `browser_register_diagnostic_${stamp}.json`);
    const stdoutPath = path.join(diagDir, `browser_register_diagnostic_${stamp}.stdout.log`);
    const stderrPath = path.join(diagDir, `browser_register_diagnostic_${stamp}.stderr.log`);

    const cfg = { email, codeUrl, proxy: proxyRaw };
    const bridgeResult = await startProxyBridgeIfNeeded(proxyRaw, cfg, diagDir, stamp);
    const proxy = bridgeResult.proxy;
    cfg.proxy = proxyRaw || proxy;
    const env = {
        ...process.env,
        EMAIL_SOURCE: 'pool',
        POOL_EMAIL_ID: '-9007199254740991',
        POOL_EMAIL: email,
        POOL_EMAIL_PASSWORD: codeUrl,
        POOL_EMAIL_API_ENABLED: '1',
        HEADFUL: headful ? '1' : '0',
        DEBUG_PAUSE_ON_ERROR_MS: String(pauseMs),
        PRECREATE_PAYPAL_URL: '0',
        PPLUS_BROWSER_REGISTER_DIAGNOSTIC: '1',
        PPLUS_BROWSER_REGISTER_DIAGNOSTIC_DB_WRITE: '0'
    };
    if (proxy) {
        env.BROWSER_REGISTER_PROXY = proxy;
        env.PPLUS_BROWSER_REGISTER_PROXY = proxy;
        env.MOTHER_BATCH_REGISTER_PROXY = proxy;
        env.OPENAI_HTTP_REGISTER_PROXY_URL = proxy;
        env.OAI_HTTP_REGISTER_PROXY_URL = proxy;
    }

    fs.writeFileSync(metaPath, JSON.stringify({
        startedAt: startedAt.toISOString(),
        email,
        codeUrlMasked: redact(codeUrl, cfg),
        proxyMasked: proxyRaw ? redact(proxyRaw, cfg) : '',
        effectiveProxyMasked: proxy ? redact(proxy, { ...cfg, proxy: proxyRaw }) : '',
        proxyBridgeLogPath: bridgeResult.bridge?.logPath || '',
        headful,
        pauseMs,
        timeoutMs,
        status: 'running',
        note: '真实浏览器注册诊断；失败 PNG 由 register_openai.js 当场保存到 debug_screenshots/注册。'
    }, null, 2), 'utf8');

    console.log(`[BrowserRegisterDiagnostic] 开始：${maskEmail(email)} headful=${headful ? 1 : 0} pauseMs=${pauseMs}`);
    console.log(`[BrowserRegisterDiagnostic] meta: ${metaPath}`);

    const child = spawn(process.execPath, [path.join(__dirname, 'run_register_debug.js')], {
        cwd: __dirname,
        env,
        stdio: ['ignore', 'pipe', 'pipe']
    });

    let stdout = '';
    let stderr = '';
    const outStream = fs.createWriteStream(stdoutPath, { flags: 'a' });
    const errStream = fs.createWriteStream(stderrPath, { flags: 'a' });

    child.stdout.on('data', (chunk) => {
        const text = String(chunk || '');
        stdout += text;
        outStream.write(redact(text, cfg));
        process.stdout.write(redact(text, cfg));
    });
    child.stderr.on('data', (chunk) => {
        const text = String(chunk || '');
        stderr += text;
        errStream.write(redact(text, cfg));
        process.stderr.write(redact(text, cfg));
    });

    let timedOut = false;
    const timer = setTimeout(() => {
        timedOut = true;
        try { child.kill('SIGTERM'); } catch (_) { }
        setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) { } }, 10000).unref?.();
    }, timeoutMs);
    timer.unref?.();

    const exit = await new Promise((resolve) => {
        child.on('error', (error) => resolve({ code: 1, signal: '', error }));
        child.on('close', (code, signal) => resolve({ code, signal, error: null }));
    });
    clearTimeout(timer);
    await stopProxyBridge(bridgeResult.bridge);
    outStream.end();
    errStream.end();

    const completedAt = new Date();
    const payload = {
        startedAt: startedAt.toISOString(),
        completedAt: completedAt.toISOString(),
        durationMs: completedAt.getTime() - startedAt.getTime(),
        email,
        codeUrlMasked: redact(codeUrl, cfg),
        proxyMasked: proxyRaw ? redact(proxyRaw, cfg) : '',
        effectiveProxyMasked: proxy ? redact(proxy, { ...cfg, proxy: proxyRaw }) : '',
        proxyBridgeLogPath: bridgeResult.bridge?.logPath || '',
        headful,
        pauseMs,
        timeoutMs,
        timedOut,
        exitCode: exit.code,
        signal: exit.signal || '',
        error: exit.error ? String(exit.error.stack || exit.error.message || exit.error) : '',
        status: !timedOut && Number(exit.code || 0) === 0 ? 'success' : 'failed',
        stdoutPath,
        stderrPath,
        stdoutTail: redact(stdout.slice(-8000), cfg),
        stderrTail: redact(stderr.slice(-8000), cfg),
        screenshotHint: '打开后台“报错截图”页面，筛选“注册”或查看 debug_screenshots/注册 下最新 register_openai_error_*.png。'
    };
    fs.writeFileSync(metaPath, JSON.stringify(payload, null, 2), 'utf8');
    console.log(`[BrowserRegisterDiagnostic] 完成 status=${payload.status} code=${exit.code} meta=${metaPath}`);
    process.exit(payload.status === 'success' ? 0 : 1);
}

main().catch((error) => {
    console.error(error && error.stack ? error.stack : error);
    process.exit(1);
});
