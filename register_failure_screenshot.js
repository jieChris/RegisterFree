#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

function argValue(name, fallback = '') {
    const idx = process.argv.indexOf(name);
    if (idx >= 0 && idx + 1 < process.argv.length) return process.argv[idx + 1];
    return fallback;
}

function readJson(file, fallback = {}) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (_) {
        return fallback;
    }
}

function writeJson(file, payload) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
}

function safeFilePart(value = 'unknown') {
    return String(value || 'unknown')
        .replace(/[^a-zA-Z0-9._@+-]+/g, '_')
        .slice(0, 160) || 'unknown';
}

function maskEmail(email = '') {
    const value = String(email || '').trim();
    const at = value.lastIndexOf('@');
    if (at <= 0) return value ? '***' : '';
    const name = value.slice(0, at);
    const domain = value.slice(at);
    return `${name.slice(0, 2)}***${name.slice(-2)}${domain}`;
}

function redact(text, cfg = {}) {
    let value = String(text || '');
    if (cfg.email) value = value.replaceAll(String(cfg.email), maskEmail(cfg.email));
    if (cfg.password) value = value.replaceAll(String(cfg.password), '[PASSWORD]');
    if (cfg.codeUrl) value = value.replaceAll(String(cfg.codeUrl), '[CODE_URL]');
    if (cfg.proxyUrl) value = value.replaceAll(String(cfg.proxyUrl), '[PROXY]');
    value = value.replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@');
    value = value.replace(/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[JWT]');
    value = value.replace(/([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]');
    return value;
}

function log(message, cfg = {}) {
    console.log(redact(message, cfg));
}

function looksLikeCfChallenge(...values) {
    const text = values.map((value) => String(value || '')).join('\n').toLowerCase();
    return Boolean(text) && (
        text.includes('http_register_challenge_blocked')
        || text.includes('http_auth_challenge_blocked')
        || text.includes('challenge_blocked')
        || text.includes('just a moment')
        || text.includes('performing security verification')
        || text.includes('security service to protect against malicious bots')
        || text.includes('verify you are not a bot')
        || text.includes('verify you are human')
        || text.includes('attention required')
        || text.includes('enable javascript and cookies')
        || text.includes('cloudflare')
        || text.includes('cf_chl')
        || text.includes('__cf_chl')
        || /\bray id[:\s]/i.test(text)
    );
}

function isTruthy(value) {
    return /^(1|true|yes|y|on)$/i.test(String(value || '').trim());
}

function escapeHtml(value = '') {
    return String(value || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function truncateText(value = '', limit = 1800) {
    const text = String(value || '');
    return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function parseJsonMaybe(value) {
    if (value && typeof value === 'object') return value;
    const text = String(value || '').trim();
    if (!text) return null;
    try { return JSON.parse(text); } catch (_) { return null; }
}

function traceTailItems(tracePath = '', limit = 22) {
    const file = String(tracePath || '').trim();
    if (!file || !fs.existsSync(file)) return [];
    const rawLines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).slice(-260);
    const items = [];
    for (const line of rawLines) {
        let parsed = null;
        try { parsed = JSON.parse(line); } catch (_) { parsed = { raw: line }; }
        const item = {
            ts: parsed.ts || parsed.time || parsed.at || '',
            stage: parsed.stage || parsed.event || parsed.name || '',
            status: parsed.status || parsed.statusCode || '',
            url: parsed.url || parsed.responseUrl || parsed.requestUrl || parsed.continueUrl || '',
            pageType: parsed.pageType || parsed.page_type || '',
            reason: parsed.reason || parsed.errorCode || parsed.error || parsed.errorMessage || parsed.message || '',
        };
        if (!Object.values(item).some(Boolean)) {
            item.raw = truncateText(JSON.stringify(parsed), 260);
        }
        items.push(item);
    }
    return items.slice(-Math.max(1, Math.min(80, Number(limit || 22) || 22)));
}

function renderTraceTable(items = [], cfg = {}) {
    if (!items.length) return '<div class="empty">没有可读取的 trace 尾部事件。</div>';
    return `<table><thead><tr><th>#</th><th>stage</th><th>status</th><th>page/url</th><th>reason/message</th></tr></thead><tbody>${items.map((item, idx) => `
        <tr>
          <td>${idx + 1}</td>
          <td><code>${escapeHtml(truncateText(item.stage || item.raw || '', 80))}</code></td>
          <td>${escapeHtml(String(item.status || ''))}</td>
          <td>${escapeHtml(truncateText(item.pageType || item.url || '', 160))}</td>
          <td>${escapeHtml(truncateText(redact(item.reason || '', cfg), 260))}</td>
        </tr>`).join('')}</tbody></table>`;
}

function renderDiagnosticHtml(cfg = {}, result = {}, traceItems = [], candidates = []) {
    const errorText = redact(cfg.error || '', cfg);
    const summaryParsed = parseJsonMaybe(cfg.resultSummary);
    const summaryText = summaryParsed ? JSON.stringify(summaryParsed, null, 2) : String(cfg.resultSummary || '');
    const actualCf = looksLikeCfChallenge(errorText, summaryText, JSON.stringify(traceItems));
    const now = new Date().toISOString();
    const badge = actualCf ? '<span class="badge cf">实际错误包含 CF/安全验证标记</span>' : '<span class="badge">HTTP/日志诊断报告</span>';
    return `<!doctype html><html><head><meta charset="utf-8"><title>PPlus 注册失败诊断</title>
    <style>
      :root{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Arial,sans-serif;color:#111827;background:#f3f4f6}
      body{margin:0;padding:28px;background:#f3f4f6}
      .card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;box-shadow:0 8px 22px rgba(15,23,42,.08);padding:22px;margin-bottom:18px}
      h1{font-size:24px;margin:0 0 8px} h2{font-size:17px;margin:0 0 12px;color:#111827}
      .muted{color:#6b7280;font-size:13px}.grid{display:grid;grid-template-columns:170px 1fr;gap:8px 14px;font-size:14px}
      .key{color:#6b7280}.val{word-break:break-all}.badge{display:inline-block;padding:5px 10px;border-radius:999px;background:#eef2ff;color:#3730a3;font-weight:600;font-size:12px}.badge.cf{background:#fef2f2;color:#b91c1c}
      pre{white-space:pre-wrap;word-break:break-word;background:#111827;color:#f9fafb;border-radius:10px;padding:14px;max-height:360px;overflow:hidden;font-size:12px;line-height:1.45}
      table{width:100%;border-collapse:collapse;font-size:12px}th,td{border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;padding:8px}th{background:#f9fafb;color:#4b5563}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.empty{color:#6b7280}
      .note{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:10px;padding:12px;font-size:13px;line-height:1.5}
    </style></head><body>
      <div class="card"><h1>注册失败诊断报告</h1><div>${badge}</div><p class="muted">生成时间：${escapeHtml(now)}。这是根据实际失败日志和 trace 生成的截图，不再把失败后重新打开 auth 页面得到的 CF 页面当作原始错误现场。</p></div>
      <div class="card"><h2>账号与路径</h2><div class="grid">
        <div class="key">邮箱</div><div class="val">${escapeHtml(cfg.email || '')}</div>
        <div class="key">trace</div><div class="val">${escapeHtml(cfg.tracePath || '')}</div>
        <div class="key">storageState</div><div class="val">${escapeHtml(cfg.storageStatePath || '')}</div>
        <div class="key">候选 URL</div><div class="val">${escapeHtml(candidates.join(' | '))}</div>
      </div></div>
      <div class="card"><h2>实际日志错误</h2><pre>${escapeHtml(truncateText(errorText || '(empty)', 5200))}</pre></div>
      <div class="card"><h2>结果摘要</h2><pre>${escapeHtml(truncateText(redact(summaryText || '(empty)', cfg), 5200))}</pre></div>
      <div class="card"><h2>trace 尾部事件</h2>${renderTraceTable(traceItems, cfg)}</div>
      <div class="note">说明：HTTP 注册桥接层失败时没有真实浏览器页面可截图。此图优先展示实际错误和 trace；如需额外探测当前代理打开 OpenAI 会落到哪里，可设置 <code>PPLUS_REGISTER_FAILURE_SCREENSHOT_LIVE_PROBE=1</code>，但该探测页面不等同于原始失败现场。</div>
    </body></html>`;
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

function isUsableDebugUrl(value = '') {
    const text = String(value || '').trim();
    if (!/^https?:\/\//i.test(text)) return false;
    if (/\[REDACTED\]|\[JWT\]|\[AUTH\]/i.test(text)) return false;
    try {
        const parsed = new URL(text);
        return /(^|\.)auth\.openai\.com$/i.test(parsed.hostname)
            || /(^|\.)chatgpt\.com$/i.test(parsed.hostname)
            || /(^|\.)openai\.com$/i.test(parsed.hostname);
    } catch (_) {
        return false;
    }
}

function collectUrlsFromValue(value, output) {
    if (typeof value === 'string') {
        const matches = value.match(/https?:\/\/[^\s"'<>]+/g) || [];
        for (const match of matches) {
            const cleaned = match.replace(/[),.;]+$/g, '');
            if (isUsableDebugUrl(cleaned)) output.push(cleaned);
        }
        if (isUsableDebugUrl(value)) output.push(value);
        return;
    }
    if (Array.isArray(value)) {
        for (const item of value) collectUrlsFromValue(item, output);
        return;
    }
    if (value && typeof value === 'object') {
        for (const key of Object.keys(value)) {
            if (/url|uri|location|continue/i.test(key)) collectUrlsFromValue(value[key], output);
        }
    }
}

function traceCandidateUrls(tracePath = '') {
    const file = String(tracePath || '').trim();
    if (!file || !fs.existsSync(file)) return [];
    const out = [];
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).slice(-200);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
        try {
            const item = JSON.parse(lines[i]);
            collectUrlsFromValue(item, out);
        } catch (_) { /* ignore bad trace line */ }
        if (out.length >= 8) break;
    }
    return [...new Set(out)];
}

function buildCandidateUrls(cfg = {}) {
    const out = [];
    if (isUsableDebugUrl(cfg.targetUrl)) out.push(String(cfg.targetUrl).trim());
    for (const url of traceCandidateUrls(cfg.tracePath)) out.push(url);
    out.push('https://auth.openai.com/create-account');
    out.push('https://chatgpt.com/');
    return [...new Set(out.filter(isUsableDebugUrl))];
}

async function pageSnapshot(page) {
    const payload = { url: '', title: '', body: '', candidates: [] };
    try { payload.url = page.url(); } catch (_) { }
    try { payload.title = await page.title(); } catch (_) { }
    try {
        payload.body = await page.locator('body').innerText({ timeout: 2500 });
    } catch (_) {
        payload.body = '';
    }
    payload.body = String(payload.body || '').replace(/\s+/g, ' ').trim().slice(0, 4000);
    try {
        payload.candidates = await page.evaluate(() => {
            const norm = (value) => String(value || '').replace(/\s+/g, ' ').trim();
            const visible = (el) => {
                if (!el) return false;
                const style = window.getComputedStyle(el);
                const rect = el.getBoundingClientRect();
                return style && style.visibility !== 'hidden' && style.display !== 'none' && rect.width > 0 && rect.height > 0;
            };
            const rows = [];
            for (const el of Array.from(document.querySelectorAll('input,button,[role="button"],a,select,textarea'))) {
                if (!visible(el)) continue;
                const rect = el.getBoundingClientRect();
                rows.push({
                    tag: el.tagName,
                    type: el.getAttribute('type') || '',
                    name: el.getAttribute('name') || '',
                    id: el.id || '',
                    role: el.getAttribute('role') || '',
                    text: norm(el.innerText || el.textContent || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').slice(0, 160),
                    x: Math.round(rect.x),
                    y: Math.round(rect.y),
                    w: Math.round(rect.width),
                    h: Math.round(rect.height),
                });
            }
            return rows.slice(0, 200);
        });
    } catch (_) {
        payload.candidates = [];
    }
    return payload;
}

async function main() {
    const configPath = argValue('--config');
    if (!configPath) throw new Error('missing --config');
    const cfg = readJson(configPath, {});
    const baseDir = path.join(__dirname, 'debug_screenshots', '注册');
    const stamp = Date.now();
    const safeEmail = safeFilePart(cfg.email || 'unknown');
    const screenshotPath = String(cfg.screenshotPath || path.join(baseDir, `register_failure_${safeEmail}_${stamp}.png`));
    const metaPath = String(cfg.metaPath || screenshotPath.replace(/\.png$/i, '.json'));
    const result = {
        success: false,
        email: cfg.email || '',
        screenshotPath,
        metaPath,
        targetUrl: '',
        finalUrl: '',
        title: '',
        error: '',
        cfBlocked: false,
        blockedReason: '',
        diagnosticMode: 'trace_report',
        savedAt: new Date().toISOString(),
    };
    const liveProbeEnabled = isTruthy(cfg.liveProbe || process.env.PPLUS_REGISTER_FAILURE_SCREENSHOT_LIVE_PROBE || '0');
    let browser;
    let context;
    try {
        const headfulRequested = String(process.env.HEADFUL || process.env.PPLUS_REGISTER_FAILURE_SCREENSHOT_HEADFUL || '').trim() === '1';
        if (headfulRequested && !process.env.DISPLAY && process.env.BROWSER_VIEW_DISPLAY) {
            process.env.DISPLAY = process.env.BROWSER_VIEW_DISPLAY;
        }
        const launchOptions = {
            headless: !(headfulRequested && process.env.DISPLAY),
            args: [
                '--no-sandbox',
                '--disable-dev-shm-usage',
                '--disable-blink-features=AutomationControlled',
                '--no-first-run',
                '--no-default-browser-check',
            ],
        };
        const pwProxy = liveProbeEnabled ? playwrightProxyFromUrl(cfg.proxyUrl || process.env.MOTHER_BATCH_REGISTER_PROXY || process.env.OPENAI_HTTP_REGISTER_PROXY_URL || '') : null;
        if (pwProxy) {
            launchOptions.proxy = pwProxy;
            log('注册失败截图：live probe 已启用当前账号 register_proxy。', cfg);
        }
        browser = await chromium.launch(launchOptions);
        const contextOptions = {
            viewport: { width: 1366, height: 900 },
            locale: 'en-US',
            timezoneId: 'UTC',
        };
        if (cfg.userAgent) contextOptions.userAgent = String(cfg.userAgent);
        const storageStatePath = String(cfg.storageStatePath || '').trim();
        if (storageStatePath && fs.existsSync(storageStatePath)) {
            contextOptions.storageState = storageStatePath;
        }
        try {
            context = await browser.newContext(contextOptions);
        } catch (error) {
            delete contextOptions.storageState;
            context = await browser.newContext(contextOptions);
            result.storageStateIgnored = true;
            result.storageStateError = String(error && error.message || error).slice(0, 300);
        }
        const page = await context.newPage();
        const candidates = buildCandidateUrls(cfg);
        const traceTail = traceTailItems(cfg.tracePath, cfg.traceTailLimit || 22);
        let lastGotoError = '';
        let liveSnapshot = null;

        if (liveProbeEnabled) {
            result.diagnosticMode = 'live_probe';
            for (const url of candidates) {
                result.targetUrl = url;
                try {
                    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Number(cfg.gotoTimeoutMs || 45000) || 45000 });
                    lastGotoError = '';
                    break;
                } catch (error) {
                    lastGotoError = String(error && error.message || error);
                    log(`注册失败截图：打开 ${url} 失败，尝试下一个目标：${lastGotoError.slice(0, 180)}`, cfg);
                }
            }
            await page.waitForTimeout(Number(cfg.waitMs || 4500) || 4500).catch(() => { });
            liveSnapshot = await pageSnapshot(page);
            result.finalUrl = liveSnapshot.url;
            result.title = liveSnapshot.title;
            result.bodyPreview = liveSnapshot.body.slice(0, 800);
            result.liveCfBlocked = looksLikeCfChallenge(result.targetUrl, result.finalUrl, result.title, liveSnapshot.body, lastGotoError);
            // cfBlocked 只反映实际错误/trace，不再使用失败后重新打开页面的结果，避免截图与日志不一致。
            result.cfBlocked = looksLikeCfChallenge(cfg.error || '', cfg.resultSummary || '', JSON.stringify(traceTail));
            result.blockedReason = result.cfBlocked ? 'cloudflare_challenge_in_actual_error' : '';
        } else {
            result.targetUrl = cfg.targetUrl || '';
            result.finalUrl = 'pplus://register-failure-diagnostic';
            result.title = 'PPlus 注册失败诊断报告';
            result.bodyPreview = truncateText(redact(cfg.error || cfg.resultSummary || '', cfg), 800);
            result.cfBlocked = looksLikeCfChallenge(cfg.error || '', cfg.resultSummary || '', JSON.stringify(traceTail));
            result.blockedReason = result.cfBlocked ? 'cloudflare_challenge_in_actual_error' : '';
            await page.setContent(renderDiagnosticHtml(cfg, result, traceTail, candidates), { waitUntil: 'domcontentloaded' });
        }

        fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
        await page.screenshot({ path: screenshotPath, fullPage: true }).catch(async () => {
            await page.screenshot({ path: screenshotPath, fullPage: false });
        });
        result.success = fs.existsSync(screenshotPath);
        result.savedAt = new Date().toISOString();
        writeJson(metaPath, {
            ...result,
            reason: cfg.reason || '',
            error: redact(cfg.error || '', cfg),
            resultSummary: redact(cfg.resultSummary || '', cfg),
            tracePath: cfg.tracePath || '',
            storageStatePath: cfg.storageStatePath || '',
            lastGotoError: redact(lastGotoError, cfg),
            traceTail,
            liveSnapshot: liveSnapshot ? {
                ...liveSnapshot,
                body: redact(liveSnapshot.body, cfg),
                candidates: liveSnapshot.candidates,
            } : null,
            candidateUrls: candidates,
            configPath,
        });
        log(`注册失败截图已保存: ${screenshotPath}`, cfg);
    } catch (error) {
        result.error = redact(error && (error.stack || error.message) || String(error), cfg);
        result.cfBlocked = looksLikeCfChallenge(cfg.error || '', cfg.resultSummary || '', result.error);
        result.blockedReason = result.cfBlocked ? 'cloudflare_challenge_in_actual_error' : '';
        result.savedAt = new Date().toISOString();
        try {
            writeJson(metaPath, { ...result, configPath });
        } catch (_) { /* ignore */ }
        log(`注册失败截图保存失败: ${result.error}`, cfg);
    } finally {
        if (context) await context.close().catch(() => { });
        if (browser) await browser.close().catch(() => { });
    }
    console.log('__PPLUS_REGISTER_FAILURE_SCREENSHOT__' + JSON.stringify(result));
}

main().catch((error) => {
    console.error(error && (error.stack || error.message) || String(error));
    process.exit(1);
});
