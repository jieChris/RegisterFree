const { chromium } = require('playwright-extra');
const stealth = require('puppeteer-extra-plugin-stealth')();
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const { getImapAuthHeaders } = require('./imap-auth');
const { fetchLatestOpenAiOtpOnce } = require('./pool-email-imap');
const inboxEmail = require('./inbox-email');
const emailApi = require('./email-api');
const cloudmailEmail = require('./cloudmail-email');
const {
    checkoutLinkKindLabel,
    createCheckoutLink,
    createCheckoutLinkFromRegistrationContext,
    isDirectProxy
} = require('./checkout-link-service');
const { generateSafeAccountPassword } = require('./password-generator');

// 使用 stealth 插件
chromium.use(stealth);

/**
 * 检查代理可用性
 * @param {string} proxyUrl - 代理URL
 * @returns {Promise<boolean>} - 代理是否可用
 */
async function checkProxyAvailability(proxyUrl) {
    if (!proxyUrl) return true;

    // (静默) 验证代理可用性

    try {
        const proxyConfig = {};
        const proxyMatch = proxyUrl.match(/\/\/(.*?):(.*)@(.*)/);
        if (proxyMatch) {
            proxyConfig.proxy = {
                host: proxyMatch[3].split(':')[0],
                port: parseInt(proxyMatch[3].split(':')[1]),
                auth: {
                    username: proxyMatch[1],
                    password: proxyMatch[2]
                },
                protocol: proxyUrl.split('://')[0]
            };
        }

        const response = await axios.get('https://httpbin.org/ip', {
            ...proxyConfig,
            timeout: 15000,
            validateStatus: () => true
        });

        if (response.status === 200) {
            // (静默) 代理可用
            return true;
        } else {
            console.log(`❌ [代理检查] 异常状态码: ${response.status}`);
            return false;
        }
    } catch (error) {
        console.error(`❌ [代理检查] 不可用: ${error.message}`);
        return false;
    }
}

/**
 * 获取验证码的工具函数 (已加入 Bearer Token)
 */
function normalizeImapTimestamp(message) {
    const candidates = [
        message?.createdAt,
        message?.updatedAt,
        message?.receivedAt,
        message?.date,
        message?.timestamp
    ];

    for (const candidate of candidates) {
        if (!candidate) continue;
        const value = new Date(candidate).getTime();
        if (!Number.isNaN(value)) {
            return value;
        }
    }

    return Number(message?.id || 0);
}

function getRandomEmailDomain() {
    return String(process.env.RANDOM_EMAIL_DOMAIN || 'chiyiyi.cloud')
        .trim()
        .replace(/^@/, '')
        .toLowerCase()
        || 'chiyiyi.cloud';
}

function escapeRegex(str) {
    return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeCloudEmail(email) {
    let normalized = String(email || '').trim().toLowerCase();
    if (!normalized) {
        return normalized;
    }

    const domain = getRandomEmailDomain();
    const dupRe = new RegExp(`@${escapeRegex(domain)}(?:\\.${escapeRegex(domain.split('.').pop() || '')})+$`, 'i');
    normalized = normalized.replace(dupRe, `@${domain}`);
    if (!normalized.includes('@')) {
        normalized = `${normalized}@${domain}`;
    }

    return normalized;
}

function emailDomain(email) {
    const value = normalizeCloudEmail(email);
    const at = value.lastIndexOf('@');
    return at >= 0 ? value.slice(at + 1) : '';
}

function warnIfMasterImapDomainLooksMismatched(masterEmail, targetEmail) {
    const masterDomain = emailDomain(masterEmail);
    const targetDomain = emailDomain(targetEmail);
    if (masterDomain && targetDomain && masterDomain !== targetDomain) {
        console.warn(`⚠️ [邮箱池] 主邮箱 IMAP 域名与目标邮箱不同: ${masterDomain} -> ${targetDomain}，请确认目标邮箱已转发/代收到该主邮箱。`);
    }
}

function buildExcludedCodeSet(excludeCode) {
    const values = excludeCode instanceof Set
        ? [...excludeCode]
        : Array.isArray(excludeCode)
            ? excludeCode
            : String(excludeCode || '').split(/[,\s]+/);
    return new Set(values.map((item) => String(item || '').trim()).filter(Boolean));
}

async function getLatestCode(email, maxRetries = 24, excludeCode = '', options = {}) {
    const normalizedEmail = normalizeCloudEmail(email);
    console.log(`📨 [IMAP] 正在为 ${normalizedEmail} 获取验证码...`);
    const url = 'https://imap.chiyiyi.cloud/api/admin/all-messages?limit=15';
    const onNoNewCodeFor30Seconds = typeof options.onNoNewCodeFor30Seconds === 'function'
        ? options.onNoNewCodeFor30Seconds
        : null;
    const onBeforePoll = typeof options.onBeforePoll === 'function'
        ? options.onBeforePoll
        : null;
    const excludedCodes = buildExcludedCodeSet(excludeCode);
    let lastResendAt = 0;

    for (let i = 0; i < maxRetries; i++) {
        // 每 5 轮打印一次进度，避免刷屏
        if (i === 0 || (i + 1) % 5 === 0 || i + 1 === maxRetries) {
            console.log(`📨 [IMAP] 轮询中 ${i + 1}/${maxRetries}...`);
        }

        if (onBeforePoll) {
            const recovered = await onBeforePoll(i + 1);
            if (recovered) {
                console.log('📨 [IMAP] 页面已恢复，继续等待新验证码...');
            }
        }

        try {
            let headers = await getImapAuthHeaders(false);
            const response = await axios.get(url, {
                headers
            });
            const messages = response.data.messages;
            if (Array.isArray(messages) && messages.length > 0) {
                const targetMessages = messages
                    .filter(m =>
                        m?.targetEmail?.toLowerCase() === normalizedEmail &&
                        (m?.service === 'ChatGPT' || String(m?.subject || '').toLowerCase().includes('verification'))
                    )
                    .sort((a, b) => normalizeImapTimestamp(b) - normalizeImapTimestamp(a));

                const targetMsg = targetMessages.find(m => String(m.code || '').trim() && !excludedCodes.has(String(m.code).trim()))
                    || targetMessages.find(m => String(m.code || '').trim());

                if (targetMsg) {
                    const code = String(targetMsg.code).trim();
                    if (excludedCodes.has(code)) {
                        // (静默) 仍是旧验证码
                    } else {
                        console.log(`📨 [IMAP] 已获取验证码: ${code}`);
                        return code;
                    }
                }
                // (静默) 暂未读取到新验证码
            }
            // (静默) 邮件列表为空
        } catch (err) {
            if (err.response && err.response.status === 401) {
                console.warn('📨 [IMAP] 鉴权失败 (401)，正在强制刷新 Token 后重试...');
                try {
                    const headers = await getImapAuthHeaders(true);
                    const retryResponse = await axios.get(url, { headers });
                    const messages = retryResponse.data.messages;
                    if (Array.isArray(messages) && messages.length > 0) {
                        const targetMessages = messages
                            .filter(m =>
                                m?.targetEmail?.toLowerCase() === normalizedEmail &&
                                (m?.service === 'ChatGPT' || String(m?.subject || '').toLowerCase().includes('verification'))
                            )
                            .sort((a, b) => normalizeImapTimestamp(b) - normalizeImapTimestamp(a));

                        const targetMsg = targetMessages.find(m => String(m.code || '').trim() && !excludedCodes.has(String(m.code).trim()))
                            || targetMessages.find(m => String(m.code || '').trim());

                        if (targetMsg) {
                            const code = String(targetMsg.code).trim();
                            if (excludedCodes.has(code)) {
                                console.log(`📨 [IMAP] 当前最新验证码仍是旧值 ${code}，继续等待新验证码...`);
                            } else {
                                console.log(`📨 [IMAP] 成功获取验证码: ${code}`);
                                return code;
                            }
                        } else {
                            console.log('📨 [IMAP] 刷新 Token 后暂未读取到该邮箱的新验证码，继续轮询...');
                        }
                    } else {
                        console.log('📨 [IMAP] 刷新 Token 后邮件列表为空，继续轮询...');
                    }
                } catch (refreshErr) {
                    console.error(`📨 [IMAP] Token 刷新后轮询仍失败: ${refreshErr.message}`);
                }
            } else {
                console.error(`📨 [IMAP] 本次轮询失败: ${err.message}`);
            }
        }

        if (excludedCodes.size > 0 && onNoNewCodeFor30Seconds && (i + 1) % 6 === 0) {
            const now = Date.now();
            if (now - lastResendAt >= 28000) {
                lastResendAt = now;
                await onNoNewCodeFor30Seconds();
            }
        }

        for (let waitTick = 0; waitTick < 10; waitTick += 1) {
            if (onBeforePoll) {
                const recovered = await onBeforePoll(i + 1);
                if (recovered) {
                    console.log('📨 [IMAP] 页面恢复完成，保持旧验证码排除，继续等待新验证码...');
                    break;
                }
            }
            await new Promise(resolve => setTimeout(resolve, 500));
        }
    }
    throw new Error('获取验证码超时');
}

async function getLatestCodeMicrosoftImap(email, credentials = {}, opts = {}) {
    const maxRetries = Math.max(1, Number(opts.maxRetries || 24));
    const excludedCodes = buildExcludedCodeSet(opts.excludeCode);
    const host = String(opts.host || 'outlook.office365.com').trim() || 'outlook.office365.com';
    const port = Math.max(1, Math.min(65535, Number(opts.port || 993) || 993));
    const folder = String(opts.folder || 'INBOX').trim() || 'INBOX';
    const latestN = Math.max(10, Math.min(1000, Number(opts.latestN || 100) || 100));
    const includeJunk = opts.includeJunk !== false;
    const password = String(credentials?.password || '');
    const clientId = String(credentials?.clientId || '');
    const refreshToken = String(credentials?.refreshToken || '');
    const loginEmail = String(credentials?.loginEmail || email || '').trim();
    const targetEmail = String(opts.targetEmail || email || '').trim();
    const strictRecipient = Boolean(opts.strictRecipient);
    const label = String(opts.label || 'IMAP').trim() || 'IMAP';
    const onNoNewCodeFor30Seconds = typeof opts.onNoNewCodeFor30Seconds === 'function'
        ? opts.onNoNewCodeFor30Seconds
        : null;
    const onBeforePoll = typeof opts.onBeforePoll === 'function'
        ? opts.onBeforePoll
        : null;
    let lastResendAt = 0;

    const authMode = refreshToken && clientId ? 'OAuth2' : '密码';
    const targetText = strictRecipient && targetEmail !== loginEmail
        ? `${targetEmail}（登录 ${loginEmail}）`
        : targetEmail;
    console.log(`📨 [${label}] 正在为 ${targetText} 通过 ${host}:${port}/${folder} 获取验证码（${authMode}，垃圾箱${includeJunk ? '已包含' : '未包含'}）...`);

    for (let i = 0; i < maxRetries; i++) {
        // 每 5 轮打印一次进度，避免刷屏
        if (i === 0 || (i + 1) % 5 === 0 || i + 1 === maxRetries) {
            console.log(`📨 [${label}] 轮询中 ${i + 1}/${maxRetries}...`);
        }

        if (onBeforePoll) {
            const recovered = await onBeforePoll(i + 1);
            if (recovered) {
                console.log(`📨 [${label}] 页面已恢复，继续等待新验证码...`);
            }
        }

        try {
            const code = await fetchLatestOpenAiOtpOnce({
                email: loginEmail,
                loginEmail,
                targetEmail,
                password,
                clientId,
                refreshToken,
                host,
                port,
                folder,
                latestN,
                includeJunk,
                excludeCode: excludedCodes,
                strictRecipient
            });

            if (code) {
                console.log(`📨 [IMAP] 成功获取验证码: ${code}`);
                return code;
            }

            console.log(`📨 [${label}] 暂未读取到符合条件的新验证码，继续轮询...`);
        } catch (err) {
            console.error(`📨 [${label}] 本次轮询失败: ${err.message}`);
        }

        if (excludedCodes.size > 0 && onNoNewCodeFor30Seconds && (i + 1) % 6 === 0) {
            const now = Date.now();
            if (now - lastResendAt >= 28000) {
                lastResendAt = now;
                await onNoNewCodeFor30Seconds();
            }
        }

        for (let waitTick = 0; waitTick < 10; waitTick += 1) {
            if (onBeforePoll) {
                const recovered = await onBeforePoll(i + 1);
                if (recovered) {
                    console.log(`📨 [${label}] 页面恢复完成，保持旧验证码排除，继续等待新验证码...`);
                    break;
                }
            }
            await new Promise((resolve) => setTimeout(resolve, 500));
        }
    }

    throw new Error('获取验证码超时');
}

/**
 * 生成随机字母数字字符串
 */
function generateRandomString(length) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

function buildPlaywrightProxy(proxyValue) {
    if (!proxyValue) return null;
    try {
        const parsed = new URL(proxyValue);
        const server = `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}`;
        const proxy = { server };
        if (parsed.username) {
            proxy.username = decodeURIComponent(parsed.username);
        }
        if (parsed.password) {
            proxy.password = decodeURIComponent(parsed.password);
        }
        return proxy;
    } catch (e) {
        console.warn(`⚠️  [系统] 代理 URL 解析失败，将按原始值使用: ${e.message}`);
        return { server: proxyValue };
    }
}

const sleep = (ms) => new Promise(res => setTimeout(res, ms));

async function saveFailureScreenshot(page, prefix = 'register_openai_error') {
    if (!page || page.isClosed()) {
        return null;
    }

    const screenshotDir = path.join(__dirname, 'debug_screenshots', '注册');
    fs.mkdirSync(screenshotDir, { recursive: true });
    const safePrefix = sanitizeArtifactFileName(prefix);
    const baseName = `${safePrefix}_${Date.now()}`;
    const screenshotPath = path.join(screenshotDir, `${baseName}.png`);
    const metaPath = path.join(screenshotDir, `${baseName}.json`);
    await page.screenshot({ path: screenshotPath, fullPage: true });
    const metadata = { capturedAt: new Date().toISOString(), url: '', title: '', bodyText: '', viewport: null, visibleElements: [] };
    try { metadata.url = page.url(); } catch (_) { }
    try { metadata.title = await page.title(); } catch (_) { }
    try { metadata.viewport = page.viewportSize(); } catch (_) { }
    try {
        const bodyText = await page.textContent('body', { timeout: 2500 }).catch(() => '');
        metadata.bodyText = String(bodyText || '').replace(/\s+/g, ' ').trim().slice(0, 6000);
    } catch (_) { }
    try {
        metadata.visibleElements = await page.locator('button, a, input, textarea, select, [role="button"]').evaluateAll((nodes) => {
            const pick = [];
            for (const node of nodes) {
                if (!node || !node.getBoundingClientRect) continue;
                const rect = node.getBoundingClientRect();
                const style = window.getComputedStyle(node);
                if (!style || style.visibility === 'hidden' || style.display === 'none' || rect.width < 2 || rect.height < 2) continue;
                const text = String(node.innerText || node.textContent || node.value || '').replace(/\s+/g, ' ').trim();
                const label = String(node.getAttribute('aria-label') || node.getAttribute('placeholder') || '').replace(/\s+/g, ' ').trim();
                pick.push({
                    tag: String(node.tagName || '').toLowerCase(),
                    type: String(node.getAttribute('type') || ''),
                    name: String(node.getAttribute('name') || ''),
                    text: text.slice(0, 120),
                    label: label.slice(0, 120)
                });
                if (pick.length >= 24) break;
            }
            return pick;
        }).catch(() => []);
    } catch (_) { }
    fs.writeFileSync(metaPath, JSON.stringify({ screenshotPath, ...metadata }, null, 2), 'utf8');
    console.log(`📸 [系统] 异常截图已保存: ${screenshotPath}`);
    console.log(`🧾 [系统] 异常页面元信息已保存: ${metaPath}`);
    return screenshotPath;
}

function sanitizeArtifactFileName(value) {
    return String(value || 'artifact')
        .trim()
        .replace(/[\\/:*?"<>|]/g, '_')
        .replace(/\s+/g, '_')
        .slice(0, 180) || 'artifact';
}

function writeRegisterSessionArtifact(email, sessionData, meta = {}) {
    const explicitPath = String(process.env.REGISTER_SESSION_ARTIFACT_PATH
        || process.env.PPLUS_REGISTER_SESSION_ARTIFACT_PATH
        || '').trim();
    const artifactDir = explicitPath
        ? path.dirname(explicitPath)
        : path.join(__dirname, 'product_files', 'session');
    fs.mkdirSync(artifactDir, { recursive: true });
    const artifactPath = explicitPath || path.join(artifactDir, `${sanitizeArtifactFileName(email)}.json`);
    const payload = {
        email,
        capturedAt: new Date().toISOString(),
        ...meta,
        session: sessionData || {}
    };
    fs.writeFileSync(artifactPath, JSON.stringify(payload, null, 2), 'utf8');
    return artifactPath;
}

async function fetchFullSessionData(page) {
    try {
        const result = await page.evaluate(async () => {
            const resp = await fetch('https://chatgpt.com/api/auth/session', {
                credentials: 'include',
                cache: 'no-store'
            });
            const text = await resp.text();
            return { ok: resp.ok, status: resp.status, text };
        });
        const parsed = JSON.parse(String(result?.text || '{}'));
        return {
            ok: Boolean(result?.ok),
            status: Number(result?.status || 0),
            source: 'page_fetch',
            data: parsed
        };
    } catch (error) {
        return {
            ok: false,
            status: 0,
            source: 'page_fetch',
            data: null,
            error: error.message
        };
    }
}

async function humanType(page, selector, text) {
    await page.focus(selector);
    for (const char of text) {
        await page.type(selector, char, { delay: Math.random() * 100 + 50 });
    }
}

async function humanClick(page, selector) {
    const element = await page.waitForSelector(selector, { visible: true });
    await element.hover();
    await sleep(Math.random() * 500 + 200);
    await element.click();
}

async function clearAndType(page, selector, text) {
    const input = typeof selector === 'string' ? page.locator(selector).first() : selector;
    await input.waitFor({ state: 'visible', timeout: 30000 });
    await input.click({ clickCount: 3 });
    await input.fill('');
    await sleep(Math.random() * 400 + 150);
    if (typeof selector === 'string') {
        await humanType(page, selector, text);
    } else {
        await input.type(String(text), { delay: Math.random() * 80 + 40 });
    }
}

async function ensureInputValue(page, selector, expectedValue, label = '输入框') {
    const input = page.locator(selector).first();
    await input.waitFor({ state: 'visible', timeout: 30000 });

    for (let attempt = 1; attempt <= 3; attempt++) {
        await input.click({ clickCount: 3 });
        await input.fill('');
        await sleep(Math.random() * 400 + 150);
        await humanType(page, selector, expectedValue);
        await sleep(300);

        const actualValue = String(await input.inputValue().catch(() => '') || '');
        if (actualValue.trim().toLowerCase() === String(expectedValue).trim().toLowerCase()) {
            return;
        }

        console.warn(`⚠️  [Warn] ${label} 第 ${attempt} 次写入未生效，预期=${expectedValue} 实际=${actualValue}，重试中...`);
        await input.fill(expectedValue).catch(() => { });
        const filledValue = String(await input.inputValue().catch(() => '') || '');
        if (filledValue.trim().toLowerCase() === String(expectedValue).trim().toLowerCase()) {
            return;
        }
    }

    throw new Error(`${label} 写入失败: ${expectedValue}`);
}

const OTP_INPUT_SELECTORS = [
    'input[autocomplete="one-time-code"]:not([readonly]):not([disabled])',
    'input[inputmode="numeric"]:not([readonly]):not([disabled])',
    'input[name="code"]:not([readonly]):not([disabled])',
    'input[id*="otp" i]:not([readonly]):not([disabled])',
    'input[name*="otp" i]:not([readonly]):not([disabled])',
    'input[id*="code" i]:not([readonly]):not([disabled])',
    'input[name*="code" i]:not([readonly]):not([disabled])',
    'input[type="tel"]:not([readonly]):not([disabled])',
    'input[type="text"]:not([readonly]):not([disabled])'
];

const MAX_OTP_RETRIES = 5;
const OTP_RETRY_EXCEEDED_ERROR = `验证码重试超过 ${MAX_OTP_RETRIES} 次，需要重新上号`;
const TOO_MANY_OTP_ATTEMPTS_ERROR = '验证码校验次数过多（max_check_attempts），请稍后再试';
const OTP_REFETCH_AFTER_RECOVERY = 'OTP_REFETCH_AFTER_RECOVERY';
const OPENAI_DEVICE_VERIFICATION_ERROR = 'OpenAI 触发摄像头/二维码身份验证（Continue on another device），需要换注册出口或手动处理';

async function isOpenAiDeviceVerificationPage(page) {
    try {
        const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '');
        return /Continue on another device/i.test(bodyText)
            || /we(?:'|’)?ll need access to your camera/i.test(bodyText)
            || /scan the QR code/i.test(bodyText)
            || /access to your camera/i.test(bodyText);
    } catch (_) {
        return false;
    }
}

async function assertNotOpenAiDeviceVerificationPage(page) {
    if (await isOpenAiDeviceVerificationPage(page)) {
        throw new Error(OPENAI_DEVICE_VERIFICATION_ERROR);
    }
}

async function isEditableOtpCandidate(locator) {
    try {
        if (!await locator.isVisible().catch(() => false)) {
            return false;
        }
        return await locator.evaluate((node) => {
            const attr = (name) => String(node.getAttribute(name) || '').trim();
            const haystack = [
                node.id || '',
                attr('name'),
                attr('autocomplete'),
                attr('inputmode'),
                attr('aria-label'),
                attr('placeholder')
            ].join(' ').toLowerCase();
            const value = String(node.value || '').trim();
            if (node.disabled || node.readOnly || attr('aria-readonly').toLowerCase() === 'true') return false;
            if (/@/.test(value) || /email|电子邮件|郵件|メール/.test(haystack)) return false;
            const maxLength = Number(node.maxLength || -1);
            if (/otp|otc|code|verification|one-time|security|验证码|コード/.test(haystack)) return true;
            if (attr('autocomplete') === 'one-time-code') return true;
            if (/numeric|decimal/.test(attr('inputmode'))) return true;
            if (maxLength > 0 && maxLength <= 8) return true;
            return false;
        }).catch(() => false);
    } catch (_) {
        return false;
    }
}

async function findVisibleOtpSelector(page, timeout = 30000) {
    const deadline = Date.now() + timeout;

    while (Date.now() < deadline) {
        await assertNotOpenAiDeviceVerificationPage(page);
        for (const selector of OTP_INPUT_SELECTORS) {
            const count = await page.locator(selector).count().catch(() => 0);
            for (let index = 0; index < count; index += 1) {
                const locator = page.locator(selector).nth(index);
                if (await isEditableOtpCandidate(locator)) {
                    return locator;
                }
            }
        }
        await page.waitForTimeout(500);
    }

    const bodyText = String(await page.textContent('body', { timeout: 3000 }).catch(() => '') || '').slice(0, 500);
    throw new Error(`未找到可见的验证码输入框，页面片段: ${bodyText}`);
}

async function isOtpIncorrect(page) {
    const errorPatterns = [
        '代码不正确',
        'code incorrect',
        'the code is incorrect',
        'invalid code',
        'incorrect code'
    ];

    try {
        const bodyText = String(await page.textContent('body', { timeout: 4000 }).catch(() => '') || '').toLowerCase();
        // Operation timed out / 糟糕，出错了 不算 OTP 错码，留给上层判断
        if (bodyText.includes('operation timed out') || bodyText.includes('糟糕')) {
            return false;
        }
        return errorPatterns.some(pattern => bodyText.includes(pattern.toLowerCase()));
    } catch (_) {
        return false;
    }
}

async function isTooManyOtpAttemptsPage(page) {
    try {
        const url = String(page.url() || '').toLowerCase();
        if (url.includes('max_check_attempts')) {
            return true;
        }
        const bodyText = String(await page.textContent('body', { timeout: 3000 }).catch(() => '') || '').toLowerCase();
        return bodyText.includes('max_check_attempts')
            || (bodyText.includes('too many attempts') && bodyText.includes('too many tries'));
    } catch (_) {
        return false;
    }
}

async function waitForOtpInputReady(page, recoverOperationTimeout, recoverConnectionClosed, timeout = 45000) {
    const deadline = Date.now() + timeout;
    let lastStateLog = 0;

    while (Date.now() < deadline) {
        await assertNotOpenAiDeviceVerificationPage(page);
        const otpSelector = await findVisibleOtpSelector(page, 2000).catch(() => '');
        if (otpSelector) {
            return otpSelector;
        }

        if (await recoverConnectionClosed()) {
            await page.waitForTimeout(1500);
            continue;
        }

        if (await recoverOperationTimeout()) {
            console.warn('🔑 [OTP] 拿到验证码后页面又恢复了，当前验证码作废，准备重新获取新验证码...');
            throw new Error(OTP_REFETCH_AFTER_RECOVERY);
        }

        const now = Date.now();
        if (now - lastStateLog >= 5000) {
            lastStateLog = now;
            const emailVisible = await page.locator('input[type="email"]').first().isVisible().catch(() => false);
            if (emailVisible) {
                console.warn('🔑 [OTP] 已拿到验证码，但页面仍停留在邮箱页，继续等待验证码输入框或恢复流程...');
            } else {
                console.log('🔑 [OTP] 已拿到验证码，正在等待验证码输入框出现...');
            }
        }

        await page.waitForLoadState('domcontentloaded', { timeout: 3000 }).catch(() => { });
        await page.waitForTimeout(1000);
    }

    const bodyText = String(await page.textContent('body', { timeout: 3000 }).catch(() => '') || '').slice(0, 500);
    throw new Error(`未找到可见的验证码输入框，页面片段: ${bodyText}`);
}

// 模块级标记：合并页是否已经把姓名/年龄/生日填过；用于 Step 6 跳过重复填写。
let __profileAlreadyFilled = false;

// 兼容多种 selector，新版页面 OpenAI 已经多次改过 input 的 name/id/autocomplete
const NAME_SELECTORS = [
    'input[name="name"]',
    'input[id="name"]',
    'input[autocomplete="name"]',
    'input[autocomplete="given-name"]',
    'input[placeholder*="name" i]',
    'input[placeholder*="姓名" i]'
];
const AGE_SELECTORS = [
    'input[name="age"]',
    'input[id="age"]',
    'input[autocomplete="age"]',
    'input[placeholder*="age" i]',
    'input[placeholder*="年龄" i]'
];
const BIRTH_YEAR_SELECTORS = [
    '[data-type="year"]',
    'input[name="year"]',
    'input[autocomplete="bday-year"]'
];
const BIRTH_MONTH_SELECTORS = [
    '[data-type="month"]',
    'input[name="month"]',
    'input[autocomplete="bday-month"]'
];
const BIRTH_DAY_SELECTORS = [
    '[data-type="day"]',
    'input[name="day"]',
    'input[autocomplete="bday-day"]'
];
// 新版 /about-you 是单一输入框 MM/DD/YYYY 自动格式化
const BIRTH_SINGLE_SELECTORS = [
    'input[autocomplete="bday"]',
    'input[name="birthday"]',
    'input[name="bday"]',
    'input[id="birthday"]',
    'input[id="bday"]',
    'input[placeholder*="MM" i][placeholder*="DD" i]',
    'input[placeholder*="月" i][placeholder*="日" i]'
];

/**
 * 健壮地点击「Continue/Submit」按钮，避免点中 Resend email 等同表单内的其他 submit。
 * 策略：
 *   1) 优先找「文字含 Continue / Sign up / Next / Create / 继续」的 button
 *   2) 其次找 type="submit" 但排除 name="intent"（Resend）
 *   3) 兜底选最后一个 type="submit"
 * 点完后等 URL 变化或聊天框出现；不变就换下一个 selector 再点；最多 3 次。
 *
 * @param {import('playwright').Page} page
 * @param {Object} [opts]
 * @param {string} [opts.startUrl] 当前 URL；URL 变化即视作点击成功
 * @param {number} [opts.maxAttempts=3]
 * @param {number} [opts.confirmTimeoutMs=5000] 单次点击后等 URL 变化的时间
 */
async function clickContinueButtonReliably(page, opts = {}) {
    const startUrl = String(opts.startUrl || page.url() || '');
    const maxAttempts = Math.max(1, Number(opts.maxAttempts || 3));
    const confirmTimeoutMs = Math.max(1000, Number(opts.confirmTimeoutMs || 5000));

    // 真正的「Resend」识别：仅当 value=resend，不能简单按 name=intent 过滤（OpenAI 的 Continue 也带 name=intent）
    const isAcceptableTarget = async (loc) => {
        try {
            if (!(await loc.isVisible().catch(() => false))) return false;
            const meta = await loc.evaluate((node) => ({
                text: (node.textContent || '').trim().toLowerCase(),
                name: (node.getAttribute('name') || '').toLowerCase(),
                value: (node.getAttribute('value') || '').toLowerCase(),
                aria: (node.getAttribute('aria-label') || '').toLowerCase()
            })).catch(() => null);
            if (!meta) return false;
            // 仅 value=resend 视为 Resend，不要因为 name=intent 一律拒绝
            if (meta.value === 'resend' || /resend/.test(meta.text + ' ' + meta.aria)) return false;
            const txt = meta.text || meta.aria;
            // 拒绝 "Continue with password / Google / Apple / Microsoft / phone" 等替代登录入口
            if (/with\s+(password|google|apple|microsoft|phone)/.test(txt)) return false;
            return true;
        } catch (_) {
            return false;
        }
    };

    const filterAcceptable = async (locOrAll) => {
        const arr = Array.isArray(locOrAll) ? locOrAll : [locOrAll];
        for (const item of arr) {
            if (item && await isAcceptableTarget(item)) {
                return item;
            }
        }
        return null;
    };

    // 候选 selectors —— 包含 OpenAI 各页面的实际按钮文案
    // 已知文案：Continue / Continue / Finish creating account / Sign up / Create account / Next / 继续 / 完成
    const PRIMARY_BTN_RE = /^\s*(continue|finish(\s+creating(\s+account)?)?|sign\s*up|create(\s+account)?|next|done|submit|继续|完成|完成创建|确认.*继续)\s*$/i;

    const candidates = [
        // 1) Accessibility tree（最稳）：等最多 8s
        async () => {
            const loc = page.getByRole('button', { name: PRIMARY_BTN_RE }).first();
            try {
                await loc.waitFor({ state: 'visible', timeout: 8000 });
            } catch (_) { return null; }
            return await filterAcceptable(loc);
        },
        // 2) DOM 文字匹配（兼容 role 不在 a11y 树的极端情况）
        async () => {
            const sel = "button:has-text('Continue'):not(:has-text('password')):not(:has-text('Google')):not(:has-text('Apple'))"
                + ", button:has-text('Finish creating')"
                + ", button:has-text('Sign up')"
                + ", button:has-text('Create account')"
                + ", button:has-text('继续')"
                + ", button:has-text('完成')";
            const loc = page.locator(sel).first();
            try {
                await loc.waitFor({ state: 'visible', timeout: 4000 });
            } catch (_) { return null; }
            return await filterAcceptable(loc);
        },
        // 3) submit 按钮 —— 排除 value=resend，不再粗暴排除 name=intent
        async () => {
            const all = await page.locator('button[type="submit"]:not([value="resend"])').all();
            return await filterAcceptable(all);
        },
        // 4) 兜底：所有 submit 的最后一个（OpenAI 通常 Continue 排在 Resend 之后）
        async () => {
            const all = await page.locator('button[type="submit"]').all();
            for (let i = all.length - 1; i >= 0; i -= 1) {
                if (await isAcceptableTarget(all[i])) return all[i];
            }
            return null;
        }
    ];

    // 失败诊断：把当前页面所有可见 button 文本列出来，便于发现为何 selector 全 miss
    const dumpVisibleButtons = async () => {
        try {
            const items = await page.evaluate(() => {
                const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"]'));
                return buttons.slice(0, 25).map((el) => {
                    const cs = window.getComputedStyle(el);
                    if (cs.display === 'none' || cs.visibility === 'hidden') return null;
                    const r = el.getBoundingClientRect();
                    if (r.width === 0 && r.height === 0) return null;
                    return {
                        tag: el.tagName.toLowerCase(),
                        type: el.getAttribute('type') || '',
                        name: el.getAttribute('name') || '',
                        ariaLabel: el.getAttribute('aria-label') || '',
                        text: (el.textContent || '').trim().slice(0, 40)
                    };
                }).filter(Boolean);
            });
            console.warn('🔍 [Continue] 当前可见按钮:');
            for (const it of items) {
                console.warn(`   • <${it.tag} type="${it.type}" name="${it.name}"> aria="${it.ariaLabel}" text="${it.text}"`);
            }
        } catch (_) { /* ignore */ }
    };

    let lastSelectorLabel = '';
    let consecutiveMisses = 0;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        const candIdx = Math.min(attempt - 1, candidates.length - 1);
        const find = candidates[candIdx];
        const target = await find().catch(() => null);

        if (!target) {
            console.warn(`⚠️  [Continue] 第 ${attempt} 次未找到目标按钮（候选 #${candIdx + 1}）`);
            consecutiveMisses += 1;
            if (consecutiveMisses === 2) {
                await dumpVisibleButtons();
            }
            continue;
        }
        consecutiveMisses = 0;

        // 等按钮真正可点击（visible + enabled）
        try {
            await target.waitFor({ state: 'visible', timeout: 5000 });
        } catch (_) {
            console.warn(`⚠️  [Continue] 第 ${attempt} 次按钮未变可见`);
            continue;
        }
        const disabled = await target.isDisabled().catch(() => false);
        if (disabled) {
            console.warn(`⚠️  [Continue] 第 ${attempt} 次按钮处于 disabled 状态，再等 1.5s`);
            await page.waitForTimeout(1500);
        }

        // 通过 evaluate 拿到按钮文本/属性方便日志识别
        let info = '';
        try {
            info = await target.evaluate((node) => {
                const txt = (node.textContent || '').trim().slice(0, 30);
                const intent = node.getAttribute('name') || '';
                return `text="${txt}" name="${intent}"`;
            });
        } catch (_) { }
        lastSelectorLabel = `候选#${candIdx + 1}  ${info}`;
        console.log(`👆 [Continue] 第 ${attempt}/${maxAttempts} 次点击：${lastSelectorLabel}`);

        // 鼠标悬停 + 模拟人手 click（force: true 避免被遮罩 / disabled 状态拦截）
        try {
            await target.scrollIntoViewIfNeeded({ timeout: 3000 }).catch(() => { });
            await target.hover({ timeout: 3000 }).catch(() => { });
            await page.waitForTimeout(150 + Math.floor(Math.random() * 250));
            await target.click({ force: true, timeout: 5000 });
        } catch (e) {
            console.warn(`⚠️  [Continue] 第 ${attempt} 次 click 异常: ${e.message}`);
            continue;
        }

        // 点完等 URL 变化 / 聊天框出现 / 表单消失 任意一个先来
        const settled = await Promise.race([
            page.waitForFunction(
                (oldUrl) => location.href !== oldUrl,
                startUrl,
                { timeout: confirmTimeoutMs }
            ).then(() => 'urlChanged').catch(() => null),
            page.waitForSelector('textarea[name="prompt-textarea"]', { timeout: confirmTimeoutMs }).then(() => 'chatLoaded').catch(() => null),
            (async () => {
                // 点击后表单 input[name="email"] 消失也算
                const wait = Date.now() + confirmTimeoutMs;
                while (Date.now() < wait) {
                    const stillForm = await page.locator('input[type="email"]').first().isVisible().catch(() => false);
                    if (!stillForm) return 'formGone';
                    await page.waitForTimeout(500);
                }
                return null;
            })()
        ]);

        if (settled) {
            console.log(`✅ [Continue] 第 ${attempt} 次点击生效（${settled}）`);
            return { ok: true, attempt, settled, selector: lastSelectorLabel };
        }

        // 关键：点击之后表单可能进入「请求 in-flight」状态
        //   - Continue 按钮变灰 / disabled
        //   - Code/Email 字段变只读
        // 这种状态下 OpenAI 已经接收了请求，只是代理慢、还没回。
        // 不要重点击（会触发新 OTP 或 double-submit），继续延长等待
        const inFlight = await page.evaluate(() => {
            const codeInput = document.querySelector('input[name="code"], input[autocomplete="one-time-code"]');
            const submits = Array.from(document.querySelectorAll('button[type="submit"], button[role="button"], [role="button"]'));
            const someDisabled = submits.some((b) => b.disabled || b.getAttribute('aria-disabled') === 'true' || /opacity:\s*0\.\d|cursor:\s*not-allowed/i.test(b.getAttribute('style') || ''));
            const codeReadonly = codeInput ? (codeInput.readOnly || codeInput.disabled) : false;
            return someDisabled || codeReadonly;
        }).catch(() => false);

        if (inFlight) {
            console.log(`⏳ [Continue] 第 ${attempt} 次点击后表单进入 in-flight 状态（按钮灰/字段只读），延长等待 25s...`);
            const ext = await Promise.race([
                page.waitForFunction(
                    (oldUrl) => location.href !== oldUrl,
                    startUrl,
                    { timeout: 25000 }
                ).then(() => 'urlChanged').catch(() => null),
                page.waitForSelector('textarea[name="prompt-textarea"]', { timeout: 25000 }).then(() => 'chatLoaded').catch(() => null),
                page.waitForSelector('input[name="name"]', { timeout: 25000 }).then(() => 'profileShown').catch(() => null)
            ]);
            if (ext) {
                console.log(`✅ [Continue] 延长等待后命中：${ext}`);
                return { ok: true, attempt, settled: ext, selector: lastSelectorLabel };
            }
            console.warn(`⚠️  [Continue] 延长等待后仍未跳转，可能服务端拒绝；切换 selector 再试`);
        } else {
            console.warn(`⚠️  [Continue] 第 ${attempt} 次点击后页面未跳转，准备换 selector 重试`);
        }
    }

    return { ok: false, attempts: maxAttempts, selector: lastSelectorLabel };
}

async function findFirstVisible(page, selectors, timeout = 0) {
    const deadline = Date.now() + Math.max(0, timeout);
    do {
        for (const sel of selectors) {
            const loc = page.locator(sel).first();
            if (await loc.isVisible().catch(() => false)) {
                return { selector: sel, locator: loc };
            }
        }
        if (Date.now() >= deadline) {
            return null;
        }
        await page.waitForTimeout(300);
    } while (true);
}

const USER_ALREADY_EXISTS_ERROR = '该邮箱已被注册（user_already_exists），自动跳过';

async function isFormValidationError(page) {
    try {
        const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '').toLowerCase();
        return bodyText.includes("doesn't look right")
            || bodyText.includes('does not look right')
            || bodyText.includes('看起来不对')
            || bodyText.includes('请输入有效');
    } catch (_) {
        return false;
    }
}

async function isRegisterPasswordSubmitErrorPage(page) {
    try {
        const currentUrl = String(page.url() || '').toLowerCase();
        const bodyText = String(await page.textContent('body', { timeout: 2000 }).catch(() => '') || '');
        const normalized = bodyText.replace(/\s+/g, ' ').trim().toLowerCase();
        const stillCreatePassword = currentUrl.includes('/create-account/password')
            || normalized.includes('create a password')
            || normalized.includes('create your password')
            || normalized.includes('your password must contain');
        return Boolean(stillCreatePassword && (
            normalized.includes('failed to create account')
            || normalized.includes('please try again')
            || normalized.includes('could not create account')
            || normalized.includes('unable to create account')
            || normalized.includes('创建账号失败')
        ));
    } catch (_) {
        return false;
    }
}

async function isUserAlreadyExistsPage(page) {
    try {
        const url = page.url();
        if (url.includes('user_already_exists') || url.includes('error=user_already_exists')) {
            return true;
        }
        const bodyText = String(await page.textContent('body', { timeout: 2000 }).catch(() => '') || '').toLowerCase();
        return bodyText.includes('user_already_exists')
            || (bodyText.includes('error occurred during authentication') && bodyText.includes('already'));
    } catch (_) {
        return false;
    }
}

// 快速 + 可靠的字段填写：优先 page.fill()（一次性提交，比 humanType 快 10x），
// 失败再回退到 keyboard.type 兜底。OpenAI 没检测填表时长，无需逐字符模拟。
async function safeFillByValue(page, selector, value) {
    const locator = page.locator(selector).first();
    if (!(await locator.isVisible().catch(() => false))) {
        return false;
    }

    // 先点击聚焦（也能解除自动 readonly 状态）
    await locator.click({ clickCount: 3, timeout: 5000 }).catch(() => { });

    // 1) 优先 fill：原生 React onChange 也能稳定触发
    let okViaFill = false;
    try {
        await locator.fill(String(value), { timeout: 5000 });
        okViaFill = true;
    } catch (_) { /* 走兜底 */ }

    if (!okViaFill) {
        // 2) 兜底：键盘 Ctrl+A + Delete 清空 + type 一次性敲入
        await page.keyboard.press('Control+A').catch(() => { });
        await page.keyboard.press('Delete').catch(() => { });
        await page.keyboard.type(String(value), { delay: 30 }).catch(() => { });
    }

    // 3) 触发 input/change/blur，确保 React 状态同步（部分版本 fill 不触发 blur）
    await locator.evaluate((node) => {
        try {
            node.dispatchEvent(new Event('input', { bubbles: true }));
            node.dispatchEvent(new Event('change', { bubbles: true }));
            node.dispatchEvent(new Event('blur', { bubbles: true }));
        } catch (_) { }
    }).catch(() => { });

    await sleep(120 + Math.floor(Math.random() * 200));
    return true;
}

// 当 Email + OTP + 姓名 + 年龄/生日 出现在同一页时调用：点 Continue 之前先把档案信息一次性填完
// label：调用语义标签，便于日志区分「OTP 同页」 / 「Step 6 兜底」
async function fillProfileFieldsIfPresent(page, opts = {}) {
    const label = String(opts.label || '合并页');
    const waitMs = Math.max(0, Number(opts.waitMs || 0));

    const nameField = await findFirstVisible(page, NAME_SELECTORS, waitMs);
    if (!nameField) {
        return false;
    }

    // 短姓名：First + 空格 + Last（11~14 字符内），更接近真人填写
    const firstNames = ['James', 'Mary', 'John', 'Lisa', 'Tom', 'Anna', 'Mike', 'Eva', 'Will', 'Kate'];
    const lastNames = ['Smith', 'Brown', 'Jones', 'Davis', 'Miller', 'Lee', 'Wilson', 'Walker', 'Hall', 'King'];
    const randomName = `${firstNames[Math.floor(Math.random() * firstNames.length)]} ${lastNames[Math.floor(Math.random() * lastNames.length)]}`;
    console.log(`📝 [资料] (${label}) 命中姓名输入框 ${nameField.selector}，填写: ${randomName}`);
    await safeFillByValue(page, nameField.selector, randomName);

    const ageField = await findFirstVisible(page, AGE_SELECTORS, 0);
    if (ageField) {
        const randomAge = (Math.floor(Math.random() * 25) + 20).toString();
        console.log(`📝 [资料] (${label}) 命中年龄输入框 ${ageField.selector}，填写: ${randomAge}`);
        await safeFillByValue(page, ageField.selector, randomAge);
    } else {
        // 优先检测「单输入框 MM/DD/YYYY」（新版 /about-you 用这种）
        const singleBday = await findFirstVisible(page, BIRTH_SINGLE_SELECTORS, 0);
        if (singleBday) {
            const year = (Math.floor(Math.random() * 25) + 1980); // 1980 ~ 2004
            const month = Math.floor(Math.random() * 12) + 1;
            const day = Math.floor(Math.random() * 28) + 1;
            const mm = String(month).padStart(2, '0');
            const dd = String(day).padStart(2, '0');
            const yyyy = String(year);
            // 输入裸数字 8 位 MMDDYYYY，由页面自动格式化成 MM/DD/YYYY
            const raw = `${mm}${dd}${yyyy}`;
            console.log(`📝 [资料] (${label}) 命中生日单输入框 ${singleBday.selector}，输入: ${mm}/${dd}/${yyyy}`);
            const loc = page.locator(singleBday.selector).first();
            await loc.click({ clickCount: 3 }).catch(() => { });
            await loc.fill('').catch(async () => {
                await page.keyboard.press('Control+A').catch(() => { });
                await page.keyboard.press('Delete').catch(() => { });
            });
            await sleep(200);
            // 一位一位敲，让 React onChange 触发自动格式化
            for (const ch of raw) {
                await page.keyboard.type(ch, { delay: 60 + Math.floor(Math.random() * 80) });
            }
            await sleep(400);

            // 校验最终渲染：必须包含完整 4 位年份
            const finalVal = String(await loc.inputValue().catch(() => '') || '');
            if (!new RegExp(`${yyyy}$`).test(finalVal)) {
                console.warn(`⚠️  [资料] (${label}) 生日输入完成后值异常: "${finalVal}"，期望以 ${yyyy} 结尾`);
            } else {
                console.log(`✅ [资料] (${label}) 生日输入校验通过: ${finalVal}`);
            }
        } else {
            const yearField = await findFirstVisible(page, BIRTH_YEAR_SELECTORS, 0);
            if (yearField) {
                const monthField = await findFirstVisible(page, BIRTH_MONTH_SELECTORS, 0);
                const dayField = await findFirstVisible(page, BIRTH_DAY_SELECTORS, 0);
                const year = (Math.floor(Math.random() * 25) + 1980).toString();
                const month = (Math.floor(Math.random() * 12) + 1).toString().padStart(2, '0');
                const day = (Math.floor(Math.random() * 28) + 1).toString().padStart(2, '0');
                console.log(`📝 [资料] (${label}) 命中生日分段输入，填写: ${year}/${month}/${day}`);
                // 注意：分段时按 month → day → year 的常见 DOM 顺序填，避免顺序错位
                if (monthField) await safeFillByValue(page, monthField.selector, month);
                if (dayField) await safeFillByValue(page, dayField.selector, day);
                await safeFillByValue(page, yearField.selector, year);
            } else {
                console.warn(`⚠️  [资料] (${label}) 未识别到年龄/生日输入，仅填了姓名`);
            }
        }
    }

    __profileAlreadyFilled = true;
    return true;
}

async function submitOtpWithRetry(page, email, maxAttempts = MAX_OTP_RETRIES, options = {}) {
    const normalizedEmail = normalizeCloudEmail(email);
    const customFetchCode = typeof options.fetchCode === 'function' ? options.fetchCode : null;
    const submittedCodes = new Set();
    const beforeAttempt = typeof options.beforeAttempt === 'function' ? options.beforeAttempt : null;
    const waitForOtpInput = typeof options.waitForOtpInput === 'function' ? options.waitForOtpInput : null;

    const clickResendEmail = async () => {
        const resendButton = page.locator('button[type="submit"][name="intent"][value="resend"]').first();
        if (await resendButton.isVisible().catch(() => false)) {
            console.warn('🔑 [OTP] 超过 30 秒未收到新验证码，正在点击“重新发送电子邮件”...');
            await resendButton.click({ force: true }).catch(() => { });
            await page.waitForTimeout(2000);
        }
    };

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        if (beforeAttempt) {
            await beforeAttempt(attempt);
        }
        if (await isTooManyOtpAttemptsPage(page)) {
            throw new Error(TOO_MANY_OTP_ATTEMPTS_ERROR);
        }

        const pollOpts = {
            maxRetries: attempt === 1 ? 24 : 36,
            onNoNewCodeFor30Seconds: clickResendEmail,
            onBeforePoll: async () => (beforeAttempt ? beforeAttempt(attempt) : false)
        };

        const excludedCodes = [...submittedCodes];
        const code = customFetchCode
            ? await customFetchCode(excludedCodes, pollOpts)
            : await getLatestCode(normalizedEmail, pollOpts.maxRetries, excludedCodes, {
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        if (beforeAttempt) {
            await beforeAttempt(attempt);
        }
        let otpSelector = '';
        try {
            otpSelector = waitForOtpInput
                ? await waitForOtpInput()
                : await findVisibleOtpSelector(page, 30000);
        } catch (error) {
            if (error && error.message === OTP_REFETCH_AFTER_RECOVERY) {
                if (attempt < maxAttempts) {
                    console.warn(`🔑 [OTP] 页面恢复后需要重新拉取验证码，准备重试 (${attempt}/${maxAttempts})...`);
                    continue;
                }
                throw new Error(OTP_RETRY_EXCEEDED_ERROR);
            }
            throw error;
        }

        console.log(`🔑 [OTP] 第 ${attempt} 次提交验证码: ${code}`);
        await clearAndType(page, otpSelector, code);
        await sleep(Math.random() * 1000 + 800);

        // 兼容新版「合并页」：OTP 与姓名/年龄/生日同屏，必须一次性填完再点 Continue
        // 等 1.5s 让 React 把 profile 字段渲染出来后再扫
        const filled = await fillProfileFieldsIfPresent(page, {
            label: 'OTP 同页',
            waitMs: 1500
        }).catch((err) => {
            console.warn(`⚠️  [资料] OTP 同页填写异常: ${err.message}`);
            return false;
        });
        if (filled) {
            console.log('🔑 [OTP] 检测到合并页，已在同页填写资料');
        } else {
            console.log('🔑 [OTP] 当前页未发现资料字段，按独立 OTP 页处理');
        }

        await sleep(Math.random() * 600 + 400);
        const otpClickResult = await clickContinueButtonReliably(page, {
            startUrl: page.url(),
            maxAttempts: 3,
            confirmTimeoutMs: 20000     // OTP 提交后服务端响应可能要 10-20s（代理慢）
        });
        if (!otpClickResult.ok) {
            console.warn('⚠️  [OTP] 多次点击 Continue 仍未跳转，将进入下一阶段判定');
        }
        submittedCodes.add(code);
        await page.waitForTimeout(2000);

        if (await isTooManyOtpAttemptsPage(page)) {
            throw new Error(TOO_MANY_OTP_ATTEMPTS_ERROR);
        }

        if (await isUserAlreadyExistsPage(page)) {
            throw new Error(USER_ALREADY_EXISTS_ERROR);
        }

        if (!(await isOtpIncorrect(page))) {
            return code;
        }

        if (attempt < maxAttempts) {
            console.warn(`🔑 [OTP] 验证码被判定为错误，等待新验证码后重试 (${attempt}/${maxAttempts})...`);
        }
    }

    throw new Error(OTP_RETRY_EXCEEDED_ERROR);
}

const store = require('./mysql-store');

async function runRegistrationFlow() {
    // (静默) Banner

    const poolEmailId = Number(process.env.POOL_EMAIL_ID || 0) || 0;
    const browserRegisterDbWriteEnabled = !['0', 'false', 'no', 'off'].includes(String(
        process.env.PPLUS_BROWSER_REGISTER_DB_WRITE
        ?? process.env.PPLUS_BROWSER_REGISTER_DIAGNOSTIC_DB_WRITE
        ?? '1'
    ).trim().toLowerCase());
    const rawPoolEmail = String(process.env.POOL_EMAIL || '').trim().toLowerCase();
    const poolImapPass = String(process.env.POOL_EMAIL_PASSWORD || '');
    const poolClientId = String(process.env.POOL_EMAIL_CLIENT_ID || '');
    const poolRefreshToken = String(process.env.POOL_EMAIL_REFRESH_TOKEN || '');
    const poolImapHost = String(process.env.POOL_EMAIL_IMAP_HOST || 'outlook.office365.com').trim() || 'outlook.office365.com';
    const poolIncludeJunk = String(process.env.POOL_EMAIL_INCLUDE_JUNK || '1') !== '0';
    const poolMasterImapEnabled = String(process.env.POOL_EMAIL_MASTER_IMAP_ENABLED || '0') === '1';
    const poolMasterImapHost = String(process.env.POOL_EMAIL_MASTER_IMAP_HOST || 'imap.mail.me.com').trim() || 'imap.mail.me.com';
    const poolMasterImapPort = Math.max(1, Math.min(65535, Number(process.env.POOL_EMAIL_MASTER_IMAP_PORT || 993) || 993));
    const poolMasterImapUser = String(process.env.POOL_EMAIL_MASTER_IMAP_USER || '').trim();
    const poolMasterImapPassword = String(process.env.POOL_EMAIL_MASTER_IMAP_PASSWORD || '');
    const poolMasterImapFolder = String(process.env.POOL_EMAIL_MASTER_IMAP_FOLDER || 'INBOX').trim() || 'INBOX';
    const poolMasterImapLatestN = Math.max(10, Math.min(1000, Number(process.env.POOL_EMAIL_MASTER_IMAP_LATEST_N || 120) || 120));

    const emailSource = String(process.env.EMAIL_SOURCE || 'random').toLowerCase();
    const inboxApiBase = String(process.env.INBOX_API_BASE || 'https://temp-email-api.jzqkwl.com').trim().replace(/\/+$/, '');
    const inboxEmailDomain = String(process.env.INBOX_EMAIL_DOMAIN || '').trim().replace(/^@/, '');
    // 多域名候选：每次随机挑一个，避免单一域名被风控/限频
    const inboxEmailDomainsList = String(process.env.INBOX_EMAIL_DOMAINS || '')
        .split(/[\n,;\s]+/)
        .map((d) => d.trim().replace(/^@/, '').toLowerCase())
        .filter(Boolean);
    const pickInboxDomain = () => {
        if (inboxEmailDomainsList.length > 0) {
            return inboxEmailDomainsList[Math.floor(Math.random() * inboxEmailDomainsList.length)];
        }
        return inboxEmailDomain || '';
    };

    // 注册阶段使用独立代理配置：register_proxy 为空/direct 时走本机出口；支付阶段仍使用全局 proxy。
    let proxyValue = String(process.env.BROWSER_REGISTER_PROXY || process.env.PPLUS_BROWSER_REGISTER_PROXY || '').trim();
    if (!proxyValue) {
        try {
            proxyValue = await store.getActiveProxy('register_proxy');
        } catch (e) {
            console.warn(`⚠️  [系统] 无法从后端获取注册代理配置: ${e.message}`);
        }
    }

    const poolEmailApiEnabled = String(process.env.POOL_EMAIL_API_ENABLED || '1') !== '0';
    const poolPasswordIsApiUrl = emailApi.isEmailApiUrl(poolImapPass);
    const poolEmailApiUrl = poolEmailApiEnabled && poolPasswordIsApiUrl ? poolImapPass.trim() : '';
    const hasOauth = Boolean(poolEmailId && rawPoolEmail && poolClientId && poolRefreshToken);
    const hasPlainPwd = Boolean(poolEmailId && rawPoolEmail && poolImapPass && !poolPasswordIsApiUrl);
    const hasMasterImap = Boolean(poolEmailId && rawPoolEmail && poolMasterImapEnabled && poolMasterImapUser && poolMasterImapPassword);
    const usePoolEmailApi = (emailSource === 'pool') && Boolean(poolEmailId && rawPoolEmail && poolEmailApiUrl);
    const usePoolMasterImap = (emailSource === 'pool') && !usePoolEmailApi && hasMasterImap;
    const usePoolImap = (emailSource === 'pool') && !usePoolEmailApi && !usePoolMasterImap && (hasOauth || hasPlainPwd);
    const useInbox = emailSource === 'inbox';
    const cloudmailConfig = cloudmailEmail.getConfigFromEnv();
    const useCloudMail = emailSource === 'cloudmail' || (emailSource === 'random' && cloudmailEmail.isEnabled(cloudmailConfig));

    let email = '';
    let inboxJwt = '';
    if (usePoolEmailApi) {
        email = rawPoolEmail;
        console.log(`📬 [邮箱池] 使用预留邮箱 ${email}`);
        console.log('📡 [邮箱池] 认证 邮箱API');
    } else if (usePoolImap) {
        email = rawPoolEmail;
        console.log(`📬 [邮箱池] 使用预留邮箱 ${email}`);
        console.log(`📡 [邮箱池] 主机 ${poolImapHost}  ·  认证 ${hasOauth ? '🔐 OAuth2' : '🔑 密码'}`);
    } else if (usePoolMasterImap) {
        email = rawPoolEmail;
        console.log(`📬 [邮箱池] 使用预留邮箱 ${email}`);
        console.log(`📡 [邮箱池] 主邮箱 IMAP 收件 ${poolMasterImapUser} -> ${email}`);
        warnIfMasterImapDomainLooksMismatched(poolMasterImapUser, email);
    } else if (useInbox) {
        // 候选域名按顺序尝试，被服务端拒绝的（HTTP 400 Invalid domain）自动跳过
        // 全部都不行就退到"不指定域名"让 API 用默认值
        const tryOrder = inboxEmailDomainsList.length > 0
            ? [...inboxEmailDomainsList].sort(() => Math.random() - 0.5)
            : [inboxEmailDomain];
        tryOrder.push(''); // 兜底：让 API 自己选

        let lastErr = null;
        let usedDomain = '';
        for (const tryDomain of tryOrder) {
            try {
                const newInbox = await inboxEmail.createAddress({
                    baseUrl: inboxApiBase,
                    domain: tryDomain || undefined
                });
                email = newInbox.address;
                inboxJwt = newInbox.jwt;
                usedDomain = tryDomain || '默认';
                break;
            } catch (e) {
                lastErr = e;
                const msg = String(e?.message || '').slice(0, 120);
                // 只在被服务端拒绝时才静默切换；其它错误（网络等）也尝试下一个但记一笔
                if (msg.includes('Invalid domain') || msg.includes('HTTP 400')) {
                    console.warn(`⚠️ [Inbox] 域名 @${tryDomain || '默认'} 被服务端拒绝，跳过`);
                } else {
                    console.warn(`⚠️ [Inbox] 域名 @${tryDomain || '默认'} 异常: ${msg}`);
                }
            }
        }

        if (!email) {
            // 所有候选都失败了，干脆抛错，让父进程换号重试
            throw new Error(`Inbox 临时邮箱创建失败：所有候选域名均不可用 (${tryOrder.filter(Boolean).join(', ')})`);
        }

        const domainHint = inboxEmailDomainsList.length > 0
            ? `（候选 ${inboxEmailDomainsList.length} 域名 · 本次 @${usedDomain}）`
            : `（@${usedDomain}）`;
        console.log(`📨 [Inbox] 临时邮箱已创建: ${email} ${domainHint}`);
    } else if (useCloudMail) {
        const createdMailbox = await cloudmailEmail.createMailbox(cloudmailConfig);
        email = normalizeCloudEmail(createdMailbox.email);
        console.log(`📨 [CloudMail] 域名邮箱已创建: ${email}`);
    } else {
        const randomDomain = getRandomEmailDomain();
        email = normalizeCloudEmail(`${generateRandomString(15).toLowerCase()}@${randomDomain}`);
        console.log(`🎲 [随机邮箱] 本次使用 ${email}`);
    }

    const DEBUG_HEADFUL = process.env.HEADFUL === '1';
    const DEBUG_PAUSE_ON_ERROR_MS = Number(process.env.DEBUG_PAUSE_ON_ERROR_MS || (DEBUG_HEADFUL ? 30000 : 0));
    const CHROMIUM_CHANNEL = (process.env.CHROMIUM_CHANNEL || '').trim();

    let browser;
    let page = null;
    try {
        if (DEBUG_HEADFUL) {
            console.log(`🧪 [Step 0] 启动 Stealth 浏览器环境... (HEADFUL=1，有头模式${CHROMIUM_CHANNEL ? `, channel=${CHROMIUM_CHANNEL}` : ''})`);
        }
        // 普通模式下不打印（无信息量）
        const launchOptions = {
            headless: !DEBUG_HEADFUL, // HEADFUL=1 → 有头便于抓包/调试
            args: [
                '--disable-blink-features=AutomationControlled',
                '--no-sandbox',
                '--disable-setuid-sandbox'
            ]
        };
        if (CHROMIUM_CHANNEL) {
            launchOptions.channel = CHROMIUM_CHANNEL; // 'chrome' / 'msedge'
        }

        const proxyConfig = buildPlaywrightProxy(proxyValue);
        if (proxyConfig) {
            launchOptions.proxy = proxyConfig;
            const _proxyHost = (() => { try { return new URL(proxyValue).host; } catch (_) { return '已配置'; } })();
            console.log(`🌐 [系统] 代理已配置`);
        } else {
            console.log("🌐 [系统] 未配置代理，使用本机出口直连。");
        }

        browser = await chromium.launch(launchOptions);

        // 取浏览器真实 UA，避免与 Client Hints 不一致（hCaptcha invisible 会查这个一致性）
        const realUserAgent = (await (async () => {
            try {
                const tmpCtx = await browser.newContext();
                const tmpPage = await tmpCtx.newPage();
                const ua = await tmpPage.evaluate(() => navigator.userAgent);
                await tmpCtx.close().catch(() => { });
                return ua;
            } catch (_) {
                return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36';
            }
        })());

        // 解析真实 UA → 构造与之对齐的 Client Hints
        const matchedReg = realUserAgent.match(/Chrome\/(\d+)/);
        const chromeMajorReg = matchedReg ? Number(matchedReg[1]) : 147;

        const context = await browser.newContext({
            userAgent: realUserAgent,
            viewport: { width: 1280, height: 720 },
            deviceScaleFactor: 1,
            locale: 'en-US',
            timezoneId: 'America/New_York',
            isMobile: false,
            hasTouch: false,
            extraHTTPHeaders: {
                'sec-ch-ua': `"Not)A;Brand";v="8", "Chromium";v="${chromeMajorReg}", "Google Chrome";v="${chromeMajorReg}"`,
                'sec-ch-ua-mobile': '?0',
                'sec-ch-ua-platform': '"Windows"'
            }
        });

        // 与 index.js 同款的严格指纹伪装（保持注册/支付两端指纹一致）
        await context.addInitScript((injectedChromeMajor) => {
            const NavProto = Object.getPrototypeOf(navigator);
            const ScrProto = Object.getPrototypeOf(screen);
            const safeDefine = (obj, key, getter) => {
                try { Object.defineProperty(obj, key, { get: getter, configurable: true }); } catch (_) { }
            };

            try { delete Object.getPrototypeOf(navigator).webdriver; } catch (_) { }
            safeDefine(NavProto, 'webdriver', () => undefined);
            try { Object.defineProperty(navigator, 'webdriver', { get: () => undefined, configurable: true }); } catch (_) { }

            try {
                const uaData = {
                    brands: [
                        { brand: 'Not)A;Brand', version: '8' },
                        { brand: 'Chromium', version: String(injectedChromeMajor) },
                        { brand: 'Google Chrome', version: String(injectedChromeMajor) }
                    ],
                    mobile: false,
                    platform: 'Windows',
                    getHighEntropyValues: () => Promise.resolve({
                        architecture: 'x86', bitness: '64',
                        brands: uaData.brands,
                        fullVersionList: uaData.brands.map(b => ({ brand: b.brand, version: `${b.version}.0.0.0` })),
                        mobile: false, model: '', platform: 'Windows',
                        platformVersion: '15.0.0', uaFullVersion: `${injectedChromeMajor}.0.0.0`, wow64: false
                    }),
                    toJSON: () => ({ brands: uaData.brands, mobile: uaData.mobile, platform: uaData.platform })
                };
                safeDefine(NavProto, 'userAgentData', () => uaData);
            } catch (_) { }

            try {
                const pdfMime = Object.create(MimeType.prototype);
                Object.defineProperties(pdfMime, {
                    type: { get: () => 'application/pdf' },
                    suffixes: { get: () => 'pdf' },
                    description: { get: () => 'Portable Document Format' }
                });
                const pdfPlugin = Object.create(Plugin.prototype);
                Object.defineProperties(pdfPlugin, {
                    name: { get: () => 'Chrome PDF Plugin' },
                    filename: { get: () => 'internal-pdf-viewer' },
                    description: { get: () => 'Portable Document Format' },
                    length: { get: () => 1 },
                    0: { get: () => pdfMime }
                });
                pdfPlugin.item = () => pdfMime;
                pdfPlugin.namedItem = () => pdfMime;
                const fakePlugins = Object.create(PluginArray.prototype);
                Object.defineProperties(fakePlugins, { length: { get: () => 1 }, 0: { get: () => pdfPlugin } });
                fakePlugins.item = () => pdfPlugin;
                fakePlugins.namedItem = (n) => n === pdfPlugin.name ? pdfPlugin : null;
                fakePlugins.refresh = () => { };
                const fakeMimeTypes = Object.create(MimeTypeArray.prototype);
                Object.defineProperties(fakeMimeTypes, { length: { get: () => 1 }, 0: { get: () => pdfMime } });
                fakeMimeTypes.item = () => pdfMime;
                fakeMimeTypes.namedItem = (n) => n === pdfMime.type ? pdfMime : null;
                safeDefine(NavProto, 'plugins', () => fakePlugins);
                safeDefine(NavProto, 'mimeTypes', () => fakeMimeTypes);
            } catch (_) { }

            safeDefine(NavProto, 'languages', () => ['en-US', 'en']);
            safeDefine(NavProto, 'language', () => 'en-US');
            safeDefine(NavProto, 'platform', () => 'Win32');
            safeDefine(NavProto, 'hardwareConcurrency', () => 8);
            safeDefine(NavProto, 'deviceMemory', () => 8);
            safeDefine(NavProto, 'maxTouchPoints', () => 0);
            safeDefine(NavProto, 'vendor', () => 'Google Inc.');
            try { safeDefine(NavProto, 'connection', () => ({ effectiveType: '4g', rtt: 100, downlink: 10, saveData: false })); } catch (_) { }

            try {
                const fakeChrome = {
                    app: {
                        isInstalled: false,
                        InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
                        RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
                        getDetails: () => null, getIsInstalled: () => false
                    },
                    runtime: {
                        OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
                        OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
                        PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
                        PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
                        connect: () => { }, sendMessage: () => { }
                    },
                    csi: () => ({ onloadT: Date.now(), pageT: Date.now() - 1000, startE: Date.now() - 2000, tran: 15 }),
                    loadTimes: () => ({
                        requestTime: Date.now() / 1000 - 2, startLoadTime: Date.now() / 1000 - 1.5,
                        commitLoadTime: Date.now() / 1000 - 1, finishDocumentLoadTime: Date.now() / 1000 - 0.5,
                        finishLoadTime: Date.now() / 1000, firstPaintTime: Date.now() / 1000 - 0.3,
                        navigationType: 'Other', wasFetchedViaSpdy: true, wasNpnNegotiated: true,
                        npnNegotiatedProtocol: 'h2', wasAlternateProtocolAvailable: false, connectionInfo: 'h2'
                    })
                };
                Object.defineProperty(window, 'chrome', { value: fakeChrome, writable: true, configurable: true });
            } catch (_) { }

            try {
                const origQuery = navigator.permissions.query.bind(navigator.permissions);
                navigator.permissions.query = (params) => {
                    if (params && params.name === 'notifications') {
                        return Promise.resolve({ state: typeof Notification !== 'undefined' ? Notification.permission : 'default', onchange: null });
                    }
                    return origQuery(params).catch(() => ({ state: 'prompt', onchange: null }));
                };
            } catch (_) { }

            safeDefine(ScrProto, 'colorDepth', () => 24);
            safeDefine(ScrProto, 'pixelDepth', () => 24);

            try {
                const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
                HTMLCanvasElement.prototype.toDataURL = function (...args) {
                    const ctx = this.getContext('2d');
                    if (ctx) {
                        try {
                            const w = this.width, h = this.height;
                            if (w > 0 && h > 0) {
                                const data = ctx.getImageData(0, 0, 1, 1);
                                data.data[3] = Math.max(1, data.data[3] - 1);
                                ctx.putImageData(data, 0, 0);
                            }
                        } catch (_) { }
                    }
                    return origToDataURL.apply(this, args);
                };
                const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
                CanvasRenderingContext2D.prototype.getImageData = function (...args) {
                    const imageData = origGetImageData.apply(this, args);
                    try {
                        if (imageData && imageData.data && imageData.data.length > 16) {
                            for (let i = 0; i < 16; i += 4) {
                                imageData.data[i] = Math.max(0, Math.min(255, imageData.data[i] + (Math.random() < 0.5 ? -1 : 1)));
                            }
                        }
                    } catch (_) { }
                    return imageData;
                };
            } catch (_) { }

            try {
                const fakeWebGL = (gl) => {
                    const origGetParameter = gl.getParameter.bind(gl);
                    gl.getParameter = function (param) {
                        if (param === 0x9245) return 'Google Inc. (Intel)';
                        if (param === 0x9246) return 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)';
                        return origGetParameter(param);
                    };
                };
                const origGetCtx = HTMLCanvasElement.prototype.getContext;
                HTMLCanvasElement.prototype.getContext = function (type, ...args) {
                    const ctx = origGetCtx.call(this, type, ...args);
                    if (ctx && (type === 'webgl' || type === 'webgl2' || type === 'experimental-webgl')) {
                        try { fakeWebGL(ctx); } catch (_) { }
                    }
                    return ctx;
                };
            } catch (_) { }

            try {
                const Proto = (window.OfflineAudioContext || window.webkitOfflineAudioContext || window.AudioContext)?.prototype;
                if (Proto && Proto.createAnalyser) {
                    const origCreateAnalyser = Proto.createAnalyser;
                    Proto.createAnalyser = function () {
                        const analyser = origCreateAnalyser.call(this);
                        const origGetFloat = analyser.getFloatFrequencyData.bind(analyser);
                        analyser.getFloatFrequencyData = function (array) {
                            origGetFloat(array);
                            for (let i = 0; i < array.length; i += 1) array[i] += (Math.random() - 0.5) * 0.0001;
                        };
                        return analyser;
                    };
                }
            } catch (_) { }

            try {
                for (const key of Object.keys(window)) {
                    if (/^(cdc_|\$cdc_|_phantom|callPhantom|webdriver-|driver-)/.test(key)) {
                        try { delete window[key]; } catch (_) { }
                    }
                }
            } catch (_) { }
        }, chromeMajorReg);

        page = await context.newPage();

        // 合法推进页面：邮箱验证码 / 密码输入 / 二步验证 / 完善资料等
        // 在这些页面上即使 body 短暂出现风控关键词，也不应当作"超时错误页"恢复
        const isLegitProgressUrl = (url) => /\/(email-verification|verify-email|password|otp|two-factor|onboarding)\b/i.test(String(url || ''));

        const strictRegisterPasswordBeforeOtp = !['0', 'false', 'no', 'off'].includes(
            String(process.env.PPLUS_BROWSER_REGISTER_PASSWORD_BEFORE_EMAIL_OTP
                || process.env.PPLUS_REGISTER_PASSWORD_BEFORE_EMAIL_OTP
                || '1').trim().toLowerCase()
        );
        const skipSessionFetchAfterRegister = ['1', 'true', 'yes', 'on'].includes(
            String(process.env.PPLUS_BROWSER_REGISTER_SKIP_SESSION_FETCH_AFTER_REGISTER
                || process.env.PPLUS_BROWSER_REGISTER_SKIP_SESSION_FETCH
                || '').trim().toLowerCase()
        );
        const configuredRegistrationPassword = String(
            process.env.OPENAI_ACCOUNT_PASSWORD
            || process.env.PPLUS_BROWSER_REGISTER_ACCOUNT_PASSWORD
            || process.env.PPLUS_REGISTER_ACCOUNT_PASSWORD
            || process.env.REGISTER_ACCOUNT_PASSWORD
            || ''
        ).trim();
        let registrationPasswordSetBeforeOtp = false;
        let generatedRegistrationPassword = configuredRegistrationPassword;
        let passwordLoginSignUpFallbackCount = 0;
        const maxPasswordLoginSignUpFallbacks = Math.max(1, Math.min(5, Number(
            process.env.PPLUS_BROWSER_REGISTER_PASSWORD_LOGIN_SIGNUP_MAX || '3'
        ) || 3));

        const isOperationTimedOutPage = async () => {
            try {
                const currentUrl = page.url();
                // 已经推进到 OTP / 密码等合法页面，绝不当作错误页
                if (isLegitProgressUrl(currentUrl)) {
                    return false;
                }
                const bodyText = await page.textContent('body', { timeout: 3000 }).catch(() => "");
                const normalized = String(bodyText || '').toLowerCase();
                return currentUrl.includes('/auth/error')
                    || currentUrl.includes('chatgpt.com/api/auth/error')
                    || bodyText.includes('Operation timed out')
                    || bodyText.includes('糟糕，出错了')
                    || normalized.includes('oops, an error occurred')
                    || normalized.includes('unknown error:');
            } catch (_) {
                return false;
            }
        };


        const isMissingSessionPage = async () => {
            try {
                const currentUrl = String(page.url() || '').toLowerCase();
                if (isLegitProgressUrl(currentUrl)) {
                    return false;
                }
                const titleText = String(await page.title().catch(() => '') || '').toLowerCase();
                const bodyText = String(await page.textContent('body', { timeout: 2500 }).catch(() => '') || '');
                const normalized = bodyText.replace(/\s+/g, ' ').trim().toLowerCase();
                return currentUrl.includes('is_missing_session')
                    || titleText.includes('your session has ended')
                    || normalized.includes('your session has ended')
                    || normalized.includes('continue by logging in')
                    || normalized.includes('is_missing_session')
                    || normalized.includes('missing session')
                    || normalized.includes('log in to chatgpt');
            } catch (_) {
                return false;
            }
        };

        const isConnectionClosedPage = async () => {
            try {
                const bodyText = await page.textContent('body', { timeout: 3000 }).catch(() => "");
                return bodyText.includes('ERR_CONNECTION_CLOSED')
                    || bodyText.includes('无法访问此网站')
                    || bodyText.includes('意外终止了连接')
                    || bodyText.includes('This site can’t be reached')
                    || bodyText.includes('This site cannot be reached');
            } catch (_) {
                return false;
            }
        };

        const restartFromCreateAccount = async () => {
            console.warn("⚠️  [Warn] 检测到超时错误页，准备从创建账户重新开始并重新提交邮箱...");
            await page.goto("https://auth.openai.com/log-in/password", { waitUntil: 'domcontentloaded', timeout: 30000 });
            await page.waitForSelector('a[data-dd-action-name="(Missing Session) Log in to ChatGPT"]', { visible: true, timeout: 30000 });
            await sleep(Math.random() * 1200 + 800);
            await humanClick(page, 'a[data-dd-action-name="(Missing Session) Log in to ChatGPT"]');
            await page.waitForSelector('a[href="/create-account"]', { visible: true, timeout: 30000 });
            await sleep(Math.random() * 1200 + 600);
            await humanClick(page, 'a[href="/create-account"]');
            await page.waitForSelector('input[type="email"]', { visible: true, timeout: 30000 });
            await sleep(Math.random() * 1200 + 600);
            console.log("ℹ️  [Info] 超时恢复：正在重新输入邮箱...");
            await ensureInputValue(page, 'input[type="email"]', email, '邮箱输入框');
            await sleep(Math.random() * 800 + 500);
            await humanClick(page, 'button[type="submit"]');
        };

        // 同一段流程中已尝试过的 OpenAI 临时错误页恢复次数；超过阈值再让父进程换号/换代理
        let operationTimedOutRecoverCount = 0;
        const MAX_OPERATION_TIMEOUT_RECOVERIES = 3;
        let missingSessionRecoverCount = 0;
        const MAX_MISSING_SESSION_RECOVERIES = Math.max(1, Math.min(8, Number(
            process.env.PPLUS_BROWSER_REGISTER_MISSING_SESSION_MAX || '4'
        ) || 4));

        const recoverOperationTimeout = async () => {
            await assertNotOpenAiDeviceVerificationPage(page);
            if (!(await isOperationTimedOutPage())) {
                return false;
            }

            if (operationTimedOutRecoverCount >= MAX_OPERATION_TIMEOUT_RECOVERIES) {
                throw new Error('代理或网络持续超时（Operation timed out），需要换号/换代理');
            }
            operationTimedOutRecoverCount += 1;
            console.warn(`⚠️  [Warn] 检测到 OpenAI 临时错误页 (第 ${operationTimedOutRecoverCount} 次)，尝试点击“重试”，然后重新回到邮箱输入流程...`);
            const retryButton = page.getByRole('button', { name: /重试|Try again/i }).first();
            await retryButton.waitFor({ state: 'visible', timeout: 5000 }).catch(() => { });
            if (await retryButton.isVisible().catch(() => false)) {
                let clicked = false;
                clicked = await retryButton.click({ force: true }).then(() => true).catch(() => false);
                if (!clicked) {
                    clicked = await retryButton.dispatchEvent('click').then(() => true).catch(() => false);
                }
                if (!clicked) {
                    clicked = await retryButton.evaluate((node) => {
                        if (node instanceof HTMLElement) {
                            node.click();
                            return true;
                        }
                        return false;
                    }).catch(() => false);
                }
                if (clicked) {
                    console.log("ℹ️  [Info] 错误页恢复：已点击“重试”按钮。");
                    await sleep(3000);
                } else {
                    console.warn("⚠️  [Warn] 错误页恢复：未能成功点击“重试”按钮，将尝试直接回到注册入口。");
                }
            }

            // retry 点击后 sleep 3s，页面可能已经推进到 email-verification / 密码 等合法状态
            // 此时绝不能 restartFromCreateAccount —— 那会把已建立的 session 冲掉
            if (isLegitProgressUrl(page.url())) {
                console.log("ℹ️  [Info] 错误页恢复：retry 后页面已推进到验证码/密码输入页，跳过 restart。");
                return true;
            }

            if (await isOperationTimedOutPage()) {
                await restartFromCreateAccount();
            } else {
                const createAccountLink = page.locator('a[href="/create-account"]').first();
                const emailInput = page.locator('input[type="email"]').first();
                if (await createAccountLink.isVisible().catch(() => false)) {
                    console.log("ℹ️  [Info] 错误页恢复：已回到 create-account 入口，正在重新点击...");
                    await sleep(Math.random() * 1200 + 600);
                    await createAccountLink.click({ force: true }).catch(() => { });
                    await page.waitForSelector('input[type="email"]', { visible: true, timeout: 30000 });
                }
                const emailReady = await page.waitForLoadState('domcontentloaded', { timeout: 15000 }).catch(() => { })
                    .then(async () => {
                        await page.waitForTimeout(1500);
                        return emailInput.waitFor({ state: 'visible', timeout: 15000 }).then(() => true).catch(() => false);
                    });
                if (emailReady) {
                    console.log("ℹ️  [Info] 错误页恢复：邮箱页已加载完成，正在重新输入邮箱...");
                    await sleep(Math.random() * 1200 + 600);
                    await ensureInputValue(page, 'input[type="email"]', email, '邮箱输入框');
                    await sleep(Math.random() * 800 + 500);
                    await humanClick(page, 'button[type="submit"]');
                    await page.waitForTimeout(1500);

                    const recoveredToOtp = await Promise.race([
                        findVisibleOtpSelector(page, 15000).then(() => true).catch(() => false),
                        page.waitForTimeout(15000).then(() => false)
                    ]);

                    if (recoveredToOtp) {
                        console.log("ℹ️  [Info] 错误页恢复：已重新提交邮箱，并回到验证码页面。");
                    } else {
                        console.warn("⚠️  [Warn] 错误页恢复：邮箱已重新提交，但验证码页尚未明确出现，后续继续等待页面推进。");
                    }
                }
            }

            return true;
        };

        const isPasswordLoginPageWithSignUp = async () => {
            try {
                const currentUrl = String(page.url() || '').toLowerCase();
                const bodyText = String(await page.textContent('body', { timeout: 2000 }).catch(() => '') || '');
                const normalized = bodyText.replace(/\s+/g, ' ').trim().toLowerCase();
                const hasLoginPasswordInput = await page.locator('input[type="password"]:not([name="new-password"])').first().isVisible().catch(() => false);
                const hasSignUpLink = await page.getByRole('link', { name: /^\s*sign\s*up\s*$/i }).first().isVisible().catch(() => false)
                    || await page.locator('a[href="/create-account"], a[href*="/create-account"]').first().isVisible().catch(() => false)
                    || /don.?t have an account\??\s*sign up/i.test(bodyText);
                return Boolean(
                    hasSignUpLink
                    && (currentUrl.includes('/log-in/password')
                        || hasLoginPasswordInput
                        || normalized.includes('enter your password'))
                );
            } catch (_) {
                return false;
            }
        };

        const waitForNextRegistrationStep = async (timeout = 15000) => {
            const deadline = Date.now() + timeout;

            while (Date.now() < deadline) {
                await assertNotOpenAiDeviceVerificationPage(page);
                if (await recoverOperationTimeout()) {
                    await page.waitForTimeout(1500);
                    continue;
                }

                if (await isMissingSessionPage()) {
                    if (await recoverMissingSessionToCreateAccount('等待下一步_missing_session')) {
                        return 'create_account_email';
                    }
                    return 'missing_session';
                }

                if (await isCreateAccountEmailPage()) {
                    return 'create_account_email';
                }

                if (await isPasswordLoginPageWithSignUp()) {
                    return 'login_password_sign_up';
                }

                if (await findVisibleRegistrationPasswordInput(0)) {
                    return 'password';
                }

                if (await page.locator('text=Verify you are human').first().isVisible().catch(() => false)) {
                    return 'captcha';
                }

                const otpVisible = await Promise.race([
                    findVisibleOtpSelector(page, 1200).then(() => true).catch(() => false),
                    page.waitForTimeout(1200).then(() => false)
                ]);
                if (otpVisible) {
                    return 'otp';
                }
            }

            return 'unknown';
        };

        const recoverConnectionClosed = async () => {
            if (!(await isConnectionClosedPage())) {
                return false;
            }

            console.warn("⚠️  [Warn] 检测到浏览器连接关闭错误页，正在尝试自动重载...");
            for (let attempt = 1; attempt <= 3; attempt++) {
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(async () => {
                    return page.goto(page.url(), { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
                });
                await page.waitForTimeout(3000);
                if (!(await isConnectionClosedPage())) {
                    console.log(`ℹ️  [Info] 连接关闭错误页已恢复 (第 ${attempt} 次重载成功)。`);
                    return true;
                }
            }

            const currentUrl = page.url();
            if (currentUrl) {
                await page.goto(currentUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
                await page.waitForTimeout(3000);
            }

            return !(await isConnectionClosedPage());
        };

        // 监听崩溃事件并尝试恢复
        page.on('crash', async () => {
            console.error("❌ [Fatal] 页面崩溃！正在尝试重新加载...");
            await page.reload().catch(() => { });
        });

        console.log("🧭 [Step 1] 正在访问 OpenAI 注册入口...");

        // 检测 OpenAI 鉴权出错页（/auth/error?error=undefined 等）
        const isAuthErrorPage = async () => {
            try {
                const u = page.url();
                if (u.includes('/auth/error') || u.includes('chatgpt.com/api/auth/error')) {
                    return true;
                }
                const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '').toLowerCase();
                return bodyText.includes('access denied')
                    || bodyText.includes('something went wrong, please try again later')
                    || bodyText.includes('unable to load');
            } catch (_) {
                return false;
            }
        };

        // 自动刷新辅助函数：如果页面内容过少（空白）或崩溃，则持续刷新直到成功或达到上限
        const saveDiagnosticLiveScreenshot = async (label) => {
            const enabled = String(process.env.PPLUS_BROWSER_REGISTER_DIAGNOSTIC || '').trim() === '1'
                || String(process.env.PPLUS_SAVE_REGISTER_RETRY_SCREENSHOTS || '').trim() === '1';
            if (!enabled) return null;
            try {
                return await saveFailureScreenshot(
                    page,
                    `register_openai_error_${sanitizeArtifactFileName(email)}_${sanitizeArtifactFileName(label)}`
                );
            } catch (captureErr) {
                console.warn(`⚠️  [诊断] 保存真实页面截图失败 (${label}): ${captureErr?.message || captureErr}`);
                return null;
            }
        };

        const ensurePageLoaded = async (selector, actionName = "未知步骤", maxReloads = 5, waitTimeout = 30000) => {
            for (let i = 0; i < maxReloads; i++) {
                try {
                    await assertNotOpenAiDeviceVerificationPage(page);
                    if (await isMissingSessionPage()) {
                        if (await recoverMissingSessionToCreateAccount(`${actionName}_missing_session_attempt_${i + 1}`)) {
                            if (selector) {
                                await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                            }
                            return true;
                        }
                    }
                    // 命中 OpenAI 临时错误页，先自动点击 Try again 恢复；恢复不成再交给父进程重试
                    if (await isAuthErrorPage()) {
                        if (await recoverOperationTimeout()) {
                            if (selector) {
                                await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                            }
                            return true;
                        }
                        throw new Error(`OpenAI 鉴权服务异常 (auth/error)，自动重试后仍未恢复，URL=${page.url()}`);
                    }

                    if (await recoverConnectionClosed()) {
                        if (selector) {
                            await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                        }
                        return true;
                    }

                    if (await recoverOperationTimeout()) {
                        if (selector) {
                            await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                        }
                        return true;
                    }

                    // 检查页面内容是否为空或包含错误
                    const bodyText = await page.textContent('body', { timeout: 5000 }).catch(() => "");

                    // 如果 body 只有几个字符，或者内容太短，判定为加载失败/空白
                    if (bodyText.trim().length < 50) {
                        console.warn(`⚠️  [Warn] 检测到页面可能为空白 (${actionName})，正在尝试第 ${i + 1} 次刷新...`);
                        if (i >= maxReloads - 1) {
                            await saveDiagnosticLiveScreenshot(`${actionName}_blank_attempt_${i + 1}`);
                        }
                        await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {
                            // 如果 reload 失败（可能页面彻底死掉），尝试重新 goto
                            return page.goto(page.url(), { waitUntil: 'domcontentloaded' });
                        });
                        await new Promise(r => setTimeout(r, 2000));
                        continue;
                    }

                    // 检查目标元素是否存在
                    if (selector) {
                        await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                    }
                    return true; // 成功加载
                } catch (err) {
                    // OpenAI 鉴权出错页：先点 Try again，仍恢复不了再快速失败
                    if (await isMissingSessionPage()) {
                        if (await recoverMissingSessionToCreateAccount(`${actionName}_missing_session_catch_${i + 1}`)) {
                            if (selector) {
                                const visible = await page.locator(selector).first().isVisible().catch(() => false);
                                if (visible) {
                                    return true;
                                }
                                await page.waitForSelector(selector, { visible: true, timeout: waitTimeout });
                                return true;
                            }
                            return true;
                        }
                    }
                    if (String(err?.message || '').includes('OpenAI 鉴权服务异常')
                        || (await isAuthErrorPage())) {
                        if (await recoverOperationTimeout()) {
                            if (selector) {
                                const visible = await page.locator(selector).first().isVisible().catch(() => false);
                                if (visible) {
                                    return true;
                                }
                            } else {
                                return true;
                            }
                        }
                        throw new Error(`OpenAI 鉴权服务异常 (auth/error)，自动重试后仍未恢复，URL=${page.url()}`);
                    }
                    console.warn(`⚠️  [Warn] ${actionName} 等待超时或崩溃: ${err.message}，正在刷新...`);
                    await saveDiagnosticLiveScreenshot(`${actionName}_wait_error_attempt_${i + 1}`);
                    if (await recoverOperationTimeout()) {
                        if (selector) {
                            const visible = await page.locator(selector).first().isVisible().catch(() => false);
                            if (visible) {
                                return true;
                            }
                        } else {
                            return true;
                        }
                    }
                    await page.reload({ waitUntil: 'domcontentloaded' }).catch(async () => {
                        // 如果 reload 失败，强制重新访问当前 URL
                        return page.goto(page.url(), { waitUntil: 'domcontentloaded' }).catch(() => { });
                    });
                    await new Promise(r => setTimeout(r, 3000));
                }
            }
            await saveDiagnosticLiveScreenshot(`${actionName}_final_failure`);
            throw new Error(`${actionName} 失败：多次刷新或崩溃后页面仍无法正常显示`);
        };

        const clickFirstVisibleLocator = async (locators, label) => {
            for (const loc of locators) {
                if (!loc) continue;
                if (await loc.isVisible().catch(() => false)) {
                    await loc.click({ force: true, timeout: 8000 }).catch(async () => {
                        await loc.evaluate((node) => {
                            if (node instanceof HTMLElement) node.click();
                        }).catch(() => { });
                    });
                    console.log(`ℹ️  [恢复] 已点击 ${label}`);
                    return true;
                }
            }
            return false;
        };

        const isCreateAccountEmailPage = async () => {
            try {
                if (await isPasswordLoginPageWithSignUp()) return false;
                const currentUrl = String(page.url() || '').toLowerCase();
                const hasEmailInput = await page.locator('input[type="email"]').first().isVisible().catch(() => false);
                if (!hasEmailInput) return false;
                const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '');
                const normalized = bodyText.replace(/\s+/g, ' ').trim().toLowerCase();
                return currentUrl.includes('/create-account')
                    || normalized.includes('create an account')
                    || normalized.includes('already have an account? log in')
                    || normalized.includes('already have an account? login');
            } catch (_) {
                return false;
            }
        };


        const recoverMissingSessionToCreateAccount = async (label = 'missing-session恢复') => {
            await assertNotOpenAiDeviceVerificationPage(page).catch(() => { });
            if (!(await isMissingSessionPage())) {
                return false;
            }
            if (missingSessionRecoverCount >= MAX_MISSING_SESSION_RECOVERIES) {
                throw new Error(`OpenAI 注册入口持续 Your session has ended / missing_session，已恢复 ${missingSessionRecoverCount} 次仍无法创建注册会话`);
            }
            missingSessionRecoverCount += 1;
            console.warn(`⚠️  [恢复] ${label}: 检测到 Your session has ended / missing_session，第 ${missingSessionRecoverCount}/${MAX_MISSING_SESSION_RECOVERIES} 次从 ChatGPT 登录入口重新建立注册会话。`);
            await saveDiagnosticLiveScreenshot(`${label}_missing_session_before_recover_${missingSessionRecoverCount}`);

            const settle = async (ms = 2200) => {
                await page.waitForLoadState('domcontentloaded', { timeout: 30000 }).catch(() => { });
                await page.waitForTimeout(ms);
                await assertNotOpenAiDeviceVerificationPage(page).catch(() => { });
            };
            const signUpLocators = () => [
                page.getByRole('link', { name: /^\s*sign\s*up\s*$/i }).first(),
                page.getByRole('button', { name: /^\s*sign\s*up\s*$/i }).first(),
                page.locator('a[href="/create-account"]').first(),
                page.locator('a[href*="/create-account"]').first(),
                page.locator('button:has-text("Sign up"), a:has-text("Sign up"), [role="button"]:has-text("Sign up")').first()
            ];
            const loginLocators = () => [
                page.locator('a[data-dd-action-name*="Log in to ChatGPT" i]').first(),
                page.getByRole('link', { name: /^\s*log\s*in\s*$/i }).first(),
                page.getByRole('button', { name: /^\s*log\s*in\s*$/i }).first(),
                page.locator('a[href*="/log-in"], a[href*="/auth/login"]').first(),
                page.locator('button:has-text("Log in"), a:has-text("Log in"), [role="button"]:has-text("Log in")').first()
            ];

            // 先尝试按页面自身的 Log in 入口回到 ChatGPT 登录流，这一步通常会重新生成 auth session。
            if (await clickFirstVisibleLocator(loginLocators(), 'Missing Session Log in')) {
                await settle(2500);
            }

            if (await isCreateAccountEmailPage()) {
                console.log('ℹ️  [恢复] missing-session 已恢复到 create-account 邮箱页。');
                return true;
            }

            if (await clickFirstVisibleLocator(signUpLocators(), 'Sign up')) {
                await settle(2500);
                if (await isCreateAccountEmailPage()) {
                    console.log('ℹ️  [恢复] 已通过登录页 Sign up 进入 create-account 邮箱页。');
                    return true;
                }
            }

            // 如果 auth.openai.com/create-account 是 missing_session，改从 chatgpt.com/auth/login 建立完整授权上下文。
            console.log('ℹ️  [恢复] missing-session: 打开 ChatGPT auth/login 以重建注册会话。');
            await page.goto('https://chatgpt.com/auth/login', { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => { });
            await settle(3000);

            if (await isMissingSessionPage()) {
                await clickFirstVisibleLocator(loginLocators(), 'Missing Session Log in').catch(() => false);
                await settle(2500);
            }

            if (await isCreateAccountEmailPage()) {
                console.log('ℹ️  [恢复] ChatGPT auth/login 后已到 create-account 邮箱页。');
                return true;
            }

            if (await clickFirstVisibleLocator(signUpLocators(), 'Sign up')) {
                await settle(3000);
                if (await isCreateAccountEmailPage()) {
                    console.log('ℹ️  [恢复] ChatGPT auth/login -> Sign up 后已到 create-account 邮箱页。');
                    return true;
                }
            }

            // 最后兜底：在已经访问过 ChatGPT 登录入口后再直达 create-account，此时通常已经有 session。
            await page.goto('https://auth.openai.com/create-account', { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => { });
            await settle(2500);
            if (await isCreateAccountEmailPage()) {
                console.log('ℹ️  [恢复] 重新直达 create-account 后已进入邮箱页。');
                return true;
            }

            await saveDiagnosticLiveScreenshot(`${label}_missing_session_recover_failed_${missingSessionRecoverCount}`);
            return false;
        };

        const openCreateAccountEmailPage = async (label = '打开注册页', forceDirect = false) => {
            if (!forceDirect && await isCreateAccountEmailPage()) {
                return true;
            }
            console.log(`ℹ️  [恢复] ${label}: 直接打开 create-account 注册入口。`);
            await page.goto('https://auth.openai.com/create-account', { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
            await page.waitForTimeout(1500);
            if (await isMissingSessionPage()) {
                await recoverMissingSessionToCreateAccount(`${label}_direct_create_account`);
            }
            await recoverOperationTimeout().catch(() => { });
            if (!(await isCreateAccountEmailPage())) {
                const clickedSignUp = await clickFirstVisibleLocator([
                    page.getByRole('link', { name: /^\s*sign\s*up\s*$/i }).first(),
                    page.getByRole('button', { name: /^\s*sign\s*up\s*$/i }).first(),
                    page.locator('a[href="/create-account"], a[href*="/create-account"]').first(),
                    page.locator('button:has-text("Sign up"), a:has-text("Sign up"), [role="button"]:has-text("Sign up")').first()
                ], 'Sign up');
                if (clickedSignUp) {
                    await page.waitForLoadState('domcontentloaded', { timeout: 30000 }).catch(() => { });
                    await page.waitForTimeout(1800);
                    if (await isMissingSessionPage()) {
                        await recoverMissingSessionToCreateAccount(`${label}_after_signup_missing_session`);
                    }
                }
            }
            return await isCreateAccountEmailPage();
        };

        const submitCurrentEmailOnCreateAccountPage = async (label = '注册页') => {
            if (!(await isCreateAccountEmailPage())) {
                const opened = await openCreateAccountEmailPage(`${label}未在注册页`, true);
                if (!opened && await isMissingSessionPage()) {
                    await recoverMissingSessionToCreateAccount(`${label}_submit_before_email`);
                }
            }
            await ensurePageLoaded('input[type="email"]', `${label}邮箱输入框加载`, 3, 30000);
            if (!(await isCreateAccountEmailPage())) {
                await saveDiagnosticLiveScreenshot(`${label}_not_create_account_before_email_submit`);
                throw new Error(`${label}未进入 create-account 邮箱页，不能在登录密码页误提交`);
            }
            await recoverOperationTimeout();
            await sleep(Math.random() * 1200 + 600);
            await ensureInputValue(page, 'input[type="email"]', email, '邮箱输入框');
            await sleep(Math.random() * 800 + 500);
            await humanClick(page, 'button[type="submit"]');
            await assertNotOpenAiDeviceVerificationPage(page);
            await recoverOperationTimeout();
            await page.waitForTimeout(1200);
        };

        const isCreateAccountPasswordPage = async () => {
            try {
                const currentUrl = String(page.url() || '').toLowerCase();
                const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '');
                const normalized = bodyText.replace(/\s+/g, ' ').trim().toLowerCase();
                const hasPasswordInput = await page.locator('input[type="password"]').first().isVisible().catch(() => false);
                if (!hasPasswordInput) return false;
                if (currentUrl.includes('/create-account/password')) return true;
                if (normalized.includes('create your password')
                    || normalized.includes('create a password')
                    || normalized.includes('set a password')
                    || normalized.includes('choose a password')
                    || normalized.includes('password must')) {
                    return !normalized.includes('enter your password');
                }
                return false;
            } catch (_) {
                return false;
            }
        };

        const findVisibleRegistrationPasswordInput = async (timeout = 0) => {
            const selectors = [
                'input[name="new-password"]:not([readonly]):not([disabled])',
                'input[autocomplete="new-password"]:not([readonly]):not([disabled])',
                'input[id*="new-password" i]:not([readonly]):not([disabled])',
                'input[name="password"]:not([autocomplete="current-password"]):not([readonly]):not([disabled])',
                'input[type="password"]:not([autocomplete="current-password"]):not([readonly]):not([disabled])'
            ];
            const scan = async () => {
                const createPasswordContext = await isCreateAccountPasswordPage();
                for (const selector of selectors) {
                    const count = await page.locator(selector).count().catch(() => 0);
                    for (let i = 0; i < count; i += 1) {
                        const loc = page.locator(selector).nth(i);
                        if (!(await loc.isVisible().catch(() => false))) continue;
                        if (selector.includes('new-password') || createPasswordContext) {
                            return loc;
                        }
                    }
                }
                return null;
            };
            if (!timeout || timeout <= 0) {
                return await scan();
            }
            const deadline = Date.now() + timeout;
            while (Date.now() < deadline) {
                const found = await scan();
                if (found) return found;
                await page.waitForTimeout(500);
            }
            return null;
        };

        const tryOpenCreateAccountPasswordPage = async (label = '创建密码页兜底') => {
            console.warn(`⚠️  [密码] ${label}: 尝试直接打开 create-account/password。`);
            await saveDiagnosticLiveScreenshot(`${label}_before_direct_create_account_password`);
            await page.goto('https://auth.openai.com/create-account/password', { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
            await page.waitForTimeout(1800);
            await recoverOperationTimeout().catch(() => { });
            const state = await detectRegistrationState(15000);
            console.log(`ℹ️  [密码] ${label}: create-account/password 后页面状态=${state}, url=${page.url()}`);
            return state;
        };

        const detectRegistrationState = async (timeout = 15000) => {
            const deadline = Date.now() + timeout;
            while (Date.now() < deadline) {
                await assertNotOpenAiDeviceVerificationPage(page);
                await recoverOperationTimeout().catch(() => { });
                if (await findVisibleRegistrationPasswordInput(0)) {
                    return 'password';
                }
                const otpVisible = await Promise.race([
                    findVisibleOtpSelector(page, 800).then(() => true).catch(() => false),
                    page.waitForTimeout(800).then(() => false)
                ]).catch(() => false);
                if (otpVisible) {
                    return 'otp';
                }
                if (await isCreateAccountEmailPage()) {
                    return 'create_account_email';
                }
                if (await isPasswordLoginPageWithSignUp()) {
                    return 'login_password_sign_up';
                }
                if (await page.locator('text=Verify you are human').first().isVisible().catch(() => false)) {
                    return 'captcha';
                }
                await page.waitForTimeout(500);
            }
            return 'unknown';
        };

        const clickSignUpFromPasswordLoginIfPresent = async () => {
            if (!(await isPasswordLoginPageWithSignUp())) {
                return false;
            }
            if (passwordLoginSignUpFallbackCount >= maxPasswordLoginSignUpFallbacks) {
                throw new Error(`已尝试 ${passwordLoginSignUpFallbackCount} 次从密码登录页点击 Sign up 回注册，仍无法进入注册链路`);
            }
            passwordLoginSignUpFallbackCount += 1;
            console.warn(`⚠️  [恢复] 检测到 Enter your password 登录页，第 ${passwordLoginSignUpFallbackCount}/${maxPasswordLoginSignUpFallbacks} 次按手动流程点击 Sign up 回注册。`);
            await saveDiagnosticLiveScreenshot(`password_login_before_sign_up_click_${passwordLoginSignUpFallbackCount}`);
            const clicked = await clickFirstVisibleLocator([
                page.getByRole('link', { name: /^\s*sign\s*up\s*$/i }).first(),
                page.locator('a[href="/create-account"]').first(),
                page.locator('a[href*="/create-account"]').first(),
                page.locator('a:has-text("Sign up")').first()
            ], 'Sign up');
            if (!clicked) {
                throw new Error('密码登录页存在 Sign up 文案，但未能点击 Sign up 链接');
            }

            let state = await detectRegistrationState(15000);
            console.log(`ℹ️  [恢复] Sign up 后页面状态: ${state}, url=${page.url()}`);

            // 手动可行的关键点：Sign up 后不要在登录密码页误提交，必须确认进入 create-account/密码/OTP 任一注册态。
            // 如果点击没有带出注册态，再直接打开 create-account 作为兜底。
            if (state === 'login_password_sign_up' || state === 'unknown' || state === 'missing_session') {
                console.warn('⚠️  [恢复] 点击 Sign up 后仍未明确进入注册态，兜底直接打开 create-account 注册入口。');
                await openCreateAccountEmailPage('Sign up点击后兜底', true);
                state = await detectRegistrationState(12000);
                console.log(`ℹ️  [恢复] 直达 create-account 后页面状态: ${state}, url=${page.url()}`);
            }

            if (state === 'create_account_email') {
                await submitCurrentEmailOnCreateAccountPage(`Sign up恢复第${passwordLoginSignUpFallbackCount}次`);
                state = await detectRegistrationState(20000);
                console.log(`ℹ️  [恢复] create-account 邮箱提交后页面状态: ${state}, url=${page.url()}`);
            }

            if (state === 'login_password_sign_up' || state === 'unknown' || state === 'missing_session') {
                // 这里模拟手动操作里的关键兜底：已经点过 Sign up 且已有注册会话后，
                // 不在登录密码页停住，直接尝试 create-account/password，看是否能进入注册密码页。
                state = await tryOpenCreateAccountPasswordPage(`Sign up恢复第${passwordLoginSignUpFallbackCount}次`);
            }

            return true;
        };

        const clickUsePasswordContinueIfPresent = async () => {
            const candidates = [
                page.getByRole('button', { name: /continue\s+with\s+password|use\s+password|使用密码继续|密码继续/i }).first(),
                page.getByRole('link', { name: /continue\s+with\s+password|use\s+password|使用密码继续|密码继续/i }).first(),
                page.locator('button:has-text("Continue with password"), a:has-text("Continue with password"), [role="button"]:has-text("Continue with password")').first(),
                page.locator('button:has-text("Use password"), a:has-text("Use password"), [role="button"]:has-text("Use password")').first(),
                page.locator('button:has-text("使用密码继续"), a:has-text("使用密码继续"), [role="button"]:has-text("使用密码继续")').first(),
                page.locator('button:has-text("密码继续"), a:has-text("密码继续"), [role="button"]:has-text("密码继续")').first()
            ];
            const clicked = await clickFirstVisibleLocator(candidates, '使用密码继续/Continue with password');
            if (!clicked) return false;
            await page.waitForLoadState('domcontentloaded', { timeout: 30000 }).catch(() => { });
            await page.waitForTimeout(2500);
            return true;
        };

        const recoverPasswordBranchFromOtp = async (label = 'OTP页') => {
            let currentStep = 'otp';
            for (let attempt = 1; attempt <= 3; attempt += 1) {
                console.warn(`⚠️  [密码] ${label}: OTP 页未确认已设置密码，第 ${attempt}/3 次尝试切换到“Continue with password”。`);
                await saveDiagnosticLiveScreenshot(`${label}_otp_use_password_attempt_${attempt}`);
                const clicked = await clickUsePasswordContinueIfPresent();
                if (!clicked) {
                    console.warn(`⚠️  [密码] ${label}: 当前 OTP 页未找到可点击的 Continue with password，尝试直接打开 create-account/password。`);
                    currentStep = await tryOpenCreateAccountPasswordPage(`${label}_otp_no_use_password_attempt_${attempt}`);
                } else {
                    currentStep = await detectRegistrationState(45000);
                }

                if (currentStep === 'login_password_sign_up' || await isPasswordLoginPageWithSignUp()) {
                    await clickSignUpFromPasswordLoginIfPresent();
                    currentStep = await detectRegistrationState(45000);
                }

                if (currentStep === 'create_account_email') {
                    await submitCurrentEmailOnCreateAccountPage(`${label}_recover_attempt_${attempt}`);
                    currentStep = await detectRegistrationState(45000);
                }

                if (currentStep === 'password') {
                    const filled = await fillRegistrationPasswordIfVisible();
                    if (filled) {
                        return await waitForNextRegistrationStep(45000);
                    }
                }

                if (registrationPasswordSetBeforeOtp) {
                    return await waitForNextRegistrationStep(30000);
                }

                if (currentStep !== 'otp' && currentStep !== 'unknown') {
                    return currentStep;
                }

                await page.waitForTimeout(2500);
                currentStep = await detectRegistrationState(8000);
                if (currentStep === 'password') {
                    const filled = await fillRegistrationPasswordIfVisible();
                    if (filled) {
                        return await waitForNextRegistrationStep(45000);
                    }
                }
                if (registrationPasswordSetBeforeOtp) {
                    return await waitForNextRegistrationStep(30000);
                }
            }
            return currentStep;
        };

        const fillRegistrationPasswordIfVisible = async () => {
            const passwordInput = await findVisibleRegistrationPasswordInput(8000);
            if (!passwordInput) {
                return false;
            }
            generatedRegistrationPassword = generatedRegistrationPassword || generateSafeAccountPassword(16);
            console.log('🔒 [密码] 检测到注册创建密码页，正在先设置密码再进入 OTP。');
            await sleep(Math.random() * 1200 + 700);
            await clearAndType(page, passwordInput, generatedRegistrationPassword);
            await sleep(Math.random() * 700 + 400);
            const clickResult = await clickContinueButtonReliably(page, {
                startUrl: page.url(),
                maxAttempts: 3,
                confirmTimeoutMs: 18000
            });
            if (!clickResult.ok) {
                console.warn('⚠️  [密码] 点击 Continue 后未确认跳转，继续等待 OTP/下一步。');
            }
            await assertNotOpenAiDeviceVerificationPage(page);
            await page.waitForTimeout(1500);
            if (await isRegisterPasswordSubmitErrorPage(page)) {
                await saveDiagnosticLiveScreenshot('register_password_submit_failed');
                throw new Error('浏览器注册失败：创建密码提交后页面提示 Failed to create account，请换干净环境/代理或重试该邮箱。');
            }
            registrationPasswordSetBeforeOtp = true;
            console.log('✅ [密码] 密码设置完成，继续等待邮箱 OTP。');
            return true;
        };

        const enforcePasswordBeforeOtp = async (step, label = '邮箱提交后') => {
            let currentStep = step;
            if (currentStep === 'missing_session' || await isMissingSessionPage()) {
                if (await recoverMissingSessionToCreateAccount(`${label}_enforce_missing_session`)) {
                    currentStep = 'create_account_email';
                }
            }
            if (currentStep === 'create_account_email') {
                console.warn(`⚠️  [恢复] ${label}: 等待下一步时回到注册邮箱页，重新提交当前邮箱。`);
                await submitCurrentEmailOnCreateAccountPage(`${label}_重新提交邮箱`);
                currentStep = await waitForNextRegistrationStep(30000);
            }
            while (currentStep === 'login_password_sign_up' || await isPasswordLoginPageWithSignUp()) {
                await clickSignUpFromPasswordLoginIfPresent();
                currentStep = await waitForNextRegistrationStep(30000);
                if (currentStep === 'login_password_sign_up' || await isPasswordLoginPageWithSignUp()) {
                    await saveDiagnosticLiveScreenshot(`${label}_still_password_login_after_sign_up_${passwordLoginSignUpFallbackCount}`);
                    currentStep = await tryOpenCreateAccountPasswordPage(`${label}_still_password_login_after_sign_up_${passwordLoginSignUpFallbackCount}`);
                    if (currentStep !== 'login_password_sign_up' && !(await isPasswordLoginPageWithSignUp())) {
                        break;
                    }
                    if (passwordLoginSignUpFallbackCount >= maxPasswordLoginSignUpFallbacks) {
                        throw new Error(`点击 Sign up 并重新提交邮箱 ${passwordLoginSignUpFallbackCount} 次后仍进入密码登录页，当前账号/环境暂未进入注册链路`);
                    }
                    console.warn('⚠️  [恢复] Sign up 后仍回到密码页，不立即判定已注册，继续按注册入口重试。');
                    continue;
                }
                break;
            }

            if (currentStep === 'otp' && strictRegisterPasswordBeforeOtp && !registrationPasswordSetBeforeOtp) {
                console.warn('⚠️  [密码] 已到 OTP 页但本流程要求先设置密码，尝试点击“Continue with password/使用密码继续”。');
                currentStep = await recoverPasswordBranchFromOtp(label);
            }

            if (currentStep === 'password') {
                await fillRegistrationPasswordIfVisible();
                currentStep = await waitForNextRegistrationStep(30000);
            }

            while (currentStep === 'login_password_sign_up' || await isPasswordLoginPageWithSignUp()) {
                await clickSignUpFromPasswordLoginIfPresent();
                currentStep = await waitForNextRegistrationStep(30000);
                if (currentStep === 'login_password_sign_up' || await isPasswordLoginPageWithSignUp()) {
                    await saveDiagnosticLiveScreenshot(`${label}_still_password_login_after_second_sign_up_${passwordLoginSignUpFallbackCount}`);
                    currentStep = await tryOpenCreateAccountPasswordPage(`${label}_still_password_login_after_second_sign_up_${passwordLoginSignUpFallbackCount}`);
                    if (currentStep !== 'login_password_sign_up' && !(await isPasswordLoginPageWithSignUp())) {
                        break;
                    }
                    if (passwordLoginSignUpFallbackCount >= maxPasswordLoginSignUpFallbacks) {
                        throw new Error(`Sign up 恢复 ${passwordLoginSignUpFallbackCount} 次后仍进入密码登录页，当前账号/环境暂未进入注册链路`);
                    }
                    continue;
                }
                break;
            }

            if (currentStep === 'otp' && strictRegisterPasswordBeforeOtp && !registrationPasswordSetBeforeOtp) {
                currentStep = await recoverPasswordBranchFromOtp(`${label}_final`);
            }
            if (currentStep === 'otp' && strictRegisterPasswordBeforeOtp && !registrationPasswordSetBeforeOtp) {
                await saveDiagnosticLiveScreenshot(`${label}_otp_without_password_option`);
                throw new Error('浏览器注册失败：必须在邮箱验证码前完成密码设置；已多次尝试“Continue with password/使用密码继续”和注册密码页兜底但仍停留在 OTP 页面。');
            }
            return currentStep;
        };

        await openCreateAccountEmailPage('初始注册入口', true);
        console.log("📧 ℹ️  [Info] 正在输入邮箱...");
        await submitCurrentEmailOnCreateAccountPage('初始注册入口');
        await assertNotOpenAiDeviceVerificationPage(page);

        console.log("⏳ [等待] 正在检测下一步流程（验证码 / 创建密码 / 合并页）...");
        await recoverOperationTimeout();
        let nextStep = await waitForNextRegistrationStep(20000);
        nextStep = await enforcePasswordBeforeOtp(nextStep, '邮箱提交后');

        if (nextStep === 'captcha') {
            console.log("⚠️ [挑战] 触发了真人验证，请手动处理或检查代理...");
        }

        console.log("🔑 [Step 5] 正在从邮箱获取验证码...");

        // 进入 OTP 阶段前先确诊：若仍处于 Operation timed out / 连接关闭页 / 已注册错误页，提前抛错避免空等
        if (await isPasswordLoginPageWithSignUp()) {
            nextStep = await enforcePasswordBeforeOtp('login_password_sign_up', 'OTP前');
        }
        if (await isUserAlreadyExistsPage(page)) {
            throw new Error(USER_ALREADY_EXISTS_ERROR);
        }
        if (await isRegisterPasswordSubmitErrorPage(page)) {
            await saveDiagnosticLiveScreenshot('register_password_submit_failed_before_otp');
            throw new Error('浏览器注册失败：创建密码提交后页面提示 Failed to create account，未进入 OTP。');
        }
        await assertNotOpenAiDeviceVerificationPage(page);
        if (await isOperationTimedOutPage()) {
            throw new Error('代理或网络持续超时（Operation timed out），需要换号/换代理');
        }
        if (await isConnectionClosedPage()) {
            await recoverConnectionClosed();
            if (await isConnectionClosedPage()) {
                throw new Error('浏览器连接被代理多次关闭，需要换代理');
            }
        }
        if (await isTooManyOtpAttemptsPage(page)) {
            throw new Error(TOO_MANY_OTP_ATTEMPTS_ERROR);
        }

        await findVisibleOtpSelector(page, 30000);
        await sleep(Math.random() * 1500 + 1000);
        let fetchCodeFn;
        if (usePoolEmailApi) {
            fetchCodeFn = async (excludeCode, pollOpts) => emailApi.fetchLatestEmailApiOtp({
                email,
                apiUrl: poolEmailApiUrl,
                maxRetries: pollOpts.maxRetries,
                excludeCode,
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        } else if (usePoolImap) {
            fetchCodeFn = async (excludeCode, pollOpts) => getLatestCodeMicrosoftImap(email, {
                password: poolImapPass,
                clientId: poolClientId,
                refreshToken: poolRefreshToken
            }, {
                host: poolImapHost,
                includeJunk: poolIncludeJunk,
                maxRetries: pollOpts.maxRetries,
                excludeCode,
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        } else if (usePoolMasterImap) {
            fetchCodeFn = async (excludeCode, pollOpts) => getLatestCodeMicrosoftImap(email, {
                loginEmail: poolMasterImapUser,
                password: poolMasterImapPassword
            }, {
                targetEmail: email,
                host: poolMasterImapHost,
                port: poolMasterImapPort,
                folder: poolMasterImapFolder,
                latestN: poolMasterImapLatestN,
                includeJunk: poolIncludeJunk,
                maxRetries: pollOpts.maxRetries,
                excludeCode,
                strictRecipient: true,
                label: '主邮箱IMAP',
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        } else if (useInbox) {
            fetchCodeFn = async (excludeCode, pollOpts) => inboxEmail.fetchLatestOpenAiOtp({
                baseUrl: inboxApiBase,
                jwt: inboxJwt,
                address: email,
                maxRetries: pollOpts.maxRetries,
                excludeCode,
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        } else if (useCloudMail) {
            fetchCodeFn = async (excludeCode, pollOpts) => cloudmailEmail.fetchLatestOpenAiOtp({
                config: cloudmailConfig,
                email,
                maxRetries: pollOpts.maxRetries,
                excludeCode,
                onNoNewCodeFor30Seconds: pollOpts.onNoNewCodeFor30Seconds,
                onBeforePoll: pollOpts.onBeforePoll
            });
        }

        await submitOtpWithRetry(page, email, MAX_OTP_RETRIES, {
            fetchCode: fetchCodeFn,
            beforeAttempt: async () => recoverOperationTimeout(),
            waitForOtpInput: async () => waitForOtpInputReady(page, recoverOperationTimeout, recoverConnectionClosed, 45000)
        });

        console.log("📝 [Step 6] 正在完善个人资料（如果需要）...");
        await page.waitForTimeout(3000);

        // 重要：OpenAI 现在还有第三种流程，OTP 提交后会跳到 /about-you 独立资料页
        // 等最多 12 秒看页面是否进入 chatgpt.com / about-you / 字段就位（每 250ms 检查一次，命中即出）
        const stepSixDeadline = Date.now() + 12000;
        while (Date.now() < stepSixDeadline) {
            const u = page.url();
            if (u.includes('chatgpt.com')) break;
            if (u.includes('/about-you')) break;
            const fieldNow = await findFirstVisible(page, NAME_SELECTORS, 0);
            if (fieldNow) break;
            await page.waitForTimeout(250);
        }
        const stepSixUrl = page.url();
        console.log(`ℹ️  [Step 6] 当前 URL = ${stepSixUrl}`);

        const profileFieldNow = await findFirstVisible(page, NAME_SELECTORS, 0);

        if (stepSixUrl.includes('chatgpt.com')) {
            console.log("✅ [Step 6] 已直接进入 chatgpt.com，跳过。");
        } else if (__profileAlreadyFilled && !profileFieldNow && !stepSixUrl.includes('/about-you')) {
            console.log("✅ [Step 6] OTP 同页已填且 name 输入框已消失，跳过。");
        } else {
            const isAboutYou = stepSixUrl.includes('/about-you');
            const labelTag = isAboutYou ? 'Step 6 · about-you' : 'Step 6 · 通用';
            const fillWaitMs = isAboutYou ? 15000 : 6000;
            if (isAboutYou) {
                console.log("📝 [Step 6] 检测到独立资料页 /about-you，等待表单渲染并填写...");
            } else if (!profileFieldNow) {
                console.log("ℹ️  [Step 6] 未发现 name 输入框，等待最多 6s 再判...");
            }

            const filled = await fillProfileFieldsIfPresent(page, {
                label: labelTag,
                waitMs: fillWaitMs
            }).catch((err) => {
                console.warn(`⚠️  [Step 6] 资料填写异常: ${err.message}`);
                return false;
            });

            if (filled) {
                await sleep(Math.random() * 1200 + 800);
                console.log("📝 [Step 6] 资料填写完成，点击 Continue...");
                const click6 = await clickContinueButtonReliably(page, {
                    startUrl: page.url(),
                    maxAttempts: 3,
                    confirmTimeoutMs: 20000
                });
                if (!click6.ok) {
                    console.warn('⚠️  [Step 6] 多次点击 Continue 仍未跳转，进入兜底判定');
                }

                // 内联校验错误先于 URL 等待检测
                await page.waitForTimeout(2500);
                if (await isFormValidationError(page)) {
                    throw new Error('个人资料表单校验失败（生日格式或字段被前端拒绝），换号重试');
                }

                await Promise.race([
                    page.waitForURL((u) => String(u || '').includes('chatgpt.com'), { timeout: 25000 }).catch(() => { }),
                    page.waitForSelector('textarea[name="prompt-textarea"]', { timeout: 25000 }).catch(() => { })
                ]);
            } else if (isAboutYou) {
                console.warn("⚠️  [Step 6] /about-you 表单字段无法定位，可能 OpenAI 改版，需要查看截图");
            } else {
                console.log("ℹ️  [Step 6] 资料字段未出现，按已提交处理。");
            }
        }
        // ===== Step 6 结束 =====

        const isChatGptMainUrl = (urlValue = page.url()) => {
            try {
                const hostname = new URL(String(urlValue || '')).hostname.toLowerCase();
                return hostname === 'chatgpt.com' || hostname.endsWith('.chatgpt.com');
            } catch (_) {
                return String(urlValue || '').includes('chatgpt.com');
            }
        };

        console.log("🎯 [Wait] 正在等待聊天对话框出现（判定注册成功）...");
        try {
            if (isChatGptMainUrl()) {
                console.log('ℹ️  [Info] 已在 chatgpt.com 域名下，继续抓 Token。');
            } else {
                // URL 跳到 chatgpt.com 或聊天框出现，任一命中都算注册已推进成功。
                const successSignal = await Promise.race([
                    page.waitForURL((u) => isChatGptMainUrl(u), { timeout: 45000 }).then(() => 'url'),
                    page.waitForSelector('textarea[name="prompt-textarea"]', { state: 'visible', timeout: 45000 }).then(() => 'chatbox')
                ]);
                if (successSignal === 'chatbox') {
                    console.log("✅ [成功] 已检测到聊天输入框，确认进入主站。");
                } else {
                    console.log('ℹ️  [Info] 已在 chatgpt.com 域名下，继续抓 Token。');
                }
            }
        } catch (e) {
            if (await isUserAlreadyExistsPage(page)) {
                throw new Error(USER_ALREADY_EXISTS_ERROR);
            }
            const finalUrl = page.url();
            console.warn(`⚠️  [Warn] 未直接发现对话框，检查当前 URL: ${finalUrl}`);
            if (isChatGptMainUrl(finalUrl)) {
                console.log('ℹ️  [Info] 已在 chatgpt.com 域名下，继续抓 Token。');
            } else if (finalUrl.includes('/about-you')) {
                // 卡在 /about-you：表单大概率没填好（点了 Continue 但校验失败）
                // 再尝试填一次（强等 15s）然后点
                console.warn('⚠️  [Warn] 仍停留在 /about-you，尝试重新填写表单后提交...');
                const filled = await fillProfileFieldsIfPresent(page, {
                    label: '[Wait] /about-you 兜底',
                    waitMs: 15000
                }).catch(() => false);
                if (filled) {
                    await sleep(800);
                    await clickContinueButtonReliably(page, {
                        startUrl: page.url(),
                        maxAttempts: 3,
                        confirmTimeoutMs: 8000
                    });
                    await page.waitForURL((u) => String(u || '').includes('chatgpt.com'), { timeout: 30000 }).catch(() => { });
                }
                if (!isChatGptMainUrl()) {
                    throw new Error('注册后未能成功进入主站页面（卡在 /about-you）');
                }
            } else if (finalUrl.includes('email-verification') || finalUrl.includes('auth.openai.com')) {
                console.warn('⚠️  [Warn] 仍停留在 OpenAI auth 页面，尝试再次点击 Continue 兜底...');
                await clickContinueButtonReliably(page, {
                    startUrl: page.url(),
                    maxAttempts: 3,
                    confirmTimeoutMs: 8000
                });
                await page.waitForTimeout(2000);
                if (await isUserAlreadyExistsPage(page)) {
                    throw new Error(USER_ALREADY_EXISTS_ERROR);
                }
                if (!isChatGptMainUrl()) {
                    throw new Error('注册后未能成功进入主站页面');
                }
            } else {
                throw new Error('注册后未能成功进入主站页面');
            }
        }

        let sessionData = null;
        const sessionAddonEnabled = String(process.env.REGISTER_SESSION_ADDON_MODE || '').trim() === '1';
        let sessionArtifactPath = '';
        let sessionFetchSkippedAfterRegister = false;
        if (skipSessionFetchAfterRegister) {
            sessionFetchSkippedAfterRegister = true;
            console.log('🎟️ [Step 7] 已按母号批量注册策略跳过注册阶段 Session/accessToken 获取；后续 MFA/验登阶段再刷新 session。');
        } else {
            console.log("🎟️ [Step 7] 正在获取 Session 信息...");
            // 等待 session 接口完成，如果返回空白则重试
            for (let i = 0; i < 5; i++) {
                try {
                    // 确保已经在 chatgpt.com 域名下再访问 api
                    if (!page.url().includes('chatgpt.com')) {
                        await page.goto("https://chatgpt.com", { waitUntil: 'networkidle' });
                    }
                    const fetchedSession = await fetchFullSessionData(page);
                    if (fetchedSession.data && fetchedSession.data.accessToken) {
                        sessionData = fetchedSession.data;
                        if (sessionAddonEnabled && !sessionArtifactPath) {
                            sessionArtifactPath = writeRegisterSessionArtifact(email, sessionData, {
                                source: fetchedSession.source,
                                httpStatus: fetchedSession.status
                            });
                            console.log(`📦 [Session] 完整 Session 数据已保存: ${sessionArtifactPath}`);
                        }
                        break;
                    }
                    await page.goto("https://chatgpt.com/api/auth/session", { waitUntil: 'networkidle', timeout: 30000 });
                    const content = await page.textContent('body');
                    if (content && content.includes('accessToken')) {
                        sessionData = JSON.parse(content);
                        if (sessionAddonEnabled && !sessionArtifactPath) {
                            sessionArtifactPath = writeRegisterSessionArtifact(email, sessionData, {
                                source: 'navigate_body',
                                httpStatus: null
                            });
                            console.log(`📦 [Session] 完整 Session 数据已保存: ${sessionArtifactPath}`);
                        }
                        break;
                    }
                    console.warn(`⚠️  [Warn] Session 页面内容异常，正在尝试刷新...`);
                } catch (e) {
                    console.warn(`⚠️  [Warn] 获取 Session 异常 (${i + 1}/5): ${e.message}`);
                }
                await page.reload({ waitUntil: 'networkidle' }).catch(() => { });
                await new Promise(r => setTimeout(r, 3000));
            }

            if (!sessionData || !sessionData.accessToken) {
                throw new Error("无法获取有效的 Access Token (页面多次刷新无响应)");
            }

            console.log(`🎟️  Access Token 已获取`);
        }

        if (poolEmailId && browserRegisterDbWriteEnabled) {
            try {
                await store.markPoolEmailRegistered(poolEmailId);
                console.log(`[邮箱池] 已标记为已注册 id=${poolEmailId}`);
            } catch (markErr) {
                console.warn(`[邮箱池] 标记已注册失败: ${markErr.message}`);
            }
        }

        let prebuiltPayPalUrl = '';
        if (String(process.env.PRECREATE_PAYPAL_URL || '').trim() === '1') {
            const MAX_PRECREATE_ATTEMPTS = 3;
            const checkoutCountry = String(process.env.CHECKOUT_BILLING_COUNTRY || process.env.BILLING_COUNTRY || 'US').trim().toUpperCase() || 'US';
            const checkoutCurrency = String(process.env.CHECKOUT_BILLING_CURRENCY || process.env.BILLING_CURRENCY || '').trim().toUpperCase();
            const checkoutLinkKind = String(process.env.CHECKOUT_LINK_KIND || process.env.PPLUS_CHECKOUT_LINK_KIND || '').trim().toLowerCase();
            const orderProxy = await store.getActiveProxy('order_proxy').catch(() => '');
            let lastPrecreateError = null;
            for (let attempt = 1; attempt <= MAX_PRECREATE_ATTEMPTS; attempt += 1) {
                try {
                    const checkoutBilling = {
                        country: checkoutCountry,
                        currency: checkoutCurrency
                    };
                    const checkout = isDirectProxy(orderProxy)
                        ? await createCheckoutLinkFromRegistrationContext({
                            token: sessionData.accessToken,
                            requestContext: context.request,
                            billing: checkoutBilling,
                            paymentBillingCountry: process.env.BILLING_COUNTRY || checkoutCountry,
                            checkoutLinkKind,
                            userAgent: realUserAgent,
                            logger: console,
                            logPrefix: '[注册环境][会话]',
                            source: 'registration_context'
                        })
                        : await createCheckoutLink({
                            token: sessionData.accessToken,
                            orderProxy,
                            expectedCountry: process.env.REQUIRE_ORDER_PROXY_COUNTRY || process.env.ORDER_PROXY_EXPECT_COUNTRY || 'JP',
                            billing: checkoutBilling,
                            paymentBillingCountry: process.env.BILLING_COUNTRY || checkoutCountry,
                            checkoutLinkKind,
                            userAgent: realUserAgent,
                            logger: console,
                            logPrefix: '[注册环境][长链]',
                            source: 'order_proxy'
                        });
                    prebuiltPayPalUrl = checkout.checkoutUrl || '';
                    console.log(`✅ [注册环境] 支付链接已按当前项目方式预生成 (${checkout.source || 'unknown'}, ${checkoutCountry}/${checkoutCurrency || 'auto'}, ${checkoutLinkKindLabel(checkoutLinkKind)})，后续激活阶段将直接打开。`);
                    break;
                } catch (payErr) {
                    lastPrecreateError = payErr;
                    console.warn(`⚠️ [注册环境] 第 ${attempt} 次预生成异常: ${payErr.message}`);
                }
                if (attempt < MAX_PRECREATE_ATTEMPTS) {
                    // 指数退避：1.5s -> 3s
                    await new Promise((resolve) => setTimeout(resolve, 1500 * attempt));
                }
            }
            if (!prebuiltPayPalUrl) {
                throw new Error(`注册阶段预生成支付链接失败: ${lastPrecreateError?.message || 'unknown'}`);
            }
        } else {
            console.log('[注册环境][长链] 已按配置跳过注册阶段预生成支付链接。');
        }

        console.log("🎉 [Success] 注册流程全部完成！");

        let storageStatePath = String(process.env.REGISTER_STORAGE_STATE_PATH
            || process.env.PPLUS_REGISTER_STORAGE_STATE_PATH
            || process.env.PPLUS_BROWSER_REGISTER_STORAGE_STATE_PATH
            || '').trim();
        if (storageStatePath) {
            try {
                fs.mkdirSync(path.dirname(storageStatePath), { recursive: true });
                await context.storageState({ path: storageStatePath });
                const state = JSON.parse(fs.readFileSync(storageStatePath, 'utf8'));
                if (sessionData && sessionData.accessToken) {
                    state._pplus_accessToken = sessionData.accessToken;
                } else {
                    delete state._pplus_accessToken;
                }
                state._pplusCapturedAt = new Date().toISOString();
                state._pplusEmail = email;
                state._pplusSessionFetchSkippedAfterRegister = Boolean(sessionFetchSkippedAfterRegister);
                fs.writeFileSync(storageStatePath, JSON.stringify(state, null, 2), 'utf8');
                console.log(`💾 [Session] 浏览器 storageState 已保存: ${storageStatePath}`);
            } catch (stateErr) {
                console.warn(`⚠️  [Session] 保存浏览器 storageState 失败: ${stateErr.message}`);
                storageStatePath = '';
            }
        }

        await browser.close();
        // 把邮箱来源/JWT/API base 一起回传，让 oauth_login 用同一个邮箱后端拿验证码
        return {
            email,
            password: generatedRegistrationPassword || '',
            accessToken: sessionData?.accessToken || '',
            prebuiltPayPalUrl,
            storageStatePath,
            sessionArtifactPath,
            sessionData: sessionAddonEnabled && sessionData ? sessionData : undefined,
            sessionFetchSkippedAfterRegister,
            registrationCompleted: true,
            registerPasswordVerified: Boolean(registrationPasswordSetBeforeOtp),
            passwordSetBeforeMfa: Boolean(registrationPasswordSetBeforeOtp),
            passwordSetDuringRegistration: Boolean(registrationPasswordSetBeforeOtp),
            passwordSetBeforeEmailOtp: Boolean(registrationPasswordSetBeforeOtp),
            emailSource: useCloudMail ? 'cloudmail' : emailSource,
            cloudmailEnabled: useCloudMail,
            inboxJwt: inboxJwt || '',
            inboxApiBase: useInbox ? inboxApiBase : '',
            poolEmailApiUrl: usePoolEmailApi ? poolEmailApiUrl : '',
            poolEmailId
        };
    } catch (e) {
        const isUserExists = String(e?.message || '').includes(USER_ALREADY_EXISTS_ERROR)
            || String(e?.message || '').includes('user_already_exists');

        if (poolEmailId && browserRegisterDbWriteEnabled) {
            if (isUserExists) {
                // 这个邮箱在 OpenAI 上已有账号了，永远过不了注册——直接标记为已注册，避免后续再被抢占
                console.warn(`[邮箱池] ${email} 已被注册过 (user_already_exists)，标记为已注册并跳过`);
                await store.markPoolEmailRegistered(poolEmailId).catch((markErr) => {
                    console.warn(`[邮箱池] 标记已注册失败: ${markErr.message}`);
                });
            } else {
                await store.releasePoolEmailReservation(poolEmailId).catch(() => { });
            }
        }
        try {
            await saveFailureScreenshot(page, `register_openai_error_${sanitizeArtifactFileName(email)}`);
        } catch (_) { }

        if (DEBUG_PAUSE_ON_ERROR_MS > 0 && browser && page && !page.isClosed()) {
            console.warn(`🐞 [调试] 失败保留浏览器 ${Math.round(DEBUG_PAUSE_ON_ERROR_MS / 1000)} 秒，便于手动检查/抓包... URL=${page.url()}`);
            await new Promise((r) => setTimeout(r, DEBUG_PAUSE_ON_ERROR_MS));
        }

        if (browser) await browser.close();
        throw e;
    }
}

if (require.main === module) {
    runRegistrationFlow()
        .then((result) => {
            if (process.send) {
                process.send({ type: 'result', result });
            }
            process.exit(0);
        })
        .catch((error) => {
            const msg = String(error?.message || error || '注册失败');
            if (process.send) {
                process.send({ type: 'error', message: msg });
            }
            // 已知错误（域名/超时/鉴权/代理）只打一行；未知错误才打完整堆栈
            const isKnown = /Inbox 临时邮箱创建失败|获取验证码超时|OpenAI 鉴权服务异常|OpenAI 触发摄像头|Continue on another device|二维码身份验证|代理不可用|代理或网络持续超时|max_check_attempts|验证码校验次数过多|user_already_exists|该邮箱已被注册|个人资料表单校验失败|注册后未能成功进入主站页面|page\.goto/i.test(msg);
            if (isKnown) {
                console.error(`❌ [注册] ${msg}`);
            } else {
                console.error(error);
            }
            process.exit(1);
        });
}

module.exports = { runRegistrationFlow };
