const { chromium } = require('playwright-extra');
const StealthPlugin = require('puppeteer-extra-plugin-stealth');
const ChatGPTService = require('./chatgpt');
const { createCheckoutLink } = require('./checkout-link-service');
const { assertUsTaxFreeBillingAddress } = require('./us-billing-generator');
const store = require('./mysql-store');
const { isDirectProxyValue, normalizePaymentNetworkMode, shouldUsePaymentProxy } = require('./payment-network');
const {
    RECOVERY_ACTIONS,
    buildPaymentContextLog,
    buildPlusVerifyContextLog,
    buildPayPalTerminalStateLog,
    buildPayPalRecoveryActionLog,
    describeRecoveryAction
} = require('./paypal-recovery');
const { generateUniquePaypalSignupEmail } = require('./paypal-signup-email');
const {
    ERROR_CODES,
    createActivationError,
    serializeActivationErrorEvent
} = require('./activation-error-codes');
const fs = require('fs');
const path = require('path');
chromium.use(StealthPlugin());
// 启用 Stealth 插件（在任何 launch 之前调用）

// 随机选择一个真实的 Chrome UA

/**
 * PayPal Checkout Automation - Refactored & Beautified
 * 
 * Features:
 * - Real-time Slider Monitoring
 * - Robust Overlay Cleaning
 * - Human-like Interaction Simulation
 * - Modular Flow Control
 */

// 全部敏感配置请通过环境变量传入；本仓库不附带任何真实密钥/账号/代理，
// 可参考 .env.example 完成本地配置后再启动。
const CONFIG = {
    chatgptToken: process.env.CHATGPT_TOKEN || "",
    stripeKey: process.env.STRIPE_KEY || "",
    billing: {
        country: process.env.BILLING_COUNTRY || "US",
        currency: process.env.BILLING_CURRENCY || "",
        address: process.env.BILLING_ADDRESS || "",
        city: process.env.BILLING_CITY || "",
        state: process.env.BILLING_STATE || "",
        zip: process.env.BILLING_ZIP || "",
        name: process.env.BILLING_NAME || "",
        email: process.env.BILLING_EMAIL || generateUniquePaypalSignupEmail(),
        card: process.env.CARD_NUMBER || "",
        expiry: process.env.CARD_EXPIRY || "",
        cvc: process.env.CARD_CVC || "",
        paypalPassword: process.env.PAYPAL_PASSWORD || "",
        smsKey: process.env.SMS_API_KEY || "",
        smsPhone: process.env.BILLING_PHONE || ""
    },
    checkoutBilling: {
        country: process.env.CHECKOUT_BILLING_COUNTRY || process.env.BILLING_COUNTRY || "US",
        currency: process.env.CHECKOUT_BILLING_CURRENCY || process.env.BILLING_CURRENCY || ""
    },
    proxy: process.env.PROXY || "",
    paymentNetworkMode: process.env.PAYMENT_NETWORK_MODE || process.env.PPLUS_PAYMENT_NETWORK_MODE || "",
    orderProxy: process.env.ORDER_PROXY || "",
    orderProxyExpectedCountry: process.env.REQUIRE_ORDER_PROXY_COUNTRY || process.env.ORDER_PROXY_EXPECT_COUNTRY || 'JP',
    prebuiltPayPalUrl: process.env.PREBUILT_PAYPAL_URL || process.env.PAYPAL_URL || "",
    requirePrebuiltPayPalUrl: String(process.env.REQUIRE_PREBUILT_PAYPAL_URL || '').trim() === '1'
};

const PAYMENT_PROXY_SESSION_BAD_MARKER = 'PAYPAL_PROXY_SESSION_BAD';
const PAYPAL_ACCOUNT_BLOCKED_MARKER = 'PAYPAL_ACCOUNT_BLOCKED';
const PHONE_REJECTED_MARKER = '手机号被拒绝或系统拦截';
const PHONE_SESSION_REJECTED_MARKER = 'PAYPAL_PHONE_SESSION_REJECTED';
const DEFAULT_PAYPAL_INLINE_PHONE_SWITCH_LIMIT = 20;
const DEFAULT_PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD = 10;
const DEFAULT_PAYPAL_SMS_RESEND_LIMIT = 2;
const PAYPAL_SMS_VERBOSE_LOG = /^(1|true|yes|debug|verbose)$/i.test(String(process.env.PAYPAL_SMS_VERBOSE_LOG || '').trim());
let currentPaymentContext = {};

function smsDebugLog(message) {
    if (PAYPAL_SMS_VERBOSE_LOG) {
        console.log(message);
    }
}

function smsDebugWarn(message) {
    if (PAYPAL_SMS_VERBOSE_LOG) {
        console.warn(message);
    }
}

function maskIp(ip) {
    return String(ip || '').replace(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/, '***.***.$3.$4');
}

function normalizeVisibleText(value) {
    return String(value || '').replace(/\s+/g, ' ').trim();
}

function isPayPalEmailSubmissionPendingText(value) {
    const text = normalizeVisibleText(value).toLowerCase();
    return /creating\s+(?:a\s+)?(?:paypal\s+)?account|processing|loading|submitting|please wait|one moment|working|setting up/.test(text);
}

function isPayPalEmailSubmissionPendingSnapshot(snapshot = {}) {
    const buttons = Array.isArray(snapshot.buttons) ? snapshot.buttons : [];
    const visibleButtons = buttons.filter((button) => button && button.visible !== false);
    if (visibleButtons.some((button) => (
        isPayPalEmailSubmissionPendingText(button.text)
        || String(button.ariaBusy || '').toLowerCase() === 'true'
    ))) {
        return true;
    }
    return isPayPalEmailSubmissionPendingText(snapshot.visibleText);
}

function normalizeCheckoutTerminalText(value) {
    return normalizeVisibleText(value)
        .replace(/[\u2018\u2019\u201A\u201B\u2032\uFF07]/g, "'")
        .replace(/[\u201C\u201D\u201E\u201F\u2033\uFF02]/g, '"')
        .toLowerCase();
}

function isCheckoutTerminalText(value) {
    const normalized = normalizeCheckoutTerminalText(value);
    if (!normalized) {
        return false;
    }
    const hasTerminalHeading = normalized.includes("you're all done here")
        || normalized.includes('you are all done here')
        || normalized.includes('all done here');
    const hasTerminalExplanation = normalized.includes('completed your payment')
        || normalized.includes('checkout session has timed out')
        || normalized.includes('session has timed out')
        || normalized.includes('payment or this checkout session');
    return hasTerminalHeading && hasTerminalExplanation;
}

function stringifySmsApiResponseBody(body) {
    if (typeof body === 'string') {
        return body;
    }
    if (Buffer.isBuffer(body)) {
        return body.toString('utf8');
    }
    if (body && typeof body === 'object') {
        const parts = [];
        const visit = (value, depth = 0) => {
            if (depth > 5 || value == null) return;
            if (typeof value === 'string' || typeof value === 'number') {
                const text = String(value || '').trim();
                if (text) parts.push(text);
                return;
            }
            if (Array.isArray(value)) {
                value.forEach((item) => visit(item, depth + 1));
                return;
            }
            if (typeof value === 'object') {
                for (const key of [
                    'code',
                    'verificationCode',
                    'verifyCode',
                    'otp',
                    'sms',
                    'message',
                    'msg',
                    'text',
                    'content',
                    'body',
                    'data',
                    'result',
                    'list',
                    'items',
                    'rows',
                    'records',
                    'messages'
                ]) {
                    if (Object.prototype.hasOwnProperty.call(value, key)) {
                        visit(value[key], depth + 1);
                    }
                }
            }
        };
        visit(body);
        if (parts.length) return parts.join('\n');
        try {
            return JSON.stringify(body);
        } catch (_) {
            return '';
        }
    }
    return String(body || '');
}

function parseSmsApiTimestampMs(value) {
    if (!value || typeof value !== 'object') {
        return 0;
    }
    for (const key of [
        'received_at',
        'receivedAt',
        'received_time',
        'receivedTime',
        'created_at',
        'createdAt',
        'sent_at',
        'sentAt',
        'dateTime',
        'datetime',
        'date',
        'time',
        'timestamp'
    ]) {
        const raw = value[key];
        if (raw == null || raw === '') continue;
        if (typeof raw === 'number') {
            return raw > 100000000000 ? raw : raw * 1000;
        }
        const text = String(raw || '').trim();
        if (!text) continue;
        if (/^\d+$/.test(text)) {
            const numeric = Number(text);
            return numeric > 100000000000 ? numeric : numeric * 1000;
        }
        const parsed = new Date(text.replace(/Z$/, '+00:00')).getTime();
        if (Number.isFinite(parsed) && parsed > 0) {
            return parsed;
        }
    }
    for (const key of ['sms', 'message', 'msg', 'data', 'result']) {
        const nested = value[key];
        if (nested && typeof nested === 'object') {
            const nestedMs = parseSmsApiTimestampMs(nested);
            if (nestedMs > 0) {
                return nestedMs;
            }
        }
    }
    return 0;
}

function collectSmsApiMessageCandidates(value, out = [], depth = 0) {
    if (depth > 5 || value == null) {
        return out;
    }
    if (Array.isArray(value)) {
        value.forEach((item) => collectSmsApiMessageCandidates(item, out, depth + 1));
        return out;
    }
    if (typeof value !== 'object') {
        return out;
    }

    let descended = false;
    for (const key of ['data', 'result', 'list', 'items', 'rows', 'records', 'messages']) {
        if (Object.prototype.hasOwnProperty.call(value, key)) {
            collectSmsApiMessageCandidates(value[key], out, depth + 1);
            descended = true;
        }
    }
    const text = stringifySmsApiResponseBody(value);
    const hasMessageShape = /\b\d{6}\b|sms|code|验证码|verification/i.test(text)
        || ['code', 'sms', 'message', 'msg', 'text', 'content', 'body'].some((key) => Object.prototype.hasOwnProperty.call(value, key));
    if (!descended || hasMessageShape) {
        out.push(value);
    }
    return out;
}

function extractSmsApiCodeItems(rawBody) {
    let parsed = rawBody;
    if (typeof rawBody === 'string') {
        try {
            parsed = JSON.parse(rawBody);
        } catch (_) {
            parsed = null;
        }
    }

    const candidates = parsed && typeof parsed === 'object'
        ? collectSmsApiMessageCandidates(parsed)
        : [];
    const items = [];
    const seen = new Set();
    const addCodes = (text, receivedAtMs = 0) => {
        for (const match of String(text || '').matchAll(/\b(\d{6})\b/g)) {
            const code = match[1];
            const key = `${code}:${receivedAtMs || 0}`;
            if (!seen.has(key)) {
                seen.add(key);
                items.push({ code, receivedAtMs: Number(receivedAtMs || 0) || 0 });
            }
        }
    };

    for (const candidate of candidates) {
        addCodes(stringifySmsApiResponseBody(candidate), parseSmsApiTimestampMs(candidate));
    }
    if (!items.length) {
        addCodes(stringifySmsApiResponseBody(rawBody), parseSmsApiTimestampMs(parsed));
    }
    return items;
}

function selectFreshSmsApiCode(rawBody, options = {}) {
    const notBeforeMs = Math.max(0, Number(options.notBeforeMs || 0) || 0);
    const knownCodes = options.knownCodes
        && typeof options.knownCodes.has === 'function'
        && typeof options.knownCodes.add === 'function'
        ? options.knownCodes
        : new Set((Array.isArray(options.knownCodes) ? options.knownCodes : []).map(String));
    let staleCount = 0;
    let knownCount = 0;
    let knownCode = '';
    const items = extractSmsApiCodeItems(rawBody);
    for (const item of items) {
        const code = String(item.code || '').trim();
        if (!code) continue;
        const receivedAtMs = Number(item.receivedAtMs || 0) || 0;
        if (receivedAtMs > 0 && notBeforeMs > 0 && receivedAtMs < notBeforeMs) {
            staleCount += 1;
            knownCodes.add(code);
            continue;
        }
        if (knownCodes.has(code)) {
            knownCount += 1;
            if (!knownCode) {
                knownCode = code;
            }
            continue;
        }
        return { code, receivedAtMs, staleCount, knownCount, itemCount: items.length };
    }
    return { code: '', knownCode, staleCount, knownCount, itemCount: items.length };
}

function classifySmsApiResponseText(rawBody) {
    const text = normalizeVisibleText(stringifySmsApiResponseBody(rawBody));
    if (!text) {
        return { kind: 'empty', message: '' };
    }

    const fatalMatch = text.match(
        /查询码错误|查询码无效|查询码(?:已)?(?:到期|过期)|订单不存在|订单号不存在|订单已失效|项目不存在|项目ID错误|参数错误|请求参数错误|签名错误|invalid\s+(?:query|order|request|parameter)|(?:query|order|request|parameter)\s+invalid|(?:query|order)\s+(?:expired|disabled)|expired\s+(?:query|order)|bad\s+request|BAD_KEY|BAD_ACTION|NO_ACTIVATION|NOT_FOUND|ACCESS_CANCEL|STATUS_CANCEL/i
    );
    if (fatalMatch) {
        return {
            kind: 'fatal',
            message: fatalMatch[0]
        };
    }

    if (text.includes('no|')
        || text.includes('暂无验证码')
        || /no\s*(message|sms|code)|not\s*received|no\s*data|没有.*验证码|未收到.*验证码|pending|wait|waiting|not\s*ready|try\s*again|unprocessable|"sms"\s*:\s*null|verificationType"\s*:\s*0/i.test(text)) {
        return {
            kind: 'no_code',
            message: text.slice(0, 200)
        };
    }

    return { kind: 'unknown', message: text.slice(0, 200) };
}

async function getRenderedBodyText(frame) {
    const text = await frame.evaluate(() => document.body?.innerText || '').catch(() => '');
    return normalizeVisibleText(text);
}

function findRegexSnippet(text, regex) {
    const normalized = normalizeVisibleText(text);
    const match = normalized.match(regex);
    if (!match) {
        return '';
    }
    const index = Math.max(0, match.index || 0);
    const start = Math.max(0, index - 120);
    const end = Math.min(normalized.length, index + match[0].length + 120);
    return normalized.slice(start, end).trim();
}

function getPayPalSmsResendRequiredSnippet(text) {
    const normalized = normalizeVisibleText(text);
    if (!normalized) {
        return '';
    }
    return findRegexSnippet(
        normalized,
        /sorry.{0,80}something went wrong.{0,80}(?:get|request|send).{0,40}(?:new|another).{0,30}code|get.{0,30}(?:a\s+)?new.{0,20}code.{0,80}sorry.{0,80}something went wrong/i
    );
}

function isPayPalSmsResendRequiredText(text) {
    return Boolean(getPayPalSmsResendRequiredSnippet(text));
}

function getPayPalPhoneRejectionSnippet(text) {
    const normalized = normalizeVisibleText(text);
    if (!normalized) {
        return '';
    }

    const strongPatterns = [
        /\b(?:we|paypal|our system)\b.{0,100}\b(?:can(?:not|'t)|could(?:\s+not|n't)|unable to|not able to)\b.{0,100}\b(?:complete|process|finish)\b.{0,120}\b(?:try|use|enter)\s+(?:a\s+)?(?:different|another)\s+(?:phone|mobile)\s+number\b/i,
        /\b(?:we|paypal|our system)\b.{0,100}\b(?:can(?:not|'t)|could(?:\s+not|n't)|unable to|not able to)\b.{0,100}\b(?:verify|confirm|validate|send|text|sms)\b.{0,100}\b(?:phone|mobile|number)\b/i,
        /\b(?:phone|mobile)\s*(?:number)?\b.{0,80}\b(?:invalid|unsupported|not supported|not accepted|not eligible|can(?:not|'t) be used|could(?:\s+not|n't) be verified)\b/i,
        /\b(?:try|use|enter)\s+(?:a\s+)?(?:different|another)\s+(?:phone|mobile)\s+number\b.{0,120}\b(?:can(?:not|'t)|could(?:\s+not|n't)|unable|invalid|unsupported|not supported|problem|error|verify|confirm|send|text|sms|security)\b/i,
        /\b(?:can(?:not|'t)|could(?:\s+not|n't)|unable|invalid|unsupported|not supported|problem|error|verify|confirm|send|text|sms|security)\b.{0,120}\b(?:try|use|enter)\s+(?:a\s+)?(?:different|another)\s+(?:phone|mobile)\s+number\b/i
    ];

    for (const pattern of strongPatterns) {
        const snippet = findRegexSnippet(normalized, pattern);
        if (snippet) {
            return snippet;
        }
    }
    return '';
}

function describeGeo(geo = {}) {
    const parts = [];
    const countryCode = String(geo.countryCode || '').trim().toUpperCase();
    const country = String(geo.country || '').trim();
    const region = String(geo.region || '').trim();
    const city = String(geo.city || '').trim();
    const ip = String(geo.ip || '').trim();
    if (countryCode) parts.push(`country=${countryCode}`);
    if (country && country !== countryCode) parts.push(`name=${country}`);
    if (region) parts.push(`region=${region}`);
    if (city) parts.push(`city=${city}`);
    if (ip) parts.push(`ip=${maskIp(ip)}`);
    return parts.join(', ') || 'unknown';
}

async function probeRequestContextGeo(requestContext) {
    const normalize = (data = {}) => ({
        ip: data.ip || data.query || '',
        country: data.country || '',
        countryCode: data.country_code || data.countryCode || '',
        region: data.region_code || data.region || data.regionName || '',
        city: data.city || ''
    });

    const endpoints = [
        'https://ipwho.is/',
        'http://ip-api.com/json/?fields=status,message,country,countryCode,region,regionName,city,query'
    ];
    for (const endpoint of endpoints) {
        try {
            const response = await requestContext.get(endpoint, {
                timeout: 8000,
                failOnStatusCode: false
            });
            if (!response.ok()) {
                continue;
            }
            const data = await response.json().catch(() => null);
            if (!data) {
                continue;
            }
            if (data.success === false || data.status === 'fail') {
                continue;
            }
            const normalized = normalize(data);
            if (normalized.ip || normalized.countryCode) {
                return normalized;
            }
        } catch (_) { }
    }
    return null;
}

async function probeRequestContextIp(requestContext) {
    const endpoints = [
        'https://api.ipify.org/?format=text',
        'https://ifconfig.me/ip'
    ];
    for (const endpoint of endpoints) {
        try {
            const response = await requestContext.get(endpoint, {
                timeout: 15000,
                failOnStatusCode: false
            });
            if (!response.ok()) {
                continue;
            }
            const ip = String(await response.text()).trim();
            if (ip) {
                return ip;
            }
        } catch (_) { }
    }
    return '';
}

function summarizePlusActivationStatus(status = {}) {
    const last = status.last || {};
    return {
        active: Boolean(status.active),
        endpoint: status.endpoint || last.endpoint || '',
        reason: status.reason || last.reason || 'unknown',
        elapsedMs: status.elapsedMs || 0
    };
}

function logPlusVerifyContext(payload = {}) {
    console.log(buildPlusVerifyContextLog(payload));
    console.log(
        `🧭 [诊断] Plus校验: source=${payload.source || 'unknown'} `
        + `method=${payload.method || 'unknown'} `
        + `active=${payload.active ? 'true' : 'false'} `
        + `endpoint=${payload.endpoint || 'unknown'} `
        + `reason=${payload.reason || 'unknown'}`
    );
}

function logPlusActivationConfirmed(activationStatus = {}) {
    console.log(`✅ Plus 激活成功 (${activationStatus.verificationSource || 'unknown'}:${activationStatus.signal?.path || activationStatus.reason || 'verified'})`);
    console.log("PLUS_ACTIVATION_CONFIRMED");
    console.log("PAYMENT_SUCCESS");
}

async function buildChatGptCookieHeader(browserContext) {
    const cookies = await browserContext.cookies([
        'https://chatgpt.com',
        'https://chat.openai.com'
    ]).catch(() => []);
    return cookies
        .filter((cookie) => cookie && cookie.name && cookie.value != null)
        .map((cookie) => `${cookie.name}=${cookie.value}`)
        .join('; ');
}

async function verifyPlusActivationWithFallback(browserContext, token, options = {}) {
    const browserVerifier = new ChatGPTService(browserContext.request, token);
    const browserStatus = await browserVerifier.waitForPlusActivation({
        timeoutMs: options.timeoutMs,
        intervalMs: options.intervalMs
    });
    const browserSummary = summarizePlusActivationStatus(browserStatus);
    logPlusVerifyContext({
        source: 'browser_context',
        method: 'playwright_request',
        ...browserSummary
    });

    if (browserStatus.active) {
        return { ...browserStatus, verificationSource: 'browser_context' };
    }

    const cookieHeader = await buildChatGptCookieHeader(browserContext);
    if (!cookieHeader) {
        logPlusVerifyContext({
            source: 'direct_http_cookie',
            method: 'axios',
            active: false,
            reason: 'missing_cookie_header'
        });
        return { ...browserStatus, verificationSource: 'browser_context' };
    }

    const proxyUrl = shouldUsePaymentProxy(CONFIG.paymentNetworkMode, CONFIG.proxy)
        ? CONFIG.proxy
        : '';
    const directVerifier = new ChatGPTService(null, token, {
        directHttp: true,
        cookieHeader,
        proxyUrl
    });
    const fallbackTimeoutMs = Math.max(
        15000,
        Number(options.fallbackTimeoutMs || process.env.PPLUS_PLUS_VERIFY_FALLBACK_TIMEOUT_MS || 60000) || 60000
    );
    const directStatus = await directVerifier.waitForPlusActivation({
        timeoutMs: fallbackTimeoutMs,
        intervalMs: options.fallbackIntervalMs || options.intervalMs
    });
    const directSummary = summarizePlusActivationStatus(directStatus);
    logPlusVerifyContext({
        source: 'direct_http_cookie',
        method: 'axios',
        ...directSummary
    });

    if (directStatus.active) {
        return { ...directStatus, verificationSource: 'direct_http_cookie' };
    }

    return { ...directStatus, verificationSource: 'direct_http_cookie' };
}

async function getStripeCompletedCheckoutPageState(page) {
    if (!page || page.isClosed?.()) return null;
    const currentUrl = String(page.url?.() || '');
    if (!/pay\.openai\.com|checkout\.stripe\.com/i.test(currentUrl)) {
        return null;
    }

    const bodyText = String(await page.textContent('body', { timeout: 3000 }).catch(() => '') || '')
        .replace(/\s+/g, ' ')
        .trim();
    if (!isCheckoutTerminalText(bodyText)) {
        return null;
    }

    return {
        url: currentUrl,
        snippet: bodyText.slice(0, 220)
    };
}

async function tryFinalizeCompletedCheckoutPage(context, page, stageLabel = 'Stripe checkout') {
    const checkoutDoneState = await getStripeCompletedCheckoutPageState(page);
    if (!checkoutDoneState) {
        return { handled: false, success: false, reason: '' };
    }

    console.warn(
        `🧾 [系统] ${stageLabel}检测到 Stripe 已完成/超时提示，先复核 Plus 状态，不保存错误截图: `
        + checkoutDoneState.snippet
    );

    const activationStatus = await verifyPlusActivationWithFallback(context, CONFIG.chatgptToken, {
        timeoutMs: Number(process.env.PPLUS_COMPLETED_CHECKOUT_VERIFY_TIMEOUT_MS || 45000) || 45000,
        fallbackTimeoutMs: Number(process.env.PPLUS_COMPLETED_CHECKOUT_VERIFY_FALLBACK_TIMEOUT_MS || 20000) || 20000,
        intervalMs: 3000
    }).catch((error) => ({
        active: false,
        reason: error.message || 'completed_checkout_verify_failed',
        verificationSource: 'completed_checkout_reconcile'
    }));

    if (activationStatus.active) {
        logPlusActivationConfirmed({
            ...activationStatus,
            reason: activationStatus.reason || 'completed_checkout_page'
        });
        return { handled: true, success: true, reason: activationStatus.reason || 'completed_checkout_page' };
    }

    const reason = activationStatus.reason || activationStatus.last?.reason || 'no_paid_subscription_signal';
    console.warn(`🧾 [系统] Stripe 已完成/超时提示复核后未检测到 Plus: ${reason}`);
    return { handled: true, success: false, reason };
}

function decodeBase64UrlParam(rawValue) {
    const value = String(rawValue || '').trim();
    if (!value) return '';
    try {
        const normalized = value
            .replace(/-/g, '+')
            .replace(/_/g, '/')
            .padEnd(Math.ceil(value.length / 4) * 4, '=');
        return Buffer.from(normalized, 'base64').toString('utf8').trim();
    } catch (_) {
        return '';
    }
}

function isPayPalGenericErrorUrl(currentUrl) {
    return /paypal\.com\/(?:pay\/generic-error|checkoutweb\/genericerror)/i.test(String(currentUrl || ''));
}

function parsePayPalTerminalError(currentUrl) {
    const details = {
        reason: '',
        errorCode: '',
        rawReason: '',
        rawErrorCode: '',
        token: ''
    };
    try {
        const params = new URL(String(currentUrl || '')).searchParams;
        details.rawReason = String(params.get('reason') || '').trim();
        details.rawErrorCode = String(params.get('errorCode') || '').trim();
        details.token = String(params.get('token') || '').trim();
        details.reason = decodeBase64UrlParam(details.rawReason) || details.rawReason;
        details.errorCode = decodeBase64UrlParam(details.rawErrorCode) || details.rawErrorCode;
    } catch (_) { }
    return details;
}

function describePayPalTerminalError(details = {}) {
    const parts = [];
    if (details.reason) parts.push(`reason=${details.reason}`);
    if (details.errorCode) parts.push(`errorCode=${details.errorCode}`);
    return parts.join(', ') || 'unknown';
}

function sanitizeUrlForLog(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    try {
        const parsed = new URL(raw);
        const safeParams = new URLSearchParams();
        const redirectStatus = parsed.searchParams.get('redirect_status');
        if (redirectStatus) {
            safeParams.set('redirect_status', redirectStatus);
        }
        const terminalError = parsePayPalTerminalError(raw);
        if (terminalError.reason) {
            safeParams.set('reason', terminalError.reason);
        }
        if (terminalError.errorCode) {
            safeParams.set('errorCode', terminalError.errorCode);
        }
        const query = safeParams.toString();
        return `${parsed.origin}${parsed.pathname}${query ? `?${query}` : ''}`;
    } catch (_) {
        return raw.replace(/[?&](?:token|ba_token|payerid|payer_id|paymentid|payment_id)=[^&\s]+/ig, '');
    }
}

function getKnownPayPalNoScreenshotTerminalSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/Your account is limited/i.test(text)) {
        return 'Your account is limited.';
    }
    return '';
}

function getPayPalSoftInterimSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/Sorry,\s*something went wrong\.?\s*Please try again\.?/i.test(text)) {
        return 'Sorry, something went wrong. Please try again.';
    }
    return '';
}

function isPayPalAccountBlockedSnippet(value) {
    const text = normalizeVisibleText(value);
    return /Your account is limited/i.test(text);
}

function getPayPalFinalApprovalFailureSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/We couldn['’]?t complete your payment for you/i.test(text)) {
        return 'We could not complete your payment for you.';
    }
    if (/To get your payments working again,\s*check your account or contact us/i.test(text)) {
        return 'To get your payments working again, check your account or contact us.';
    }
    return '';
}

function getPayPalAccountCheckPromptSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/We couldn['’]?t complete your payment for you/i.test(text)
        && /Check your Account/i.test(text)) {
        return 'We could not complete your payment for you. Check your Account.';
    }
    return '';
}

function getPayPalCardDeclinedSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/Things don['’]?t seem to be working/i.test(text)) {
        return "Things don't seem to be working.";
    }
    return '';
}

function buildPayPalTerminalState(currentUrl = '', visibleText = '') {
    const url = String(currentUrl || '');
    const text = normalizeVisibleText(visibleText);
    const urlGenericError = isPayPalGenericErrorUrl(url);
    const accountCheckSnippet = getPayPalAccountCheckPromptSnippet(text);
    const noScreenshotSnippet = getKnownPayPalNoScreenshotTerminalSnippet(text);
    const finalApprovalSnippet = getPayPalFinalApprovalFailureSnippet(text);
    const cardDeclinedSnippet = getPayPalCardDeclinedSnippet(text);

    if (accountCheckSnippet) {
        return {
            kind: 'paypal_account_check_prompt',
            snippet: accountCheckSnippet,
            shouldScreenshot: false
        };
    }

    if (urlGenericError || finalApprovalSnippet) {
        return {
            kind: 'paypal_generic_error',
            paypalError: parsePayPalTerminalError(url),
            snippet: finalApprovalSnippet || noScreenshotSnippet || '',
            shouldScreenshot: !noScreenshotSnippet
        };
    }

    if (noScreenshotSnippet) {
        return {
            kind: 'paypal_known_terminal',
            snippet: noScreenshotSnippet,
            shouldScreenshot: false
        };
    }

    if (cardDeclinedSnippet) {
        return {
            kind: 'paypal_card_declined',
            snippet: cardDeclinedSnippet,
            shouldScreenshot: true
        };
    }

    return null;
}

async function getCurrentPayPalTerminalState(page) {
    if (!page || page.isClosed?.()) return null;
    const currentUrl = String(page.url() || '');
    const visibleText = await getPayPalVisibleText(page).catch(() => '');
    return buildPayPalTerminalState(currentUrl, visibleText);
}

function getRecoveryActionForPayPalTerminalState(terminalState = {}) {
    if (terminalState.kind === 'paypal_card_declined') {
        return RECOVERY_ACTIONS.REPLACE_CARD;
    }
    return RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION;
}

async function throwPayPalTerminalState(context, page, terminalState, stageLabel = 'PayPal 页面检查') {
    if (!terminalState) return;

    if (terminalState.kind === 'paypal_account_check_prompt') {
        terminalState = {
            ...terminalState,
            kind: 'paypal_generic_error',
            paypalError: parsePayPalTerminalError(page?.url?.() || ''),
            shouldScreenshot: true
        };
    }

    let screenshotPath = '';
    if (terminalState.shouldScreenshot) {
        screenshotPath = await captureDebugScreenshot(
            context,
            page,
            'paypal_final_error',
            'PayPal最终审批失败截图'
        ).catch(() => '');
    } else if (terminalState.snippet) {
        console.warn(`🧾 [系统] ${stageLabel}命中 PayPal 常规终态，仅记录日志不截图: ${terminalState.snippet}`);
    }

    const paypalError = terminalState.paypalError || parsePayPalTerminalError(page?.url?.() || '');
    const recoveryAction = getRecoveryActionForPayPalTerminalState(terminalState);
    console.warn(
        `🧭 [诊断] PayPal终态: kind=${terminalState.kind || 'unknown'} `
        + `reason=${paypalError.reason || 'unknown'} `
        + `errorCode=${paypalError.errorCode || 'unknown'} `
        + `下一步=${describeRecoveryAction(recoveryAction) || recoveryAction || 'unknown'}`
    );
    console.warn(buildPayPalTerminalStateLog({
        stage: stageLabel,
        kind: terminalState.kind,
        reason: paypalError.reason,
        errorCode: paypalError.errorCode,
        snippet: terminalState.snippet
    }));
    console.warn(buildPayPalRecoveryActionLog({
        action: recoveryAction,
        cause: terminalState.kind,
        paymentEgressCountry: currentPaymentContext.paymentEgressCountry,
        billingCountry: currentPaymentContext.billingCountry,
        checkoutBillingCountry: currentPaymentContext.checkoutBillingCountry
    }));

    if (isPayPalAccountBlockedSnippet(terminalState.snippet)) {
        const error = new Error(
            `${PAYPAL_ACCOUNT_BLOCKED_MARKER}: PayPal 账号/会话受限 (${terminalState.snippet})` +
            `${screenshotPath ? `，截图=${screenshotPath}` : ''}，URL=${sanitizeUrlForLog(page?.url?.() || '')}`
        );
        error.screenshotCaptured = true;
        throw error;
    }

    if (terminalState.kind === 'paypal_card_declined') {
        const error = new Error(
            `银行卡被拒绝 (Card declined)：PayPal 终态错误 (${terminalState.snippet || 'unknown'})` +
            `${screenshotPath ? `，截图=${screenshotPath}` : ''}`
        );
        error.screenshotCaptured = Boolean(screenshotPath || !terminalState.shouldScreenshot);
        throw error;
    }

    if (terminalState.kind === 'paypal_known_terminal') {
        const error = new Error(`银行卡被拒绝 (Card declined)：PayPal 常规终态错误 (${terminalState.snippet})`);
        error.screenshotCaptured = true;
        throw error;
    }

    const paypalErrorText = describePayPalTerminalError(paypalError);
    const error = new Error(
        `支付失败 (paypal_generic_error)：PayPal 最终审批失败 (${paypalErrorText})` +
        `${terminalState.snippet ? `，页面提示=${terminalState.snippet}` : ''}` +
        `${screenshotPath ? `，截图=${screenshotPath}` : ''}，URL=${sanitizeUrlForLog(page?.url?.() || '')}`
    );
    error.screenshotCaptured = Boolean(screenshotPath || !terminalState.shouldScreenshot);
    throw error;
}

function getPayPalNoEligibleCardsPromptSnippet(visibleText) {
    const text = normalizeVisibleText(visibleText);
    if (!text) return '';
    if (/No eligible cards on file/i.test(text) && /Add a debit or credit card/i.test(text)) {
        return 'No eligible cards on file. Please add a new payment method.';
    }
    return '';
}

async function getPayPalVisibleText(page) {
    if (!page || page.isClosed?.()) return '';
    const frames = [page, ...page.frames()];
    const parts = [];
    for (const frame of frames) {
        try {
            const text = await frame.locator(':visible').allTextContents().then((texts) => texts.join(' '));
            if (text) parts.push(text);
        } catch (_) { }
    }
    return normalizeVisibleText(parts.join(' '));
}

function assertCheckoutBillingConfig() {
    const matched = assertUsTaxFreeBillingAddress(CONFIG.billing);
    CONFIG.billing.city = matched.city;
    CONFIG.billing.state = matched.state;
    CONFIG.billing.zip = matched.zip;
    CONFIG.billing.country = 'US';
    CONFIG.billing.currency = 'USD';
    console.log(`✅ [系统] 账单地址校验通过: ${CONFIG.billing.city}, ${CONFIG.billing.state} ${CONFIG.billing.zip}`);
}

function buildPlaywrightProxy(proxyValue) {
    if (isDirectProxyValue(proxyValue)) return null;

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
    } catch (error) {
        console.warn(`[!] [系统] 代理 URL 解析失败，将按原始值使用: ${error.message}`);
        return { server: proxyValue };
    }
}

function buildDebugScreenshotPath(prefix) {
    const screenshotDir = path.join(__dirname, 'debug_screenshots', '激活');
    fs.mkdirSync(screenshotDir, { recursive: true });
    return path.join(screenshotDir, `${prefix}_${Date.now()}.png`);
}

function buildDebugTextPath(prefix) {
    const screenshotDir = path.join(__dirname, 'debug_screenshots', '激活');
    fs.mkdirSync(screenshotDir, { recursive: true });
    return path.join(screenshotDir, `${prefix}_${Date.now()}.txt`);
}

async function saveDebugText(prefix, text, label = '调试文本') {
    const textPath = buildDebugTextPath(prefix);
    await fs.promises.writeFile(textPath, String(text || ''), 'utf8');
    console.log(`📝 [系统] ${label}已保存: ${textPath}`);
    return textPath;
}

async function getBrowserNetworkError(page) {
    if (!page || page.isClosed()) {
        return '';
    }

    const currentUrl = (() => {
        try { return String(page.url() || ''); } catch (_) { return ''; }
    })();
    const bodyText = String(await page.textContent('body', { timeout: 1500 }).catch(() => '') || '');
    const combined = `${currentUrl}\n${bodyText}`;
    const signatures = [
        'chrome-error://chromewebdata',
        'ERR_SSL_PROTOCOL_ERROR',
        'ERR_TUNNEL_CONNECTION_FAILED',
        'ERR_PROXY_CONNECTION_FAILED',
        'ERR_CONNECTION_CLOSED',
        'ERR_ABORTED',
        'sent an invalid response',
        "This site can't provide a secure connection",
        'This site can’t provide a secure connection',
        'This site cannot provide a secure connection',
        'This site can’t be reached',
        "This site can't be reached",
        'This site cannot be reached',
        '无法访问此网站',
        '无法提供安全连接',
        '此网站无法提供安全连接',
        '意外终止了连接'
    ];
    const matched = signatures.find((item) => combined.includes(item));
    if (!matched) {
        return '';
    }
    return `${matched}${currentUrl ? ` url=${sanitizeUrlForLog(currentUrl)}` : ''}`;
}

async function recoverBrowserNetworkError(page, fallbackUrl = '', stageLabel = '当前页面') {
    const initialError = await getBrowserNetworkError(page);
    if (!initialError) {
        return true;
    }

    console.warn(`⚠️ [系统] ${stageLabel} 检测到浏览器网络/TLS错误，尝试重载恢复: ${initialError}`);
    for (let attempt = 1; attempt <= 2; attempt += 1) {
        try {
            const currentUrl = String(page.url() || '');
            const canReloadCurrent = currentUrl && !currentUrl.startsWith('chrome-error://');
            if (canReloadCurrent) {
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
            } else if (fallbackUrl) {
                await page.goto(fallbackUrl, { waitUntil: 'domcontentloaded', timeout: 30000 });
            } else {
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
            }
            await page.waitForTimeout(2500);
            const stillError = await getBrowserNetworkError(page);
            if (!stillError) {
                console.log(`✅ [系统] ${stageLabel} 网络/TLS错误已恢复（第 ${attempt}/2 次）。`);
                return true;
            }
        } catch (error) {
            console.warn(`⚠️ [系统] ${stageLabel} 网络恢复第 ${attempt}/2 次失败: ${error.message}`);
        }
    }

    return false;
}

async function assertNoBrowserNetworkError(page, stageLabel, fallbackUrl = '') {
    const networkError = await getBrowserNetworkError(page);
    if (!networkError) {
        return;
    }
    if (await recoverBrowserNetworkError(page, fallbackUrl, stageLabel)) {
        return;
    }
    const latestError = await getBrowserNetworkError(page).catch(() => '') || networkError;
    throw new Error(`${PAYMENT_PROXY_SESSION_BAD_MARKER}: ${stageLabel} 浏览器网络/TLS错误 (${latestError})`);
}

async function assertPaymentBrowserEgress(context, mode, expectedCountry = '') {
    if (!context?.request) {
        return;
    }

    const networkMode = normalizePaymentNetworkMode(mode, '');
    const label = networkMode === 'proxy' ? '支付代理' : '支付浏览器直连';
    console.log(`🔎 [系统] 正在检查${label}出口...`);
    let ok = false;
    let lastError = null;
    let paymentEgress = null;

    for (let attempt = 1; attempt <= 3; attempt += 1) {
        try {
            const ip = await probeRequestContextIp(context.request);
            if (!ip) {
                throw new Error('empty egress probe response');
            }

            if (networkMode === 'proxy') {
                console.log(`✅ [系统] 代理连接成功! 代理公网 IP: ${maskIp(ip)}`);
            } else {
                console.log(`✅ [系统] 支付浏览器直连出口检测成功! 出口 IP: ${maskIp(ip)}`);
            }

            const geo = await probeRequestContextGeo(context.request);
            const mergedGeo = { ...(geo || {}), ip: geo?.ip || ip };
            console.log(`🌎 [系统] 支付浏览器出口: mode=${networkMode}, ${describeGeo(mergedGeo)}`);

            const actualCountry = String(mergedGeo.countryCode || '').trim().toUpperCase();
            paymentEgress = {
                mode: networkMode,
                ip: mergedGeo.ip || '',
                country: mergedGeo.country || '',
                countryCode: actualCountry,
                region: mergedGeo.region || '',
                city: mergedGeo.city || ''
            };
            const expected = String(expectedCountry || '').trim().toUpperCase();
            if (expected && networkMode === 'proxy' && actualCountry && actualCountry !== expected) {
                throw new Error(`${PAYMENT_PROXY_SESSION_BAD_MARKER}: 支付代理出口国家不是 ${expected} (actual=${actualCountry})`);
            }
            if (expected && networkMode === 'proxy' && !actualCountry) {
                console.warn(`⚠️ [系统] 未能确认支付代理出口国家，期望 ${expected}，本轮继续但风险较高。`);
            }
            if (expected && networkMode === 'direct' && actualCountry && actualCountry !== expected) {
                console.warn(`⚠️ [系统] 支付浏览器直连出口国家不是 ${expected} (actual=${actualCountry})，已按显式直连模式继续。`);
            }
            ok = true;
            break;
        } catch (error) {
            lastError = error;
            if (attempt < 3) {
                console.log(`⚠️ [系统] ${label}出口检查失败，正在重试 (${attempt}/3): ${error.message}`);
                await new Promise((resolve) => setTimeout(resolve, 1000));
            }
        }
    }

    if (!ok) {
        if (networkMode === 'proxy') {
            console.log("    [!] 请检查支付代理地址配置是否正确，或者账号余额是否充足。");
        }
        throw lastError || new Error(`${label}出口检查失败`);
    }

    return paymentEgress || { mode: networkMode };
}

async function preflightPayPalNetwork(context, mode) {
    if (!context?.request) {
        return;
    }

    const networkMode = normalizePaymentNetworkMode(mode, '');
    const label = networkMode === 'proxy' ? 'PayPal 支付代理' : 'PayPal 支付直连';
    console.log(`🔎 [系统] 正在检测 ${label}连通性...`);
    const targets = [
        { label: 'paypal.com', url: 'https://www.paypal.com/' },
        { label: 'paypalobjects.com', url: 'https://www.paypalobjects.com/' }
    ];

    for (const target of targets) {
        let lastError = '';
        let ok = false;
        const maxAttempts = 4;
        for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
            try {
                const response = await context.request.get(target.url, {
                    timeout: 15000,
                    maxRedirects: 0,
                    failOnStatusCode: false
                });
                const status = response.status();
                await response.dispose?.().catch(() => { });
                if (status > 0 && status < 500 && status !== 407) {
                    ok = true;
                    break;
                }
                lastError = `HTTP ${status}`;
            } catch (error) {
                lastError = String(error?.message || error || '');
            }
            if (attempt < maxAttempts) {
                console.log(`⚠️ [系统] ${label}预检失败，正在重试 (${target.label} ${attempt}/${maxAttempts}): ${lastError}`);
                await new Promise((resolve) => setTimeout(resolve, 1500));
            }
        }
        if (!ok) {
            const prefix = networkMode === 'proxy' ? `${PAYMENT_PROXY_SESSION_BAD_MARKER}: ` : '';
            throw new Error(`${prefix}${label}预检失败 (${target.label}: ${lastError || 'unknown'})`);
        }
    }

    console.log(`✅ [系统] ${label}预检通过。`);
}

function getAvailableDebugPage(context, preferredPage) {
    if (preferredPage && !preferredPage.isClosed()) {
        return preferredPage;
    }
    if (!context || typeof context.pages !== 'function') {
        return null;
    }
    const alivePages = context.pages().filter((item) => item && !item.isClosed());
    return alivePages.length ? alivePages[alivePages.length - 1] : null;
}

async function captureDebugScreenshot(context, preferredPage, prefix, label = '异常截图') {
    const targetPage = getAvailableDebugPage(context, preferredPage);
    if (!targetPage) {
        console.warn(`⚠️ [系统] ${label}未保存：当前没有可用页面。`);
        return null;
    }

    const screenshotPath = buildDebugScreenshotPath(prefix);
    await targetPage.screenshot({ path: screenshotPath, fullPage: true });
    console.log(`📸 [系统] ${label}已保存: ${screenshotPath}`);
    // (静默) 截图页面 URL 不再打印（信息冗长）
    return screenshotPath;
}

function createLogOnlyRuntimeError(message, options = {}) {
    const error = new Error(message);
    error.screenshotCaptured = true;
    if (options.code) {
        error.code = options.code;
    }
    return error;
}

function createScreenshotHandledRuntimeError(message, options = {}) {
    const error = new Error(message);
    error.screenshotCaptured = true;
    if (options.code) {
        error.code = options.code;
    }
    if (options.stage) {
        error.stage = String(options.stage);
    }
    if (options.screenshotPath) {
        error.screenshotPath = String(options.screenshotPath);
    }
    return error;
}

function createLogOnlyActivationError(code, detail = '', options = {}) {
    return createActivationError(code, detail, {
        ...options,
        screenshotCaptured: true
    });
}

async function isConnectionClosedPage(page) {
    try {
        const bodyText = String(await page.textContent('body', { timeout: 3000 }).catch(() => '') || '');
        return bodyText.includes('ERR_CONNECTION_CLOSED')
            || bodyText.includes('无法访问此网站')
            || bodyText.includes('意外终止了连接')
            || bodyText.includes('This site can’t be reached')
            || bodyText.includes('This site cannot be reached');
    } catch (_) {
        return false;
    }
}

async function recoverConnectionClosed(page, fallbackUrl = '') {
    if (!(await isConnectionClosedPage(page))) {
        return false;
    }

    console.warn('[Warn] 检测到浏览器连接关闭错误页，正在尝试自动重载...');
    for (let attempt = 1; attempt <= 3; attempt++) {
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(async () => {
            const nextUrl = fallbackUrl || page.url();
            if (nextUrl) {
                return page.goto(nextUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
            }
        });
        await page.waitForTimeout(3000);
        if (!(await isConnectionClosedPage(page))) {
            console.log(`[Info] 连接关闭错误页已恢复 (第 ${attempt} 次重载成功)。`);
            return true;
        }
    }

    return false;
}
/**
 * Main Automation logic
 */
async function run() {
    assertCheckoutBillingConfig();

    // 切到有头模式调试：HEADFUL=1 node server.js 或 HEADFUL=1 node index.js
    const DEBUG_HEADFUL = process.env.HEADFUL === '1';
    // 选择真实 Google Chrome：CHROMIUM_CHANNEL=chrome（机器需安装 Google Chrome）
    const CHROMIUM_CHANNEL = (process.env.CHROMIUM_CHANNEL || '').trim();
    let paypalUrl = '';

    const launchArgs = [
        '--disable-blink-features=AutomationControlled',
        '--lang=en-US'
    ];
    if (!DEBUG_HEADFUL) {
        launchArgs.push('--no-sandbox', '--disable-setuid-sandbox');
    }
    const launchOptions = {
        headless: !DEBUG_HEADFUL,
        args: launchArgs
    };
    if (CHROMIUM_CHANNEL) {
        launchOptions.channel = CHROMIUM_CHANNEL; // e.g. 'chrome' / 'msedge'
    }
    if (DEBUG_HEADFUL) {
        console.log(`🧪 [Step 0] 启动 Stealth 浏览器环境... (HEADFUL=1，有头模式${CHROMIUM_CHANNEL ? `, channel=${CHROMIUM_CHANNEL}` : ''})`);
    }
    const paymentNetworkMode = normalizePaymentNetworkMode(CONFIG.paymentNetworkMode, CONFIG.proxy);
    const proxyConfig = shouldUsePaymentProxy(paymentNetworkMode, CONFIG.proxy)
        ? buildPlaywrightProxy(CONFIG.proxy)
        : null;

    if (proxyConfig) {
        launchOptions.proxy = proxyConfig;
        // 代理详情不再打印（避免泄露凭证 + 减少噪音）
        const _proxyHost = (() => {
            try { return new URL(CONFIG.proxy).host; } catch (_) { return '已配置'; }
        })();
        console.log(`🌐 [系统] 代理已配置`);
    } else {
        console.log(`🌐 [系统] 支付浏览器网络模式: direct`);
    }

    const browser = await chromium.launch(launchOptions);

    // 取浏览器真实 UA，避免与 register_openai.js 不一致 / 与 navigator.userAgentData 不一致
    const realUserAgent = await (async () => {
        try {
            const tmpCtx = await browser.newContext();
            const tmpPage = await tmpCtx.newPage();
            const ua = await tmpPage.evaluate(() => navigator.userAgent);
            await tmpCtx.close().catch(() => { });
            return ua;
        } catch (_) {
            return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36';
        }
    })();

    const viewport = { width: 1920, height: 1080 }; // HAR: screen 1920x1080
    // 解析真实 UA，构造与之对齐的 sec-ch-ua（Client Hints），避免 UA 与 brands 不一致
    const matched = realUserAgent.match(/Chrome\/(\d+)/);
    const chromeMajor = matched ? Number(matched[1]) : 147;

    const contextOptions = {
        userAgent: realUserAgent,
        viewport,
        locale: 'en-US',
        timezoneId: 'America/New_York',
        // PayPal HAR: 美国账户场景；屏幕尺寸 1920x1080
        screen: { width: 1920, height: 1080 },
        deviceScaleFactor: 1,
        isMobile: false,
        hasTouch: false,
        // 兜底：把 sec-ch-ua* 与 UA 强制对齐（Playwright 默认会按 UA 自动算，但显式更稳）
        extraHTTPHeaders: {
            'Accept-Language': 'en-US,en;q=0.9',
            'sec-ch-ua': `"Not)A;Brand";v="8", "Chromium";v="${chromeMajor}", "Google Chrome";v="${chromeMajor}"`,
            'sec-ch-ua-mobile': '?0',
            'sec-ch-ua-platform': '"Windows"'
        }
    };

    const context = await browser.newContext(contextOptions);

    // ============= 严格指纹伪装（覆盖 hCaptcha invisible / PerimeterX 主要检测点）=============
    await context.addInitScript((injectedChromeMajor) => {
        // ---- 工具：用 defineProperty 改 Navigator.prototype 上的 getter（比改 navigator 实例更难被识破） ----
        const NavProto = Object.getPrototypeOf(navigator);
        const ScrProto = Object.getPrototypeOf(screen);
        const safeDefine = (obj, key, getter) => {
            try {
                Object.defineProperty(obj, key, { get: getter, configurable: true });
            } catch (_) { /* ignore */ }
        };

        // 1) 彻底隐藏 webdriver（在 prototype 层删 + 在 navigator 上 set undefined）
        try { delete Object.getPrototypeOf(navigator).webdriver; } catch (_) { }
        safeDefine(NavProto, 'webdriver', () => undefined);
        try { Object.defineProperty(navigator, 'webdriver', { get: () => undefined, configurable: true }); } catch (_) { }

        // 2) navigator.userAgentData 与 sec-ch-ua / UA 一致
        try {
            const uaData = {
                brands: [
                    { brand: 'Not)A;Brand', version: '8' },
                    { brand: 'Chromium', version: String(injectedChromeMajor) },
                    { brand: 'Google Chrome', version: String(injectedChromeMajor) }
                ],
                mobile: false,
                platform: 'Windows',
                getHighEntropyValues: (hints) => Promise.resolve({
                    architecture: 'x86',
                    bitness: '64',
                    brands: uaData.brands,
                    fullVersionList: uaData.brands.map(b => ({ brand: b.brand, version: `${b.version}.0.0.0` })),
                    mobile: false,
                    model: '',
                    platform: 'Windows',
                    platformVersion: '15.0.0',
                    uaFullVersion: `${injectedChromeMajor}.0.0.0`,
                    wow64: false
                }),
                toJSON: () => ({ brands: uaData.brands, mobile: uaData.mobile, platform: uaData.platform })
            };
            safeDefine(NavProto, 'userAgentData', () => uaData);
        } catch (_) { }

        // 3) plugins / mimeTypes 用 Proxy + 真实 prototype（PluginArray / MimeTypeArray）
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
            Object.defineProperties(fakePlugins, {
                length: { get: () => 1 },
                0: { get: () => pdfPlugin }
            });
            fakePlugins.item = () => pdfPlugin;
            fakePlugins.namedItem = (n) => n === pdfPlugin.name ? pdfPlugin : null;
            fakePlugins.refresh = () => { };

            const fakeMimeTypes = Object.create(MimeTypeArray.prototype);
            Object.defineProperties(fakeMimeTypes, {
                length: { get: () => 1 },
                0: { get: () => pdfMime }
            });
            fakeMimeTypes.item = () => pdfMime;
            fakeMimeTypes.namedItem = (n) => n === pdfMime.type ? pdfMime : null;

            safeDefine(NavProto, 'plugins', () => fakePlugins);
            safeDefine(NavProto, 'mimeTypes', () => fakeMimeTypes);
        } catch (_) { }

        // 4) 语言、平台、硬件
        safeDefine(NavProto, 'languages', () => ['en-US', 'en']);
        safeDefine(NavProto, 'language', () => 'en-US');
        safeDefine(NavProto, 'platform', () => 'Win32');
        safeDefine(NavProto, 'hardwareConcurrency', () => 8);
        safeDefine(NavProto, 'deviceMemory', () => 8);
        safeDefine(NavProto, 'maxTouchPoints', () => 0);
        safeDefine(NavProto, 'vendor', () => 'Google Inc.');

        // 5) navigator.connection
        try {
            const conn = { effectiveType: '4g', rtt: 100, downlink: 10, saveData: false };
            safeDefine(NavProto, 'connection', () => conn);
        } catch (_) { }

        // 6) window.chrome（接近真实 Chrome 的样子）
        try {
            const fakeChrome = {
                app: {
                    isInstalled: false,
                    InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
                    RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
                    getDetails: () => null,
                    getIsInstalled: () => false
                },
                runtime: {
                    OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
                    OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
                    PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
                    PlatformNaclArch: { ARM: 'arm', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
                    PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
                    RequestUpdateCheckStatus: { NO_UPDATE: 'no_update', THROTTLED: 'throttled', UPDATE_AVAILABLE: 'update_available' },
                    connect: () => { },
                    sendMessage: () => { }
                },
                csi: () => ({ onloadT: Date.now(), pageT: Date.now() - 1000, startE: Date.now() - 2000, tran: 15 }),
                loadTimes: () => ({
                    requestTime: Date.now() / 1000 - 2,
                    startLoadTime: Date.now() / 1000 - 1.5,
                    commitLoadTime: Date.now() / 1000 - 1,
                    finishDocumentLoadTime: Date.now() / 1000 - 0.5,
                    finishLoadTime: Date.now() / 1000,
                    firstPaintTime: Date.now() / 1000 - 0.3,
                    firstPaintAfterLoadTime: 0,
                    navigationType: 'Other',
                    wasFetchedViaSpdy: true,
                    wasNpnNegotiated: true,
                    npnNegotiatedProtocol: 'h2',
                    wasAlternateProtocolAvailable: false,
                    connectionInfo: 'h2'
                })
            };
            Object.defineProperty(window, 'chrome', { value: fakeChrome, writable: true, configurable: true });
        } catch (_) { }

        // 7) permissions.query 完整化（notifications / clipboard / geolocation 都返回 prompt 不是 denied）
        try {
            const origQuery = navigator.permissions.query.bind(navigator.permissions);
            navigator.permissions.query = (params) => {
                if (params && params.name === 'notifications') {
                    return Promise.resolve({ state: typeof Notification !== 'undefined' ? Notification.permission : 'default', onchange: null });
                }
                return origQuery(params).catch(() => ({ state: 'prompt', onchange: null }));
            };
        } catch (_) { }

        // 8) screen 一致性
        safeDefine(ScrProto, 'availHeight', () => 1032);
        safeDefine(ScrProto, 'availWidth', () => 1920);
        safeDefine(ScrProto, 'colorDepth', () => 24);
        safeDefine(ScrProto, 'pixelDepth', () => 24);
        safeDefine(ScrProto, 'width', () => 1920);
        safeDefine(ScrProto, 'height', () => 1080);

        // 9) Canvas：toDataURL & getImageData 加微噪声
        try {
            const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
            HTMLCanvasElement.prototype.toDataURL = function (...args) {
                const ctx = this.getContext('2d');
                if (ctx) {
                    try {
                        const w = this.width, h = this.height;
                        if (w > 0 && h > 0) {
                            // 改 1 像素的 alpha 即可改变 hash，但视觉无影响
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
                        // 在前 4 像素的 RGBA 上加 ±1 微噪声
                        for (let i = 0; i < 16; i += 4) {
                            imageData.data[i] = Math.max(0, Math.min(255, imageData.data[i] + (Math.random() < 0.5 ? -1 : 1)));
                        }
                    }
                } catch (_) { }
                return imageData;
            };
        } catch (_) { }

        // 10) WebGL：伪装 vendor / renderer + 关键参数加微噪声
        try {
            const fakeWebGL = (gl) => {
                const origGetParameter = gl.getParameter.bind(gl);
                gl.getParameter = function (param) {
                    // UNMASKED_VENDOR_WEBGL = 0x9245, UNMASKED_RENDERER_WEBGL = 0x9246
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

        // 11) AudioContext 指纹微噪声（hCaptcha 也用这个）
        try {
            const origCreateAnalyser = (window.OfflineAudioContext || window.webkitOfflineAudioContext || window.AudioContext).prototype.createAnalyser;
            if (origCreateAnalyser) {
                const Proto = (window.OfflineAudioContext || window.webkitOfflineAudioContext || window.AudioContext).prototype;
                Proto.createAnalyser = function () {
                    const analyser = origCreateAnalyser.call(this);
                    const origGetFloat = analyser.getFloatFrequencyData.bind(analyser);
                    analyser.getFloatFrequencyData = function (array) {
                        origGetFloat(array);
                        for (let i = 0; i < array.length; i += 1) {
                            array[i] += (Math.random() - 0.5) * 0.0001;
                        }
                    };
                    return analyser;
                };
            }
        } catch (_) { }

        // 12) iframe 的 navigator/window 也要套用同样的 patch（hCaptcha 自己跑在 iframe 里）
        try {
            const origCreate = Document.prototype.createElement;
            Document.prototype.createElement = function (tag, ...rest) {
                const el = origCreate.call(this, tag, ...rest);
                if (typeof tag === 'string' && tag.toLowerCase() === 'iframe') {
                    try {
                        Object.defineProperty(el, 'contentWindow', {
                            get() {
                                const w = HTMLIFrameElement.prototype.__lookupGetter__('contentWindow').call(el);
                                try {
                                    if (w && w.navigator) {
                                        try { Object.defineProperty(w.navigator, 'webdriver', { get: () => undefined, configurable: true }); } catch (_) { }
                                    }
                                } catch (_) { }
                                return w;
                            }
                        });
                    } catch (_) { }
                }
                return el;
            };
        } catch (_) { }

        // 13) 删除 ChromeDriver 痕迹（cdc_*、$cdc_*）
        try {
            for (const key of Object.keys(window)) {
                if (/^(cdc_|\$cdc_|_phantom|callPhantom|webdriver-|driver-)/.test(key)) {
                    try { delete window[key]; } catch (_) { }
                }
            }
        } catch (_) { }

        // 14) Notification.permission 默认 'default'（headless 下可能是 'denied'）
        try {
            if (typeof Notification !== 'undefined') {
                const origPerm = Object.getOwnPropertyDescriptor(Notification, 'permission');
                if (!origPerm || origPerm.get) {
                    Object.defineProperty(Notification, 'permission', { get: () => 'default', configurable: true });
                }
            }
        } catch (_) { }
    }, chromeMajor);

    await context.addInitScript(() => {
        const CLEANER_KEY = '__pplusSecurityChallengeCleanerInstalled';
        if (window[CLEANER_KEY]) {
            return;
        }
        try {
            Object.defineProperty(window, CLEANER_KEY, { value: true, configurable: false });
        } catch (_) {
            window[CLEANER_KEY] = true;
        }

        const TEXT_RE = /(?:^|\b)(Security Challenge|We couldn['’]t load the security challenge)(?:\b|$)/i;
        const CHALLENGE_IFRAME_RE = /\/auth\/validatecaptcha|security[-_ ]?challenge|challenge-platform/i;
        const CONTAINER_HINT_RE = /(modal|dialog|overlay|challenge|captcha|security|popup|portal)/i;
        const CAPTCHA_COMPONENT_ID = 'captchaComponent';

        function installStyle() {
            if (!document.head || document.getElementById('pplus-security-challenge-cleaner-style')) {
                return;
            }
            const style = document.createElement('style');
            style.id = 'pplus-security-challenge-cleaner-style';
            style.textContent = [
                'iframe[src*="/auth/validatecaptcha" i],',
                'iframe[src*="security-challenge" i],',
                'iframe[src*="challenge-platform" i],',
                '#captchaComponent,',
                '[data-pplus-security-challenge-hidden="1"] {',
                '  display: none !important;',
                '  visibility: hidden !important;',
                '  pointer-events: none !important;',
                '}'
            ].join('\n');
            document.head.appendChild(style);
        }

        function isBlockingContainer(element) {
            if (!element || element === document.body || element === document.documentElement) {
                return false;
            }
            const attrText = [
                element.id,
                element.className,
                element.getAttribute && element.getAttribute('role'),
                element.getAttribute && element.getAttribute('aria-label'),
                element.getAttribute && element.getAttribute('data-testid')
            ].map((value) => String(value || '')).join(' ');

            if (CONTAINER_HINT_RE.test(attrText)) {
                return true;
            }
            try {
                const style = window.getComputedStyle(element);
                const rect = element.getBoundingClientRect();
                const zIndex = Number(style.zIndex || 0);
                return ['fixed', 'sticky'].includes(style.position)
                    && zIndex >= 10
                    && rect.width >= Math.min(360, window.innerWidth * 0.25)
                    && rect.height >= Math.min(160, window.innerHeight * 0.12);
            } catch (_) {
                return false;
            }
        }

        function findChallengeContainer(node) {
            let element = node && node.nodeType === Node.ELEMENT_NODE ? node : node && node.parentElement;
            let best = null;
            let depth = 0;
            while (element && element !== document.body && element !== document.documentElement && depth < 10) {
                if (isBlockingContainer(element)) {
                    best = element;
                }
                element = element.parentElement;
                depth += 1;
            }
            return best || (node && node.nodeType === Node.ELEMENT_NODE ? node : null);
        }

        function removeNode(node) {
            if (!node || node === document.body || node === document.documentElement) {
                return 0;
            }
            try {
                node.setAttribute('data-pplus-security-challenge-hidden', '1');
                node.remove();
                return 1;
            } catch (_) {
                try {
                    node.style.setProperty('display', 'none', 'important');
                    node.style.setProperty('visibility', 'hidden', 'important');
                    node.style.setProperty('pointer-events', 'none', 'important');
                    return 1;
                } catch (_) {
                    return 0;
                }
            }
        }

        function collectCaptchaComponents(root, out) {
            if (!root) {
                return out;
            }
            try {
                if (root.nodeType === Node.DOCUMENT_NODE || root.nodeType === Node.DOCUMENT_FRAGMENT_NODE) {
                    const direct = root.getElementById && root.getElementById(CAPTCHA_COMPONENT_ID);
                    if (direct) {
                        out.push(direct);
                    }
                    if (root.querySelectorAll) {
                        out.push(...root.querySelectorAll(`#${CAPTCHA_COMPONENT_ID}`));
                    }
                } else if (root.nodeType === Node.ELEMENT_NODE) {
                    if (root.id === CAPTCHA_COMPONENT_ID) {
                        out.push(root);
                    }
                    if (root.querySelectorAll) {
                        out.push(...root.querySelectorAll(`#${CAPTCHA_COMPONENT_ID}`));
                    }
                }
            } catch (_) { }

            try {
                const elements = root.querySelectorAll ? Array.from(root.querySelectorAll('*')) : [];
                for (const element of elements) {
                    if (element.shadowRoot) {
                        collectCaptchaComponents(element.shadowRoot, out);
                    }
                }
            } catch (_) { }
            return out;
        }

        function clearSecurityChallenge() {
            installStyle();
            let removed = 0;

            const captchaComponents = [...new Set(collectCaptchaComponents(document, []))];
            for (const component of captchaComponents) {
                removed += removeNode(component);
            }

            const iframes = Array.from(document.querySelectorAll('iframe'));
            for (const iframe of iframes) {
                const signature = [
                    iframe.getAttribute('src'),
                    iframe.getAttribute('title'),
                    iframe.getAttribute('name'),
                    iframe.getAttribute('aria-label')
                ].map((value) => String(value || '')).join(' ');
                if (CHALLENGE_IFRAME_RE.test(signature)) {
                    removed += removeNode(findChallengeContainer(iframe) || iframe);
                }
            }

            const candidates = Array.from(document.querySelectorAll([
                '[role="dialog"]',
                '[aria-modal="true"]',
                '[class*="modal" i]',
                '[class*="overlay" i]',
                '[class*="challenge" i]',
                '[class*="popup" i]',
                '[id*="challenge" i]',
                '[data-testid*="challenge" i]'
            ].join(',')));
            for (const candidate of candidates) {
                if (TEXT_RE.test(String(candidate.textContent || ''))) {
                    removed += removeNode(findChallengeContainer(candidate) || candidate);
                }
            }

            if (document.body) {
                const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
                const matchedTextNodes = [];
                while (matchedTextNodes.length < 12) {
                    const next = walker.nextNode();
                    if (!next) break;
                    if (TEXT_RE.test(String(next.nodeValue || ''))) {
                        matchedTextNodes.push(next);
                    }
                }
                for (const textNode of matchedTextNodes) {
                    removed += removeNode(findChallengeContainer(textNode));
                }
            }

            if (removed > 0) {
                try {
                    document.documentElement.style.removeProperty('overflow');
                    document.body && document.body.style.removeProperty('overflow');
                } catch (_) { }
            }
            return { removed };
        }

        window.__pplusClearSecurityChallenge = clearSecurityChallenge;

        let scheduled = false;
        const scheduleClear = () => {
            if (scheduled) return;
            scheduled = true;
            window.requestAnimationFrame(() => {
                scheduled = false;
                clearSecurityChallenge();
            });
        };

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', scheduleClear, { once: true });
        } else {
            scheduleClear();
        }
        try {
            new MutationObserver(scheduleClear).observe(document.documentElement, {
                childList: true,
                subtree: true,
                attributes: true,
                attributeFilter: ['src', 'class', 'style', 'role', 'aria-label', 'aria-modal', 'data-testid']
            });
        } catch (_) { }
        window.setInterval(clearSecurityChallenge, 1000);
    });

    let page = null;
    let stopInactivityWatcher = null;
    let activePhoneAssetId = Number(process.env.PHONE_ASSET_ID || 0) || 0;
    const phoneSwitchExcludedAssetIds = new Set(
        String(process.env.PHONE_EXCLUDED_ASSET_IDS || '')
            .split(',')
            .map((id) => Number(String(id || '').trim()))
            .filter((id) => Number.isInteger(id) && id > 0)
    );
    if (activePhoneAssetId) {
        phoneSwitchExcludedAssetIds.add(activePhoneAssetId);
    }
    const childReservedPhoneAssetIds = new Set();

    try {
        // --- Phase 0: Payment browser network check ---
        if (paymentNetworkMode === 'proxy' && !proxyConfig) {
            throw new Error(`${PAYMENT_PROXY_SESSION_BAD_MARKER}: 支付网络模式已选择代理，但支付代理地址为空`);
        }
        const expectedPaymentCountry = String(process.env.REQUIRE_PAYMENT_PROXY_COUNTRY || process.env.PAYMENT_PROXY_EXPECT_COUNTRY || '')
            .trim()
            .toUpperCase();
        const paymentEgress = await assertPaymentBrowserEgress(context, paymentNetworkMode, expectedPaymentCountry);
        currentPaymentContext = {
            paymentNetwork: paymentNetworkMode,
            paymentEgressCountry: String(paymentEgress?.countryCode || '').trim().toUpperCase(),
            paymentEgressRegion: String(paymentEgress?.region || '').trim(),
            paymentEgressCity: String(paymentEgress?.city || '').trim(),
            billingCountry: String(CONFIG.billing.country || '').trim().toUpperCase(),
            checkoutBillingCountry: String(CONFIG.checkoutBilling.country || '').trim().toUpperCase()
        };
        console.log(buildPaymentContextLog(currentPaymentContext));
        console.log(
            `🧭 [诊断] 支付上下文: 支付网络=${currentPaymentContext.paymentNetwork} `
            + `出口国家=${currentPaymentContext.paymentEgressCountry || 'unknown'} `
            + `账单国家=${currentPaymentContext.billingCountry || 'unknown'} `
            + `checkout账单国家=${currentPaymentContext.checkoutBillingCountry || 'unknown'}`
        );

        if (CONFIG.prebuiltPayPalUrl) {
            console.log("🔗 [系统] 沿用注册阶段预生成的支付链接（无需重新调用 API）。");
            paypalUrl = CONFIG.prebuiltPayPalUrl;
        } else if (CONFIG.requirePrebuiltPayPalUrl) {
            throw new Error('注册阶段未拿到预生成支付链接，已禁止激活阶段重新生成支付链接');
        } else {
            const checkout = await createCheckoutLink({
                token: CONFIG.chatgptToken,
                orderProxy: CONFIG.orderProxy,
                expectedCountry: CONFIG.orderProxyExpectedCountry,
                billing: CONFIG.checkoutBilling,
                paymentBillingCountry: CONFIG.billing.country,
                source: 'activation_rebuild',
                checkoutLinkKind: process.env.CHECKOUT_LINK_KIND || process.env.PPLUS_CHECKOUT_LINK_KIND || '',
                userAgent: realUserAgent,
                extraHTTPHeaders: contextOptions.extraHTTPHeaders,
                logger: console,
                logPrefix: '[系统][长链]'
            });
            paypalUrl = checkout.checkoutUrl;
        }

        await preflightPayPalNetwork(context, paymentNetworkMode);

        // --- Phase 2: Automation Setup ---
        page = await context.newPage();
        page.on('close', () => {
            console.warn(`⚠️ [系统] 当前页面已关闭，关闭前最后 URL: ${sanitizeUrlForLog(page.url())}`);
        });

        const shouldBlankSecurityChallengeRequest = (requestUrl) => {
            const raw = String(requestUrl || '');
            const lower = raw.toLowerCase();
            try {
                const host = new URL(raw).hostname.toLowerCase();
                if (/paypal|paypalobjects|hcaptcha|recaptcha|geetest|arkoselabs/.test(host)) {
                    return false;
                }
            } catch (_) { }
            return lower.includes('/auth/validatecaptcha')
                || lower.includes('security-challenge')
                || lower.includes('security_challenge')
                || lower.includes('challenge-platform');
        };

        await page.route('**/*', async route => {
            const requestUrl = route.request().url();
            if (!shouldBlankSecurityChallengeRequest(requestUrl)) {
                return route.continue();
            }

            console.warn(`🧹 [风控] 已屏蔽 Security Challenge 请求: ${requestUrl.slice(0, 160)}`);
            return route.fulfill({
                status: 204,
                contentType: 'text/html',
                body: ''
            });
        });

        const clearSecurityChallengePopup = async ({ quiet = false } = {}) => {
            if (!page || page.isClosed()) {
                return false;
            }
            const result = await page.evaluate(() => {
                if (typeof window.__pplusClearSecurityChallenge === 'function') {
                    return window.__pplusClearSecurityChallenge();
                }
                return { removed: 0 };
            }).catch(() => ({ removed: 0 }));
            const removed = Number(result && result.removed || 0);
            if (removed > 0 && !quiet) {
                console.warn(`🧹 [风控] 已移除 Security Challenge 弹窗/遮罩 (${removed})。`);
            }
            return removed > 0;
        };

        // 已禁用「无动静自动截图」（用户要求）。失败时仍由各 catch 分支主动截图诊断。
        stopInactivityWatcher = () => { /* noop */ };
        if (false) {
            const inactivityMs = 30000;
            const maxCapturesPerStall = 3;
            let timer = null;
            let isCapturing = false;
            let captureCount = 0;
            let lastObservedUrl = '';

            const isMeaningfulUrlChange = () => {
                if (!page || page.isClosed()) {
                    return false;
                }
                const currentUrl = page.url();
                if (currentUrl && currentUrl !== lastObservedUrl) {
                    lastObservedUrl = currentUrl;
                    captureCount = 0;
                    return true;
                }
                return false;
            };

            const schedule = () => {
                if (timer) {
                    clearTimeout(timer);
                }
                timer = setTimeout(async () => {
                    if (!page || page.isClosed() || isCapturing) {
                        return;
                    }
                    isCapturing = true;
                    try {
                        await captureDebugScreenshot(context, page, 'inactive', '30秒无动静自动截图');
                        captureCount += 1;
                        const stuckUrl = page.url();
                        if (captureCount >= maxCapturesPerStall) {
                            console.error(`❌ [系统] 页面疑似卡死：${captureCount * 30} 秒无有效进展 (URL: ${stuckUrl})`);
                            await page.close().catch(() => { });
                            return;
                        }
                    } catch (e) {
                        console.warn(`⚠️ [系统] 自动截图失败: ${e.message}`);
                    } finally {
                        isCapturing = false;
                        if (page && !page.isClosed()) {
                            schedule();
                        }
                    }
                }, inactivityMs);
            };

            const onActivity = () => {
                if (isMeaningfulUrlChange()) {
                    schedule();
                }
            };

            page.on('load', onActivity);
            page.on('domcontentloaded', onActivity);
            page.on('framenavigated', onActivity);
            page.on('close', () => {
                if (timer) {
                    clearTimeout(timer);
                    timer = null;
                }
            });

            schedule();

            return () => {
                if (timer) {
                    clearTimeout(timer);
                    timer = null;
                }
                page.off('load', onActivity);
                page.off('domcontentloaded', onActivity);
                page.off('framenavigated', onActivity);
            };
        }

        const collectChallengeFrameDescriptors = async () => {
            const urls = [];
            for (const frame of [page, ...page.frames()]) {
                const url = frame.url() || '';
                if (/hcaptcha|turnstile|recaptcha|captcha|challenge|datadome|geo\.ddc\.paypal/i.test(url)) {
                    urls.push(url);
                }
            }
            const domIframes = await page.locator('iframe').evaluateAll((nodes) => nodes.map((node) => {
                const src = node.getAttribute('src') || '';
                const title = node.getAttribute('title') || '';
                return `${title} ${src}`.trim();
            })).catch(() => []);
            for (const value of domIframes) {
                if (/hcaptcha|turnstile|recaptcha|captcha|challenge|datadome|geo\.ddc\.paypal/i.test(value)) {
                    urls.push(value);
                }
            }
            return [...new Set(urls)];
        };

        const isPayPalDataDomeChallenge = (items) => items.some((url) =>
            /geo\.ddc\.paypal\.com|datadome|YWRzZGRjYXB0Y2hh=1/i.test(String(url || ''))
        );

        const hasPayPalDataDomeChallenge = async () => {
            const descriptors = await collectChallengeFrameDescriptors();
            return {
                matched: isPayPalDataDomeChallenge(descriptors),
                descriptors
            };
        };

        const solveSlider = async (options = {}) => {
            const BUTTON_SELECTORS = [
                "button:has-text('Confirm')",
                "button:has-text('确认您是真人')",
                "button:has-text(\"I'm not a robot\")",
                "button:has-text('Verify')",
                "div.ctp-checkbox-container",
                "#challenge-stage",
                "#checkbox",
                "[role='checkbox']"
            ];
            const SLIDER_SELECTORS = [
                "#captcha__frame__bottom .slider",
                "#captcha__frame__bottom .sliderIcon",
                ".sliderContainer .slider",
                ".sliderContainer .sliderIcon",
                ".slider",
                ".sliderIcon",
                "[class*='slider']",
                "[class*='Slider']",
                "[data-testid*='slider']",
                ".geetest_slider_button",
                ".nc_iconfont.btn_slide",
                ".nc_slider",
                "#nc_1_n1z",
                "#challenge-container",
                "[aria-label*='slider' i]",
                "[aria-label*='滑块']",
                "[role='slider']",
                "div:has-text('拖动滑块')",
                "div:has-text('Drag the slider')",
                "p:has-text('Move the slider all the way to the right')"
            ];
            const SOFT_WAIT_MS = Number(options.softWaitMs || 2500);
            const quietNoChallenge = Boolean(options.quietNoChallenge);

            const collectFrames = () => [page, ...page.frames()];
            const collectChallengeIframes = collectChallengeFrameDescriptors;
            const isInvisibleHcaptcha = (items) => items.some((url) =>
                /hcaptcha/i.test(url)
                && /(checkbox-invisible|hcaptchapassive|size=invisible|frame=challenge)/i.test(url)
            );
            const logCaptchaState = (key, message, level = 'log', intervalMs = 12000) => {
                const now = Date.now();
                page._captchaLogTimes = page._captchaLogTimes || {};
                if (now - (page._captchaLogTimes[key] || 0) < intervalMs) {
                    return;
                }
                page._captchaLogTimes[key] = now;
                console[level](message);
            };

            const tryFindFirstVisible = async (selectors) => {
                const deadline = Date.now() + SOFT_WAIT_MS;
                while (Date.now() < deadline) {
                    for (const frame of collectFrames()) {
                        for (const sel of selectors) {
                            try {
                                const loc = frame.locator(sel).first();
                                if (await loc.isVisible({ timeout: 250 })) {
                                    return { frame, selector: sel, locator: loc };
                                }
                            } catch (_) { }
                        }
                    }
                    await page.waitForTimeout(400);
                }
                return null;
            };

            try {
                await clearSecurityChallengePopup({ quiet: true });
                const initialChallengeIframes = await collectChallengeIframes();
                if (isPayPalDataDomeChallenge(initialChallengeIframes)) {
                    page._lastSecurityChallengeType = 'datadome-captcha';
                    logCaptchaState(
                        'datadome-captcha',
                        `🧩 [风控] 检测到 PayPal DataDome challenge，当前支付环境需要冷却后重试: ${initialChallengeIframes.join(' | ')}`,
                        'warn'
                    );
                    return false;
                }
                if (isInvisibleHcaptcha(initialChallengeIframes)) {
                    page._lastSecurityChallengeType = 'hcaptcha-invisible';
                    logCaptchaState(
                        'hcaptcha-invisible',
                        '🧩 [风控] 检测到 hCaptcha invisible/passive iframe，等待 PayPal 风控放行...',
                        'warn'
                    );
                }

                // 1) 简单点击型验证（Turnstile/hCaptcha 复选框、Confirm 按钮）
                const btnHit = await tryFindFirstVisible(BUTTON_SELECTORS);
                if (btnHit) {
                    console.log(`🧩 [风控] 检测到验证按钮: ${btnHit.selector}`);
                    try {
                        const box = await btnHit.locator.boundingBox();
                        if (box) {
                            await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
                        } else {
                            await btnHit.locator.click({ timeout: 2000 }).catch(() => { });
                        }
                        await page.waitForTimeout(3000);
                        console.log("✅ [风控] 验证按钮点击完成。");
                        return true;
                    } catch (e) {
                        console.warn(`⚠️ [风控] 验证按钮点击失败: ${e.message}`);
                    }
                }

                // 2) 滑块拖动
                const sliderHit = await tryFindFirstVisible(SLIDER_SELECTORS);
                if (sliderHit) {
                    const { frame, selector, locator: slider } = sliderHit;
                    console.log(`🧩 [风控] 检测到滑块: ${selector}`);
                    const box = await slider.boundingBox();
                    if (!box) {
                        console.warn(`⚠️ [风控] 滑块命中但拿不到 boundingBox，跳过。`);
                        return false;
                    }

                    const container = frame
                        .locator("#captcha__frame__bottom .sliderContainer, .sliderContainer, [class*='slider-container'], [class*='SliderContainer'], .geetest_slider, .nc_scale")
                        .first();
                    const cBox = (await container.isVisible({ timeout: 200 }).catch(() => false))
                        ? await container.boundingBox().catch(() => null)
                        : null;
                    // PayPal 滑块需要拖到容器最右端，距离 = 容器宽 - 滑块宽（再加少量富余确保贴右边）
                    const distance = cBox ? Math.max(0, cBox.width - box.width + 6) : 310;

                    const startX = box.x + box.width / 2;
                    const startY = box.y + box.height / 2;

                    await page.mouse.move(startX, startY);
                    await page.mouse.down();
                    await page.waitForTimeout(400);

                    const steps = 25;
                    for (let i = 1; i <= steps; i += 1) {
                        const t = i / steps;
                        const ease = 1 - Math.pow(1 - t, 3); // EaseOutCubic
                        await page.mouse.move(startX + distance * ease, startY + (Math.random() * 6 - 3));
                        await page.waitForTimeout(Math.random() * 15 + 10);
                    }

                    await page.mouse.move(startX + distance + 5, startY + (Math.random() * 4 - 2));
                    await page.waitForTimeout(800);
                    await page.mouse.up();
                    console.log("✅ [风控] 滑块验证处理成功。");
                    await page.waitForTimeout(2500);
                    await checkCriticalErrors();
                    return true;
                }

                // 3) 没有命中：把页面上常见挑战 iframe 列出来便于排查
                const knownIframeMatches = await collectChallengeIframes();
                if (knownIframeMatches.length) {
                    if (isPayPalDataDomeChallenge(knownIframeMatches)) {
                        page._lastSecurityChallengeType = 'datadome-captcha';
                        logCaptchaState(
                            'datadome-captcha-wait',
                            `🧩 [风控] PayPal DataDome challenge 已下发，快速退出等待父进程切换付款环境: ${knownIframeMatches.join(' | ')}`,
                            'warn'
                        );
                    } else if (isInvisibleHcaptcha(knownIframeMatches)) {
                        page._lastSecurityChallengeType = 'hcaptcha-invisible';
                        logCaptchaState(
                            'hcaptcha-invisible-wait',
                            `🧩 [风控] hCaptcha invisible/passive 已下发，但没有可点击控件，继续等待放行: ${knownIframeMatches.join(' | ')}`,
                            'warn'
                        );
                    } else {
                        page._lastSecurityChallengeType = 'unknown-challenge';
                        logCaptchaState(
                            'unknown-challenge',
                            `🧩 [风控] 检测到挑战 iframe 但未识别可拖动滑块: ${knownIframeMatches.join(' | ')}`,
                            'warn'
                        );
                    }
                } else if (!quietNoChallenge) {
                    page._lastSecurityChallengeType = '';
                    console.log("🧩 [风控] 未检测到滑块/验证按钮（PayPal 未下发挑战）。");
                }
            } catch (e) {
                console.warn(`⚠️ [风控] solveSlider 异常: ${e.message}`);
            }
            return false;
        };

        /**
         * Continuous monitoring for security challenges
         */
        /**
         * Fetches the 6-digit SMS code from the API
         */
        const buildSmsApiUrl = () => {
            const smsSource = String(CONFIG.billing.smsKey || '').trim();
            if (!smsSource) {
                throw new Error('短信验证码异常：未配置 SMS_API_KEY 或取码 URL');
            }
            return /^https?:\/\//i.test(smsSource)
                ? smsSource
                : `http://a.62-us.com/api/get_sms?key=${encodeURIComponent(smsSource)}`;
        };

        const fetchSmsApiText = async (timeoutMs = 15000) => {
            const response = await context.request.get(buildSmsApiUrl(), { timeout: timeoutMs });
            const text = await response.text().catch(() => '');
            return { response, text };
        };

        const primeSmsKnownCodes = async (knownCodes) => {
            const targetSet = knownCodes
                && typeof knownCodes.has === 'function'
                && typeof knownCodes.add === 'function'
                ? knownCodes
                : null;
            if (!targetSet) return 0;
            try {
                const { response, text } = await fetchSmsApiText(6000);
                if (!response.ok()) {
                    smsDebugWarn(`⚠️ [短信] 发送前旧码基线读取失败 HTTP ${response.status()}`);
                    return 0;
                }
                const items = extractSmsApiCodeItems(text);
                for (const item of items) {
                    if (item.code) targetSet.add(String(item.code));
                }
                if (items.length) {
                    smsDebugLog(`📨 [短信] 发送前已记录 ${items.length} 个旧码基线，后续等待新码。`);
                }
                return items.length;
            } catch (error) {
                smsDebugWarn(`⚠️ [短信] 发送前旧码基线读取异常: ${error.message || error}`);
                return 0;
            }
        };

        const getSMSCode = async (options = {}) => {
            console.log("📨 [短信] 正在等待新验证码...");
            const timeout = typeof options === 'number'
                ? options
                : Math.max(30000, Number(options.timeout || process.env.PAYPAL_SMS_CODE_TIMEOUT_MS || 120000) || 120000);
            const start = Date.now();
            const notBeforeMs = typeof options === 'object'
                ? Math.max(0, Number(options.notBeforeMs || start) || start)
                : start;
            const seenCodes = options.seenCodes
                && typeof options.seenCodes.has === 'function'
                && typeof options.seenCodes.add === 'function'
                ? options.seenCodes
                : new Set(Array.isArray(options.seenCodes) ? options.seenCodes.map(String) : []);
            let consecutiveNoCode = 0;
            let consecutiveApiFailures = 0;
            let staleOrKnownHits = 0;
            let lastKnownReuseCode = '';
            let repeatedKnownReuseHits = 0;
            const apiFailureLimit = 3;
            const knownCodeReuseGraceMs = Math.max(5000, Number(process.env.PAYPAL_SMS_KNOWN_CODE_REUSE_GRACE_MS || 12000) || 12000);
            const knownCodeReuseHitLimit = Math.max(2, Number(process.env.PAYPAL_SMS_KNOWN_CODE_REUSE_HITS || 3) || 3);

            while (Date.now() - start < timeout) {
                try {
                    const { response, text } = await fetchSmsApiText(15000);
                    if (!response.ok()) {
                        const status = response.status();
                        const smsApiState = classifySmsApiResponseText(text);
                        if (status === 422 && smsApiState.kind !== 'fatal') {
                            consecutiveApiFailures = 0;
                            consecutiveNoCode += 1;
                            smsDebugWarn(`⚠️ [短信] 接码接口 HTTP 422，按“暂未出码”处理并继续等待: ${String(smsApiState.message || text).slice(0, 200)}`);
                            await page.waitForTimeout(5000);
                            continue;
                        }
                        consecutiveApiFailures += 1;
                        console.error(`[-] [短信] API HTTP异常 ${status} (${consecutiveApiFailures}/${apiFailureLimit}): ${text.slice(0, 200)}`);
                        if (consecutiveApiFailures >= apiFailureLimit) {
                            throw new Error(`短信API连接失败：HTTP ${status}`);
                        }
                        await page.waitForTimeout(5000);
                        continue;
                    }

                    consecutiveApiFailures = 0;
                    smsDebugLog(`   [短信] 接口返回: ${text}`);

                    const smsApiState = classifySmsApiResponseText(text);
                    if (smsApiState.kind === 'fatal') {
                        throw createLogOnlyActivationError(
                            ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL,
                            `短信取码服务返回致命错误：${smsApiState.message || text.slice(0, 160)}`,
                            { stage: 'paypal_sms_provider' }
                        );
                    }

                    const selectedCode = selectFreshSmsApiCode(text, {
                        notBeforeMs,
                        knownCodes: seenCodes
                    });
                    if (selectedCode.code) {
                        seenCodes.add(selectedCode.code);
                        const waited = Math.max(0, Math.floor((Date.now() - notBeforeMs) / 1000));
                        console.log(`✅ [短信] 新验证码已收到 waited=${waited}s`);
                        smsDebugLog(`✅ [短信] 验证码提取成功: ${selectedCode.code}`);
                        return selectedCode.code;
                    }
                    if (selectedCode.staleCount || selectedCode.knownCount) {
                        staleOrKnownHits += 1;
                        if (selectedCode.knownCode) {
                            repeatedKnownReuseHits = selectedCode.knownCode === lastKnownReuseCode
                                ? repeatedKnownReuseHits + 1
                                : 1;
                            lastKnownReuseCode = selectedCode.knownCode;
                            const waitedMs = Date.now() - notBeforeMs;
                            if (waitedMs >= knownCodeReuseGraceMs && repeatedKnownReuseHits >= knownCodeReuseHitLimit) {
                                console.warn(
                                    `⚠️ [短信] Resend 后短信接口持续返回同一已见验证码，按 PayPal 复用验证码处理 `
                                    + `waited=${Math.floor(waitedMs / 1000)}s hits=${repeatedKnownReuseHits}`
                                );
                                smsDebugLog(`⚠️ [短信] 复用验证码明细 code=${selectedCode.knownCode}`);
                                return selectedCode.knownCode;
                            }
                        }
                        if (staleOrKnownHits === 1 || staleOrKnownHits % 6 === 0) {
                            const waited = Math.floor((Date.now() - notBeforeMs) / 1000);
                            smsDebugLog(
                                `   [短信] 接口仍是旧码/已见码，继续等待新码 `
                                + `waited=${waited}s stale=${selectedCode.staleCount} known=${selectedCode.knownCount}`
                                + `${selectedCode.knownCode ? ` reuseHits=${repeatedKnownReuseHits}` : ''}`
                            );
                        }
                        await page.waitForTimeout(5000);
                        continue;
                    }

                    if (smsApiState.kind === 'no_code') {
                        consecutiveNoCode += 1;
                        if (consecutiveNoCode === 1 || consecutiveNoCode % 6 === 0) {
                            const waited = Math.floor((Date.now() - notBeforeMs) / 1000);
                            smsDebugLog(`   [短信] 暂无本轮验证码，继续等待 waited=${waited}s noCode=${consecutiveNoCode}`);
                        }
                    } else {
                        consecutiveNoCode = 0;
                    }
                } catch (e) {
                    const message = String(e.message || '');
                    if (e.code
                        || message.includes('PAYPAL_SMS_PROVIDER_FATAL')
                        || message.includes('短信验证码超时')
                        || message.includes('该手机号无验证码')
                        || message.includes('短信API连接失败')) {
                        throw e;
                    }
                    consecutiveApiFailures += 1;
                    console.error(`[-] [短信] 接口请求异常 (${consecutiveApiFailures}/${apiFailureLimit}): ${message}`);
                    if (consecutiveApiFailures >= apiFailureLimit) {
                        throw new Error(`短信API连接失败：连续 ${consecutiveApiFailures} 次无法连接取码接口 (${message})`);
                    }
                }
                await page.waitForTimeout(5000); // Poll every 5s
            }
            throw new Error('短信验证码超时/该手机号无验证码');
        };

        const SMS_CODE_INPUT_SELECTORS = [
            'input#otc_code',
            'input[name="otc_code"]',
            'input[autocomplete="one-time-code"]',
            'input[name*="otp" i]',
            'input[id*="otp" i]',
            'input[name*="code" i]',
            'input[id*="code" i]',
            'input[aria-label*="code" i]',
            'input[placeholder*="code" i]',
            'input[aria-label*="security" i]',
            'input[placeholder*="security" i]'
        ];

        const collectPayPalFrames = () => [page, ...page.frames()];

        const clickPayPalSmsSendCodeIfPresent = async (options = {}) => {
            const selectors = [
                "button:has-text('Send code')",
                "button:has-text('Send Code')",
                "button:has-text('Text me')",
                "button:has-text('Text Me')",
                "button:has-text('Resend')",
                "button:has-text('Send again')",
                "button:has-text('Send Again')",
                "button:has-text('Get a new code')",
                "button:has-text('Get new code')",
                "a:has-text('Resend')",
                "a:has-text('Send again')",
                "a:has-text('Get a new code')",
                "a:has-text('Get new code')",
                "[role='button']:has-text('Send code')",
                "[role='button']:has-text('Text me')",
                "[role='button']:has-text('Resend')",
                "[role='button']:has-text('Send again')",
                "[role='button']:has-text('Get a new code')",
                "[role='button']:has-text('Get new code')"
            ];
            for (const frame of collectPayPalFrames()) {
                for (const selector of selectors) {
                    const locator = frame.locator(selector).first();
                    const visible = await locator.isVisible({ timeout: 500 }).catch(() => false);
                    if (!visible) {
                        continue;
                    }
                    const disabled = await locator.evaluate((node) => (
                        Boolean(node.disabled)
                        || node.getAttribute('aria-disabled') === 'true'
                    )).catch(() => false);
                    if (disabled) {
                        continue;
                    }
                    let baselineCount = 0;
                    if (typeof options.beforeClick === 'function') {
                        baselineCount = await options.beforeClick();
                    }
                    await locator.click({ force: true });
                    const sentAt = Date.now();
                    console.log(`📨 [短信] 已请求 PayPal 短信验证码${baselineCount ? `，已忽略发送前旧码 ${baselineCount} 个` : ''}`);
                    smsDebugLog(`📨 [短信] 已点击 PayPal 发送/重发验证码按钮 selector=${selector}`);
                    await page.waitForTimeout(1000);
                    return sentAt;
                }
            }
            return 0;
        };

        const findVisibleInFrames = async (selectors) => {
            for (const frame of collectPayPalFrames()) {
                for (const selector of selectors) {
                    const candidates = frame.locator(selector);
                    const count = await candidates.count().catch(() => 0);
                    for (let index = 0; index < count; index += 1) {
                        const locator = candidates.nth(index);
                        if (!await locator.isVisible({ timeout: 250 }).catch(() => false)) {
                            continue;
                        }
                        const meta = await getInputMeta(locator);
                        const haystack = [
                            meta.id,
                            meta.name,
                            meta.autocomplete,
                            meta.inputMode,
                            meta.ariaLabel,
                            meta.placeholder
                        ].join(' ').toLowerCase();
                        const value = await locator.inputValue().catch(() => '');
                        if (meta.disabled
                            || meta.readOnly
                            || /@/.test(String(value || ''))
                            || /email|card|name|address|city|state|zip|postal|cvv|expiration|password|电子邮件|郵件|メール/.test(haystack)) {
                            continue;
                        }
                        return locator;
                    }
                }
            }
            return null;
        };

        const readVisibleTextFromFrames = async () => {
            const chunks = [];
            for (const frame of collectPayPalFrames()) {
                const text = await frame.locator('body').innerText({ timeout: 800 }).catch(() => '');
                if (text) chunks.push(text);
            }
            return chunks.join('\n');
        };

        const getPayPalSmsResendRequiredSnippetFromFrames = async () => (
            getPayPalSmsResendRequiredSnippet(await readVisibleTextFromFrames())
        );

        const isSmsVerificationPage = async () => {
            if (await findVisibleInFrames(SMS_CODE_INPUT_SELECTORS)) {
                return true;
            }

            const visibleText = await readVisibleTextFromFrames();
            if (isPayPalSmsResendRequiredText(visibleText)) {
                return true;
            }
            if (!/(security code|verification code|enter.{0,20}code|texted|sent.{0,20}code|短信验证码|验证码)/i.test(visibleText)) {
                return false;
            }

            return (await findSplitSmsInputs()).length >= 4;
        };

        const getInputMeta = async (locator) => locator.evaluate((node) => ({
            id: node.id || '',
            name: node.getAttribute('name') || '',
            type: node.getAttribute('type') || '',
            autocomplete: node.getAttribute('autocomplete') || '',
            inputMode: node.getAttribute('inputmode') || '',
            ariaLabel: node.getAttribute('aria-label') || '',
            placeholder: node.getAttribute('placeholder') || '',
            maxLength: Number(node.maxLength || -1),
            disabled: Boolean(node.disabled),
            readOnly: Boolean(node.readOnly)
        })).catch(() => ({}));

        const findPayPalSmsModalRoots = async (frame) => {
            const markerPrefix = `pplus-sms-modal-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
            const ids = await frame.evaluate((prefix) => {
                const textPattern = /(enter your code|we sent a 6-digit code|security code|verification code|sorry.{0,80}something went wrong|get.{0,30}(?:a\s+)?new.{0,20}code|resend|send again|短信验证码|验证码)/i;
                const roots = [];
                const elements = Array.from(document.querySelectorAll([
                    '[role="dialog"]',
                    '[aria-modal="true"]',
                    'div',
                    'section',
                    'form'
                ].join(',')));
                const isVisible = (el) => {
                    const rect = el.getBoundingClientRect();
                    const style = window.getComputedStyle(el);
                    return rect.width >= 180
                        && rect.height >= 100
                        && style.display !== 'none'
                        && style.visibility !== 'hidden'
                        && Number(style.opacity || 1) !== 0;
                };
                const visibleInputCount = (el) => Array.from(el.querySelectorAll('input')).filter((input) => {
                    const rect = input.getBoundingClientRect();
                    const style = window.getComputedStyle(input);
                    return rect.width > 0
                        && rect.height > 0
                        && style.display !== 'none'
                        && style.visibility !== 'hidden'
                        && Number(style.opacity || 1) !== 0
                        && !input.disabled
                        && !input.readOnly;
                }).length;

                for (const el of elements) {
                    if (!isVisible(el)) continue;
                    const text = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
                    if (!textPattern.test(text)) continue;
                    const inputCount = visibleInputCount(el);
                    if (inputCount < 1) continue;
                    const rect = el.getBoundingClientRect();
                    const id = `${prefix}-${roots.length}`;
                    el.setAttribute('data-pplus-sms-modal-root', id);
                    roots.push({
                        id,
                        area: rect.width * rect.height,
                        inputCount,
                        roleBoost: el.getAttribute('role') === 'dialog' || el.getAttribute('aria-modal') === 'true' ? 0 : 1
                    });
                }

                return roots
                    .sort((a, b) => a.roleBoost - b.roleBoost || a.area - b.area || b.inputCount - a.inputCount)
                    .slice(0, 4)
                    .map((item) => item.id);
            }, markerPrefix).catch(() => []);

            return ids.map((id) => frame.locator(`[data-pplus-sms-modal-root="${id}"]`));
        };

        const findSplitSmsInputs = async () => {
            for (const frame of collectPayPalFrames()) {
                const modalRoots = await findPayPalSmsModalRoots(frame);
                for (const root of modalRoots) {
                    const inputs = root.locator('input');
                    const count = await inputs.count().catch(() => 0);
                    const candidates = [];
                    for (let i = 0; i < count; i += 1) {
                        const locator = inputs.nth(i);
                        if (!await locator.isVisible({ timeout: 200 }).catch(() => false)) {
                            continue;
                        }
                        const meta = await getInputMeta(locator);
                        if (meta.disabled || meta.readOnly) {
                            continue;
                        }
                        const haystack = [
                            meta.id,
                            meta.name,
                            meta.autocomplete,
                            meta.inputMode,
                            meta.ariaLabel,
                            meta.placeholder
                        ].join(' ').toLowerCase();
                        const value = String(await locator.inputValue().catch(() => '') || '');
                        const textLike = !meta.type || /^(text|tel|number|password)$/i.test(meta.type);
                        const numericLike = meta.inputMode === 'numeric'
                            || meta.maxLength === 1
                            || /otp|otc|code|pin|security|verification|one-time/.test(haystack)
                            || value.replace(/\D/g, '').length <= 1;
                        const looksLikeCodeBox = textLike
                            && numericLike
                            && !/@/.test(value)
                            && !/email|card|name|address|city|state|zip|postal|cvv|expiration|password|电子邮件|郵件|メール/.test(haystack);
                        if (looksLikeCodeBox) {
                            candidates.push(locator);
                        }
                    }
                    if (candidates.length >= 4) {
                        smsDebugLog(`🔎 [短信] 已在 PayPal 短信弹窗内锁定 ${candidates.length} 个验证码输入格。`);
                        return candidates.slice(0, 6);
                    }
                }
            }
            return [];
        };

        const fillSmsCodeReliably = async (code, options = {}) => {
            const normalizedCode = String(code || '').replace(/\D/g, '').slice(0, 6);
            if (normalizedCode.length !== 6) {
                throw new Error(`短信验证码格式异常：${code}`);
            }
            const smsFinalSubmitBtn = options.finalSubmitBtn || null;
            const isSmsAlreadyAccepted = async () => {
                if (smsFinalSubmitBtn && await smsFinalSubmitBtn.isVisible({ timeout: 250 }).catch(() => false)) {
                    return true;
                }
                return !(await isPayPalSmsVerificationVisible().catch(() => true));
            };

            const runSmsInputStep = async (label, fn, timeoutMs) => {
                let timer = null;
                try {
                    return await Promise.race([
                        Promise.resolve().then(fn),
                        new Promise((_, reject) => {
                            timer = setTimeout(() => reject(new Error(`${label} timed out after ${timeoutMs}ms`)), timeoutMs);
                        })
                    ]);
                } finally {
                    if (timer) {
                        clearTimeout(timer);
                    }
                }
            };

            const readSplitInputState = async (locators) => {
                const values = [];
                for (const locator of locators.slice(0, normalizedCode.length)) {
                    values.push(String(await locator.inputValue({ timeout: 300 }).catch(() => '') || ''));
                }
                const cellDigits = values.map((value) => String(value || '').replace(/\D/g, ''));
                return {
                    values,
                    digits: cellDigits.join(''),
                    distributed: cellDigits.length >= normalizedCode.length
                        && cellDigits.slice(0, normalizedCode.length).every((value, index) => value === normalizedCode[index])
                };
            };

            const setSplitSmsCellValue = async (locator, digit) => locator.evaluate((node, value) => {
                const input = node;
                const descriptor = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
                input.focus();
                input.dispatchEvent(new KeyboardEvent('keydown', { key: value, bubbles: true, cancelable: true }));
                if (descriptor?.set) {
                    descriptor.set.call(input, value);
                } else {
                    input.value = value;
                }
                const inputEvent = typeof window.InputEvent === 'function'
                    ? new InputEvent('input', {
                        bubbles: true,
                        cancelable: true,
                        data: value,
                        inputType: 'insertText'
                    })
                    : new Event('input', { bubbles: true, cancelable: true });
                input.dispatchEvent(inputEvent);
                input.dispatchEvent(new KeyboardEvent('keyup', { key: value, bubbles: true, cancelable: true }));
                input.dispatchEvent(new Event('change', { bubbles: true }));
            }, digit, { timeout: 1000 });

            const clearSplitSmsInputs = async (locators) => {
                for (const locator of locators.slice(0, normalizedCode.length)) {
                    await runSmsInputStep('clear split SMS input', () => locator.evaluate((node) => {
                            const input = node;
                            const descriptor = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
                            input.focus();
                            if (descriptor?.set) {
                                descriptor.set.call(input, '');
                            } else {
                                input.value = '';
                            }
                            const inputEvent = typeof window.InputEvent === 'function'
                                ? new InputEvent('input', {
                                    bubbles: true,
                                    cancelable: true,
                                    data: null,
                                    inputType: 'deleteContentBackward'
                                })
                                : new Event('input', { bubbles: true, cancelable: true });
                            input.dispatchEvent(inputEvent);
                            input.dispatchEvent(new Event('change', { bubbles: true }));
                        }, undefined, { timeout: 800 }),
                        1000
                    ).catch(async () => {
                        await locator.fill('', { timeout: 500 }).catch(() => { });
                    });
                }
            };

            const pasteIntoFirstSplitSmsInput = async (firstInput, text) => {
                await firstInput.scrollIntoViewIfNeeded({ timeout: 1000 }).catch(() => { });
                await firstInput.click({ force: true, timeout: 2000 });
                await runSmsInputStep('first SMS input paste event', () => firstInput.evaluate((node, value) => {
                        const input = node;
                        input.focus();
                        let pasteEvent;
                        try {
                            const data = new DataTransfer();
                            data.setData('text/plain', value);
                            pasteEvent = new ClipboardEvent('paste', {
                                bubbles: true,
                                cancelable: true,
                                clipboardData: data
                            });
                        } catch (_) {
                            pasteEvent = new Event('paste', { bubbles: true, cancelable: true });
                            Object.defineProperty(pasteEvent, 'clipboardData', {
                                value: {
                                    getData: () => value,
                                    types: ['text/plain']
                                }
                            });
                        }
                        input.dispatchEvent(pasteEvent);
                    }, text, { timeout: 1200 }),
                    1500
                );
                await page.waitForTimeout(500);
            };

            const typeFullCodeFromFirstSplitSmsInput = async (firstInput, text) => {
                await firstInput.scrollIntoViewIfNeeded({ timeout: 1000 }).catch(() => { });
                await firstInput.click({ force: true, timeout: 2000 });
                await runSmsInputStep(
                    'first SMS input pressSequentially',
                    () => firstInput.pressSequentially(text, { delay: 35, timeout: 4500 }),
                    5000
                );
                await page.waitForTimeout(500);
            };

            const writeSplitSmsInputsViaDom = async (locators, text) => {
                for (let index = 0; index < normalizedCode.length; index += 1) {
                    await runSmsInputStep(
                        `split SMS input ${index + 1} DOM sync`,
                        () => setSplitSmsCellValue(locators[index], text[index]),
                        1200
                    ).catch(async (error) => {
                        smsDebugWarn(`⚠️ [短信] 第 ${index + 1} 个验证码格 DOM 同步超时/失败，改用 Playwright fill 兜底: ${error.message || error}`);
                        await runSmsInputStep(
                            `split SMS input ${index + 1} fill fallback`,
                            () => locators[index].fill(text[index], { timeout: 1000 }),
                            1200
                        );
                    });
                }
                await page.waitForTimeout(500);
            };

            for (let attempt = 1; attempt <= 3; attempt += 1) {
                if (await isSmsAlreadyAccepted()) {
                    smsDebugLog('✅ [短信] PayPal 短信弹窗已消失或最终确认按钮已出现，跳过继续填码。');
                    return true;
                }
                let splitInputs = await findSplitSmsInputs();
                if (splitInputs.length >= normalizedCode.length) {
                    smsDebugLog(`✍️ [短信] 检测到分格验证码输入框，定位第一个框粘贴整串验证码（attempt=${attempt}/3）...`);
                    await clearSplitSmsInputs(splitInputs);
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] 清空/聚焦验证码格后 PayPal 已进入下一步。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] PayPal 弹窗重渲染后最终确认按钮已出现，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] 清空验证码格后 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }

                    await pasteIntoFirstSplitSmsInput(splitInputs[0], normalizedCode);
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] 第一格粘贴后 PayPal 已进入最终确认页。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] 第一格粘贴后短信弹窗已消失，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] 第一格 paste 后 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }
                    let splitState = await readSplitInputState(splitInputs);
                    if (splitState.distributed) {
                        return true;
                    }

                    smsDebugWarn(`⚠️ [短信] 第一格 paste 后 PayPal 未分发到 6 格，实际格值: "${splitState.values.join('|')}"，改用第一格真实键盘事件输入整串验证码...`);
                    await clearSplitSmsInputs(splitInputs);
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] 准备真实键盘输入前 PayPal 已进入下一步。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] 真实键盘输入前短信弹窗已消失，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] 真实键盘输入前 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }
                    await typeFullCodeFromFirstSplitSmsInput(splitInputs[0], normalizedCode).catch((error) => {
                        smsDebugWarn(`⚠️ [短信] 第一格真实键盘输入整串验证码失败: ${error.message || error}`);
                    });
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] 第一格真实键盘输入后 PayPal 已进入最终确认页。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] 第一格真实键盘输入后短信弹窗已消失，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] 第一格真实键盘输入后 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }
                    splitState = await readSplitInputState(splitInputs);
                    if (splitState.distributed) {
                        return true;
                    }

                    smsDebugWarn(`⚠️ [短信] 第一格真实键盘输入后 6 格校验不一致，实际格值: "${splitState.values.join('|')}"，改用弹窗内 DOM 事件同步 6 格...`);
                    await clearSplitSmsInputs(splitInputs);
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] DOM 同步前 PayPal 已进入下一步。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] DOM 同步前短信弹窗已消失，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] DOM 同步前 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }
                    await writeSplitSmsInputsViaDom(splitInputs, normalizedCode);
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] DOM 同步后 PayPal 已进入最终确认页。');
                        return true;
                    }
                    splitInputs = await findSplitSmsInputs();
                    if (splitInputs.length < normalizedCode.length) {
                        if (await isSmsAlreadyAccepted()) {
                            smsDebugLog('✅ [短信] DOM 同步后短信弹窗已消失，视为短信已通过。');
                            return true;
                        }
                        smsDebugWarn('⚠️ [短信] DOM 同步后 PayPal 弹窗重新渲染，未能重新锁定 6 个输入格，准备重试...');
                        await page.waitForTimeout(500);
                        continue;
                    }
                    splitState = await readSplitInputState(splitInputs);
                    if (splitState.distributed) {
                        return true;
                    }
                    smsDebugWarn(`⚠️ [短信] 分格验证码填后校验不一致，实际格值: "${splitState.values.join('|')}"，准备重试，不回退到全页面输入框...`);
                    await page.waitForTimeout(500);
                    continue;
                }

                const singleInput = await findVisibleInFrames(SMS_CODE_INPUT_SELECTORS);
                if (singleInput) {
                    smsDebugLog(`✍️ [短信] 找到验证码输入框，正在写入（attempt=${attempt}/3）...`);
                    await humanFillInput(page, singleInput, normalizedCode, true, true);
                    const actual = await singleInput.inputValue().catch(() => '');
                    if (String(actual || '').replace(/\D/g, '') === normalizedCode) {
                        return true;
                    }
                    if (await isSmsAlreadyAccepted()) {
                        smsDebugLog('✅ [短信] 单输入框填码后 PayPal 已进入下一步。');
                        return true;
                    }
                    smsDebugWarn(`⚠️ [短信] 验证码填后校验不一致，实际值: "${actual}"，准备重试...`);
                }

                await page.waitForTimeout(1500);
            }

            const resendRequiredSnippet = await getPayPalSmsResendRequiredSnippetFromFrames();
            if (resendRequiredSnippet) {
                throw createLogOnlyActivationError(
                    ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED,
                    `PayPal 要求重新获取短信验证码：${resendRequiredSnippet}`,
                    { stage: 'paypal_sms_resend_required' }
                );
            }

            const screenshotPath = await captureDebugScreenshot(context, page, 'sms-code-input-missing', '短信验证码输入框未找到').catch(() => '');
            throw new Error(`短信验证码已收到，但未找到可填写的验证码输入框${screenshotPath ? `，截图: ${screenshotPath}` : ''}`);
        };

        const readVisibleSmsInputDigits = async () => {
            const splitInputs = await findSplitSmsInputs();
            if (splitInputs.length) {
                const values = [];
                for (const locator of splitInputs.slice(0, 8)) {
                    values.push(String(await locator.inputValue().catch(() => '') || ''));
                }
                return values.join('').replace(/\D/g, '');
            }

            const singleInput = await findVisibleInFrames(SMS_CODE_INPUT_SELECTORS);
            if (singleInput) {
                return String(await singleInput.inputValue().catch(() => '') || '').replace(/\D/g, '');
            }
            return '';
        };

        const inspectPayPalSmsSubmissionState = async ({ expectedCode, finalSubmitBtn, settleMs = 3500 } = {}) => {
            const normalizedCode = String(expectedCode || '').replace(/\D/g, '').slice(0, 6);
            if (settleMs > 0) {
                await page.waitForTimeout(settleMs);
            }

            const finalConfirmVisible = await finalSubmitBtn.isVisible({ timeout: 800 }).catch(() => false);
            if (finalConfirmVisible) {
                return { status: 'accepted', reason: 'final_confirm_visible' };
            }

            const smsVisible = await isPayPalSmsVerificationVisible();
            if (!smsVisible) {
                return { status: 'accepted', reason: 'sms_modal_gone' };
            }

            const visibleText = normalizeVisibleText(await readVisibleTextFromFrames());
            const resendRequiredSnippet = getPayPalSmsResendRequiredSnippet(visibleText);
            if (resendRequiredSnippet) {
                return { status: 'resend_required', reason: resendRequiredSnippet };
            }
            const rejectedSnippet = findRegexSnippet(
                visibleText,
                /incorrect.{0,40}(?:code|verification)|invalid.{0,40}(?:code|verification)|expired.{0,40}(?:code|verification)|wrong.{0,30}code|code.{0,30}(?:doesn['’]?t|does not).{0,30}match|验证码.{0,20}(?:错误|无效|过期)|安全码.{0,20}(?:错误|无效|过期)/i
            );
            if (rejectedSnippet) {
                return { status: 'rejected', reason: rejectedSnippet };
            }

            const digits = await readVisibleSmsInputDigits();
            if (!digits) {
                return { status: 'rejected', reason: 'sms_inputs_cleared' };
            }
            if (normalizedCode && digits !== normalizedCode && digits.length < 6) {
                return { status: 'rejected', reason: `sms_inputs_partial:${digits}` };
            }

            return { status: 'pending', reason: `sms_modal_still_visible:${digits || 'empty'}` };
        };

        const isPayPalSmsVerificationVisible = async () => {
            if (await findVisibleInFrames(SMS_CODE_INPUT_SELECTORS)) {
                return true;
            }
            if ((await findSplitSmsInputs()).length >= 4) {
                return true;
            }
            const visibleText = normalizeVisibleText(await readVisibleTextFromFrames());
            if (isPayPalSmsResendRequiredText(visibleText)) {
                return true;
            }
            let passwordLikeCodeInputVisible = false;
            for (const frame of collectPayPalFrames()) {
                passwordLikeCodeInputVisible = await frame.locator('#password').first().isVisible({ timeout: 250 }).catch(() => false);
                if (passwordLikeCodeInputVisible) break;
            }
            if (!passwordLikeCodeInputVisible) {
                return false;
            }
            return /(?:security|verification|confirm|短信|验证码).{0,60}(?:code|码)|(?:enter|input).{0,40}(?:code|验证码)/i.test(visibleText);
        };

        let noEligibleCardsPromptLogged = false;
        const logNoEligibleCardsPromptIfPresent = async () => {
            if (noEligibleCardsPromptLogged) return '';
            const renderedText = await getRenderedBodyText(page);
            const snippet = getPayPalNoEligibleCardsPromptSnippet(renderedText);
            if (snippet) {
                noEligibleCardsPromptLogged = true;
                console.warn(`🧾 [步骤] PayPal 提示当前无可用已保存卡，仅记录日志并继续点击 Agree and Continue: ${snippet}`);
            }
            return snippet;
        };

        let paypalAccountCheckClicked = false;
        const clickPayPalAccountCheckPromptIfPresent = async (stageLabel = 'PayPal 页面检查') => {
            if (paypalAccountCheckClicked) {
                return false;
            }
            const terminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
            if (terminalState?.kind !== 'paypal_account_check_prompt') {
                return false;
            }
            const accountCheckButton = page.locator([
                "button:has-text('Check your Account')",
                "a:has-text('Check your Account')",
                "[role='button']:has-text('Check your Account')",
                "input[type='button'][value*='Check your Account' i]",
                "input[type='submit'][value*='Check your Account' i]"
            ].join(', ')).first();
            const visible = await accountCheckButton.isVisible({ timeout: 1500 }).catch(() => false);
            if (!visible) {
                return false;
            }
            paypalAccountCheckClicked = true;
            console.warn(`🧾 [系统] ${stageLabel}检测到 Check your Account，点击一次后继续观察后续页面。`);
            await accountCheckButton.click({ force: true });
            await page.waitForLoadState('domcontentloaded', { timeout: 10000 }).catch(() => { });
            await page.waitForTimeout(2500);
            return true;
        };

        const checkCriticalErrors = async ({ settleMs = 1500, allowPayPalFinalConfirm = false } = {}) => {
            // 在开始扫描前，先等待 1.5 秒，给页面动态弹出拦截框留出缓冲时间
            if (settleMs > 0) {
                await page.waitForTimeout(settleMs);
            }
            await clearSecurityChallengePopup({ quiet: true });

            try {
                const currentUrl = page.url();
                if (allowPayPalFinalConfirm && /paypal\.com/i.test(currentUrl)) {
                    const finalConfirmVisible = await page.locator(
                        "button:has-text('Agree and Continue'), button:has-text('Agree & Continue'), " +
                        "[role='button']:has-text('Agree and Continue'), [role='button']:has-text('Agree & Continue')"
                    ).first().isVisible({ timeout: 500 }).catch(() => false);
                    if (finalConfirmVisible) {
                        await logNoEligibleCardsPromptIfPresent();
                        return;
                    }
                }
                const currentTerminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
                if (currentTerminalState) {
                    if (currentTerminalState.kind === 'paypal_account_check_prompt'
                        && await clickPayPalAccountCheckPromptIfPresent('PayPal 页面检查')) {
                        return;
                    }
                    await throwPayPalTerminalState(context, page, currentTerminalState, 'PayPal 页面检查');
                }

                const allFrames = [page, ...page.frames()];
                const smsCodeVisible = await isPayPalSmsVerificationVisible();

                for (const frame of allFrames) {
                    try {
                        // 优化点1：使用 :visible 伪类，只提取真实渲染在页面上、用户能看见的文本
                        // 优化点2：textContent 比 innerText 获取动态文本更稳定，且不受 CSS 样式干扰
                        const visibleText = await frame.locator(':visible').allTextContents().then(texts => texts.join(' ')).catch(() => "");

                        if (!visibleText) continue;

                        if (/Security Challenge|We couldn['’]t load the security challenge/i.test(visibleText)) {
                            const cleared = await clearSecurityChallengePopup();
                            if (cleared) {
                                continue;
                            }
                            throw new Error("Security Challenge 弹窗仍阻塞页面，自动清理失败");
                        }

                        // 1. 致命拦截文字 (全 Frame 扫描可见文本)
                        if (visibleText.includes("You have been blocked")) {
                            throw new Error("监测到致命拦截 (Security Block): You have been blocked");
                        }

                        // PayPal 高风险身份验证：要求切到带摄像头设备 / 扫 QR 码。
                        // 这不是普通滑块或短信，当前自动流程无法安全处理，必须立即停止，避免继续把卡号/密码填到错误页面。
                        if (/Continue on another device/i.test(visibleText)
                            || /we(?:'|’)?ll need access to your camera/i.test(visibleText)
                            || /scan the QR code/i.test(visibleText)
                            || /access to your camera/i.test(visibleText)) {
                            throw new Error("PayPal 触发摄像头/二维码身份验证（Continue on another device），当前任务已停止");
                        }



                        // 2. 手机号/银行卡被拒文字
                        const renderedText = await getRenderedBodyText(frame);
                        const phoneRejectedSnippet = getPayPalPhoneRejectionSnippet(renderedText);
                        if (phoneRejectedSnippet) {
                            console.warn(
                                `⚠️ [风控] PayPal 手机号拒绝命中文案，仅记录日志不截图: ${phoneRejectedSnippet}`
                                + `${smsCodeVisible ? '（短信页弹窗）' : ''}`
                            );
                            const error = new Error(`${PHONE_REJECTED_MARKER}: ${phoneRejectedSnippet}`);
                            error.screenshotCaptured = true;
                            throw error;
                        }
                        const frameTerminalState = buildPayPalTerminalState(page.url(), visibleText);
                        if (frameTerminalState) {
                            if (frameTerminalState.kind === 'paypal_account_check_prompt'
                                && await clickPayPalAccountCheckPromptIfPresent('PayPal 可见文本检查')) {
                                return;
                            }
                            await throwPayPalTerminalState(context, page, frameTerminalState, 'PayPal 可见文本检查');
                        }

                    } catch (e) {
                        // 将具体的拦截错误继续向上抛出
                        if (e.message.includes("监测到")
                            || e.message.includes("被拒绝")
                            || e.message.includes("支付失败")
                            || e.message.includes("拦截")
                            || e.message.includes("身份验证")
                            || e.message.includes("Continue on another device")) throw e;
                    }
                }
            } catch (e) {
                if (e.message.includes("监测到")
                    || e.message.includes("被拒绝")
                    || e.message.includes("支付失败")
                    || e.message.includes("拦截")
                    || e.message.includes("身份验证")
                    || e.message.includes("Continue on another device")) throw e;
            }
        };

        async function mouseBreathing(page, duration) {
            const startTime = Date.now();
            while (Date.now() - startTime < duration) {
                // 获取当前大概位置，进行极小范围的随机偏移（±5像素）
                const jitterX = randomDelay(-5, 5);
                const jitterY = randomDelay(-5, 5);
                // 使用 move 的 steps: 1 保证平滑过渡到偏移位置
                await page.mouse.move(page.lastMouseX + jitterX, page.lastMouseY + jitterY, { steps: 5 });
                await page.waitForTimeout(randomDelay(100, 300)); // 颤动的频率
            }
        }

        // 全局连贯漫游（解决鼠标瞬移问题）
        async function continuousHumanRoam(page, duration = 3000) {
            // 获取当前鼠标的实时坐标作为起点（保证轨迹连贯）
            // 注意：Playwright 无法直接读取当前鼠标坐标，我们需要自己在 page 对象上维护一个状态
            // 如果你没有维护，可以使用一个全局变量来记录上一次移动的终点
            const startX = page.lastMouseX || 500;
            const startY = page.lastMouseY || 500;

            // 随机生成终点（避开浏览器极边缘）
            const targetX = randomDelay(100, 1100);
            const targetY = randomDelay(100, 700);

            // 记录本次终点，供下一次调用使用
            page.lastMouseX = targetX;
            page.lastMouseY = targetY;

            // 生成贝塞尔曲线控制点（让轨迹变成平滑的弧线）
            const cp1x = startX + (targetX - startX) * 0.3 + randomDelay(-200, 200);
            const cp1y = startY + (targetY - startY) * 0.3 + randomDelay(-200, 200);
            const cp2x = startX + (targetX - startX) * 0.7 + randomDelay(-200, 200);
            const cp2y = startY + (targetY - startY) * 0.7 + randomDelay(-200, 200);

            const steps = 50; // 增加步数让移动更细腻
            const stepDelay = duration / steps;

            for (let i = 0; i <= steps; i++) {
                const t = i / steps;
                // 三次贝塞尔曲线公式
                const x = Math.pow(1 - t, 3) * startX +
                    3 * Math.pow(1 - t, 2) * t * cp1x +
                    3 * (1 - t) * Math.pow(t, 2) * cp2x +
                    Math.pow(t, 3) * targetX;
                const y = Math.pow(1 - t, 3) * startY +
                    3 * Math.pow(1 - t, 2) * t * cp1y +
                    3 * (1 - t) * Math.pow(t, 2) * cp2y +
                    Math.pow(t, 3) * targetY;

                await page.mouse.move(x, y);
                // 每一步加入微小的时间抖动，模拟人手的不匀速
                await page.waitForTimeout(stepDelay + randomDelay(-10, 15));
            }
        }
        // 拟人化随机延迟
        const randomDelay = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;

        // 核心拟人输入函数：先看、再点、偶尔打错字、再删掉重打
        async function humanTypeWithSoul(page, locator, text) {
            // 1. 眼睛先过去（鼠标悬停在输入框上，假装在看）
            const box = await locator.boundingBox();
            if (box) {
                await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 20 });
                await page.waitForTimeout(randomDelay(400, 1200)); // 眼神确认位置
            }

            // 2. 点击获取焦点
            await locator.click();
            await page.waitForTimeout(randomDelay(200, 500));

            // 3. 模拟打字（加入偶尔的打错字和退格纠错逻辑）
            for (let i = 0; i < text.length; i++) {
                // 95% 概率打对字，5% 概率打错然后退格（模拟真实手误）
                if (Math.random() < 0.05 && i > 2) {
                    await page.keyboard.type('x'); // 随便打个错字
                    await page.waitForTimeout(randomDelay(100, 200));
                    await page.keyboard.press('Backspace'); // 删掉错字
                    await page.waitForTimeout(randomDelay(150, 300)); // 纠错后的停顿
                }

                // 正常输入字符
                await page.keyboard.type(text[i]);
                // 打字速度不均匀：偶尔快，偶尔卡顿一下
                let typeDelay = randomDelay(80, 200);
                if (Math.random() < 0.1) typeDelay += randomDelay(300, 800); // 偶尔突然卡壳想一下
                await page.waitForTimeout(typeDelay);
            }
        }


        // 核心拟人化填空函数（含填后校验：不一致则清空重填，直到成功为止）
        // digitsMode=true：卡号/手机号/有效期/CVC 字段。
        //   PayPal 的卡号 / 手机号字段近期开启了 4-4-4-4 自动格式化（onInput 重排带空格），
        //   逐字符 keyboard.type 会被 React 重排吞字符，所以这类字段直接用 page.fill() 一次性写入。
        //   PayPal 不会检测填卡时长，鼠标 / 提交时长由其他人手模拟覆盖。
        async function humanFillInput(page, locator, text, digitsMode = false, fastMode = false) {
            const digitsOnly = (s) => String(s || '').replace(/\D/g, '');

            // —— digitsMode 或 fastMode：模拟「密码管理器粘贴」，瞬时填入
            // 真实用户在卡号 / 邮箱 / 密码 字段上 90% 是粘贴而非逐字敲，
            // 慢节奏敲字反而触发 hCaptcha invisible 的"键盘事件过长"风控判分。
            if (digitsMode || fastMode) {
                let attempt = 0;
                while (attempt < 5) {
                    attempt++;
                    await locator.waitFor({ state: 'visible', timeout: 50000 });
                    const box = await locator.boundingBox().catch(() => null);
                    if (box) {
                        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 12 });
                        page.lastMouseX = box.x + box.width / 2;
                        page.lastMouseY = box.y + box.height / 2;
                        await page.waitForTimeout(randomDelay(150, 400));
                    }
                    await locator.click({ clickCount: 3 }).catch(() => { });
                    await page.waitForTimeout(randomDelay(60, 160));
                    try {
                        await locator.fill(text);
                    } catch (_) {
                        await page.keyboard.press('Control+A').catch(() => { });
                        await page.keyboard.press('Delete').catch(() => { });
                        await page.keyboard.type(text, { delay: 20 });
                    }
                    // 触发 React onChange / onBlur，确保格式化生效
                    await locator.evaluate((node) => {
                        try {
                            node.dispatchEvent(new Event('input', { bubbles: true }));
                            node.dispatchEvent(new Event('change', { bubbles: true }));
                            node.dispatchEvent(new Event('blur', { bubbles: true }));
                        } catch (_) { }
                    }).catch(() => { });
                    await page.waitForTimeout(randomDelay(150, 350));

                    const actualValue = await locator.inputValue().catch(() => null);
                    const compareOk = digitsMode
                        ? (actualValue !== null && digitsOnly(actualValue) === digitsOnly(text))
                        : (actualValue !== null && actualValue === text);
                    if (compareOk) {
                        return;
                    }
                    console.log(`⚠️ [校验] (${digitsMode ? 'digits' : 'fast'}) 第${attempt}次填写不一致，预期: "${text}"，实际: "${actualValue}"，重填中...`);
                }
                console.warn(`⚠️ [校验] (${digitsMode ? 'digits' : 'fast'}) 多次尝试仍不一致，使用最后一次结果继续`);
                return;
            }

            // —— 普通字段（姓名 / 邮箱 / 地址 / 密码）：保留人手节奏
            let attempt = 0;
            while (true) {
                attempt++;
                await locator.waitFor({ state: 'visible', timeout: 50000 });
                const box = await locator.boundingBox().catch(() => null);
                if (box) {
                    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 20 });
                    page.lastMouseX = box.x + box.width / 2;
                    page.lastMouseY = box.y + box.height / 2;
                    await page.waitForTimeout(randomDelay(200, 500));
                }
                await locator.click();
                await page.waitForTimeout(randomDelay(100, 300));
                for (let i = 0; i < text.length; i++) {
                    if (Math.random() < 0.05 && i > 2) {
                        await page.keyboard.type('x');
                        await page.waitForTimeout(randomDelay(100, 200));
                        await page.keyboard.press('Backspace');
                        await page.waitForTimeout(randomDelay(150, 300));
                    }
                    await page.keyboard.type(text[i]);
                    let typeDelay = randomDelay(80, 200);
                    if (Math.random() < 0.1) typeDelay += randomDelay(300, 800);
                    await page.waitForTimeout(typeDelay);
                }
                await page.waitForTimeout(randomDelay(200, 400));

                const actualValue = await locator.inputValue().catch(() => null);
                if (actualValue !== null && actualValue === text) {
                    break;
                }
                if (attempt >= 5) {
                    console.warn(`⚠️ [校验] 普通字段 5 次重填后仍不一致，预期: "${text}"，实际: "${actualValue}"，继续后续流程`);
                    break;
                }
                console.log(`⚠️ [校验] 第${attempt}次填写不一致，预期: "${text}", 实际: "${actualValue}"，清空重填...`);
                await locator.click();
                await page.waitForTimeout(randomDelay(100, 200));
                await page.keyboard.press('Control+A');
                await page.waitForTimeout(randomDelay(80, 150));
                await page.keyboard.press('Delete');
                await page.waitForTimeout(randomDelay(200, 400));
            }
        }

        // --- Phase 3: Checkout Execution ---
        console.log("💳 [步骤] 打开 Stripe Hosted Checkout 页面...");
        await page.goto(paypalUrl, { waitUntil: 'domcontentloaded', timeout: 90000 });
        await recoverConnectionClosed(page, paypalUrl);
        await clearSecurityChallengePopup();

        const normalizeAmount = (raw) => {
            return String(raw || '')
                .replace(/\s+/g, '')
                .replace(/,/g, '')
                .toUpperCase();
        };
        const isZeroAmountText = (raw) => {
            const text = normalizeAmount(raw);
            return text === '$0.00'
                || text === 'US$0.00'
                || text === 'USD0.00'
                || text === '0.00'
                || text === '$0'
                || text === 'US$0'
                || text === 'USD0'
                || text === '0';
        };
        const extractAmountCandidates = (texts) => {
            const amountPattern = /(?:US\$|USD|EUR|€|\$|¥)\s*-?\d+(?:[.,]\d{2})?|-?\b\d+[.,]\d{2}\b/g;
            const values = [];
            for (const raw of texts) {
                const text = String(raw || '').replace(/\s+/g, ' ').trim();
                if (!text) continue;
                if (text.length <= 40) {
                    values.push(text);
                }
                const matches = text.match(amountPattern) || [];
                values.push(...matches.map((item) => item.trim()).filter(Boolean));
            }
            return [...new Set(values.filter(Boolean))];
        };
        const collectCheckoutAmountState = async () => {
            const selectorTexts = await page.locator('.CurrencyAmount, [class*="Currency"], [class*="amount"], [data-testid*="amount"]')
                .allTextContents()
                .then((arr) => arr.map(v => String(v || '').trim()).filter(Boolean))
                .catch(() => []);
            return page.evaluate((selectorAmounts) => {
                const isVisible = (node) => {
                    const style = window.getComputedStyle(node);
                    const box = node.getBoundingClientRect();
                    return style
                        && style.visibility !== 'hidden'
                        && style.display !== 'none'
                        && box.width > 0
                        && box.height > 0;
                };
                const amountPattern = /(?:US\$|USD|EUR|€|\$|¥)\s*-?\d+(?:[.,]\d{2})?|-?\b\d+[.,]\d{2}\b/g;
                const values = [...selectorAmounts];
                for (const node of Array.from(document.querySelectorAll('span, div, p, strong, h1, h2, h3, button'))) {
                    if (!isVisible(node)) continue;
                    const text = String(node.textContent || '').replace(/\s+/g, ' ').trim();
                    if (!text || text.length > 160 || !/[$€¥]|USD|EUR|US\$/i.test(text)) continue;
                    const matches = text.match(amountPattern) || [];
                    values.push(...matches.map((item) => item.trim()).filter(Boolean));
                }
                const bodyText = String(document.body?.innerText || '');
                const lines = bodyText.split(/\n+/).map((line) => line.replace(/\s+/g, ' ').trim()).filter(Boolean);
                let totalDueTodayText = '';
                for (let i = 0; i < lines.length; i += 1) {
                    if (!/Total due today/i.test(lines[i])) continue;
                    const windowText = lines.slice(i, i + 4).join(' ');
                    const afterLabel = windowText.replace(/^.*?Total due today/i, '');
                    const match = afterLabel.match(amountPattern);
                    if (match && match[0]) {
                        totalDueTodayText = match[0].trim();
                        break;
                    }
                }
                if (!totalDueTodayText) {
                    const compact = bodyText.replace(/\s+/g, ' ').trim();
                    const match = compact.match(/Total due today\s*((?:US\$|USD|EUR|€|\$|¥)\s*-?\d+(?:[.,]\d{2})?|-?\d+[.,]\d{2})/i);
                    if (match && match[1]) {
                        totalDueTodayText = match[1].trim();
                    }
                }
                const amountTexts = [...new Set(values.filter(Boolean))];
                return {
                    totalDueTodayText,
                    hasTotalDueToday: /Total due today/i.test(bodyText),
                    hasFreeTrial: /1\s*Month\s*Free\s*Trial|100%\s*off|coupon/i.test(bodyText),
                    primaryAmountText: amountTexts[0] || '',
                    amountTexts,
                    textPrefix: bodyText.replace(/\s+/g, ' ').trim().slice(0, 500)
                };
            }, extractAmountCandidates(selectorTexts)).then((state) => {
                const amountTexts = extractAmountCandidates(state.amountTexts || []);
                const primaryCandidates = extractAmountCandidates([state.primaryAmountText || '']);
                return {
                    ...state,
                    primaryAmountText: primaryCandidates[0] || state.primaryAmountText || amountTexts[0] || '',
                    amountTexts
                };
            }).catch(() => ({
                totalDueTodayText: '',
                hasTotalDueToday: false,
                hasFreeTrial: false,
                primaryAmountText: '',
                amountTexts: [],
                textPrefix: ''
            }));
        };
        const isCheckoutZeroAmountState = (state = {}) => {
            if (!state) return false;
            if (state.totalDueTodayText) {
                return isZeroAmountText(state.totalDueTodayText);
            }
            if (!state.hasFreeTrial) {
                return false;
            }
            const primaryAmountText = state.primaryAmountText || (Array.isArray(state.amountTexts) ? state.amountTexts[0] : '');
            return isZeroAmountText(primaryAmountText);
        };
        const describeCheckoutAmountState = (state = {}) => {
            const amountText = Array.isArray(state.amountTexts) ? state.amountTexts.join(' | ') : '';
            const parts = [];
            if (state.totalDueTodayText) parts.push(`Total due today=${state.totalDueTodayText}`);
            if (state.hasFreeTrial) parts.push('free-trial=yes');
            if (state.primaryAmountText) parts.push(`primary=${state.primaryAmountText}`);
            if (amountText) parts.push(`amounts=${amountText}`);
            return parts.join('; ') || '(空)';
        };
        const assertTotalDueTodayZero = async (stageName, timeoutMs = 15000) => {
            const deadline = Date.now() + timeoutMs;
            let latestState = null;
            while (Date.now() < deadline) {
                latestState = await collectCheckoutAmountState();
                if (isCheckoutZeroAmountState(latestState)) {
                    const amountLabel = latestState.totalDueTodayText
                        ? `Total due today = ${latestState.totalDueTodayText}`
                        : `primary amount = ${latestState.primaryAmountText} (free trial)`;
                    console.log(`✅ [金额] ${stageName}: ${amountLabel}`);
                    return latestState;
                }
                await page.waitForTimeout(750);
            }
            const detail = describeCheckoutAmountState(latestState || {});
            throw new Error(`${stageName} 金额校验失败，未确认 Stripe 0 元订单: ${detail}`);
        };

        // Stripe 金额区经常分段/懒加载，慢代理下 domcontentloaded 后仍可能是空。
        // 空金额按页面未渲染完成处理，不能直接误判为账号无激活权限。
        const amountWaitTimeoutMs = Math.max(45000, Number(process.env.STRIPE_AMOUNT_WAIT_TIMEOUT_MS || 90000) || 90000);
        const amountPollIntervalMs = 500;
        const AMOUNT_RELOAD_AFTER_MS = Math.max(8000, Number(process.env.STRIPE_AMOUNT_RELOAD_AFTER_MS || 15000) || 15000);
        const AMOUNT_MAX_RELOADS = Math.max(0, Number(process.env.STRIPE_AMOUNT_MAX_RELOADS || 3) || 3);
        const AMOUNT_GIVEUP_AFTER_RELOADS_MS = Math.max(0, Number(process.env.STRIPE_AMOUNT_GIVEUP_AFTER_RELOADS_MS ?? AMOUNT_RELOAD_AFTER_MS) || AMOUNT_RELOAD_AFTER_MS);
        const NONZERO_FAIL_FAST_MS = Math.max(0, Number(process.env.STRIPE_AMOUNT_NONZERO_FAIL_FAST_MS ?? 6000) || 0);
        const NONZERO_FAIL_FAST_HITS = Math.max(1, Number(process.env.STRIPE_AMOUNT_NONZERO_FAIL_FAST_HITS ?? 3) || 1);
        const amountDeadline = Date.now() + amountWaitTimeoutMs;
        let latestAmountState = null;
        let hasZeroAmount = false;
        let nextReloadAt = Date.now() + AMOUNT_RELOAD_AFTER_MS;
        let reloadCount = 0;
        let lastAmountLogAt = 0;
        let firstNonZeroAt = 0;
        let nonZeroHits = 0;
        let lastNonZeroText = '';
        let reloadsExhaustedAt = 0;
        let amountLoadTimedOut = false;
        const amountNetworkIdleTimeoutMs = Math.max(1000, Number(process.env.STRIPE_AMOUNT_NETWORKIDLE_TIMEOUT_MS || 3000) || 3000);
        const amountNetworkIdleProbe = page.waitForLoadState('networkidle', { timeout: amountNetworkIdleTimeoutMs })
            .then(() => true)
            .catch(() => false);
        while (Date.now() < amountDeadline) {
            latestAmountState = await collectCheckoutAmountState();
            if (latestAmountState.totalDueTodayText || isCheckoutZeroAmountState(latestAmountState)) {
                hasZeroAmount = isCheckoutZeroAmountState(latestAmountState);
                if (hasZeroAmount) break;
                // Do not treat tax-only zero values as a free checkout when Stripe exposes an explicit total.
                if (latestAmountState.totalDueTodayText) {
                    if (lastNonZeroText !== latestAmountState.totalDueTodayText) {
                        firstNonZeroAt = Date.now();
                        nonZeroHits = 0;
                        lastNonZeroText = latestAmountState.totalDueTodayText;
                    } else if (!firstNonZeroAt) {
                        firstNonZeroAt = Date.now();
                    }
                    nonZeroHits += 1;
                    const elapsedNonZero = Date.now() - firstNonZeroAt;
                    if (nonZeroHits >= NONZERO_FAIL_FAST_HITS && elapsedNonZero >= NONZERO_FAIL_FAST_MS) {
                        throw new Error(`金额校验失败（fail-fast ${Math.round(elapsedNonZero / 1000)}s/${nonZeroHits}次），未确认 Stripe 0 元订单: ${describeCheckoutAmountState(latestAmountState)}`);
                    }
                }
                nextReloadAt = Date.now() + AMOUNT_RELOAD_AFTER_MS;
            } else if (!latestAmountState.amountTexts.length && Date.now() >= nextReloadAt && reloadCount < AMOUNT_MAX_RELOADS) {
                firstNonZeroAt = 0;
                nonZeroHits = 0;
                lastNonZeroText = '';
                reloadCount += 1;
                console.warn(`⚠️ [步骤] 金额元素持续为空，第 ${reloadCount}/${AMOUNT_MAX_RELOADS} 次刷新 Stripe 页面...`);
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(async () => {
                    await page.goto(paypalUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
                });
                await recoverConnectionClosed(page, paypalUrl);
                nextReloadAt = Date.now() + AMOUNT_RELOAD_AFTER_MS;
                if (reloadCount >= AMOUNT_MAX_RELOADS) {
                    reloadsExhaustedAt = Date.now();
                }
            } else if (
                reloadCount >= AMOUNT_MAX_RELOADS
                && reloadsExhaustedAt
                && !latestAmountState.amountTexts.length
                && Date.now() - reloadsExhaustedAt >= AMOUNT_GIVEUP_AFTER_RELOADS_MS
            ) {
                amountLoadTimedOut = true;
                break;
            }
            if (Date.now() - lastAmountLogAt >= 10000) {
                lastAmountLogAt = Date.now();
                const remainingSeconds = Math.max(0, Math.ceil((amountDeadline - Date.now()) / 1000));
                console.log(`⏳ [步骤] 等待 Stripe 0 元金额确认，剩余 ${remainingSeconds}s，当前: ${describeCheckoutAmountState(latestAmountState)}`);
            }
            await page.waitForTimeout(amountPollIntervalMs);
        }
        if (!hasZeroAmount && !(await amountNetworkIdleProbe)) {
            console.warn("⚠️ [步骤] Stripe 页面 networkidle 未就绪，继续按金额元素状态判断...");
        }
        console.log(`💰 [步骤] 当前 Stripe 金额状态: ${describeCheckoutAmountState(latestAmountState)}`);
        if (!hasZeroAmount) {
            const completedCheckout = await tryFinalizeCompletedCheckoutPage(context, page, 'Stripe 金额校验');
            if (completedCheckout.success) {
                return;
            }
            if (completedCheckout.handled) {
                const error = createLogOnlyActivationError(
                    ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING,
                    `Stripe checkout 已完成或超时但 Plus 未激活 (${completedCheckout.reason})`,
                    { stage: 'stripe_amount_check' }
                );
                error.screenshotCaptured = true;
                error.completedCheckoutReconciled = true;
                throw error;
            }
            if (amountLoadTimedOut || !latestAmountState || (!latestAmountState.totalDueTodayText && !latestAmountState.amountTexts.length)) {
                throw new Error('金额元素加载超时，Stripe 页面金额未渲染完成: unknown');
            }
            const failFastTag = lastNonZeroText ? `（轮询超时，最后非零=${lastNonZeroText}）` : '';
            throw new Error(`金额校验失败${failFastTag}，未确认 Stripe 0 元订单: ${describeCheckoutAmountState(latestAmountState)}`);
        }
        console.log("✅ [步骤] 金额校验通过，确认 Stripe 是 0 元订单。");
        if (String(process.env.STRIPE_AMOUNT_PRECHECK_ONLY || '').trim() === '1') {
            console.log('STRIPE_AMOUNT_PRECHECK_PASSED');
            return;
        }
        // Phase 3: 直奔核心 - 触发 PayPal 重定向
        // (静默) 直接触发 PayPal 重定向

        const collectStripePaymentMethodState = async () => {
            return page.evaluate(() => {
                const normalize = (value) => String(value || '').replace(/\s+/g, ' ').trim();
                const isVisible = (node) => {
                    if (!node || !node.isConnected) return false;
                    const style = window.getComputedStyle(node);
                    const box = node.getBoundingClientRect();
                    return style
                        && style.visibility !== 'hidden'
                        && style.display !== 'none'
                        && box.width > 0
                        && box.height > 0;
                };
                const methodNames = new Set();
                let hasPayPal = false;
                let selectedPayPal = false;
                const nodes = Array.from(document.querySelectorAll('label, button, [role="radio"], [role="button"], [data-testid], input[type="radio"], div, span'));
                for (const node of nodes) {
                    if (!isVisible(node)) continue;
                    const rawText = normalize(node.textContent || node.getAttribute('aria-label') || node.getAttribute('value') || '');
                    if (!rawText || rawText.length > 180) continue;
                    const lower = rawText.toLowerCase();
                    if (lower.includes('paypal')) {
                        methodNames.add('PayPal');
                        hasPayPal = true;
                        let current = node;
                        for (let depth = 0; current && depth < 6; depth += 1, current = current.parentElement) {
                            const ariaChecked = String(current.getAttribute('aria-checked') || '').toLowerCase();
                            const ariaSelected = String(current.getAttribute('aria-selected') || '').toLowerCase();
                            const className = String(current.className || '');
                            const checkedRadio = current.querySelector?.('input[type="radio"]:checked');
                            if (ariaChecked === 'true'
                                || ariaSelected === 'true'
                                || checkedRadio
                                || /\b(selected|checked|active|expanded)\b/i.test(className)) {
                                selectedPayPal = true;
                                break;
                            }
                        }
                    }
                    if (/\bcard\b|credit|debit|银行卡|信用卡|借记卡/i.test(rawText)) methodNames.add('Card');
                    if (/\blink\b/i.test(rawText)) methodNames.add('Link');
                    if (/google pay/i.test(rawText)) methodNames.add('Google Pay');
                    if (/apple pay/i.test(rawText)) methodNames.add('Apple Pay');
                    if (/cash app/i.test(rawText)) methodNames.add('Cash App');
                    if (/amazon pay/i.test(rawText)) methodNames.add('Amazon Pay');
                }
                const bodyText = normalize(document.body?.innerText || '');
                return {
                    hasPayPal,
                    selectedPayPal,
                    visibleMethods: Array.from(methodNames),
                    textPrefix: bodyText.slice(0, 500)
                };
            }).catch(() => ({
                hasPayPal: false,
                selectedPayPal: false,
                visibleMethods: [],
                textPrefix: ''
            }));
        };

        const describeStripePaymentMethodState = (state = {}) => {
            const methods = Array.isArray(state.visibleMethods) && state.visibleMethods.length
                ? state.visibleMethods.join('|')
                : 'unknown';
            return `methods=${methods}; paypal=${state.hasPayPal ? 'yes' : 'no'}; selected=${state.selectedPayPal ? 'yes' : 'no'}`;
        };

        const isPayPalMethodSelected = async () => {
            return page.evaluate(() => {
                const textMatches = Array.from(document.querySelectorAll('label, [role="radio"], button, div, span'))
                    .filter((node) => /paypal/i.test(node.textContent || ''));

                for (const node of textMatches) {
                    let current = node;
                    for (let depth = 0; current && depth < 5; depth += 1, current = current.parentElement) {
                        const ariaChecked = String(current.getAttribute('aria-checked') || '').toLowerCase();
                        const ariaSelected = String(current.getAttribute('aria-selected') || '').toLowerCase();
                        const className = String(current.className || '');
                        if (ariaChecked === 'true' || ariaSelected === 'true' || /\b(selected|checked|active)\b/i.test(className)) {
                            return true;
                        }
                        const checked = current.querySelector('input[type="radio"]:checked');
                        if (checked) {
                            const rowText = String(current.textContent || '');
                            if (/paypal/i.test(rowText) && !/card\s+paypal/i.test(rowText.replace(/\s+/g, ' ').toLowerCase())) {
                                return true;
                            }
                        }
                    }
                }

                return false;
            }).catch(() => false);
        };

        const triggerPayPal = async () => {
            const initialMethodState = await collectStripePaymentMethodState();
            page._lastStripePaymentMethodState = initialMethodState;
            console.log(`🧾 [步骤] Stripe 可见支付方式: ${describeStripePaymentMethodState(initialMethodState)}`);
            if (!initialMethodState.hasPayPal) {
                return false;
            }
            const selectors = [
                'label:has-text("PayPal")',
                '.AccordionItemCover.PaymentMethodFormAccordionItem.paypal-accordion-item-cover',
                '[data-testid="paypal-payment-method"]',
                'button:has-text("PayPal")',
                'div[role="radio"]:has-text("PayPal")'
            ];
            for (const sel of selectors) {
                const el = page.locator(sel).first();
                if (await el.isVisible().catch(() => false)) {
                    // (静默) 命中 PayPal 触发器选择器
                    await el.click({ force: true });
                    await page.waitForTimeout(800);
                    if (await isPayPalMethodSelected()) {
                        return true;
                    }
                }
            }

            const paypalText = page.getByText('PayPal', { exact: true }).first();
            const paypalBox = await paypalText.boundingBox().catch(() => null);
            if (paypalBox) {
                const clickY = paypalBox.y + paypalBox.height / 2;
                await page.mouse.click(Math.max(5, paypalBox.x - 58), clickY);
                await page.waitForTimeout(700);
                if (await isPayPalMethodSelected()) {
                    return true;
                }
                await page.mouse.click(paypalBox.x + paypalBox.width / 2, clickY);
                await page.waitForTimeout(700);
                return isPayPalMethodSelected();
            }
            return false;
        };

        // 尝试直接点击，如果不成功则刷新一次再点
        let paypalTriggered = await triggerPayPal();
        if (!paypalTriggered) {
            console.log("⏳ [步骤] 未能直接触发，正在刷新页面强制加载支付组件...");
            try {
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
                await recoverConnectionClosed(page, paypalUrl);
                paypalTriggered = await triggerPayPal();
                if (!paypalTriggered && page._lastStripePaymentMethodState?.hasPayPal) {
                    // 兜底：尝试直接寻找所有的 PayPal 文字并点击
                    await page.locator('text=PayPal').first().click({ force: true }).catch(() => { });
                    await page.waitForTimeout(1500);
                    paypalTriggered = await isPayPalMethodSelected();
                }
            } catch (_) {
                const state = page._lastStripePaymentMethodState || {};
                throw createLogOnlyActivationError(
                    ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT,
                    `Stripe PayPal trigger failed after reload; ${describeStripePaymentMethodState(state)}`,
                    { stage: 'stripe_paypal_trigger' }
                );
            }
        }
        if (!paypalTriggered) {
            const state = page._lastStripePaymentMethodState || await collectStripePaymentMethodState();
            const code = state.hasPayPal
                ? ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT
                : ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE;
            throw createLogOnlyActivationError(
                code,
                `Stripe payment method state after zero amount checkout: ${describeStripePaymentMethodState(state)}`,
                { stage: 'stripe_paypal_trigger' }
            );
        }

        const normalizeFormValue = (value, field = {}) => {
            const raw = String(value || '');
            if (field.passwordMode) {
                return raw;
            }
            if (field.digitsMode) {
                return raw.replace(/\D/g, '');
            }
            return raw.replace(/[\s\-\/.,#]/g, '').toLowerCase();
        };

        const formValuesMatch = (actual, expected, field = {}) => {
            const cleanActual = normalizeFormValue(actual, field);
            const cleanExpected = normalizeFormValue(expected, field);
            const acceptedValues = Array.isArray(field.acceptedValues)
                ? field.acceptedValues.filter((item) => String(item || '').trim())
                : [];
            if (acceptedValues.some((item) => normalizeFormValue(item, field) === cleanActual)) {
                return true;
            }
            if (!cleanExpected) {
                return cleanActual.length > 0;
            }
            if (field.looseTextMode) {
                return cleanActual === cleanExpected
                    || cleanActual.includes(cleanExpected)
                    || cleanExpected.includes(cleanActual);
            }
            return cleanActual === cleanExpected;
        };

        const readFormValue = async (locator, { timeoutMs = 1500 } = {}) => {
            const value = await locator.inputValue({ timeout: timeoutMs }).catch(() => null);
            if (value !== null) {
                return value;
            }
            return locator.textContent({ timeout: timeoutMs }).catch(() => '');
        };

        async function verifyAndRepairField(page, field) {
            const locator = typeof field.selector === 'string' ? page.locator(field.selector).first() : field.selector;
            const visible = await locator.isVisible().catch(() => false);
            if (!visible) {
                if (field.required) {
                    throw new Error(`${field.name} 字段未渲染，无法提交`);
                }
                return true;
            }

            for (let attempt = 1; attempt <= 3; attempt += 1) {
                const actualValue = await readFormValue(locator);
                if (formValuesMatch(actualValue, field.expectedValue, field)) {
                    console.log(`✅ [效验通过] ${field.name}`);
                    return true;
                }

                const actualHint = field.sensitive
                    ? `长度 ${String(actualValue || '').length}/${String(field.expectedValue || '').length}`
                    : `实际="${actualValue}" 期望="${field.expectedValue}"`;
                console.warn(`[!] [效验失败] ${field.name} 数据不一致 (${actualHint})，正在修正 (${attempt}/3)...`);

                if (typeof field.repair === 'function') {
                    await field.repair(locator);
                } else {
                    await humanFillInput(
                        page,
                        locator,
                        String(field.expectedValue || ''),
                        Boolean(field.digitsMode),
                        Boolean(field.fastMode)
                    );
                }
                await page.waitForTimeout(500);
            }

            const finalValue = await readFormValue(locator);
            if (!formValuesMatch(finalValue, field.expectedValue, field)) {
                const finalHint = field.sensitive
                    ? `最终长度 ${String(finalValue || '').length}/${String(field.expectedValue || '').length}`
                    : `最终实际="${finalValue}" 期望="${field.expectedValue}"`;
                throw new Error(`${field.name} 多次修正后仍不一致，已停止提交（${finalHint}）`);
            }
            console.log(`✅ [效验通过] ${field.name}`);
            return true;
        }
        if (!await isPayPalMethodSelected()) {
            throw new Error('Stripe PayPal 支付选项未成功选中');
        }
        console.log("✅ [步骤] PayPal 支付选项已展开。");

        // (静默) 已触发 PayPal 流程
        await page.waitForTimeout(500);
        await assertTotalDueTodayZero('PayPal 选项展开后', 12000);


        // 通用：等待元素可见，超时则刷新一次再等（避免 Stripe / PayPal 偶发空白）
        // 注意：reload 会清空已填字段，因此只用在「该阶段最早一个字段」上
        const waitVisibleWithReload = async (selector, {
            firstWaitMs = 30000,
            secondWaitMs = 30000,
            reloadGotoUrl = null,
        } = {}) => {
            const loc = page.locator(selector).first();
            try {
                await loc.waitFor({ state: 'visible', timeout: firstWaitMs });
                return true;
            } catch (_) {
                console.log(`🔄 [步骤] 元素 ${selector} ${firstWaitMs}ms 未渲染，刷新页面后重试...`);
                try {
                    if (reloadGotoUrl) {
                        await page.goto(reloadGotoUrl, { waitUntil: 'domcontentloaded', timeout: 60000 });
                    } else {
                        await page.reload({ waitUntil: 'domcontentloaded', timeout: 60000 });
                    }
                    await page.waitForLoadState('networkidle', { timeout: 30000 }).catch(() => { });
                } catch (e) {
                    console.warn(`⚠️ [步骤] 刷新失败: ${e.message}`);
                }
                await loc.waitFor({ state: 'visible', timeout: secondWaitMs });
                return true;
            }
        };

        // Phase 3C: 填写表单
        async function afterFieldTransition(page, fieldName) {
            if (Math.random() < 0.5) {
                const driftX = page.lastMouseX + randomDelay(-80, 80);
                const driftY = page.lastMouseY + randomDelay(30, 80);
                await page.mouse.move(Math.max(50, Math.min(1200, driftX)), Math.max(50, Math.min(750, driftY)), { steps: 12 });
                page.lastMouseX = driftX; page.lastMouseY = driftY;
            }
            await page.waitForTimeout(randomDelay(600, 2000));
            if (Math.random() < 0.2) {
                await page.mouse.wheel(0, randomDelay(-40, 60));
                await page.waitForTimeout(randomDelay(300, 700));
            }
        }
        let addressAutoFilled = false; // 地址下拉选中后跳过 zip/city 填写
        const getCountryLabel = (countryCode) => {
            const code = String(countryCode || '').trim().toUpperCase();
            const map = {
                US: 'United States',
                JP: 'Japan'
            };
            return map[code] || code;
        };

        const ensureStripeBillingCountry = async () => {
            const targetCode = String(CONFIG.billing.country || 'US').trim().toUpperCase() || 'US';
            const targetLabel = getCountryLabel(targetCode);

            const countrySelectors = [
                '#billingCountry',
                'select[name="billingCountry"]',
                'select[name="billingAddressCountry"]',
                'select[autocomplete="billing country"]',
                '[data-testid="billing-country"] select'
            ];

            // 幂等性检查：若 select 已是目标国家，直接返回，避免再次 dispatch change
            // 触发 Stripe 重新渲染地址区（会把 manual 模式收回，导致后续表单字段消失）
            for (const sel of countrySelectors) {
                const country = page.locator(sel).first();
                if (!await country.isVisible().catch(() => false)) continue;
                const cur = String(await country.inputValue().catch(() => '') || '').trim().toUpperCase();
                if (cur === targetCode) {
                    console.log(`✅ [步骤] Stripe 账单国家已是 ${targetCode}，跳过切换`);
                    return true;
                }
                break;
            }

            console.log(`🌎 [步骤] 正在确认 Stripe 账单国家: ${targetCode}...`);

            const validateCountry = async () => {
                const visibleText = await page.locator(':visible').allTextContents()
                    .then((texts) => texts.join(' ').replace(/\s+/g, ' ').trim())
                    .catch(() => '');
                if (targetCode === 'US') {
                    return /United States/i.test(visibleText);
                }
                return new RegExp(`\\b${targetLabel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(visibleText);
            };

            for (const sel of countrySelectors) {
                const country = page.locator(sel).first();
                if (!await country.isVisible().catch(() => false)) {
                    continue;
                }
                await country.selectOption({ value: targetCode }).catch(async () => {
                    await country.selectOption({ label: targetLabel }).catch(async () => {
                        await country.selectOption({ label: new RegExp(`^${targetLabel}$`, 'i') }).catch(() => { });
                    });
                });
                await country.evaluate((node) => {
                    node.dispatchEvent(new Event('input', { bubbles: true }));
                    node.dispatchEvent(new Event('change', { bubbles: true }));
                }).catch(() => { });
                await page.waitForTimeout(1200);
                const value = String(await country.inputValue().catch(() => '') || '').trim().toUpperCase();
                if (value === targetCode || await validateCountry()) {
                    console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                    return true;
                }
            }

            const clickCountryTextFallback = async () => {
                const currentCountryText = page.getByText(/^(Japan|United States)$/i).first();
                if (!await currentCountryText.isVisible().catch(() => false)) {
                    return false;
                }

                await currentCountryText.click({ force: true }).catch(async () => {
                    const box = await currentCountryText.boundingBox().catch(() => null);
                    if (box) {
                        await page.mouse.click(box.x + Math.min(300, box.width + 260), box.y + box.height / 2);
                    }
                });
                await page.waitForTimeout(700);

                const optionLocators = [
                    page.getByRole('option', { name: /^United States$/i }).first(),
                    page.locator('[role="option"]').filter({ hasText: /^United States$/i }).first(),
                    page.locator('li, div, button, span').filter({ hasText: /^United States$/i }).last()
                ];

                for (const option of optionLocators) {
                    if (await option.isVisible().catch(() => false)) {
                        await option.click({ force: true });
                        await page.waitForTimeout(1200);
                        if (await validateCountry()) {
                            console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                            return true;
                        }
                    }
                }

                await page.keyboard.type(targetLabel, { delay: 20 }).catch(() => { });
                await page.keyboard.press('Enter').catch(() => { });
                await page.waitForTimeout(1200);
                return validateCountry();
            };

            if (targetCode === 'US' && await clickCountryTextFallback()) {
                console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                return true;
            }

            const clickBillingAddressRowFallback = async () => {
                const billingLabel = page.getByText(/^Billing address$/i).last();
                const labelBox = await billingLabel.boundingBox().catch(() => null);
                if (!labelBox) {
                    return false;
                }

                for (let attempt = 1; attempt <= 2; attempt += 1) {
                    await page.mouse.click(labelBox.x + 300, labelBox.y + 34);
                    await page.waitForTimeout(700);

                    const countryOption = page.getByRole('option', { name: /^United States$/i }).first();
                    if (await countryOption.isVisible().catch(() => false)) {
                        await countryOption.click({ force: true });
                    } else {
                        const textOption = page.locator('li, div, button, span')
                            .filter({ hasText: /^United States$/i })
                            .last();
                        if (await textOption.isVisible().catch(() => false)) {
                            await textOption.click({ force: true });
                        } else {
                            await page.keyboard.type(targetLabel, { delay: 20 }).catch(() => { });
                            await page.keyboard.press('Enter').catch(() => { });
                        }
                    }

                    await page.waitForTimeout(1200);
                    if (await validateCountry()) {
                        console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                        return true;
                    }
                }
                return false;
            };

            if (targetCode === 'US' && await clickBillingAddressRowFallback()) {
                return true;
            }

            const comboCount = await page.getByRole('combobox').count().catch(() => 0);
            for (let i = 0; i < comboCount; i += 1) {
                const combo = page.getByRole('combobox').nth(i);
                if (!await combo.isVisible().catch(() => false)) {
                    continue;
                }
                const text = await combo.textContent().catch(() => '');
                const value = await combo.inputValue().catch(() => '');
                if (i > 0 && !/Japan|United States|Country|国家/i.test(`${text} ${value}`)) {
                    continue;
                }

                await combo.click({ force: true }).catch(() => { });
                await page.waitForTimeout(600);
                const countryOption = page.getByRole('option', { name: new RegExp(`^${targetLabel}$`, 'i') }).first();
                if (await countryOption.isVisible().catch(() => false)) {
                    await countryOption.click({ force: true });
                    await page.waitForTimeout(1200);
                    if (await validateCountry()) {
                        console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                        return true;
                    }
                }

                await page.keyboard.press('Escape').catch(() => { });
            }

            if (await validateCountry()) {
                console.log(`✅ [步骤] Stripe 账单国家已确认: ${targetCode}`);
                return true;
            }
            throw new Error(`Stripe 账单国家未能切换到 ${targetCode}`);
        };

        await ensureStripeBillingCountry();

        const expandStripeManualAddress = async () => {
            const manualLink = page.getByText(/Enter address manually/i).first();
            if (await manualLink.isVisible().catch(() => false)) {
                console.log("📝 [步骤] Stripe 地址切换为手动填写模式...");
                await manualLink.click({ force: true });
                await page.waitForTimeout(1000);
                return true;
            }
            return false;
        };

        await expandStripeManualAddress();

        const fillAddress = async () => {
            console.log("📝 [步骤] 正在填写 Stripe 街道地址...");
            await expandStripeManualAddress();

            // 街道地址是 Stripe 表单的核心字段：30s 没出现则刷新一次再等 30s
            await waitVisibleWithReload('#billingAddressLine1', {
                firstWaitMs: 30000,
                secondWaitMs: 30000,
                reloadGotoUrl: paypalUrl,
            });
            await page.locator('#billingAddressLine1').waitFor({ state: 'attached', timeout: 10000 });
            await page.waitForFunction(() => {
                const input = document.querySelector('#billingAddressLine1');
                return input && !input.disabled && input.getAttribute('aria-disabled') !== 'true';
            }, { timeout: 30000 });

            await humanFillInput(page, page.locator('#billingAddressLine1'), CONFIG.billing.address);

            // 等待一下，看 Stripe 地址自动补全下拉是否出现
            await page.waitForTimeout(randomDelay(800, 1500));

            // Stripe 地址补全下拉的常见选择器
            const dropdownSelectors = [
                '.AddressAutocomplete-option',
                '[data-testid="address-autocomplete-option"]',
                '.AddressAutocomplete li',
                '[class*="autocomplete"] li',
                '[class*="suggestion"]',
                '[class*="Suggestion"]',
            ];

            let dropdownFound = false;

            for (const sel of dropdownSelectors) {
                try {
                    const option = page.locator(sel).first();
                    const visible = await option.isVisible().catch(() => false);
                    if (visible) {
                        console.log(`✅ [地址] 检测到地址补全下拉 (${sel})，正在选择第一项...`);
                        await page.keyboard.press('ArrowDown');
                        await page.waitForTimeout(randomDelay(200, 400));
                        await page.keyboard.press('Enter');
                        dropdownFound = true;
                        addressAutoFilled = true; // Stripe 会自动填充 zip/city
                        await page.waitForTimeout(randomDelay(400, 800));
                        break;
                    }
                } catch (_) { /* 继续尝试下一个 selector */ }
            }
            await page.waitForTimeout(2000);
            if (!dropdownFound) {
                // 没有下拉框：点一下页面顶部安全的空白区域，让地址框失焦
                // (静默) 地址补全下拉未出现
                // 点击页面顶部区域（远离表单，不会误触其他输入框）
                const safeX = randomDelay(800, 1100);
                const safeY = randomDelay(30, 80);
                await page.mouse.move(safeX, safeY, { steps: 20 });
                page.lastMouseX = safeX; page.lastMouseY = safeY;
                await page.waitForTimeout(randomDelay(100, 300));
                await page.mouse.down();
                await page.waitForTimeout(randomDelay(50, 100));
                await page.mouse.up();
                await page.waitForTimeout(randomDelay(300, 600));
            }

            console.log("✅ [步骤] 街道地址填写完成。");
            await afterFieldTransition(page, 'address');
        };
        const fillName = async () => {
            console.log("📝 [步骤] 正在填写 Stripe 账单姓名...");
            const nameInput = page.locator('#billingName').first();
            try {
                await nameInput.waitFor({ state: 'attached', timeout: 1000 });
                if (await nameInput.isVisible()) {
                    await humanFillInput(page, nameInput, CONFIG.billing.name);
                    console.log("✅ [步骤] 姓名填写完成。");
                    await afterFieldTransition(page, 'name');
                }
            } catch (error) { console.log('⏩ 姓名输入框不存在，已跳过'); }
        };
        const getUsStateLabel = (stateCode) => {
            const code = String(stateCode || '').trim().toUpperCase();
            const states = {
                AL: 'Alabama', AK: 'Alaska', AZ: 'Arizona', AR: 'Arkansas', CA: 'California',
                CO: 'Colorado', CT: 'Connecticut', DE: 'Delaware', FL: 'Florida', GA: 'Georgia',
                HI: 'Hawaii', ID: 'Idaho', IL: 'Illinois', IN: 'Indiana', IA: 'Iowa',
                KS: 'Kansas', KY: 'Kentucky', LA: 'Louisiana', ME: 'Maine', MD: 'Maryland',
                MA: 'Massachusetts', MI: 'Michigan', MN: 'Minnesota', MS: 'Mississippi',
                MO: 'Missouri', MT: 'Montana', NE: 'Nebraska', NV: 'Nevada', NH: 'New Hampshire',
                NJ: 'New Jersey', NM: 'New Mexico', NY: 'New York', NC: 'North Carolina',
                ND: 'North Dakota', OH: 'Ohio', OK: 'Oklahoma', OR: 'Oregon', PA: 'Pennsylvania',
                RI: 'Rhode Island', SC: 'South Carolina', SD: 'South Dakota', TN: 'Tennessee',
                TX: 'Texas', UT: 'Utah', VT: 'Vermont', VA: 'Virginia', WA: 'Washington',
                WV: 'West Virginia', WI: 'Wisconsin', WY: 'Wyoming', DC: 'District of Columbia'
            };
            return states[code] || code;
        };

        const fillStripeState = async () => {
            const stateCode = String(CONFIG.billing.state || '').trim().toUpperCase();
            if (!stateCode) {
                return false;
            }
            const stateLabel = getUsStateLabel(stateCode);
            const stateSelectors = [
                '#billingAdministrativeArea',
                '#billingAddressState',
                '#billingState',
                'select[name="billingAdministrativeArea"]',
                'select[name="billingAddressState"]',
                'select[name="billingState"]',
                '[data-testid="billing-administrative-area"] select'
            ];

            const validateState = async () => {
                for (const sel of stateSelectors) {
                    const loc = page.locator(sel).first();
                    if (!await loc.isVisible().catch(() => false)) {
                        continue;
                    }
                    const value = String(await loc.inputValue().catch(() => '') || '').trim();
                    const text = String(await loc.textContent().catch(() => '') || '').trim();
                    if (value.toUpperCase() === stateCode || new RegExp(`\\b${stateLabel}\\b`, 'i').test(`${value} ${text}`)) {
                        return true;
                    }
                }
                const visibleText = await page.locator(':visible').allTextContents()
                    .then((texts) => texts.join(' ').replace(/\s+/g, ' ').trim())
                    .catch(() => '');
                return new RegExp(`\\b(${stateCode}|${stateLabel})\\b`, 'i').test(visibleText);
            };

            for (const sel of stateSelectors) {
                const stateLoc = page.locator(sel).first();
                if (!await stateLoc.isVisible().catch(() => false)) {
                    continue;
                }
                await stateLoc.selectOption({ value: stateCode }).catch(async () => {
                    await stateLoc.selectOption({ label: stateLabel }).catch(async () => {
                        await stateLoc.selectOption({ label: new RegExp(`^${stateLabel}$`, 'i') }).catch(async () => {
                            await humanFillInput(page, stateLoc, stateCode, false, true).catch(() => { });
                        });
                    });
                });
                await stateLoc.evaluate((node) => {
                    node.dispatchEvent(new Event('input', { bubbles: true }));
                    node.dispatchEvent(new Event('change', { bubbles: true }));
                }).catch(() => { });
                await page.waitForTimeout(700);
                if (await validateState()) {
                    console.log(`✅ [步骤] Stripe 州/省已选择: ${stateCode}`);
                    return true;
                }
            }

            const comboCount = await page.getByRole('combobox').count().catch(() => 0);
            for (let i = 0; i < comboCount; i += 1) {
                const combo = page.getByRole('combobox').nth(i);
                if (!await combo.isVisible().catch(() => false)) {
                    continue;
                }
                const text = await combo.textContent().catch(() => '');
                const value = await combo.inputValue().catch(() => '');
                if (/United States|Japan|Country|国家/i.test(`${text} ${value}`)) {
                    continue;
                }
                if (i === 0 && !/State|Province|Prefecture|州|省/i.test(`${text} ${value}`)) {
                    continue;
                }

                await combo.click({ force: true }).catch(() => { });
                await page.waitForTimeout(500);
                const optionByLabel = page.getByRole('option', { name: new RegExp(`^${stateLabel}$`, 'i') }).first();
                const optionByCode = page.getByRole('option', { name: new RegExp(`^${stateCode}$`, 'i') }).first();
                if (await optionByLabel.isVisible().catch(() => false)) {
                    await optionByLabel.click({ force: true });
                } else if (await optionByCode.isVisible().catch(() => false)) {
                    await optionByCode.click({ force: true });
                } else {
                    await page.keyboard.press('Escape').catch(() => { });
                    continue;
                }
                await page.waitForTimeout(700);
                if (await validateState()) {
                    console.log(`✅ [步骤] Stripe 州/省已选择: ${stateCode}`);
                    return true;
                }
            }

            console.warn(`⚠️ [步骤] Stripe 州/省字段未找到或未选中: ${stateCode}`);
            return false;
        };

        const fillZipAndCity = async () => {
            if (addressAutoFilled) {
                console.log("⏩ [步骤] 地址已由下拉自动填充，跳过邮编与城市。");
                return;
            }
            console.log("📝 [步骤] 正在填写 Stripe 邮编、州与城市...");

            // 这两个字段在 Stripe 部分账户类型下不存在；做一次 isVisible 预检（最多等 6s）
            // 避免直接进入 humanFillInput 触发 50s 超时浪费时间
            const zipLoc = page.locator('#billingPostalCode').first();
            const cityLoc = page.locator('#billingLocality, #billingAddressCity').first();
            const zipVisible = await zipLoc.isVisible({ timeout: 6000 }).catch(() => false);
            const cityVisible = await cityLoc.isVisible({ timeout: 1000 }).catch(() => false);
            const stateFilled = await fillStripeState();

            if (!zipVisible && !cityVisible && !stateFilled) {
                console.log("⏩ [步骤] 当前 Stripe 表单无邮编 / 州 / 城市字段，跳过。");
                return;
            }

            if (Math.random() > 0.5) {
                if (zipVisible) {
                    await humanFillInput(page, zipLoc, CONFIG.billing.zip);
                    await afterFieldTransition(page, 'zip');
                }
                if (cityVisible) {
                    await humanFillInput(page, cityLoc, CONFIG.billing.city);
                }
            } else {
                if (cityVisible) {
                    await humanFillInput(page, cityLoc, CONFIG.billing.city);
                    await afterFieldTransition(page, 'city');
                }
                if (zipVisible) {
                    await humanFillInput(page, zipLoc, CONFIG.billing.zip);
                }
            }
            console.log("✅ [步骤] 邮编与城市填写完成。");
            await afterFieldTransition(page, 'zipCity');
        };
        const fillOrders = [
            [fillAddress, fillName, fillZipAndCity],
            [fillName, fillAddress, fillZipAndCity],
            [fillAddress, fillZipAndCity, fillName],
        ];
        const chosenOrder = fillOrders[Math.floor(Math.random() * fillOrders.length)];
        // (静默) 拟人填写顺序
        for (const fillFn of chosenOrder) {
            await fillFn();
            if (Math.random() < 0.3) {
                // (静默) 鼠标漫游
                await continuousHumanRoam(page, randomDelay(1000, 2000));
            }
        }

        // Phase 3D: 勾选协议
        // (静默) 检查已填内容
        await page.waitForTimeout(randomDelay(1000, 2500));
        if (Math.random() < 0.3) {
            await page.mouse.wheel(0, randomDelay(-100, -40));
            await page.waitForTimeout(randomDelay(800, 1500));
            await page.mouse.wheel(0, randomDelay(60, 120));
            await page.waitForTimeout(randomDelay(500, 1000));
        }
        const isTermsChecked = async () => {
            return page.evaluate(() => {
                const direct = document.querySelector('#termsOfServiceConsentCheckbox');
                if (direct && direct.checked) {
                    return true;
                }

                const inputs = Array.from(document.querySelectorAll('input[type="checkbox"]'));
                for (const input of inputs) {
                    let current = input;
                    for (let depth = 0; current && depth < 5; depth += 1, current = current.parentElement) {
                        const text = String(current.textContent || '');
                        if (/you'?ll be charged|terms of use|privacy policy/i.test(text)) {
                            return Boolean(input.checked);
                        }
                    }
                }

                const ariaNodes = Array.from(document.querySelectorAll('[role="checkbox"]'));
                for (const node of ariaNodes) {
                    const text = String(node.textContent || node.parentElement?.textContent || '');
                    if (/you'?ll be charged|terms of use|privacy policy/i.test(text)) {
                        return String(node.getAttribute('aria-checked') || '').toLowerCase() === 'true';
                    }
                }
                return false;
            }).catch(() => false);
        };

        const ensureTermsChecked = async () => {
            const checkboxSelectors = [
                '#termsOfServiceConsentCheckbox',
                'input[type="checkbox"][id*="terms"]',
                'input[type="checkbox"][name*="terms"]'
            ];

            for (const sel of checkboxSelectors) {
                const checkbox = page.locator(sel).first();
                if (await checkbox.isVisible().catch(() => false)) {
                    await checkbox.check({ force: true }).catch(async () => {
                        await checkbox.click({ force: true });
                    });
                    await page.waitForTimeout(500);
                    if (await isTermsChecked()) {
                        return true;
                    }
                }
            }

            const termsText = page.getByText(/You'll be charged|You will be charged|Terms of Use/i).first();
            const termsBox = await termsText.boundingBox().catch(() => null);
            if (termsBox) {
                const cbClickX = Math.max(5, termsBox.x - 22);
                const cbClickY = termsBox.y + Math.min(12, termsBox.height / 2);
                await page.mouse.move(cbClickX, cbClickY, { steps: randomDelay(20, 35) });
                page.lastMouseX = cbClickX; page.lastMouseY = cbClickY;
                await page.waitForTimeout(randomDelay(300, 700));
                await page.mouse.down();
                await page.waitForTimeout(randomDelay(50, 120));
                await page.mouse.up();
                await page.waitForTimeout(700);
                if (await isTermsChecked()) {
                    return true;
                }
            }

            const fallback = page.locator('.Checkbox-Input').last();
            const cbBox = await fallback.boundingBox().catch(() => null);
            if (cbBox) {
                await page.mouse.click(cbBox.x + cbBox.width / 2, cbBox.y + cbBox.height / 2);
                await page.waitForTimeout(700);
            }
            return isTermsChecked();
        };

        if (!await ensureTermsChecked()) {
            throw new Error('Stripe 协议复选框未成功勾选');
        }
        console.log("✅ [步骤] 协议勾选完成。");
        await page.waitForTimeout(randomDelay(600, 1500));

        // Phase 3E: 提交按钮 —— 极致拟人化点击
        // (静默) 提交前漫游
        await continuousHumanRoam(page, randomDelay(1500, 3000));
        await mouseBreathing(page, randomDelay(500, 1000));
        console.log("⏳ [步骤] 正在准备提交 Stripe Checkout...");

        const findStripeSubmitButton = async () => {
            const selectors = [
                'button[type="submit"]:has-text("Subscribe")',
                'button:has-text("Subscribe")',
                '.SubmitButton',
                'button[type="submit"]'
            ];
            for (const sel of selectors) {
                const candidate = page.locator(sel).first();
                if (await candidate.isVisible().catch(() => false)) {
                    return candidate;
                }
            }
            return page.locator('.SubmitButton-IconContainer').first();
        };

        const button = await findStripeSubmitButton();
        try {
            await button.waitFor({ state: 'visible', timeout: 10000 });
        } catch (_) {
            console.log('🔄 [步骤] 提交按钮未渲染，刷新一次后重试...');
            try {
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
                await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => { });
            } catch (e) {
                console.warn(`⚠️ [步骤] 刷新失败: ${e.message}`);
            }
            await button.waitFor({ state: 'visible', timeout: 30000 });
        }
        await button.scrollIntoViewIfNeeded().catch(() => { });
        const box = await button.boundingBox();

        if (box) {
            const btnCenterX = box.x + box.width / 2;
            const btnCenterY = box.y + box.height / 2;

            // === Step 1: 视线先移到按钮上方区域（不是精准瞄准，像在看页面下方）
            const glanceX = box.x + randomDelay(-60, box.width + 60);
            const glanceY = box.y - randomDelay(60, 140);
            await page.mouse.move(glanceX, glanceY, { steps: randomDelay(25, 40) });
            page.lastMouseX = glanceX; page.lastMouseY = glanceY;
            await page.waitForTimeout(randomDelay(600, 1400)); // 像在"读"按钮上方的文字

            // === Step 2: 鼠标慢慢滑向按钮（弧形移动，经过按钮左侧）
            const midX = box.x - randomDelay(10, 50); // 从左边弧线进入
            const midY = box.y + randomDelay(5, box.height - 5);
            await page.mouse.move(midX, midY, { steps: randomDelay(15, 25) });
            page.lastMouseX = midX; page.lastMouseY = midY;
            await page.waitForTimeout(randomDelay(200, 500));

            // === Step 3: 最终定位到按钮上（轻微偏离中心，真人不会精准点中心）
            const clickX = btnCenterX + randomDelay(-Math.floor(box.width * 0.3), Math.floor(box.width * 0.3));
            const clickY = btnCenterY + randomDelay(-Math.floor(box.height * 0.3), Math.floor(box.height * 0.3));
            await page.mouse.move(clickX, clickY, { steps: randomDelay(10, 18) });
            page.lastMouseX = clickX; page.lastMouseY = clickY;

            // === Step 4: 悬停在按钮上，停顿（犹豫感，真人会停一下再点）
            await page.waitForTimeout(randomDelay(400, 1000));

            // === Step 5: 25% 概率"反悔一下" —— 鼠标溜走再回来
            if (Math.random() < 0.25) {
                // (静默) 犹豫模拟
                const wanderX = clickX + randomDelay(-80, 80);
                const wanderY = clickY + randomDelay(20, 80);
                await page.mouse.move(wanderX, wanderY, { steps: 12 });
                await page.waitForTimeout(randomDelay(500, 1200));
                // 再移回来
                await page.mouse.move(
                    btnCenterX + randomDelay(-10, 10),
                    btnCenterY + randomDelay(-5, 5),
                    { steps: 15 }
                );
                await page.waitForTimeout(randomDelay(200, 500));
            }

            // === Stripe 提交前完整性效验 (不比对一致性，仅确保非空) ===
            const validateStripeCompleteness = async (page) => {
                const validateStartedAt = Date.now();
                console.log("🔍 [效验] 正在进行 Stripe 提交前数据完整性校验...");
                await ensureStripeBillingCountry();
                // 即便国家未变更，仍保险性确认 manual 模式（避免 Stripe 自行收回手动表单）
                await expandStripeManualAddress();
                await fillStripeState();
                // 校验 Stripe 表单完整性：发现空值或不一致就补填，并二次复核。
                const criticalSelectors = [
                    { selector: '#billingName', name: "Stripe 姓名", expectedValue: CONFIG.billing.name, fastMode: true },
                    { selector: '#billingAddressLine1', name: "Stripe 街道地址", expectedValue: CONFIG.billing.address, looseTextMode: true, fastMode: true },
                    { selector: '#billingLocality, #billingAddressCity', name: "Stripe 城市", expectedValue: CONFIG.billing.city, fastMode: true },
                    {
                        selector: '#billingAdministrativeArea, #billingAddressState, #billingState',
                        name: "Stripe 州/省",
                        expectedValue: CONFIG.billing.state,
                        acceptedValues: [CONFIG.billing.state, getUsStateLabel(CONFIG.billing.state)],
                        repair: async () => fillStripeState()
                    },
                    { selector: '#billingPostalCode', name: "Stripe 邮编", expectedValue: CONFIG.billing.zip, digitsMode: true, fastMode: true }
                ];
                let refilledCount = 0;
                for (const item of criticalSelectors) {
                    const locator = page.locator(item.selector).first();
                    const field = { ...item, selector: locator };
                    const visible = await locator.isVisible().catch(() => false);
                    if (!visible) {
                        await verifyAndRepairField(page, field);
                        continue;
                    }
                    const before = await readFormValue(locator, { timeoutMs: 1000 }).catch(() => '');
                    await verifyAndRepairField(page, field);
                    const after = await readFormValue(locator, { timeoutMs: 1000 }).catch(() => '');
                    if (String(before || '') !== String(after || '')) {
                        refilledCount++;
                    }
                }
                const elapsedMs = Date.now() - validateStartedAt;
                if (refilledCount === 0) {
                    console.log(`✅ [效验] Stripe 表单完整性通过 (${elapsedMs}ms)`);
                } else {
                    console.log(`✅ [效验] Stripe 表单已补填并复核通过 (${refilledCount} 项, ${elapsedMs}ms)`);
                }
            };
            await validateStripeCompleteness(page);
            await assertTotalDueTodayZero('提交 Stripe 前', 12000);

            const submitDisabled = await button.evaluate((el) => {
                return Boolean(el.disabled)
                    || String(el.getAttribute('aria-disabled') || '').toLowerCase() === 'true'
                    || /\b(disabled|is-disabled)\b/i.test(String(el.className || ''));
            }).catch(() => false);
            if (submitDisabled) {
                throw new Error('Stripe Subscribe 按钮仍不可点击，请检查 PayPal 选项 / 协议勾选 / 地址字段');
            }

            // === Step 6: 真实按压（mousedown -> 停留 80-180ms -> mouseup）
            // 真人点击按钮的按压时长约 80-200ms，不长按不瞬释放
            const beforeSubmitUrl = page.url();
            await page.mouse.down();
            // (静默) 提交按钮按压
            await page.waitForTimeout(randomDelay(80, 180));
            await page.mouse.up();
            console.log("🖱️ [步骤] 提交按钮已点击");

            // 点完之后鼠标轻微抖动（手指离开后的自然余震）
            await page.mouse.move(
                clickX + randomDelay(-3, 3),
                clickY + randomDelay(-3, 3),
                { steps: 3 }
            );
            page._stripeBeforeSubmitUrl = beforeSubmitUrl;
        } else {
            page._stripeBeforeSubmitUrl = page.url();
            await button.click({ timeout: 10000 });
            console.log("🖱️ [步骤] 提交按钮已点击");
        }

        const waitForPayPalRedirect = async () => {
            const beforeUrl = String(page._stripeBeforeSubmitUrl || '');
            const deadline = Date.now() + 90000;
            let nextProgressLogAt = Date.now() + 15000;
            let lastUrl = page.url();
            let firstStripeTransientErrorAt = 0;
            // 跳转 PayPal 期间偶发 chain/TLS 抖动 → chrome-error://chromewebdata
            // Stripe 服务端已经记录了 checkout session，reload 中间页通常能恢复，没必要瞬间 throw
            // 实测 cliproxy 链路单次 TLS 失败率 ~25%，且常见"短暂集体挂"窗口；放宽次数 + 加长间隔覆盖坏窗口
            let networkRecoverAttempts = 0;
            const MAX_REDIRECT_RECOVERY = 5;
            const RECOVERY_BACKOFF_MS = 8000;
            while (Date.now() < deadline) {
                await page.waitForTimeout(1000);
                lastUrl = page.url();
                const networkError = await getBrowserNetworkError(page);
                if (networkError) {
                    if (networkRecoverAttempts < MAX_REDIRECT_RECOVERY) {
                        networkRecoverAttempts += 1;
                        console.warn(`⚠️ [步骤] Stripe 提交后浏览器网络异常，第 ${networkRecoverAttempts}/${MAX_REDIRECT_RECOVERY} 次刷新尝试 (等 ${RECOVERY_BACKOFF_MS / 1000}s): ${networkError}`);
                        // 先等链路自愈，再 reload，避免在坏窗口内连环失败
                        await page.waitForTimeout(RECOVERY_BACKOFF_MS);
                        await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(async () => {
                            const targetUrl = lastUrl || beforeUrl;
                            if (targetUrl) {
                                await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => { });
                            }
                        });
                        continue;
                    }
                    throw new Error(`${PAYMENT_PROXY_SESSION_BAD_MARKER}: Stripe 提交后等待 PayPal 跳转 浏览器网络/TLS错误 (${networkError})`);
                }
                if (/paypal\.com/i.test(lastUrl)) {
                    return true;
                }
                if (lastUrl && beforeUrl && lastUrl !== beforeUrl && !/pay\.openai\.com\/c\/pay/i.test(lastUrl)) {
                    return true;
                }

                const visibleText = await page.locator(':visible').allTextContents()
                    .then((texts) => texts.join(' ').replace(/\s+/g, ' ').trim())
                    .catch(() => '');
                if (/Processing/i.test(visibleText)) {
                    if (Date.now() >= nextProgressLogAt) {
                        const leftSeconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
                        console.log(`⏳ [步骤] Stripe 已提交，等待 PayPal 跳转中... 剩余约 ${leftSeconds}s`);
                        nextProgressLogAt = Date.now() + 15000;
                    }
                    continue;
                }
                const stripeTransientErrorMatch = visibleText.match(/(Something went wrong)[^.。]*/i);
                if (stripeTransientErrorMatch) {
                    if (!firstStripeTransientErrorAt) {
                        firstStripeTransientErrorAt = Date.now();
                        console.warn(`⚠️ [步骤] Stripe 提交后短暂提示异常，继续等待 PayPal 跳转: ${stripeTransientErrorMatch[0]}`);
                        continue;
                    }
                    if (Date.now() - firstStripeTransientErrorAt < 8000) {
                        continue;
                    }
                    lastUrl = page.url();
                    if (/paypal\.com/i.test(lastUrl)) {
                        return true;
                    }
                    const recheckText = await page.locator(':visible').allTextContents()
                        .then((texts) => texts.join(' ').replace(/\s+/g, ' ').trim())
                        .catch(() => '');
                    if (!/Something went wrong/i.test(recheckText)) {
                        firstStripeTransientErrorAt = 0;
                        continue;
                    }
                    throw new Error(`Stripe 提交失败: ${stripeTransientErrorMatch[0]}`);
                }

                const stripeErrorMatch = visibleText.match(/(Your payment was not processed|This field is required|complete your billing|complete your address|declined|unable to process|payment method was declined)[^.。]*/i);
                if (stripeErrorMatch) {
                    throw new Error(`Stripe 提交失败: ${stripeErrorMatch[0]}`);
                }
                if (Date.now() >= nextProgressLogAt) {
                    const leftSeconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
                    console.log(`⏳ [步骤] Stripe 已提交，等待 PayPal 跳转中... 剩余约 ${leftSeconds}s`);
                    nextProgressLogAt = Date.now() + 15000;
                }
            }

            throw createLogOnlyActivationError(
                ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT,
                `Stripe submit did not redirect to PayPal within 90s; current URL=${sanitizeUrlForLog(lastUrl)}`,
                { stage: 'stripe_paypal_redirect' }
            );
        };

        console.log("⏳ [步骤] Stripe Checkout 已提交，等待 PayPal 跳转（最多 90s）...");
        await waitForPayPalRedirect();

        // 🔑 HAR 关键发现: human_security_submit_await_time = 6013ms
        // HumanSecurity (PerimeterX) 要求提交后至少等待 6 秒才算人类行为
        // 这段时间内保持鼠标轻微颤动（模拟真人盯着页面等待跳转）
        // (静默) HumanSecurity 6s 风控等待
        await mouseBreathing(page, randomDelay(6000, 8000));
        // Phase 4: PayPal 账户创建
        // 先等页面加载，刷新一次确保 PayPal 页面干净，再检查滑块
        console.log("⏳ [步骤] 等待跳转到 PayPal 页面...");
        await page.waitForLoadState('domcontentloaded', { timeout: 30000 }).catch(() => { });
        await solveSlider(); // PayPal 页面的滑块检查
        const initialDataDomeState = await hasPayPalDataDomeChallenge();
        if (initialDataDomeState.matched || page._lastSecurityChallengeType === 'datadome-captcha') {
            throw createLogOnlyActivationError(
                ERROR_CODES.PAYPAL_DATADOME_CHALLENGE,
                `PayPal DataDome challenge detected before account creation; frames=${initialDataDomeState.descriptors.join(' | ')}`,
                { stage: 'paypal_account_create' }
            );
        }
        await checkCriticalErrors();
        await assertNoBrowserNetworkError(page, 'PayPal 页面加载', paypalUrl);
        console.log("⏳ [步骤] 正在等待 PayPal 创建账户按钮出现...");
        if (!/paypal\.com/i.test(page.url())) {
            throw new Error(`未进入 PayPal 页面，当前 URL=${sanitizeUrlForLog(page.url())}`);
        }
        // PayPal 偶发只渲染静态欢迎页（"PayPal is the safer, easier way to pay" + 购物袋盾牌图），
        // 此时按钮永远不出现。多刷新几次给 PayPal 重新拉账户表单的机会。
        const getCreateAccountButton = () => page.locator([
            "button:has-text('Create an Account')",
            "[role='button']:has-text('Create an Account')",
            "a:has-text('Create an Account')",
            "input[type='button'][value*='Create an Account' i]",
            "input[type='submit'][value*='Create an Account' i]"
        ].join(', ')).first();
        const tryWaitCreateBtn = async (timeoutMs = 25000) => {
            const createButton = getCreateAccountButton();
            try {
                await createButton.waitFor({ state: 'visible', timeout: timeoutMs });
                return true;
            } catch (_) { }
            try {
                await page.getByText(/^Create an Account$/i).waitFor({ state: 'visible', timeout: 1200 });
                return true;
            } catch (_) { return false; }
        };
        let createBtnReady = await tryWaitCreateBtn(25000);
        let refreshAttempts = 0;
        while (!createBtnReady && refreshAttempts < 2) {
            refreshAttempts += 1;
            console.log(`🔄 [步骤] 未渲染 Create an Account（第 ${refreshAttempts}/2 次刷新 PayPal 页面...）`);
            try {
                if (!/paypal\.com/i.test(page.url())) {
                    throw new Error(`当前不在 PayPal 页面，停止刷新: ${sanitizeUrlForLog(page.url())}`);
                }
                await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
                await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => { });
            } catch (e) {
                console.warn(`⚠️ [步骤] 刷新失败: ${e.message}`);
            }
            await solveSlider().catch(() => { });
            const dataDomeState = await hasPayPalDataDomeChallenge();
            if (dataDomeState.matched || page._lastSecurityChallengeType === 'datadome-captcha') {
                throw createLogOnlyActivationError(
                    ERROR_CODES.PAYPAL_DATADOME_CHALLENGE,
                    `PayPal DataDome challenge detected while waiting Create an Account; frames=${dataDomeState.descriptors.join(' | ')}`,
                    { stage: 'paypal_account_create' }
                );
            }
            await assertNoBrowserNetworkError(page, 'PayPal 创建账户表单等待', paypalUrl);
            createBtnReady = await tryWaitCreateBtn(25000);
        }
        if (!createBtnReady) {
            const currentUrl = page.url();
            if (currentUrl.includes('paypal.com/agreements/approve')) {
                throw createLogOnlyActivationError(
                    ERROR_CODES.PAYPAL_APPROVE_STUCK,
                    `PayPal approve page stayed without Create an Account; URL=${sanitizeUrlForLog(currentUrl)}`,
                    { stage: 'paypal_approve' }
                );
            }
            throw new Error(`PayPal 未渲染创建账户表单（已刷新 ${refreshAttempts} 次仍只见欢迎页, URL=${sanitizeUrlForLog(currentUrl)}）`);
        }


        // 🧠 看到按钮后不急着点，先停顿一下（像真人一样先确认页面内容）
        await page.waitForTimeout(randomDelay(1500, 3000));
        const createBtn = getCreateAccountButton();
        if (await createBtn.isVisible({ timeout: 1500 }).catch(() => false)) {
            await createBtn.click();
        } else {
            await page.getByText(/^Create an Account$/i).click({ timeout: 5000 });
        }

        // 等邮箱输入框出现
        const paypalEmailForSignup = String(CONFIG.billing.email || '').trim();
        console.log(`📝 [步骤] 正在填写 PayPal 登录邮箱（fast）: ${paypalEmailForSignup}`);
        await page.waitForTimeout(randomDelay(1000, 2000));
        const findPayPalEmailInput = async () => {
            const candidates = [
                page.locator('#login_email').first(),
                page.locator('input[type="email"]').first(),
                page.locator('input[name="email"]').first(),
                page.locator('input[placeholder*="email" i]').first(),
                page.locator('input[aria-label*="email" i]').first(),
                page.getByRole('textbox', { name: /email|メール/i }).first(),
                page.locator('input:visible').first()
            ];
            for (const candidate of candidates) {
                if (await candidate.isVisible({ timeout: 1500 }).catch(() => false)) {
                    return candidate;
                }
            }
            throw new Error('PayPal 邮箱输入框未找到');
        };

        const collectPayPalEmailButtonSnapshot = async () => page.locator('button, [role="button"]').evaluateAll((nodes) => nodes
            .map((node) => ({
                text: (node.innerText || node.textContent || '').replace(/\s+/g, ' ').trim(),
                disabled: Boolean(node.disabled) || String(node.getAttribute('aria-disabled') || '').toLowerCase() === 'true',
                ariaBusy: String(node.getAttribute('aria-busy') || ''),
                className: String(node.getAttribute('class') || ''),
                html: String(node.innerHTML || '').slice(0, 500),
                visible: Boolean(node.offsetWidth || node.offsetHeight || node.getClientRects().length)
            }))
            .filter((item) => item.text || item.visible)
            .slice(0, 16)
        ).catch(() => []);

        const getPayPalEmailVisibleText = async () => page.locator(':visible').allTextContents()
            .then((texts) => texts.join(' ').replace(/\s+/g, ' ').trim())
            .catch(() => '');

        const inspectPayPalEmailSubmissionState = async () => {
            const visibleText = await getPayPalEmailVisibleText();
            const buttons = await collectPayPalEmailButtonSnapshot();
            return {
                visibleText,
                buttons,
                pending: isPayPalEmailSubmissionPendingSnapshot({ buttons, visibleText })
            };
        };

        const findPayPalEmailContinueButton = async (timeoutMs = 45_000) => {
            const startedAt = Date.now();
            const candidates = [
                page.getByRole('button', { name: /Continue to Payment/i }).first(),
                page.getByRole('button', { name: /^Continue$/i }).first(),
                page.getByRole('button', { name: /Continue/i }).first(),
                page.getByRole('button', { name: /Next|Proceed|支払いに進む|続行|次へ/i }).first(),
                page.locator('button[type="submit"]').first(),
                page.locator('button:has-text("Continue"), button:has-text("Next"), button:has-text("Proceed")').first()
            ];

            while (Date.now() - startedAt < timeoutMs) {
                await assertNoBrowserNetworkError(page, 'PayPal 邮箱提交页', paypalUrl);
                await checkCriticalErrors({ settleMs: 300 }).catch((error) => {
                    throw error;
                });

                for (const candidate of candidates) {
                    const visible = await candidate.isVisible({ timeout: 300 }).catch(() => false);
                    if (!visible) {
                        continue;
                    }
                    const buttonText = normalizeVisibleText(await candidate.innerText({ timeout: 300 }).catch(() => ''));
                    const ariaBusy = await candidate.getAttribute('aria-busy', { timeout: 300 }).catch(() => '');
                    if (isPayPalEmailSubmissionPendingText(buttonText) || String(ariaBusy || '').toLowerCase() === 'true') {
                        return { status: 'pending', buttons: [{ text: buttonText, ariaBusy, visible: true }], visibleText: buttonText };
                    }
                    const enabled = await candidate.isEnabled({ timeout: 300 }).catch(() => false);
                    if (enabled) {
                        return candidate;
                    }
                }

                const state = await inspectPayPalEmailSubmissionState();
                const visibleText = state.visibleText;
                if (state.pending) {
                    return { status: 'pending', buttons: state.buttons, visibleText };
                }

                if (/log in to your paypal account|already have a paypal account|use another email|try another email|we can.?t confirm|无法确认|ログイン/i.test(visibleText)) {
                    const screenshotPath = await captureDebugScreenshot(context, page, 'paypal_email_blocked', 'PayPal邮箱提交页异常截图').catch(() => '');
                    throw createScreenshotHandledRuntimeError(
                        `PayPal 邮箱提交页被拦截/要求登录：${visibleText.slice(0, 180)}`
                            + `${screenshotPath ? `，截图: ${screenshotPath}` : ''}`,
                        { screenshotPath }
                    );
                }

                await page.waitForTimeout(1000);
            }

            const state = await inspectPayPalEmailSubmissionState();
            if (state.pending) {
                return { status: 'pending', buttons: state.buttons, visibleText: state.visibleText };
            }
            const buttons = state.buttons;
            const screenshotPath = await captureDebugScreenshot(context, page, 'paypal_email_continue_missing', 'PayPal邮箱继续按钮未找到').catch(() => '');
            throw createScreenshotHandledRuntimeError(
                `PayPal 邮箱填写后未找到可点击继续按钮，URL=${sanitizeUrlForLog(page.url())}，buttons=${JSON.stringify(buttons)}${screenshotPath ? `，截图: ${screenshotPath}` : ''}`,
                { screenshotPath }
            );
        };

        const isPayPalEmailSubmissionStepVisible = async () => {
            const emailVisible = await page.locator([
                '#login_email',
                'input[type="email"]',
                'input[name="email"]',
                'input[placeholder*="email" i]',
                'input[aria-label*="email" i]'
            ].join(', ')).first().isVisible({ timeout: 500 }).catch(() => false);
            if (!emailVisible) {
                return false;
            }
            const continueToPaymentVisible = await page.locator([
                'button:has-text("Continue to Payment")',
                '[role="button"]:has-text("Continue to Payment")'
            ].join(', ')).first().isVisible({ timeout: 500 }).catch(() => false);
            const titleVisible = await page.getByText(/Create a PayPal account|Create your PayPal account/i)
                .first()
                .isVisible({ timeout: 500 })
                .catch(() => false);
            return continueToPaymentVisible || titleVisible;
        };

        const submitPayPalEmailForSignup = async (attempt = 1) => {
            const emailInput = await findPayPalEmailInput();
            const currentValue = String(await emailInput.inputValue().catch(() => '') || '').trim();
            if (currentValue.toLowerCase() !== paypalEmailForSignup.toLowerCase()) {
                await humanFillInput(page, emailInput, paypalEmailForSignup, false, true);
                await page.waitForTimeout(randomDelay(500, 1200));
            }

            const continueState = await findPayPalEmailContinueButton();
            if (continueState?.status === 'pending') {
                console.warn(
                    `⏳ [步骤] PayPal 邮箱提交已进入处理中状态，继续等待支付信息表单渲染 `
                    + `buttons=${JSON.stringify(continueState.buttons || []).slice(0, 500)}`
                );
                return { submitted: false, pending: true };
            }
            const continueBtn = continueState?.button || continueState;
            await page.waitForTimeout(randomDelay(800, 1500));
            await continueBtn.click({ force: true });
            console.log(`✅ [步骤] 已点击 PayPal 邮箱继续按钮（第 ${attempt} 次），等待支付信息表单渲染。`);
            return { submitted: true, pending: false };
        };

        // PayPal 字段统一使用 fastMode：拟「密码管理器粘贴」，避免 hCaptcha 识别为机器人
        await submitPayPalEmailForSignup(1);

        // 🧠 等页面渲染完成再开始填表，像真人看到新页面后先扫一眼
        await page.waitForTimeout(randomDelay(2000, 3500));

        // PayPal 在「卡号」之前可能下发滑块挑战（#captcha__frame__bottom > .sliderContainer > .slider）
        // 等 #cardNumber 之前先尝试解一次；如果还看不到，则继续轮询滑块直到解开或超时
        console.log("⏳ [步骤] 等待支付表单渲染（如有滑块将自动处理）...");
        const cardLocator = page.locator('#cardNumber');
        const cardFormWaitTimeoutMs = Math.max(15000, Number(process.env.PAYPAL_CARD_FORM_WAIT_TIMEOUT_MS || 45000) || 45000);
        const hcaptchaPassiveFastFailMs = Math.max(10000, Number(process.env.PAYPAL_HCAPTCHA_PASSIVE_FAST_FAIL_MS || 25000) || 25000);
        const cardWaitDeadline = Date.now() + cardFormWaitTimeoutMs;
        let passiveChallengeFirstSeenAt = 0;
        let lastCardWaitLogAt = 0;
        let lastEmailResubmitAt = 0;
        let emailSubmissionPendingFirstSeenAt = 0;
        let lastEmailSubmissionPendingLogAt = 0;
        let emailResubmitAttempts = 0;
        const emailResubmitLimit = Math.min(2, Math.max(0, Number(process.env.PAYPAL_EMAIL_RESUBMIT_ATTEMPTS || 1) || 1));
        let cardReady = false;
        const throwPayPalPassiveHcaptchaTimeout = (message) => {
            console.warn(`🧾 [风控] ${message}；按可重试失败退出，仅记录日志不截图。`);
            throw createLogOnlyRuntimeError(message, { code: 'PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT' });
        };
        while (Date.now() < cardWaitDeadline) {
            try {
                if (await cardLocator.isVisible({ timeout: 800 })) { cardReady = true; break; }
            } catch (_) { }
            const solved = await solveSlider({ softWaitMs: 1500, quietNoChallenge: true });
            if (solved) {
                // 解完滑块后给 PayPal 一点时间重渲染
                await page.waitForTimeout(randomDelay(1500, 2500));
                continue;
            }
            const challengeType = String(page._lastSecurityChallengeType || '');
            const emailSubmissionStepVisible = await isPayPalEmailSubmissionStepVisible();
            if (emailSubmissionStepVisible) {
                const emailState = await inspectPayPalEmailSubmissionState().catch(() => ({ pending: false, buttons: [] }));
                if (emailState.pending) {
                    if (!emailSubmissionPendingFirstSeenAt) {
                        emailSubmissionPendingFirstSeenAt = Date.now();
                    }
                    if (Date.now() - lastEmailSubmissionPendingLogAt >= 10000) {
                        lastEmailSubmissionPendingLogAt = Date.now();
                        const waitedSeconds = Math.round((Date.now() - emailSubmissionPendingFirstSeenAt) / 1000);
                        console.log(
                            `⏳ [步骤] PayPal 邮箱提交仍在处理中，继续等待支付表单渲染 waited=${waitedSeconds}s`
                        );
                    }
                    await page.waitForTimeout(800);
                    continue;
                }
                emailSubmissionPendingFirstSeenAt = 0;
            } else {
                emailSubmissionPendingFirstSeenAt = 0;
            }
            if (emailResubmitAttempts < emailResubmitLimit
                && Date.now() - lastEmailResubmitAt >= 6000
                && emailSubmissionStepVisible) {
                emailResubmitAttempts += 1;
                lastEmailResubmitAt = Date.now();
                console.warn(
                    `⚠️ [步骤] PayPal 邮箱提交后仍停留创建账号页，重新点击 Continue `
                    + `(${emailResubmitAttempts}/${emailResubmitLimit})...`
                );
                await submitPayPalEmailForSignup(emailResubmitAttempts + 1);
                await page.waitForTimeout(randomDelay(1500, 2500));
                continue;
            }
            if (challengeType === 'hcaptcha-invisible') {
                if (!passiveChallengeFirstSeenAt) {
                    passiveChallengeFirstSeenAt = Date.now();
                }
                if (Date.now() - passiveChallengeFirstSeenAt >= hcaptchaPassiveFastFailMs) {
                    throwPayPalPassiveHcaptchaTimeout(
                        `PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT: PayPal hCaptcha invisible/passive `
                        + `${Math.round(hcaptchaPassiveFastFailMs / 1000)}s 未放行，支付表单未渲染；需要换付款环境后重试`
                    );
                }
            } else if (!challengeType) {
                passiveChallengeFirstSeenAt = 0;
            }
            if (Date.now() - lastCardWaitLogAt >= 10000) {
                lastCardWaitLogAt = Date.now();
                const remainingSeconds = Math.max(0, Math.ceil((cardWaitDeadline - Date.now()) / 1000));
                console.log(
                    `⏳ [步骤] PayPal 支付表单等待中，剩余 ${remainingSeconds}s`
                    + `${challengeType ? `，challenge=${challengeType}` : ''}`
                );
            }
            await page.waitForTimeout(800);
        }
        if (!cardReady) {
            if (page._lastSecurityChallengeType === 'hcaptcha-invisible') {
                throwPayPalPassiveHcaptchaTimeout('PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT: PayPal hCaptcha invisible/passive 长时间未放行，支付表单未渲染；需要换付款环境后重试');
            }
            const finalEmailState = await inspectPayPalEmailSubmissionState().catch(() => ({ pending: false, buttons: [] }));
            if (finalEmailState.pending) {
                throw createLogOnlyActivationError(
                    ERROR_CODES.PAYPAL_EMAIL_SUBMISSION_STUCK,
                    `PayPal 邮箱提交长时间停留处理中状态，支付表单未渲染；buttons=${JSON.stringify(finalEmailState.buttons || []).slice(0, 500)}`,
                    { stage: 'paypal_email_submit' }
                );
            }
            throw new Error(
                `PAYPAL_CARD_FORM_TIMEOUT: PayPal 支付表单 ${Math.round(cardFormWaitTimeoutMs / 1000)}s 未渲染 #cardNumber`
                + `，challenge=${String(page._lastSecurityChallengeType || 'none')}`
                + `，URL=${sanitizeUrlForLog(page.url())}`
            );
        }
        console.log("✅ [步骤] PayPal 支付信息表单已渲染。");

        console.log("📝 [步骤] 正在快速填写账单信息（PayPal 风控偏好「粘贴」节奏）...");
        await page.mouse.move(randomDelay(300, 700), randomDelay(200, 400), { steps: 15 });
        await page.waitForTimeout(randomDelay(400, 800));

        const billing = CONFIG.billing;
        const nameParts = String(billing.name || '').trim().split(/\s+/).filter(Boolean);
        const first = nameParts.shift() || '';
        const last = nameParts.join(' ') || first;

        const ensurePayPalBillingCountry = async () => {
            const targetCode = String(billing.country || 'US').trim().toUpperCase() || 'US';
            const targetLabels = targetCode === 'US'
                ? [/^United States$/i, /^United States of America$/i]
                : [new RegExp(`^${targetCode}$`, 'i')];
            const countrySelectors = [
                '#country',
                '#billingCountry',
                '#countryCode',
                'select[name="country"]',
                'select[name="billingCountry"]',
                'select[name="billingAddressCountry"]',
                'select[name="countryCode"]',
                'select[autocomplete="country"]',
                'select[id*="country" i]',
                'select[name*="country" i]'
            ];
            const isTargetCountry = async (loc) => {
                const value = String(await loc.inputValue().catch(() => '') || '').trim().toUpperCase();
                if (value === targetCode || (targetCode === 'US' && value === 'USA')) {
                    return true;
                }
                const selectedText = await loc.evaluate((node) => {
                    const select = node instanceof HTMLSelectElement ? node : null;
                    if (!select || select.selectedIndex < 0) return '';
                    return select.options[select.selectedIndex]?.textContent || '';
                }).catch(() => '');
                return targetLabels.some((pattern) => pattern.test(String(selectedText || '').trim()));
            };
            const dispatchCountryChange = async (loc) => {
                await loc.evaluate((node) => {
                    try {
                        node.dispatchEvent(new Event('input', { bubbles: true }));
                        node.dispatchEvent(new Event('change', { bubbles: true }));
                        node.dispatchEvent(new Event('blur', { bubbles: true }));
                    } catch (_) { }
                }).catch(() => { });
                await page.waitForLoadState('domcontentloaded', { timeout: 5000 }).catch(() => { });
                await page.waitForTimeout(1500);
            };

            for (const sel of countrySelectors) {
                const loc = page.locator(sel).first();
                if (!await loc.isVisible({ timeout: 1200 }).catch(() => false)) {
                    continue;
                }
                if (await isTargetCountry(loc)) {
                    console.log(`✅ [步骤] PayPal 账单国家已是 ${targetCode}`);
                    return;
                }
                console.log(`🌎 [步骤] 正在切换 PayPal 账单国家为 ${targetCode}...`);
                let selected = await loc.selectOption({ value: targetCode }).then(() => true).catch(() => false);
                if (!selected && targetCode === 'US') {
                    selected = await loc.selectOption({ value: 'USA' }).then(() => true).catch(() => false);
                }
                if (!selected) {
                    for (const pattern of targetLabels) {
                        selected = await loc.selectOption({ label: pattern }).then(() => true).catch(() => false);
                        if (selected) break;
                    }
                }
                await dispatchCountryChange(loc);
                if (selected && await isTargetCountry(loc)) {
                    console.log(`✅ [步骤] PayPal 账单国家已切换为 ${targetCode}`);
                    return;
                }
            }

            const currentCountryText = page.getByText(/^(Japan|United States|United States of America)$/i).first();
            if (await currentCountryText.isVisible().catch(() => false)) {
                console.log(`🌎 [步骤] 正在通过文本控件切换 PayPal 账单国家为 ${targetCode}...`);
                await currentCountryText.click({ force: true }).catch(() => { });
                await page.waitForTimeout(700);
                for (const pattern of targetLabels) {
                    const option = page.getByRole('option', { name: pattern }).first();
                    if (await option.isVisible({ timeout: 2000 }).catch(() => false)) {
                        await option.click({ force: true });
                        await page.waitForLoadState('domcontentloaded', { timeout: 5000 }).catch(() => { });
                        await page.waitForTimeout(1500);
                        console.log(`✅ [步骤] PayPal 账单国家已切换为 ${targetCode}`);
                        return;
                    }
                }
            }

            throw new Error(`PayPal 账单国家未能切换到 ${targetCode}，已停止提交`);
        };

        await ensurePayPalBillingCountry();

        // PayPal 全部字段都走 fast / digits 模式（瞬时 fill），仿密码管理器自动填充节奏
        // 字段间停 200~500ms（远小于人手 800-1500ms），更接近"自动填充 + 略停顿"的真人体验
        const paypalFieldOrder = Math.random() > 0.5 ? 'card_first' : 'name_first';

        const fillExpiryAndCvc = async () => {
            // 有效期 + CVC 短数字串：直接键盘 type（PayPal 这两个 input 多带 onInput 强格式化，page.fill() 偶发被截断）
            await page.keyboard.press('Tab');
            await page.waitForTimeout(randomDelay(120, 280));
            await page.keyboard.type(billing.expiry, { delay: randomDelay(20, 50) });
            await page.waitForTimeout(randomDelay(150, 350));
            await page.keyboard.press('Tab');
            await page.waitForTimeout(randomDelay(120, 250));
            await page.keyboard.type(billing.cvc, { delay: randomDelay(20, 50) });
            await page.waitForTimeout(randomDelay(200, 500));
        };

        if (paypalFieldOrder === 'card_first') {
            await humanFillInput(page, page.locator('#cardNumber'), billing.card, true);
            await page.waitForTimeout(randomDelay(200, 500));
            await fillExpiryAndCvc();
            await humanFillInput(page, page.locator('#firstName'), first || '', false, true);
            await page.waitForTimeout(randomDelay(180, 400));
            await humanFillInput(page, page.locator('#lastName'), last || '', false, true);
        } else {
            await humanFillInput(page, page.locator('#firstName'), first || '', false, true);
            await page.waitForTimeout(randomDelay(180, 400));
            await humanFillInput(page, page.locator('#lastName'), last || '', false, true);
            await page.waitForTimeout(randomDelay(200, 500));
            await humanFillInput(page, page.locator('#cardNumber'), billing.card, true);
            await page.waitForTimeout(randomDelay(200, 500));
            await fillExpiryAndCvc();
        }
        await page.waitForTimeout(randomDelay(300, 700));

        // Email + Phone
        const emailField = page.locator('#email');
        if (await emailField.isVisible().catch(() => false)) {
            await humanFillInput(page, emailField, billing.email, false, true);
            await page.waitForTimeout(randomDelay(180, 400));
        }
        const phoneField = page.locator('#phone');
        if (await phoneField.isVisible().catch(() => false)) {
            await humanFillInput(page, phoneField, billing.smsPhone, true);
            await page.waitForTimeout(randomDelay(180, 400));
        }
        console.log("✅ [步骤] 银行卡与身份信息填写完成。");

        // 地址（带下拉处理）—— 地址也走 fastMode；下拉是基于 input 事件触发的，快速 fill 一样能弹
        console.log("✍️ [步骤] 正在输入地址并处理联想...");
        const billingLine1 = page.locator('#billingLine1');
        if (await billingLine1.isVisible().catch(() => false)) {
            await humanFillInput(page, billingLine1, billing.address, false, true);
            await page.waitForTimeout(randomDelay(700, 1300));
            const addrOption = page.locator('[class*="suggestion"],[class*="autocomplete"] li,.AddressAutocomplete-option').first();
            if (await addrOption.isVisible().catch(() => false)) {
                await page.keyboard.press('ArrowDown');
                await page.waitForTimeout(randomDelay(150, 300));
                await page.keyboard.press('Enter');
                console.log("✅ [步骤] 地址联想已选择（PayPal 会自动填 City/State/ZIP）");
            } else {
                await page.keyboard.press('Tab');
            }
            await page.waitForTimeout(randomDelay(300, 700));
        }

        // 显式等待 PayPal 把 City/State/ZIP 这三个字段渲染出来（最多 8 秒）
        // PayPal 的 AddressAutocompleteContainer 是 React 异步加载，不等就 isVisible 会假性返回 false
        try {
            await page.locator('#billingPostalCode, #billingCity, #billingState').first().waitFor({ state: 'visible', timeout: 8000 });
        } catch (_) {
            console.warn('⚠️ [步骤] PayPal City/State/ZIP 三件套 8s 内未渲染，将按现有 DOM 做兜底尝试');
        }

        // 兜底填 City / State / ZIP —— PayPal 没自动补全或字段保留为空时手动填
        const pickFirstVisible = async (selectors, perTryMs = 5000) => {
            for (const sel of selectors) {
                const loc = page.locator(sel).first();
                if (await loc.isVisible({ timeout: perTryMs }).catch(() => false)) return loc;
            }
            return null;
        };

        const fillUntilSet = async (loc, value, label) => {
            if (!loc) {
                console.warn(`⚠️ [步骤] PayPal ${label} 没找到可见输入框，跳过`);
                return;
            }
            for (let attempt = 1; attempt <= 3; attempt += 1) {
                const cur = await loc.inputValue().catch(() => '');
                if (cur && cur.trim() === String(value).trim()) {
                    console.log(`⏩ [步骤] PayPal ${label} 已为目标值: ${cur.trim()}`);
                    return;
                }
                if (cur && cur.trim() && cur.trim() !== String(value).trim()) {
                    console.log(`📝 [步骤] PayPal ${label} 当前值=${cur.trim()}，覆盖为目标值=${value}（第${attempt}次）`);
                } else {
                    console.log(`📝 [步骤] PayPal 兜底填 ${label}: ${value}（第${attempt}次）`);
                }
                try {
                    await loc.click({ clickCount: 3 }).catch(() => { });
                    await loc.fill('').catch(() => { });
                    await loc.fill(String(value));
                    await loc.evaluate((node) => {
                        try {
                            node.dispatchEvent(new Event('input', { bubbles: true }));
                            node.dispatchEvent(new Event('change', { bubbles: true }));
                            node.dispatchEvent(new Event('blur', { bubbles: true }));
                        } catch (_) { }
                    }).catch(() => { });
                } catch (e) {
                    console.warn(`⚠️ [步骤] PayPal ${label} fill 失败: ${e.message}`);
                }
                await page.waitForTimeout(randomDelay(250, 500));
            }
            const finalVal = await loc.inputValue().catch(() => '');
            if (!finalVal || finalVal.trim() !== String(value).trim()) {
                console.warn(`⚠️ [步骤] PayPal ${label} 重试 3 次后值仍不正确：实际="${finalVal}" 期望="${value}"`);
            }
        };

        // City
        const cityLoc = await pickFirstVisible(['#billingCity', '#city', 'input[name="city"]', 'input[name="billingCity"]']);
        await fillUntilSet(cityLoc, billing.city, '城市');

        // State —— 一般是 <select>
        const stateLoc = await pickFirstVisible(['#billingState', '#state', 'select[name="state"]', 'select[name="billingState"]']);
        if (stateLoc) {
            for (let attempt = 1; attempt <= 3; attempt += 1) {
                const cur = await stateLoc.inputValue().catch(() => '');
                if (cur && cur.trim() === String(billing.state).trim()) {
                    console.log(`⏩ [步骤] PayPal State 已为目标值: ${cur}`);
                    break;
                }
                console.log(`📝 [步骤] PayPal ${attempt === 1 && !cur ? '兜底' : '重试'}选 State: ${billing.state}`);
                try {
                    await stateLoc.selectOption({ value: billing.state }).catch(async () => {
                        await stateLoc.selectOption({ label: billing.state }).catch(() => { });
                    });
                    await stateLoc.evaluate((node) => {
                        try {
                            node.dispatchEvent(new Event('change', { bubbles: true }));
                            node.dispatchEvent(new Event('blur', { bubbles: true }));
                        } catch (_) { }
                    }).catch(() => { });
                } catch (e) {
                    console.warn(`⚠️ [步骤] PayPal State 选择失败: ${e.message}`);
                }
                await page.waitForTimeout(randomDelay(250, 500));
            }
        } else {
            console.warn('⚠️ [步骤] PayPal State 没找到可见 select，跳过');
        }

        // ZIP code
        const zipLoc = await pickFirstVisible(['#billingPostalCode', '#postalCode', '#zipCode', 'input[name="postalCode"]', 'input[name="zip"]', 'input[name="billingPostalCode"]']);
        await fillUntilSet(zipLoc, billing.zip, 'ZIP');

        await page.waitForTimeout(randomDelay(300, 700));

        const fillPayPalPasswordReliably = async () => {
            const passwordLoc = page.locator('#password').first();
            const expected = String(billing.paypalPassword || '');
            if (!expected) {
                throw new Error('PayPal 账户密码未配置');
            }

            for (let attempt = 1; attempt <= 5; attempt += 1) {
                await passwordLoc.waitFor({ state: 'visible', timeout: 30000 });
                const box = await passwordLoc.boundingBox().catch(() => null);
                if (box) {
                    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 14 });
                    page.lastMouseX = box.x + box.width / 2;
                    page.lastMouseY = box.y + box.height / 2;
                    await page.waitForTimeout(randomDelay(180, 420));
                }

                await passwordLoc.click({ force: true });
                await page.waitForTimeout(randomDelay(120, 260));
                await page.keyboard.press('Control+A');
                await page.waitForTimeout(randomDelay(80, 160));
                await page.keyboard.press('Delete');
                await page.waitForTimeout(randomDelay(180, 360));

                for (const ch of expected) {
                    await page.keyboard.type(ch, { delay: randomDelay(45, 95) });
                    if (Math.random() < 0.08) {
                        await page.waitForTimeout(randomDelay(80, 180));
                    }
                }

                await passwordLoc.evaluate((node) => {
                    try {
                        node.dispatchEvent(new Event('input', { bubbles: true }));
                        node.dispatchEvent(new Event('change', { bubbles: true }));
                    } catch (_) { }
                }).catch(() => { });
                await page.waitForTimeout(randomDelay(350, 700));

                const actual = await passwordLoc.inputValue().catch(() => '');
                if (actual === expected) {
                    console.log(`✅ [步骤] PayPal 账户密码填写完成（${expected.length} 位）。`);
                    return passwordLoc;
                }

                console.warn(`⚠️ [步骤] PayPal 密码第 ${attempt}/5 次填写不完整，实际长度 ${actual.length}/${expected.length}，正在重填...`);
            }

            throw new Error('PayPal 账户密码多次填写后仍不完整，已停止提交');
        };

        // 密码：PayPal 这里一次性 fill 偶发吞字符，必须逐字输入并读回校验
        console.log("🔐 [步骤] 正在逐字填写 PayPal 账户密码...");
        await fillPayPalPasswordReliably();
        await page.waitForTimeout(randomDelay(500, 1000));

        // --- 提交前效验机制 ---
        const validateForm = async (page, fields) => {
            console.log("🔍 [效验] 正在进行提交前数据完整性校验...");
            for (const field of fields) {
                await verifyAndRepairField(page, field);
            }
        };

        const checkFields = [
            { selector: '#cardNumber', expectedValue: billing.card, name: "银行卡号", digitsMode: true },
            { selector: '#expiryDate', expectedValue: billing.expiry, name: "有效期", digitsMode: true },
            { selector: '#cvv', expectedValue: billing.cvc, name: "安全码", digitsMode: true },
            { selector: '#firstName', expectedValue: first, name: "PayPal 名", fastMode: true },
            { selector: '#lastName', expectedValue: last, name: "PayPal 姓", fastMode: true },
            { selector: '#email', expectedValue: billing.email, name: "PayPal 邮箱", fastMode: true },
            { selector: '#phone', expectedValue: billing.smsPhone, name: "手机号", digitsMode: true },
            { selector: '#billingLine1', expectedValue: billing.address, name: "PayPal 地址", looseTextMode: true, fastMode: true },
            { selector: '#billingCity, #city, input[name="city"], input[name="billingCity"]', expectedValue: billing.city, name: "PayPal 城市", fastMode: true },
            {
                selector: '#billingState, #state, select[name="state"], select[name="billingState"]',
                expectedValue: billing.state,
                name: "PayPal State",
                acceptedValues: [billing.state, getUsStateLabel(billing.state)],
                repair: async (loc) => {
                    let selected = await loc.selectOption({ value: billing.state }).then(() => true).catch(() => false);
                    if (!selected) {
                        selected = await loc.selectOption({ label: billing.state }).then(() => true).catch(() => false);
                    }
                    if (!selected) {
                        selected = await loc.selectOption({ label: getUsStateLabel(billing.state) }).then(() => true).catch(() => false);
                    }
                    if (!selected) {
                        await humanFillInput(page, loc, billing.state, false, true).catch(() => { });
                    }
                    await loc.evaluate((node) => {
                        try {
                            node.dispatchEvent(new Event('change', { bubbles: true }));
                            node.dispatchEvent(new Event('blur', { bubbles: true }));
                        } catch (_) { }
                    }).catch(() => { });
                }
            },
            { selector: '#billingPostalCode, #postalCode, #zipCode, input[name="postalCode"], input[name="zip"], input[name="billingPostalCode"]', expectedValue: billing.zip, name: "PayPal ZIP", digitsMode: true, fastMode: true },
            { selector: '#password', expectedValue: billing.paypalPassword, name: "PayPal账户密码", passwordMode: true, sensitive: true, repair: async () => fillPayPalPasswordReliably() },
        ];

        await validateForm(page, checkFields);

        // 提交前最后扫一眼（滚动查看一下）
        if (Math.random() < 0.4) {
            await page.mouse.wheel(0, randomDelay(-80, 80));
            await page.waitForTimeout(randomDelay(500, 1000));
        }

        const isPhoneRejectedError = (error) => String(error?.message || error || '').includes(PHONE_REJECTED_MARKER);
        const maxInlinePhoneSwitches = Math.max(
            1,
            Number(process.env.PAYPAL_INLINE_PHONE_SWITCH_LIMIT || DEFAULT_PAYPAL_INLINE_PHONE_SWITCH_LIMIT)
                || DEFAULT_PAYPAL_INLINE_PHONE_SWITCH_LIMIT
        );
        const paypalPhoneRejectedDisableThreshold = Math.max(
            1,
            Number(process.env.PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD || DEFAULT_PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD)
                || DEFAULT_PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD
        );
        let inlinePhoneSwitchCount = 0;
        const paypalRejectedRecordKeys = new Set();
        const buildInlinePhoneSwitchExhaustedError = (reason) => {
            const sessionError = new Error(
                `${PHONE_SESSION_REJECTED_MARKER}: PayPal 当前页面已尝试换号 `
                + `${inlinePhoneSwitchCount}/${maxInlinePhoneSwitches}，达到页内换号保护上限 reason=${reason}`
            );
            sessionError.screenshotCaptured = true;
            return sessionError;
        };
        const recordCurrentPayPalPhoneRejected = async (reason = 'phone_rejected') => {
            const phone = String(CONFIG.billing.smsPhone || '').trim();
            if (!phone) {
                return null;
            }
            const recordKey = `${activePhoneAssetId || phone}:${inlinePhoneSwitchCount}:${reason}`;
            if (paypalRejectedRecordKeys.has(recordKey)) {
                return null;
            }
            paypalRejectedRecordKeys.add(recordKey);
            try {
                const state = await store.recordPhonePaypalRejectedFailure(
                    phone,
                    paypalPhoneRejectedDisableThreshold
                );
                if (!state?.updated) {
                    console.warn(`⚠️ [资产] PayPal 拒绝手机号 ${phone}，但手机号池未找到对应资产 reason=${reason}`);
                    return state;
                }
                if (state.deactivated) {
                    console.warn(
                        `🚫 [资产] 手机号 ${phone} PayPal拒绝 ${state.count}/${state.threshold}，`
                        + `已标记不可用，后续取号会自动跳过 reason=${reason}`
                    );
                } else {
                    console.warn(
                        `↪️ [资产] 手机号 ${phone} PayPal拒绝 ${state.count}/${state.threshold}，`
                        + `本轮跳过并继续页内换号 reason=${reason}`
                    );
                }
                return state;
            } catch (recordError) {
                console.warn(`⚠️ [资产] 记录 PayPal 手机号拒绝失败 phone=${phone} reason=${reason}: ${recordError.message}`);
                return null;
            }
        };
        const reserveNextPayPalPhone = async (reason = 'phone_rejected') => {
            const ownerKey = String(process.env.PHONE_SWITCH_OWNER_KEY || process.env.RUNTIME_JOB_KEY || `paypal-phone-${process.pid}`).slice(0, 64);
            const nextPhone = await store.reservePhoneAsset(ownerKey, {
                excludedPhoneAssetIds: [...phoneSwitchExcludedAssetIds]
            });
            if (!nextPhone?.available || !nextPhone.phone?.phone || nextPhone.phone.phone === '未配置') {
                const error = new Error(`${PHONE_REJECTED_MARKER}：手机号池暂无可轮询的下一个号码`);
                error.screenshotCaptured = true;
                throw error;
            }

            const previousPhoneAssetId = activePhoneAssetId;
            if (previousPhoneAssetId) {
                await store.releaseRuntimeAssets({ phoneAssetId: previousPhoneAssetId }).catch((error) => {
                    console.warn(`⚠️ [资产] 释放旧手机号锁失败 id=${previousPhoneAssetId}: ${error.message}`);
                });
                childReservedPhoneAssetIds.delete(previousPhoneAssetId);
            }

            activePhoneAssetId = Number(nextPhone.phoneAssetId || 0) || 0;
            if (activePhoneAssetId) {
                phoneSwitchExcludedAssetIds.add(activePhoneAssetId);
                childReservedPhoneAssetIds.add(activePhoneAssetId);
            }
            CONFIG.billing.smsPhone = String(nextPhone.phone.phone || '').trim();
            CONFIG.billing.smsKey = String(nextPhone.phone.key || '').trim();
            console.log(`🔁 [步骤] PayPal 当前手机号不可用，页内切换手机号=${CONFIG.billing.smsPhone} reason=${reason}`);
            console.log(`PHONE_ASSET_SWITCHED phone=${CONFIG.billing.smsPhone} phoneAssetId=${activePhoneAssetId || ''} reason=${reason}`);
            return CONFIG.billing.smsPhone;
        };

        const revealPayPalPhoneInputForRefill = async () => {
            const phoneSelector = '#phone, input[name="phone"], input[type="tel"], input[autocomplete="tel"]';
            const phoneLoc = page.locator(phoneSelector).first();
            if (await phoneLoc.isVisible({ timeout: 800 }).catch(() => false)) {
                return phoneLoc;
            }

            const editPhoneControls = [
                "button:has-text('OK')",
                "[role='button']:has-text('OK')",
                "button:has-text('Ok')",
                "[role='button']:has-text('Ok')",
                "button[aria-label='Close']",
                "[role='button'][aria-label='Close']",
                "button:has-text('Close')",
                "button:has-text('Back')",
                "a:has-text('Back')",
                "button:has-text('Change')",
                "a:has-text('Change')",
                "button:has-text('Edit')",
                "a:has-text('Edit')",
                "button:has-text('Try another way')",
                "a:has-text('Try another way')",
                "button:has-text('different phone number')",
                "button:has-text('Use a different phone number')",
                "a:has-text('different phone number')",
                "[role='button']:has-text('different phone number')",
                "[role='button']:has-text('Use a different phone number')"
            ];
            for (const selector of editPhoneControls) {
                const control = page.locator(selector).first();
                if (await control.isVisible({ timeout: 800 }).catch(() => false)) {
                    await control.click({ force: true }).catch(() => { });
                    await page.waitForTimeout(randomDelay(500, 1000));
                    if (await phoneLoc.isVisible({ timeout: 1500 }).catch(() => false)) {
                        return phoneLoc;
                    }
                }
            }

            await page.keyboard.press('Escape').catch(() => { });
            await page.waitForTimeout(500);
            await phoneLoc.waitFor({ state: 'visible', timeout: 15000 });
            return phoneLoc;
        };

        const refillPayPalPhoneAndResubmit = async (reason = 'phone_rejected') => {
            const nextPhone = await reserveNextPayPalPhone(reason);
            const phoneLoc = await revealPayPalPhoneInputForRefill();
            await humanFillInput(page, phoneLoc, nextPhone, true, true);
            await page.waitForTimeout(randomDelay(500, 1000));

            const retrySubmitBtn = page.getByRole('button', { name: 'Agree & Create Account' });
            await retrySubmitBtn.waitFor({ state: 'visible', timeout: 15000 });
            await retrySubmitBtn.click({ force: true });
            console.log("✅ [步骤] 已在 PayPal 当前页换手机号并重新提交创建账户协议。");
        };

        const agreeAccountBtn = page.getByRole('button', { name: 'Agree & Create Account' });
        await agreeAccountBtn.waitFor({ state: 'visible', timeout: 10000 });
        await page.waitForTimeout(randomDelay(1000, 2000));
        await agreeAccountBtn.click({ force: true });
        console.log("✅ [步骤] 创建账户协议已提交。");



        // Phase 5: 短信验证
        const finalSubmitBtn = page.locator(
            "button:has-text('Agree and Continue'), button:has-text('Agree & Continue'), " +
            "[role='button']:has-text('Agree and Continue'), [role='button']:has-text('Agree & Continue')"
        ).first();
        const smsKnownCodes = new Set();
        const capturePayPalSmsScreenshot = async (reason) => {
            const safeReason = String(reason || 'state')
                .replace(/[^a-z0-9_-]+/gi, '-')
                .replace(/^-+|-+$/g, '')
                .slice(0, 48)
                .toLowerCase() || 'state';
            const screenshotPath = await captureDebugScreenshot(
                context,
                page,
                `paypal-sms-${safeReason}`,
                `PayPal 短信验证码截图(${safeReason})`
            ).catch((error) => {
                console.warn(`⚠️ [短信] PayPal 短信截图保存失败 reason=${safeReason}: ${error.message}`);
                return '';
            });
            if (screenshotPath) {
                console.log(`📸 [短信] PayPal 短信截图 reason=${safeReason} path=${screenshotPath}`);
            }
            return screenshotPath;
        };
        const getRecoverableSmsPhoneFailureReason = (error) => {
            const message = String(error?.message || error || '');
            const code = String(error?.code || '');
            if (code === ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL || message.includes('PAYPAL_SMS_PROVIDER_FATAL')) {
                return 'sms_provider_fatal';
            }
            if (code === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED || message.includes('PAYPAL_SMS_RESEND_REQUIRED')) {
                return 'sms_resend_required';
            }
            if (code === ERROR_CODES.PAYPAL_SMS_CODE_REJECTED || message.includes('PAYPAL_SMS_CODE_REJECTED')) {
                return 'sms_code_rejected';
            }
            if (code === ERROR_CODES.PAYPAL_SMS_MODAL_STUCK || message.includes('PAYPAL_SMS_MODAL_STUCK')) {
                return 'sms_modal_stuck';
            }
            if (message.includes('短信验证码超时') || message.includes('该手机号无验证码') || message.includes('长时间未收到验证码')) {
                return 'sms_no_code_timeout';
            }
            return '';
        };
        const switchPhoneAfterRecoverableSmsError = async (error) => {
            const reason = getRecoverableSmsPhoneFailureReason(error);
            if (!reason) {
                throw error;
            }
            if (inlinePhoneSwitchCount >= maxInlinePhoneSwitches) {
                throw createLogOnlyActivationError(
                    ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED,
                    `PayPal 短信验证码页内换号已达到保护上限 (${inlinePhoneSwitchCount}/${maxInlinePhoneSwitches}); lastReason=${reason}; lastError=${String(error?.message || error).slice(0, 180)}`,
                    { stage: 'paypal_sms_inline_phone_switch' }
                );
            }
            inlinePhoneSwitchCount += 1;
            const errorCode = String(error?.code || '').trim();
            console.warn(
                `⚠️ [短信] 当前手机号短信验证失败，正在 PayPal 当前页面换号 `
                + `(${inlinePhoneSwitchCount}/${maxInlinePhoneSwitches}) code=${errorCode || reason} reason=${reason} `
                + `message=${String(error?.message || error || '').slice(0, 180)}`
            );
            await refillPayPalPhoneAndResubmit(reason);
        };
        while (true) {
            console.log("⏳ [步骤] 正在检查是否触发短信验证...");
            const smsDetectDeadline = Date.now() + Math.max(1000, Number(process.env.PAYPAL_SMS_DETECT_TIMEOUT_MS || 5000) || 5000);
            const configuredSmsResendLimit = Number(process.env.PAYPAL_SMS_RESEND_LIMIT ?? DEFAULT_PAYPAL_SMS_RESEND_LIMIT);
            const maxSmsResendAttempts = Number.isFinite(configuredSmsResendLimit)
                ? Math.max(0, Math.floor(configuredSmsResendLimit))
                : DEFAULT_PAYPAL_SMS_RESEND_LIMIT;
            let isSmsPage = false;
            while (Date.now() < smsDetectDeadline) {
                isSmsPage = await isPayPalSmsVerificationVisible();
                if (isSmsPage || await finalSubmitBtn.isVisible({ timeout: 250 }).catch(() => false)) {
                    break;
                }
                await page.waitForTimeout(500);
            }
            try {
                await checkCriticalErrors();
            } catch (error) {
                if (isPhoneRejectedError(error)) {
                    await recordCurrentPayPalPhoneRejected('phone_rejected');
                    if (inlinePhoneSwitchCount >= maxInlinePhoneSwitches) {
                        throw buildInlinePhoneSwitchExhaustedError('phone_rejected');
                    }
                    inlinePhoneSwitchCount += 1;
                    console.warn(`⚠️ [步骤] PayPal 明确拒绝当前手机号，正在当前页面轮询换号 (${inlinePhoneSwitchCount}/${maxInlinePhoneSwitches})...`);
                    await refillPayPalPhoneAndResubmit('phone_rejected');
                    continue;
                }
                throw error;
            }

            isSmsPage = isSmsPage || await isPayPalSmsVerificationVisible();
            if (isSmsPage) {
                try {
                    console.log("📨 [步骤] 已进入短信验证页面。");
                    let smsCodeRequestedAt = await clickPayPalSmsSendCodeIfPresent({
                        beforeClick: () => primeSmsKnownCodes(smsKnownCodes)
                    });
                    await checkCriticalErrors({ settleMs: 800 });
                    let smsResendAttemptCount = 0;
                    const requestNewPayPalSmsCode = async (reason) => {
                        if (smsResendAttemptCount >= maxSmsResendAttempts) {
                            const exhaustedError = createLogOnlyActivationError(
                                ERROR_CODES.PAYPAL_SMS_CODE_REJECTED,
                                `PayPal 要求重新获取短信验证码但重发次数已达上限 `
                                + `(${smsResendAttemptCount}/${maxSmsResendAttempts}); reason=${String(reason || '').slice(0, 180)}`,
                                { stage: 'paypal_sms_resend_limit' }
                            );
                            exhaustedError.smsScreenshotCaptured = true;
                            throw exhaustedError;
                        }
                        smsResendAttemptCount += 1;
                        console.warn(
                            `⚠️ [短信] PayPal 要求重新获取短信验证码，正在当前页重发 `
                            + `(${smsResendAttemptCount}/${maxSmsResendAttempts}) reason=${String(reason || '').slice(0, 180)}`
                        );
                        const resentAt = await clickPayPalSmsSendCodeIfPresent({
                            beforeClick: () => primeSmsKnownCodes(smsKnownCodes)
                        });
                        if (!resentAt) {
                            const missingResendError = createLogOnlyActivationError(
                                ERROR_CODES.PAYPAL_SMS_MODAL_STUCK,
                                `PayPal 要求重新获取短信验证码，但未找到可点击的 Get a new code / Resend 入口; reason=${String(reason || '').slice(0, 180)}`,
                                { stage: 'paypal_sms_resend_missing' }
                            );
                            missingResendError.smsScreenshotCaptured = true;
                            throw missingResendError;
                        }
                        smsCodeRequestedAt = resentAt;
                        await checkCriticalErrors({ settleMs: 800 });
                    };

                    while (true) {
                        const code = await getSMSCode({
                            notBeforeMs: smsCodeRequestedAt || Date.now(),
                            seenCodes: smsKnownCodes
                        });
                        if (!code) {
                            throw new Error('手机号短信验证异常：长时间未收到验证码');
                        }
                        console.log("✍️ [短信] 正在提交短信验证码到 PayPal...");
                        try {
                            await fillSmsCodeReliably(code, { finalSubmitBtn });
                        } catch (error) {
                            if (String(error?.code || '') === ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
                                || String(error?.message || '').includes('PAYPAL_SMS_RESEND_REQUIRED')) {
                                await requestNewPayPalSmsCode(error.message || error);
                                continue;
                            }
                            throw error;
                        }
                        smsDebugLog("✅ [步骤] 短信验证码已输入，正在确认 PayPal 是否接受该验证码。");
                        const smsSubmissionState = await inspectPayPalSmsSubmissionState({
                            expectedCode: code,
                            finalSubmitBtn
                        });
                        if (smsSubmissionState.status === 'accepted') {
                            console.log(`✅ [短信] 短信验证通过，PayPal 已进入后续确认 (${smsSubmissionState.reason})。`);
                            smsDebugLog('ℹ️ [短信] 短信验证成功路径仅记录日志，不保存截图。');
                            break;
                        }
                        if (smsSubmissionState.status === 'resend_required') {
                            await requestNewPayPalSmsCode(smsSubmissionState.reason);
                            continue;
                        }

                        const smsStateScreenshotPath = await capturePayPalSmsScreenshot(`state-${smsSubmissionState.status}`);
                        const errorCode = smsSubmissionState.status === 'rejected'
                            ? ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
                            : ERROR_CODES.PAYPAL_SMS_MODAL_STUCK;
                        const smsError = createLogOnlyActivationError(
                            errorCode,
                            `短信验证码已输入但未进入下一步 state=${smsSubmissionState.status} reason=${smsSubmissionState.reason}`
                            + `${smsStateScreenshotPath ? ` screenshot=${smsStateScreenshotPath}` : ''}`,
                            { stage: 'paypal_sms_verify' }
                        );
                        smsError.smsScreenshotCaptured = Boolean(smsStateScreenshotPath);
                        throw smsError;
                    }
                } catch (error) {
                    if (isPhoneRejectedError(error)) {
                        await recordCurrentPayPalPhoneRejected('phone_rejected_after_send');
                        if (inlinePhoneSwitchCount >= maxInlinePhoneSwitches) {
                            throw buildInlinePhoneSwitchExhaustedError('phone_rejected_after_send');
                        }
                        inlinePhoneSwitchCount += 1;
                        console.warn(`⚠️ [短信] PayPal 发码后明确要求更换手机号，正在当前页面点击 OK 并换号 (${inlinePhoneSwitchCount}/${maxInlinePhoneSwitches})...`);
                        await refillPayPalPhoneAndResubmit('phone_rejected_after_send');
                        continue;
                    }
                    if (!error?.smsScreenshotCaptured) {
                        const reason = getRecoverableSmsPhoneFailureReason(error) || 'unclassified';
                        const screenshotPath = await capturePayPalSmsScreenshot(`failure-${reason}`);
                        if (screenshotPath && error && typeof error === 'object') {
                            error.smsScreenshotCaptured = true;
                            if (!String(error.message || '').includes('screenshot=')) {
                                error.message = `${error.message} screenshot=${screenshotPath}`;
                            }
                        }
                    }
                    await switchPhoneAfterRecoverableSmsError(error);
                    continue;
                }
            } else {
                console.log("ℹ️ [步骤] 当前未触发短信验证，继续后续流程。");
            }
            break;
        }
        const finalButtonEarlyProbe = finalSubmitBtn.waitFor({ state: 'visible', timeout: 8000 })
            .then(() => true)
            .catch(() => false);
        const smsNetworkIdleProbe = page.waitForLoadState('networkidle', { timeout: 8000 })
            .then(() => false)
            .catch(() => false);
        const finalButtonAlreadyVisible = await Promise.race([finalButtonEarlyProbe, smsNetworkIdleProbe]);
        if (!finalButtonAlreadyVisible) {
            const finalButtonNowVisible = await finalSubmitBtn.isVisible({ timeout: 250 }).catch(() => false);
            if (!finalButtonNowVisible) {
                console.warn('⚠️ [步骤] 短信提交后 PayPal networkidle/最终确认按钮未就绪，继续进入最终确认等待...');
            }
        }
        await checkCriticalErrors({ settleMs: 500, allowPayPalFinalConfirm: true });

        // Phase 6: 最终确认
        console.log("⏳ [步骤] 正在等待最终确认按钮...");
        if (!finalButtonAlreadyVisible) {
            await page.waitForTimeout(500);
        }
        await page.waitForLoadState('domcontentloaded', { timeout: 5000 }).catch(() => { });
        await solveSlider().catch((error) => {
            console.warn(`⚠️ [风控] 最终确认前滑块检查失败，继续等待按钮: ${error.message}`);
        });
        await checkCriticalErrors({ settleMs: 300, allowPayPalFinalConfirm: true });
        try {
            await finalSubmitBtn.waitFor({ state: 'visible', timeout: 90000 });
        } catch (_) {
            const terminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
            if (terminalState) {
                if (terminalState.kind === 'paypal_account_check_prompt'
                    && await clickPayPalAccountCheckPromptIfPresent('PayPal 最终确认等待')) {
                    const finalVisibleAfterAccountCheck = await finalSubmitBtn.isVisible({ timeout: 10000 }).catch(() => false);
                    if (finalVisibleAfterAccountCheck) {
                        console.log("✅ [步骤] Check your Account 后最终确认按钮已重新出现，继续点击 Agree and Continue。");
                    } else {
                        const nextTerminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
                        if (nextTerminalState) {
                            await throwPayPalTerminalState(context, page, nextTerminalState, 'PayPal Check your Account 后续页面');
                        }
                        throw new Error('PayPal最终确认超时：已点击 Check your Account，但页面仍未出现最终确认按钮');
                    }
                } else {
                    await throwPayPalTerminalState(context, page, terminalState, 'PayPal 最终确认等待');
                }
            }
            if (!(await finalSubmitBtn.isVisible({ timeout: 500 }).catch(() => false))) {
                throw new Error('PayPal最终确认超时：短信验证码已输入，但页面未出现最终确认按钮');
            }
        }
        await logNoEligibleCardsPromptIfPresent();
        console.log("✅ [步骤] PayPal 最终确认按钮已出现，准备点击 Agree and Continue。");
        await finalSubmitBtn.scrollIntoViewIfNeeded().catch(() => { });
        await page.waitForTimeout(randomDelay(500, 1200));
        let finalConfirmationSubmitted = false;
        try {
            await finalSubmitBtn.click({ force: true });
            finalConfirmationSubmitted = true;
        } catch (error) {
            const terminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
            if (terminalState) {
                if (terminalState.kind === 'paypal_account_check_prompt'
                    && await clickPayPalAccountCheckPromptIfPresent('PayPal 最终确认点击')) {
                    // PayPal 已经离开原确认按钮状态，继续进入支付结果监测，由后续页面决定成功/失败。
                } else {
                    await throwPayPalTerminalState(context, page, terminalState, 'PayPal 最终确认点击');
                }
            } else {
                throw error;
            }
        }
        console.log(finalConfirmationSubmitted
            ? "⏳ [结账] 已提交，监测支付结果..."
            : "⏳ [结账] 已点击 Check your Account，监测后续支付结果...");

        // 支付成功 / 失败的多重判定
        // 1) URL 跳到 chatgpt.com（最终目标）→ 成功
        // 2) Stripe 标准回调 redirect_status=succeeded → 成功
        // 3) Stripe 标准回调 redirect_status=failed / canceled → 立即失败，不浪费 50s
        // 4) PayPal hostedchallenge / verifycard → 立即失败，告知风控驳回
        const TIMEOUT = 60000;
        const paymentObservationStartedAt = Date.now();
        let paypalSoftInterimSnippet = '';
        let paypalSoftInterimLogged = false;
        const observePayPalSoftInterim = async (visibleText, currentUrl, stageLabel = 'PayPal 支付结果监测') => {
            const snippet = getPayPalSoftInterimSnippet(visibleText);
            if (!snippet) {
                return null;
            }
            paypalSoftInterimSnippet = snippet;
            if (!paypalSoftInterimLogged) {
                paypalSoftInterimLogged = true;
                console.warn(
                    `🧾 [系统] ${stageLabel}检测到 PayPal soft error，继续等待后续跳转: `
                    + `elapsedMs=${Date.now() - paymentObservationStartedAt} `
                    + `URL=${sanitizeUrlForLog(currentUrl)} `
                    + `snippet=${snippet}`
                );
            }
            return { kind: 'paypal_soft_error', snippet, url: currentUrl };
        };
        const checkPaymentResult = async () => {
            const currentUrl = String(page.url() || '');
            const networkError = await getBrowserNetworkError(page);
            if (networkError) {
                if (await recoverBrowserNetworkError(page, '', '支付确认阶段')) {
                    return null;
                }
                return { ok: false, reason: 'paypal_proxy_session_bad', url: currentUrl, networkError };
            }
            if (currentUrl.includes('chatgpt.com')) {
                return { ok: true, reason: 'redirected_to_chatgpt', url: currentUrl };
            }
            const params = (() => {
                try { return new URL(currentUrl).searchParams; } catch (_) { return null; }
            })();
            const redirectStatus = params ? params.get('redirect_status') : null;
            if (redirectStatus === 'succeeded') {
                return { ok: true, reason: 'stripe_redirect_succeeded', url: currentUrl };
            }
            if (redirectStatus === 'failed' || redirectStatus === 'canceled') {
                return { ok: false, reason: `stripe_redirect_${redirectStatus}`, url: currentUrl };
            }
            let terminalState = null;
            let payPalVisibleText = '';
            if (/paypal\.com/i.test(currentUrl)) {
                payPalVisibleText = await getPayPalVisibleText(page).catch(() => '');
                terminalState = buildPayPalTerminalState(currentUrl, payPalVisibleText);
            } else {
                terminalState = await getCurrentPayPalTerminalState(page).catch(() => null);
            }
            if (terminalState) {
                if (terminalState.kind === 'paypal_account_check_prompt'
                    && await clickPayPalAccountCheckPromptIfPresent('PayPal 支付结果监测')) {
                    return null;
                }
                return {
                    ok: false,
                    reason: terminalState.kind,
                    url: currentUrl,
                    terminalState,
                    paypalError: terminalState.paypalError || parsePayPalTerminalError(currentUrl)
                };
            }
            if (/paypal\.com/i.test(currentUrl)) {
                await observePayPalSoftInterim(payPalVisibleText, currentUrl);
            }
            if (isPayPalGenericErrorUrl(currentUrl)) {
                return {
                    ok: false,
                    reason: 'paypal_generic_error',
                    url: currentUrl,
                    paypalError: parsePayPalTerminalError(currentUrl)
                };
            }
            if (currentUrl.includes('paypal.com/myaccount/transfer/homepage')
                || currentUrl.includes('paypal.com/restricted')) {
                return { ok: false, reason: 'paypal_blocked', url: currentUrl };
            }
            return null;
        };

        const paymentResult = await new Promise((resolve) => {
            const start = paymentObservationStartedAt;
            const tick = async () => {
                if (page.isClosed()) {
                    return resolve({ ok: false, reason: 'page_closed', url: 'about:blank' });
                }
                const r = await checkPaymentResult().catch(() => null);
                if (r) return resolve(r);
                if (Date.now() - start >= TIMEOUT) {
                    if (paypalSoftInterimSnippet) {
                        return resolve({
                            ok: false,
                            reason: 'paypal_soft_error_timeout',
                            url: page.url() || '',
                            snippet: paypalSoftInterimSnippet
                        });
                    }
                    return resolve({ ok: false, reason: 'timeout', url: page.url() || '' });
                }
                setTimeout(tick, 500);
            };
            tick();
        });

        if (paymentResult.ok) {
            console.log(`    [+] 支付回调成功，正在确认 Plus 是否真正激活... (${paymentResult.reason})`);
            const activationStatus = await verifyPlusActivationWithFallback(context, CONFIG.chatgptToken);
            if (!activationStatus.active) {
                const reason = activationStatus.reason || activationStatus.last?.reason || 'unknown';
                throw new Error(`Plus 未激活：支付回调成功但订阅状态未生效 (${reason})`);
            }
            logPlusActivationConfirmed(activationStatus);
        } else if (paymentResult.reason === 'stripe_redirect_failed' || paymentResult.reason === 'stripe_redirect_canceled') {
            // 失败明确：PayPal/Stripe 已经回执失败，直接抛错让父进程换号重试
            throw new Error(`支付失败 (${paymentResult.reason})：PayPal/Stripe 端驳回，URL=${sanitizeUrlForLog(paymentResult.url)}`);
        } else if (paymentResult.reason === 'paypal_blocked') {
            throw new Error(`支付失败 (paypal_blocked)：PayPal 风控拦截，URL=${sanitizeUrlForLog(paymentResult.url)}`);
        } else if (paymentResult.reason === 'paypal_generic_error'
            || paymentResult.reason === 'paypal_known_terminal'
            || paymentResult.reason === 'paypal_card_declined'
            || paymentResult.reason === 'paypal_account_check_prompt') {
            const terminalState = paymentResult.terminalState
                || buildPayPalTerminalState(paymentResult.url, await getPayPalVisibleText(page).catch(() => ''))
                || {
                    kind: 'paypal_generic_error',
                    paypalError: paymentResult.paypalError || parsePayPalTerminalError(paymentResult.url),
                    snippet: '',
                    shouldScreenshot: true
                };
            await throwPayPalTerminalState(context, page, terminalState, 'PayPal 支付结果监测');
        } else if (paymentResult.reason === 'paypal_soft_error_timeout') {
            const paypalError = parsePayPalTerminalError(paymentResult.url);
            console.warn(
                `🧭 [诊断] PayPal soft error 持续到观察窗口结束: `
                + `reason=${paypalError.reason || 'unknown'} `
                + `errorCode=${paypalError.errorCode || 'unknown'} `
                + `下一步=${describeRecoveryAction(RECOVERY_ACTIONS.RETRY_SAME_CHECKOUT)}`
            );
            console.warn(buildPayPalTerminalStateLog({
                stage: 'PayPal 支付结果监测',
                kind: 'paypal_soft_error_timeout',
                reason: paypalError.reason,
                errorCode: paypalError.errorCode,
                elapsedMs: Date.now() - paymentObservationStartedAt,
                snippet: paymentResult.snippet
            }));
            console.warn(buildPayPalRecoveryActionLog({
                action: RECOVERY_ACTIONS.RETRY_SAME_CHECKOUT,
                cause: 'paypal_soft_error_timeout',
                paymentEgressCountry: currentPaymentContext.paymentEgressCountry,
                billingCountry: currentPaymentContext.billingCountry,
                checkoutBillingCountry: currentPaymentContext.checkoutBillingCountry
            }));
            throw new Error(
                `支付结果检测失败 (paypal_soft_error_timeout)：PayPal soft error 持续到观察窗口结束 `
                + `(${paymentResult.snippet || 'unknown'})，URL=${sanitizeUrlForLog(paymentResult.url)}`
            );
        } else if (paymentResult.reason === 'paypal_proxy_session_bad') {
            throw new Error(`${PAYMENT_PROXY_SESSION_BAD_MARKER}: 支付确认阶段浏览器网络/TLS错误 (${paymentResult.networkError || sanitizeUrlForLog(paymentResult.url)})`);
        } else {
            console.log(`    [!] 最终校验：${paymentResult.reason} URL=${sanitizeUrlForLog(paymentResult.url)}`);
            console.log('    [!] 支付结果检测失败: 未命中成功标志');
        }
    } catch (e) {
        if (!e.completedCheckoutReconciled && !e.screenshotCaptured) {
            const completedCheckout = await tryFinalizeCompletedCheckoutPage(context, page, '异常处理').catch(() => ({
                handled: false,
                success: false,
                reason: ''
            }));
            if (completedCheckout.success) {
                return;
            }
            if (completedCheckout.handled) {
                e.screenshotCaptured = true;
                e.completedCheckoutReconciled = true;
                if (!e.code) {
                    e.code = ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING;
                    e.stage = e.stage || 'exception_reconcile';
                }
                e.message = `${e.message}；Stripe checkout 已完成或超时但 Plus 未激活 (${completedCheckout.reason})`;
            }
        }
        console.error("❌ [运行时错误]:", e.message);
        if (e.code) {
            const eventLine = serializeActivationErrorEvent({
                code: e.code,
                stage: e.stage || '',
                message: e.message,
                retryScope: e.retryScope || ''
            });
            if (eventLine) {
                console.error(eventLine);
            }
        }
        if (!e.screenshotCaptured) {
            try {
                await captureDebugScreenshot(context, page, 'error');
            } catch (err) {
                console.error(`⚠️ [系统] 异常截图保存失败: ${err.message}`);
            }
        }
        process.exit(1);
    } finally {
        if (stopInactivityWatcher) stopInactivityWatcher();
        console.log("👋 [系统] 流程结束，正在关闭浏览器...");
        await browser.close().catch(() => { });
        if (childReservedPhoneAssetIds.size) {
            await Promise.all([...childReservedPhoneAssetIds].map((phoneAssetId) => (
                store.releaseRuntimeAssets({ phoneAssetId }).catch((error) => {
                    console.warn(`⚠️ [资产] 释放页内换号手机号锁失败 id=${phoneAssetId}: ${error.message}`);
                })
            )));
        }
    }
}

run();
