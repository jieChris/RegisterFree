const fs = require('fs');
const { request: playwrightRequest } = require('playwright');
const ChatGPTService = require('./chatgpt');
const { buildCheckoutSessionContextLog } = require('./paypal-recovery');
const {
    ERROR_CODES,
    createActivationError
} = require('./activation-error-codes');

function maskIp(value) {
    return String(value || '').replace(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/, '***.***.$3.$4');
}

function normalizeCheckoutLinkKind(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (!raw || ['default', 'legacy', 'pay_openai', 'pay-openai', 'stripe', 'stripe_fragment', 'stripe-fragment'].includes(raw)) {
        return '';
    }
    return raw.replace(/[^a-z0-9_-]+/g, '').slice(0, 64);
}

function checkoutLinkKindLabel(value) {
    return normalizeCheckoutLinkKind(value) || 'pay_openai';
}

function normalizeCheckoutSessionSource(value) {
    const normalized = String(value || '').trim().toLowerCase();
    if (['registration_context', 'order_proxy', 'activation_rebuild'].includes(normalized)) {
        return normalized;
    }
    return 'order_proxy';
}

function isDirectProxy(value) {
    const raw = String(value || '').trim();
    return !raw || raw.toLowerCase() === 'direct';
}

function buildPlaywrightProxy(proxyValue) {
    const raw = String(proxyValue || '').trim();
    if (!raw || raw.toLowerCase() === 'direct') {
        return null;
    }

    try {
        const parsed = new URL(raw);
        let protocol = parsed.protocol;
        if (protocol === 'socks5h:') {
            protocol = 'socks5:';
        }
        const server = `${protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}`;
        const proxy = { server };

        if (parsed.username) {
            proxy.username = decodeURIComponent(parsed.username);
        }
        if (parsed.password) {
            proxy.password = decodeURIComponent(parsed.password);
        }

        return proxy;
    } catch (_) {
        return { server: raw };
    }
}

function normalizeExpectedCountry(value) {
    const fallback = process.env.REQUIRE_ORDER_PROXY_COUNTRY || process.env.ORDER_PROXY_EXPECT_COUNTRY || 'JP';
    const raw = String(value == null ? fallback : value)
        .trim()
        .toUpperCase();
    if (!raw || ['0', 'OFF', 'FALSE', 'ANY', '*'].includes(raw)) {
        return '';
    }
    return raw.slice(0, 2);
}

function normalizeGeo(data = {}) {
    return {
        ip: String(data.ip || data.query || '').trim(),
        country: String(data.country || '').trim(),
        countryCode: String(data.country_code || data.countryCode || '').trim().toUpperCase(),
        region: String(data.region_code || data.region || data.regionName || '').trim(),
        city: String(data.city || '').trim()
    };
}

function describeGeo(geo = {}) {
    const normalized = normalizeGeo(geo);
    const parts = [];
    if (normalized.countryCode) parts.push(`country=${normalized.countryCode}`);
    if (normalized.country && normalized.country !== normalized.countryCode) parts.push(`name=${normalized.country}`);
    if (normalized.region) parts.push(`region=${normalized.region}`);
    if (normalized.city) parts.push(`city=${normalized.city}`);
    if (normalized.ip) parts.push(`ip=${maskIp(normalized.ip)}`);
    return parts.join(', ') || 'unknown';
}

function normalizeCountryCode(value) {
    return String(value || '').trim().toUpperCase().replace(/[^A-Z]/g, '').slice(0, 2);
}

function buildCheckoutSessionContextPayload(options = {}, egressGeo = {}) {
    const billing = options.billing || {};
    const paymentBillingCountry = normalizeCountryCode(
        options.paymentBillingCountry
        || options.billingCountry
        || process.env.BILLING_COUNTRY
        || billing.country
    );
    const checkoutBillingCountry = normalizeCountryCode(
        options.checkoutBillingCountry
        || billing.country
        || paymentBillingCountry
    );
    return {
        source: normalizeCheckoutSessionSource(options.source),
        checkoutLinkKind: checkoutLinkKindLabel(options.checkoutLinkKind),
        egressCountry: normalizeCountryCode(egressGeo?.countryCode || egressGeo?.country),
        billingCountry: paymentBillingCountry,
        checkoutBillingCountry,
        checkoutBillingCurrency: String(billing.currency || options.checkoutBillingCurrency || '')
            .trim()
            .toUpperCase()
            .replace(/[^A-Z]/g, '')
            .slice(0, 3)
    };
}

function logCheckoutSessionContext(logger, options = {}, egressGeo = {}) {
    logger.log(buildCheckoutSessionContextLog(buildCheckoutSessionContextPayload(options, egressGeo)));
}

async function probeRequestContextGeo(requestContext) {
    const endpoints = [
        'https://ipwho.is/',
        'http://ip-api.com/json/?fields=status,message,country,countryCode,region,regionName,city,query'
    ];

    for (const endpoint of endpoints) {
        try {
            const response = await requestContext.get(endpoint, {
                timeout: 10000,
                failOnStatusCode: false
            });
            if (!response.ok()) {
                continue;
            }
            const data = await response.json().catch(() => null);
            if (!data || data.success === false || data.status === 'fail') {
                continue;
            }
            const geo = normalizeGeo(data);
            if (geo.ip || geo.countryCode) {
                return geo;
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
            const text = String(await response.text().catch(() => '') || '').trim();
            if (text) {
                return text.split(/\s+/)[0];
            }
        } catch (_) { }
    }

    return '';
}

function createLogger(logger = console) {
    return {
        log: (...args) => (logger.log || console.log).apply(logger, args),
        warn: (...args) => (logger.warn || logger.log || console.warn).apply(logger, args),
        error: (...args) => (logger.error || logger.warn || logger.log || console.error).apply(logger, args)
    };
}

function normalizeCookieSameSite(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (raw === 'strict') return 'Strict';
    if (raw === 'none' || raw === 'no_restriction') return 'None';
    return 'Lax';
}

function normalizeCookieExpires(value) {
    if (value == null || value === '') {
        return -1;
    }
    const expires = Number(value);
    return Number.isFinite(expires) ? expires : -1;
}

function sanitizeStorageStateForPlaywright(storageState = {}) {
    const cookies = Array.isArray(storageState.cookies)
        ? storageState.cookies
            .filter((cookie) => cookie && cookie.name != null && cookie.value != null && cookie.domain)
            .map((cookie) => {
                const sanitized = {
                    name: String(cookie.name),
                    value: String(cookie.value),
                    domain: String(cookie.domain),
                    path: String(cookie.path || '/'),
                    expires: normalizeCookieExpires(cookie.expires),
                    httpOnly: Boolean(cookie.httpOnly),
                    secure: Boolean(cookie.secure),
                    sameSite: normalizeCookieSameSite(cookie.sameSite)
                };
                return sanitized;
            })
        : [];

    const origins = Array.isArray(storageState.origins)
        ? storageState.origins
            .filter((originState) => originState && originState.origin)
            .map((originState) => ({
                origin: String(originState.origin),
                localStorage: Array.isArray(originState.localStorage)
                    ? originState.localStorage
                        .filter((item) => item && item.name != null && item.value != null)
                        .map((item) => ({
                            name: String(item.name),
                            value: String(item.value)
                        }))
                    : []
            }))
        : [];

    return { cookies, origins };
}

function loadStorageStateForPlaywright(storageStatePath) {
    try {
        const raw = fs.readFileSync(String(storageStatePath), 'utf8');
        return sanitizeStorageStateForPlaywright(JSON.parse(raw));
    } catch (error) {
        throw new Error(`HTTP 注册 storage_state 读取失败，无法生成支付长链: ${error.message}`);
    }
}

function buildRequestContextOptions(options = {}) {
    const contextOptions = {};
    if (options.userAgent) {
        contextOptions.userAgent = String(options.userAgent);
    }
    if (options.extraHTTPHeaders && typeof options.extraHTTPHeaders === 'object') {
        contextOptions.extraHTTPHeaders = options.extraHTTPHeaders;
    }
    if (options.storageStatePath) {
        contextOptions.storageState = loadStorageStateForPlaywright(options.storageStatePath);
    }
    return contextOptions;
}

async function assertOrderProxyReady(requestContext, expectedCountry, logger, logPrefix) {
    let lastError = null;
    for (let attempt = 1; attempt <= 3; attempt += 1) {
        try {
            const ip = await probeRequestContextIp(requestContext);
            if (!ip) {
                throw new Error('empty proxy probe response');
            }

            logger.log(`✅ ${logPrefix} 长链代理连接成功! 生成链接出口 IP: ${maskIp(ip)}`);
            const geo = await probeRequestContextGeo(requestContext);
            const mergedGeo = normalizeGeo({ ...(geo || {}), ip: geo?.ip || ip });
            logger.log(`🌎 ${logPrefix} 长链代理出口: ${describeGeo(mergedGeo)}`);

            const actualCountry = String(mergedGeo.countryCode || '').trim().toUpperCase();
            if (expectedCountry && !actualCountry) {
                throw new Error(`长链代理出口国家无法确认，期望 ${expectedCountry}`);
            }
            if (expectedCountry && actualCountry !== expectedCountry) {
                throw new Error(`长链代理出口国家不是 ${expectedCountry} (actual=${actualCountry})`);
            }
            return mergedGeo;
        } catch (error) {
            lastError = error;
            if (attempt < 3) {
                logger.warn(`⚠️ ${logPrefix} 长链代理检查失败，正在重试 (${attempt}/3): ${error.message}`);
                await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
            }
        }
    }

    throw lastError || new Error('长链代理检查失败');
}

async function requestCheckoutUrlWithRetries(requestContext, options, logger, logPrefix) {
    const token = String(options.token || '').trim();
    const checkoutLinkKind = normalizeCheckoutLinkKind(options.checkoutLinkKind);
    const gpt = new ChatGPTService(requestContext, token, { checkoutLinkKind });
    let checkoutUrl = '';
    let lastCheckoutError = null;

    for (let attempt = 1; attempt <= 3; attempt += 1) {
        try {
            checkoutUrl = await gpt.getPayPalApprovalUrl(options.billing || {}) || '';
            if (checkoutUrl) {
                break;
            }
            lastCheckoutError = createActivationError(
                ERROR_CODES.CHECKOUT_EMPTY_URL,
                'ChatGPT checkout service returned an empty URL',
                { stage: 'checkout_create' }
            );
        } catch (error) {
            lastCheckoutError = error;
            if (error?.code === ERROR_CODES.CHECKOUT_NO_ORGANIZATION) {
                throw error;
            }
        }
        if (attempt < 3) {
            logger.warn(`⚠️ ${logPrefix} 支付长链生成失败，正在重试 (${attempt}/3): ${lastCheckoutError?.message || 'unknown'}`);
            await new Promise((resolve) => setTimeout(resolve, 1500 * attempt));
        }
    }

    if (!checkoutUrl) {
        throw lastCheckoutError || createActivationError(
            ERROR_CODES.CHECKOUT_EMPTY_URL,
            'checkout API returned no URL after retries',
            { stage: 'checkout_create' }
        );
    }

    return checkoutUrl;
}

async function createCheckoutLinkFromRequestContext(options = {}) {
    const logger = createLogger(options.logger);
    const logPrefix = String(options.logPrefix || '[注册环境][会话]').trim() || '[注册环境][会话]';
    const token = String(options.token || '').trim();
    const requestContext = options.requestContext;

    if (!token) {
        throw new Error('缺少 ChatGPT access token，无法生成支付长链');
    }
    if (!requestContext) {
        throw new Error('缺少注册会话 request context，无法生成支付长链');
    }

    const checkoutLinkKind = normalizeCheckoutLinkKind(options.checkoutLinkKind);
    logger.log(`🌐 ${logPrefix} 创建订单 / 生成支付链接使用注册会话上下文。`);
    const checkoutUrl = await requestCheckoutUrlWithRetries(requestContext, options, logger, logPrefix);
    const egressGeo = options.egressGeo || await probeRequestContextGeo(requestContext).catch(() => null);
    logCheckoutSessionContext(logger, { ...options, source: options.source || 'registration_context' }, egressGeo);
    logger.log(`✅ ${logPrefix} 支付长链已生成 (${checkoutLinkKindLabel(checkoutLinkKind)})`);
    return {
        checkoutUrl,
        proxyGeo: egressGeo || null,
        checkoutLinkKind: checkoutLinkKindLabel(checkoutLinkKind),
        source: normalizeCheckoutSessionSource(options.source || 'registration_context')
    };
}

async function createCheckoutLinkFromRegistrationContext(options = {}) {
    if (options.requestContext) {
        return createCheckoutLinkFromRequestContext({
            ...options,
            source: options.source || 'registration_context'
        });
    }

    let requestContext = null;
    try {
        requestContext = await playwrightRequest.newContext(buildRequestContextOptions(options));
        return await createCheckoutLinkFromRequestContext({
            ...options,
            requestContext,
            source: options.source || 'registration_context'
        });
    } finally {
        if (requestContext) {
            await requestContext.dispose().catch(() => { });
        }
    }
}

async function createCheckoutLink(options = {}) {
    const logger = createLogger(options.logger);
    const logPrefix = String(options.logPrefix || '[长链]').trim() || '[长链]';
    const token = String(options.token || '').trim();
    const orderProxy = String(options.orderProxy || '').trim();
    const expectedCountry = normalizeExpectedCountry(options.expectedCountry);

    if (!token) {
        throw new Error('缺少 ChatGPT access token，无法生成支付长链');
    }
    if (isDirectProxy(orderProxy)) {
        throw new Error('长链代理地址未配置，已禁止使用注册代理/支付代理/本机出口生成支付长链');
    }

    const proxy = buildPlaywrightProxy(orderProxy);
    if (!proxy) {
        throw new Error('长链代理地址无效，无法生成支付长链');
    }

    const requestOptions = {
        ...buildRequestContextOptions(options),
        proxy
    };

    let requestContext = null;
    try {
        logger.log(`🌐 ${logPrefix} 创建订单 / 生成支付链接使用长链代理。`);
        requestContext = await playwrightRequest.newContext(requestOptions);
        const proxyGeo = await assertOrderProxyReady(requestContext, expectedCountry, logger, logPrefix);
        const checkoutUrl = await requestCheckoutUrlWithRetries(requestContext, options, logger, logPrefix)
            .catch((error) => {
                if (error?.code) {
                    throw error;
                }
                throw new Error(`长链代理已连接，但未拿到支付链接: ${error.message}`);
            });
        logCheckoutSessionContext(logger, { ...options, source: options.source || 'order_proxy' }, proxyGeo);
        const checkoutLinkKind = normalizeCheckoutLinkKind(options.checkoutLinkKind);
        logger.log(`✅ ${logPrefix} 支付长链已生成 (${checkoutLinkKindLabel(checkoutLinkKind)})`);
        return {
            checkoutUrl,
            proxyGeo,
            checkoutLinkKind: checkoutLinkKindLabel(checkoutLinkKind),
            source: normalizeCheckoutSessionSource(options.source || 'order_proxy')
        };
    } finally {
        if (requestContext) {
            await requestContext.dispose().catch(() => { });
        }
    }
}

module.exports = {
    buildPlaywrightProxy,
    checkoutLinkKindLabel,
    createCheckoutLink,
    createCheckoutLinkFromRegistrationContext,
    createCheckoutLinkFromRequestContext,
    describeGeo,
    isDirectProxy,
    maskIp,
    normalizeCheckoutSessionSource,
    normalizeCheckoutLinkKind,
    normalizeExpectedCountry,
    sanitizeStorageStateForPlaywright,
    probeRequestContextGeo
};
