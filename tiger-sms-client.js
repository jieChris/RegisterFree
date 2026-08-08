'use strict';

const DEFAULT_TIGER_SMS_BASE_URL = 'https://api.tiger-sms.com';
const TIGER_SMS_ENDPOINT_PATH = '/stubs/handler_api.php';

class TigerSmsError extends Error {
    constructor(message, options = {}) {
        super(message);
        this.name = 'TigerSmsError';
        this.statusCode = options.statusCode || 0;
        this.action = options.action || '';
        this.code = options.code || '';
        this.body = options.body;
        this.responseText = options.responseText || '';
    }
}

function normalizeTigerSmsBaseUrl(value) {
    const fallback = DEFAULT_TIGER_SMS_BASE_URL;
    let text = String(value || fallback).trim();
    if (!text) return fallback;
    if (!/^https?:\/\//i.test(text)) {
        text = `https://${text}`;
    }
    text = text.replace(/\/+$/, '');
    if (/\/stubs\/handler_api\.php$/i.test(text)) {
        text = text.replace(/\/stubs\/handler_api\.php$/i, '');
    }
    let parsed;
    try {
        parsed = new URL(text);
    } catch (_) {
        throw new TigerSmsError('Tiger SMS Base URL 格式不正确，必须是 http(s)://...');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new TigerSmsError('Tiger SMS Base URL 必须以 http:// 或 https:// 开头');
    }
    if (/\/stubs\/handler_api\.php$/i.test(parsed.pathname)) {
        parsed.pathname = parsed.pathname.replace(/\/stubs\/handler_api\.php$/i, '');
    }
    parsed.pathname = parsed.pathname.replace(/\/+$/, '');
    parsed.search = '';
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
}

function normalizeTigerSmsApiKey(value) {
    return String(value || '').trim();
}

function redactTigerSmsSecret(value) {
    return String(value || '')
        .replace(/([?&](?:api_key|apiKey|key|token)=)[^&\s]+/gi, '$1[REDACTED]')
        .replace(/((?:api_key|apiKey|key|token)\s*[:=]\s*)[A-Za-z0-9._-]{8,}/gi, '$1[REDACTED]')
        .replace(/("(?:api_key|apiKey|key|token)"\s*:\s*")[^"]+("?)/gi, '$1[REDACTED]$2');
}

function buildTigerSmsUrl({ baseUrl, apiKey, action, params = {} }) {
    const normalizedBase = normalizeTigerSmsBaseUrl(baseUrl);
    const url = new URL(`${normalizedBase}${TIGER_SMS_ENDPOINT_PATH}`);
    url.searchParams.set('action', String(action || '').trim());
    url.searchParams.set('api_key', normalizeTigerSmsApiKey(apiKey));
    for (const [key, value] of Object.entries(params || {})) {
        if (value === undefined || value === null || value === '') continue;
        url.searchParams.set(key, String(value));
    }
    return url.toString();
}

function tryParseJson(text) {
    try {
        return text ? JSON.parse(text) : null;
    } catch (_) {
        return null;
    }
}

function tigerSmsErrorCodeFromBody(data, text) {
    if (data && typeof data === 'object') {
        const title = String(data.title || data.error || data.status || '').trim();
        if (title && title.toLowerCase() !== 'success') return title;
    }
    const token = String(text || '').trim().split(/[:\s]/)[0] || '';
    if (/^(BAD_|NO_|WRONG_|ACCESS_CANCEL|STATUS_CANCEL|Too)$/i.test(token) || /^[A-Z_]{3,}$/.test(token)) {
        return token === 'Too' ? 'Too Many Requests' : token;
    }
    return '';
}

function isTigerSmsErrorBody(data, text, responseOk = true) {
    if (!responseOk) return true;
    if (data && typeof data === 'object') {
        const title = String(data.title || '').trim();
        if (title) return true;
        const status = String(data.status || '').trim().toLowerCase();
        if (status && !['success', 'ok'].includes(status)) return true;
        return false;
    }
    const body = String(text || '').trim();
    return /^(BAD_KEY|BAD_ACTION|BAD_SERVICE|BAD_COUNTRY|BAD_VALUES|BAD_MULTIPLE|BAD_MAX_PRICE|BAD_PROVIDER_IDS|BAD_EXCEPT_PROVIDER_IDS|BAD_ACTIVATION_TYPE|BAD_FIXED_PRICE|NO_BALANCE|NO_NUMBERS|NO_PROVIDERS|NO_ACTIVATION|WRONG_MAX_PRICE|Too Many Requests)\b/i.test(body);
}

function normalizeTigerSmsBalance(data, text) {
    if (data && typeof data === 'object') {
        const raw = data.balance ?? data.data?.balance ?? data.result?.balance;
        if (raw !== undefined && raw !== null && raw !== '') {
            return {
                balance: String(raw),
                currency: data.currency ?? data.data?.currency ?? 840,
                raw: data
            };
        }
    }
    const match = String(text || '').match(/ACCESS_BALANCE:([0-9.]+)/i);
    if (match) {
        return { balance: match[1], currency: 840, raw: text };
    }
    return { balance: '', currency: 840, raw: data ?? text };
}

function normalizeTigerSmsActivation(data, text) {
    if (data && typeof data === 'object') {
        const activationId = String(data.activationId ?? data.activation_id ?? data.id ?? '').trim();
        const phoneNumber = String(data.phoneNumber ?? data.phone_number ?? data.number ?? data.phone ?? '').replace(/\D/g, '');
        if (activationId && phoneNumber) {
            return {
                activationId,
                phoneNumber,
                activationCost: data.activationCost ?? data.cost ?? '',
                currency: data.currency ?? 840,
                countryCode: data.countryCode ?? data.country_code ?? '',
                countryPhoneCode: data.countryPhoneCode ?? data.country_phone_code ?? '',
                canGetAnotherSms: Boolean(data.canGetAnotherSms),
                activationTime: data.activationTime || '',
                activationEndTime: data.activationEndTime || '',
                raw: data
            };
        }
    }
    const match = String(text || '').trim().match(/^ACCESS_NUMBER:([^:]+):([^:]+)$/i);
    if (match) {
        return {
            activationId: String(match[1] || '').trim(),
            phoneNumber: String(match[2] || '').replace(/\D/g, ''),
            raw: text
        };
    }
    return null;
}

function normalizeTigerSmsStatus(data, text) {
    if (data && typeof data === 'object') {
        const sms = data.sms && typeof data.sms === 'object' ? data.sms : null;
        return {
            ready: Boolean(sms && (sms.code || sms.text)),
            code: String(sms?.code || '').trim(),
            text: String(sms?.text || sms?.message || '').trim(),
            receivedAt: String(sms?.dateTime || sms?.receivedAt || '').trim(),
            raw: data
        };
    }
    const body = String(text || '').trim();
    const ok = body.match(/^STATUS_OK:(.+)$/i) || body.match(/^STATUS_WAIT_RETRY:(.+)$/i);
    if (ok) {
        const payload = String(ok[1] || '').trim();
        const code = (payload.match(/\b(\d{4,8})\b/) || [])[1] || payload;
        return { ready: true, code, text: payload, receivedAt: '', raw: text };
    }
    return { ready: false, code: '', text: '', receivedAt: '', raw: data ?? text };
}

function normalizeTigerSmsPhoneForPool(phoneNumber) {
    const digits = String(phoneNumber || '').replace(/\D/g, '');
    if (digits.length === 11 && digits.startsWith('1')) return digits.slice(1);
    return digits;
}

function createTigerSmsClient(options = {}) {
    const baseUrl = normalizeTigerSmsBaseUrl(options.baseUrl || options.base_url || process.env.TIGER_SMS_BASE_URL || DEFAULT_TIGER_SMS_BASE_URL);
    const apiKey = normalizeTigerSmsApiKey(options.apiKey || options.api_key || process.env.TIGER_SMS_API_KEY || '');
    const timeoutMs = Math.max(1000, Number(options.timeoutMs || options.timeout_ms || process.env.TIGER_SMS_TIMEOUT_MS || 30000) || 30000);
    const fetchImpl = options.fetch || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
        throw new TigerSmsError('当前 Node 运行时不支持 fetch，无法请求 Tiger SMS');
    }

    async function request(action, params = {}, requestOptions = {}) {
        const requestApiKey = normalizeTigerSmsApiKey(requestOptions.apiKey || requestOptions.api_key || apiKey);
        if (!requestApiKey) {
            throw new TigerSmsError('Tiger SMS API Key 未配置', { action });
        }
        const url = buildTigerSmsUrl({
            baseUrl: requestOptions.baseUrl || requestOptions.base_url || baseUrl,
            apiKey: requestApiKey,
            action,
            params
        });
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.max(1000, Number(requestOptions.timeoutMs || timeoutMs) || timeoutMs));
        let response;
        let text = '';
        let data = null;
        try {
            response = await fetchImpl(url, {
                method: requestOptions.method || 'GET',
                headers: {
                    accept: 'application/json,text/plain,*/*',
                    'user-agent': 'PPlus-TigerSMS/1.0',
                    ...(requestOptions.headers || {})
                },
                signal: controller.signal
            });
            text = await response.text();
            data = tryParseJson(text);
        } catch (error) {
            throw new TigerSmsError(`Tiger SMS 请求失败: ${error.message || error}`, { action });
        } finally {
            clearTimeout(timer);
        }
        if (isTigerSmsErrorBody(data, text, response.ok)) {
            const code = tigerSmsErrorCodeFromBody(data, text);
            const detail = data && typeof data === 'object'
                ? String(data.details || data.message || data.error || code || '').trim()
                : String(text || response.statusText || code || '').trim();
            throw new TigerSmsError(
                `Tiger SMS ${action} 失败${response.status ? ` HTTP ${response.status}` : ''}: ${redactTigerSmsSecret(detail || code || text).slice(0, 240)}`,
                {
                    statusCode: response.status,
                    action,
                    code,
                    body: data ?? text,
                    responseText: text
                }
            );
        }
        return { data: data ?? text, text, response, url };
    }

    return {
        baseUrl,
        apiKey,
        request,
        buildUrl(action, params = {}) {
            return buildTigerSmsUrl({ baseUrl, apiKey, action, params });
        },
        buildStatusUrl(activationId, { v2 = true } = {}) {
            return buildTigerSmsUrl({ baseUrl, apiKey, action: v2 ? 'getStatusV2' : 'getStatus', params: { id: activationId } });
        },
        async getBalance() {
            const result = await request('getBalance', { format: 'json' });
            return normalizeTigerSmsBalance(result.data, result.text);
        },
        async getCountries() {
            return (await request('getCountries')).data;
        },
        async getServicesList(params = {}) {
            return (await request('getServicesList', params)).data;
        },
        async getPricesV3(params = {}) {
            return (await request('getPricesV3', params)).data;
        },
        async getActiveActivations(params = {}) {
            return (await request('getActiveActivations', params)).data;
        },
        async getNumber(params = {}, { v2 = true, fallbackToV1 = true } = {}) {
            const action = v2 ? 'getNumberV2' : 'getNumber';
            try {
                const result = await request(action, params);
                const activation = normalizeTigerSmsActivation(result.data, result.text);
                if (!activation) {
                    throw new TigerSmsError(`Tiger SMS ${action} 未返回可用号码`, { action, body: result.data, responseText: result.text });
                }
                activation.statusUrl = buildTigerSmsUrl({ baseUrl, apiKey, action: 'getStatusV2', params: { id: activation.activationId } });
                activation.statusTextUrl = buildTigerSmsUrl({ baseUrl, apiKey, action: 'getStatus', params: { id: activation.activationId } });
                activation.phoneForPool = normalizeTigerSmsPhoneForPool(activation.phoneNumber);
                return activation;
            } catch (error) {
                if (v2 && fallbackToV1 && error instanceof TigerSmsError && /BAD_ACTION/i.test(error.code || error.message || '')) {
                    return this.getNumber(params, { v2: false, fallbackToV1: false });
                }
                throw error;
            }
        },
        async getStatus(activationId, { v2 = true } = {}) {
            const result = await request(v2 ? 'getStatusV2' : 'getStatus', { id: activationId });
            return normalizeTigerSmsStatus(result.data, result.text);
        },
        async setStatus(activationId, status, { v2 = true } = {}) {
            return (await request(v2 ? 'setStatusV2' : 'setStatus', { id: activationId, status })).data;
        },
        async cancel(activationId) {
            return this.setStatus(activationId, 8);
        },
        async finish(activationId) {
            return this.setStatus(activationId, 6);
        },
        async retry(activationId) {
            return this.setStatus(activationId, 3);
        }
    };
}

module.exports = {
    DEFAULT_TIGER_SMS_BASE_URL,
    TIGER_SMS_ENDPOINT_PATH,
    TigerSmsError,
    normalizeTigerSmsBaseUrl,
    normalizeTigerSmsApiKey,
    normalizeTigerSmsPhoneForPool,
    redactTigerSmsSecret,
    buildTigerSmsUrl,
    normalizeTigerSmsBalance,
    normalizeTigerSmsActivation,
    normalizeTigerSmsStatus,
    createTigerSmsClient
};
