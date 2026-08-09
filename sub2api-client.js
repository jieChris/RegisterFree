'use strict';

const DEFAULT_SUB2API_OPENAI_REDIRECT_URI = 'http://localhost:1455/auth/callback';

class Sub2ApiError extends Error {
    constructor(message, options = {}) {
        super(message);
        this.name = 'Sub2ApiError';
        this.statusCode = options.statusCode || 0;
        this.path = options.path || '';
        this.body = options.body;
        this.responseText = options.responseText || '';
    }
}

function stripTrailingApiPathname(pathname) {
    return String(pathname || '').replace(/\/api\/?$/i, '') || '';
}

function normalizeSub2ApiBaseUrl(value) {
    let text = String(value || '').trim();
    if (!text) {
        throw new Sub2ApiError('请先配置 Sub2API Base URL');
    }
    if (!/^https?:\/\//i.test(text)) {
        text = `http://${text}`;
    }
    let parsed;
    try {
        parsed = new URL(text);
    } catch (_) {
        throw new Sub2ApiError('Sub2API Base URL 格式不正确');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Sub2ApiError('Sub2API Base URL 必须以 http:// 或 https:// 开头');
    }
    parsed.pathname = stripTrailingApiPathname(parsed.pathname.replace(/\/+$/, ''));
    parsed.search = '';
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
}

function normalizeSub2ApiAdminAuthType(value, token = '') {
    const raw = String(value || '').trim().toLowerCase();
    if (['bearer', 'jwt', 'authorization'].includes(raw)) return 'bearer';
    if (['api_key', 'apikey', 'x-api-key', 'key'].includes(raw)) return 'api_key';
    return String(token || '').split('.').length === 3 ? 'bearer' : 'api_key';
}

function normalizeSub2ApiAdminToken(value) {
    return String(value || '').trim();
}

function normalizeSub2ApiRedirectUri(value) {
    const text = String(value || DEFAULT_SUB2API_OPENAI_REDIRECT_URI).trim() || DEFAULT_SUB2API_OPENAI_REDIRECT_URI;
    let parsed;
    try {
        parsed = new URL(text);
    } catch (_) {
        throw new Sub2ApiError('Sub2API OpenAI Redirect URI 格式不正确');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Sub2ApiError('Sub2API OpenAI Redirect URI 必须以 http:// 或 https:// 开头');
    }
    return parsed.toString();
}

function parseSub2ApiGroupIds(value) {
    if (Array.isArray(value)) {
        return Array.from(new Set(value.map((item) => Number(item)).filter((item) => Number.isFinite(item) && item > 0)));
    }
    return Array.from(new Set(
        String(value || '')
            .split(/[\s,;]+/)
            .map((item) => Number(item))
            .filter((item) => Number.isFinite(item) && item > 0)
    ));
}

function normalizeOptionalInteger(value, { min = 0, max = Number.MAX_SAFE_INTEGER, fallback = null } = {}) {
    const text = String(value ?? '').trim();
    if (!text) return fallback;
    const numeric = Number(text);
    if (!Number.isFinite(numeric)) return fallback;
    return Math.max(min, Math.min(max, Math.trunc(numeric)));
}

function redactSub2ApiSecret(value) {
    return String(value || '')
        .replace(/([?&](?:token|key|api_key|admin_key|admin_secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]')
        .replace(/((?:token|api[_-]?key|admin[_-]?(?:secret|key)|x-admin-key|authorization)\s*[:=]\s*(?:Bearer\s+)?)[A-Za-z0-9._-]{8,}/gi, '$1[REDACTED]')
        .replace(/("(?:token|api_key|admin_key|admin_secret|access_token|refresh_token)"\s*:\s*")[^"]+("?)/gi, '$1[REDACTED]$2');
}

async function readJsonOrText(response) {
    const text = await response.text();
    if (!text.trim()) {
        return { text, data: null };
    }
    try {
        return { text, data: JSON.parse(text) };
    } catch (_) {
        return { text, data: null };
    }
}

function unwrapSub2ApiData(payload) {
    if (!payload || typeof payload !== 'object') return payload;
    if (Object.prototype.hasOwnProperty.call(payload, 'data')) return payload.data;
    return payload;
}

function createSub2ApiClient(options = {}) {
    const baseUrl = normalizeSub2ApiBaseUrl(options.baseUrl || options.base_url || process.env.SUB2API_BASE_URL || '');
    const adminToken = normalizeSub2ApiAdminToken(options.adminToken || options.admin_token || process.env.SUB2API_ADMIN_TOKEN || '');
    const authType = normalizeSub2ApiAdminAuthType(options.authType || options.auth_type || process.env.SUB2API_ADMIN_AUTH_TYPE || '', adminToken);
    const timeoutMs = Math.max(1000, Number(options.timeoutMs || options.timeout_ms || process.env.SUB2API_TIMEOUT_MS || 60000) || 60000);
    const fetchImpl = options.fetch || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
        throw new Sub2ApiError('当前 Node 运行时不支持 fetch，无法请求 Sub2API');
    }
    if (!adminToken) {
        throw new Sub2ApiError('请先配置 Sub2API Admin Token / Admin API Key');
    }

    async function request(path, body = {}, requestOptions = {}) {
        const normalizedPath = String(path || '').startsWith('/') ? String(path) : `/${path}`;
        const url = `${baseUrl}${normalizedPath}`;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.max(1000, Number(requestOptions.timeoutMs || timeoutMs) || timeoutMs));
        let response;
        let text = '';
        let data = null;
        try {
            const headers = {
                accept: 'application/json,text/plain,*/*',
                'content-type': 'application/json',
                'user-agent': 'PPlus-Sub2API/1.0',
                ...(requestOptions.headers || {})
            };
            if (authType === 'bearer') {
                headers.authorization = `Bearer ${adminToken}`;
            } else {
                headers['x-api-key'] = adminToken;
            }
            const method = String(requestOptions.method || 'POST').toUpperCase();
            const requestInit = {
                method,
                headers,
                signal: controller.signal
            };
            if (!['GET', 'HEAD'].includes(method)) {
                requestInit.body = requestOptions.body != null ? requestOptions.body : JSON.stringify(body || {});
            }
            response = await fetchImpl(url, requestInit);
            ({ text, data } = await readJsonOrText(response));
        } catch (error) {
            throw new Sub2ApiError(`Sub2API 请求失败: ${error.message || error}`, { path: normalizedPath });
        } finally {
            clearTimeout(timer);
        }
        const okFlag = data && typeof data === 'object'
            ? (data.success !== false && data.ok !== false && !data.error)
            : true;
        if (!response.ok || !okFlag) {
            const detail = data && typeof data === 'object'
                ? String(data.message || data.detail || data.error || data.code || '').trim()
                : String(text || response.statusText || '').trim();
            throw new Sub2ApiError(
                `Sub2API ${normalizedPath} 失败 HTTP ${response.status}: ${redactSub2ApiSecret(detail || text).slice(0, 240)}`,
                {
                    statusCode: response.status,
                    path: normalizedPath,
                    body: data ?? text,
                    responseText: text
                }
            );
        }
        return {
            data: unwrapSub2ApiData(data),
            envelope: data,
            text,
            response
        };
    }

    return {
        baseUrl,
        adminToken,
        authType,
        request,
        async generateOpenAIAuthUrl(params = {}) {
            const result = await request('/api/v1/admin/openai/generate-auth-url', {
                redirect_uri: normalizeSub2ApiRedirectUri(params.redirectUri || params.redirect_uri || DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
                ...(params.proxyId || params.proxy_id ? { proxy_id: Number(params.proxyId || params.proxy_id) } : {})
            });
            return result.data || {};
        },
        async createOpenAIAccountFromOAuth(params = {}) {
            const payload = {
                session_id: String(params.sessionId || params.session_id || '').trim(),
                code: String(params.code || '').trim(),
                state: String(params.state || '').trim(),
                redirect_uri: normalizeSub2ApiRedirectUri(params.redirectUri || params.redirect_uri || DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
                name: String(params.name || '').trim(),
                concurrency: Math.max(0, Number(params.concurrency || 0) || 0),
                priority: Math.max(0, Number(params.priority || 0) || 0),
                group_ids: parseSub2ApiGroupIds(params.groupIds || params.group_ids)
            };
            if (params.proxyId || params.proxy_id) {
                payload.proxy_id = Number(params.proxyId || params.proxy_id);
            }
            return (await request('/api/v1/admin/openai/create-from-oauth', payload, {
                timeoutMs: Math.max(timeoutMs, 120000)
            })).data || {};
        }
    };
}


function normalizeCodex2ApiBaseUrl(value) {
    let text = String(value || '').trim();
    if (!text) {
        throw new Sub2ApiError('请先配置 Codex2API Base URL');
    }
    if (!/^https?:\/\//i.test(text)) {
        text = `http://${text}`;
    }
    let parsed;
    try {
        parsed = new URL(text);
    } catch (_) {
        throw new Sub2ApiError('Codex2API Base URL 格式不正确');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Sub2ApiError('Codex2API Base URL 必须以 http:// 或 https:// 开头');
    }
    parsed.pathname = stripTrailingApiPathname(parsed.pathname.replace(/\/+$/, ''));
    parsed.search = '';
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
}

function normalizeCodex2ApiAdminAuthType(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (['bearer', 'jwt', 'authorization'].includes(raw)) return 'bearer';
    if (['admin_key', 'admin-key', 'x_admin_key', 'x-admin-key', 'key', 'api_key', 'apikey'].includes(raw)) return 'admin_key';
    return 'admin_key';
}

function normalizeCodex2ApiAdminSecret(value) {
    return String(value || '').trim();
}

function normalizeCodex2ApiRedirectUri(value) {
    const text = String(value || DEFAULT_SUB2API_OPENAI_REDIRECT_URI).trim() || DEFAULT_SUB2API_OPENAI_REDIRECT_URI;
    let parsed;
    try {
        parsed = new URL(text);
    } catch (_) {
        throw new Sub2ApiError('Codex2API OpenAI Redirect URI 格式不正确');
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
        throw new Sub2ApiError('Codex2API OpenAI Redirect URI 必须以 http:// 或 https:// 开头');
    }
    return parsed.toString();
}

function createCodex2ApiClient(options = {}) {
    const baseUrl = normalizeCodex2ApiBaseUrl(options.baseUrl || options.base_url || process.env.CODEX2API_BASE_URL || '');
    const adminSecret = normalizeCodex2ApiAdminSecret(options.adminSecret || options.admin_secret || options.adminToken || options.admin_token || process.env.CODEX2API_ADMIN_SECRET || '');
    const authType = normalizeCodex2ApiAdminAuthType(options.authType || options.auth_type || process.env.CODEX2API_ADMIN_AUTH_TYPE || 'admin_key');
    const timeoutMs = Math.max(1000, Number(options.timeoutMs || options.timeout_ms || process.env.CODEX2API_TIMEOUT_MS || 60000) || 60000);
    const fetchImpl = options.fetch || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
        throw new Sub2ApiError('当前 Node 运行时不支持 fetch，无法请求 Codex2API');
    }
    if (!adminSecret) {
        throw new Sub2ApiError('请先配置 Codex2API Admin Secret / Admin Key');
    }

    async function request(path, body = {}, requestOptions = {}) {
        const normalizedPath = String(path || '').startsWith('/') ? String(path) : `/${path}`;
        const url = `${baseUrl}${normalizedPath}`;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.max(1000, Number(requestOptions.timeoutMs || timeoutMs) || timeoutMs));
        let response;
        let text = '';
        let data = null;
        try {
            const headers = {
                accept: 'application/json,text/plain,*/*',
                'content-type': 'application/json',
                'user-agent': 'PPlus-Codex2API/1.0',
                ...(requestOptions.headers || {})
            };
            if (authType === 'bearer') {
                headers.authorization = `Bearer ${adminSecret}`;
            } else {
                headers['x-admin-key'] = adminSecret;
            }
            const method = String(requestOptions.method || 'POST').toUpperCase();
            const requestInit = {
                method,
                headers,
                signal: controller.signal
            };
            if (!['GET', 'HEAD'].includes(method)) {
                requestInit.body = requestOptions.body != null ? requestOptions.body : JSON.stringify(body || {});
            }
            response = await fetchImpl(url, requestInit);
            ({ text, data } = await readJsonOrText(response));
        } catch (error) {
            throw new Sub2ApiError(`Codex2API 请求失败: ${error.message || error}`, { path: normalizedPath });
        } finally {
            clearTimeout(timer);
        }
        const okFlag = data && typeof data === 'object'
            ? (data.success !== false && data.ok !== false && !data.error)
            : true;
        if (!response.ok || !okFlag) {
            const detail = data && typeof data === 'object'
                ? String(data.message || data.detail || data.error || data.code || '').trim()
                : String(text || response.statusText || '').trim();
            throw new Sub2ApiError(
                `Codex2API ${normalizedPath} 失败 HTTP ${response.status}: ${redactSub2ApiSecret(detail || text).slice(0, 240)}`,
                {
                    statusCode: response.status,
                    path: normalizedPath,
                    body: data ?? text,
                    responseText: text
                }
            );
        }
        return {
            data: unwrapSub2ApiData(data),
            envelope: data,
            text,
            response
        };
    }

    return {
        baseUrl,
        adminSecret,
        authType,
        request,
        async generateOpenAIAuthUrl(params = {}) {
            const proxyUrl = String(params.proxyUrl || params.proxy_url || '').trim();
            const result = await request('/api/admin/oauth/generate-auth-url', {
                redirect_uri: normalizeCodex2ApiRedirectUri(params.redirectUri || params.redirect_uri || DEFAULT_SUB2API_OPENAI_REDIRECT_URI),
                ...(proxyUrl ? { proxy_url: proxyUrl } : {})
            });
            return result.data || {};
        },
        async createOpenAIAccountFromOAuth(params = {}) {
            const proxyUrl = String(params.proxyUrl || params.proxy_url || '').trim();
            const payload = {
                session_id: String(params.sessionId || params.session_id || '').trim(),
                code: String(params.code || '').trim(),
                state: String(params.state || '').trim(),
                name: String(params.name || '').trim(),
                ...(proxyUrl ? { proxy_url: proxyUrl } : {})
            };
            return (await request('/api/admin/oauth/exchange-code', payload, {
                timeoutMs: Math.max(timeoutMs, 120000)
            })).data || {};
        }
    };
}

module.exports = {
    DEFAULT_SUB2API_OPENAI_REDIRECT_URI,
    Sub2ApiError,
    normalizeSub2ApiBaseUrl,
    normalizeCodex2ApiBaseUrl,
    normalizeSub2ApiAdminAuthType,
    normalizeCodex2ApiAdminAuthType,
    normalizeSub2ApiAdminToken,
    normalizeCodex2ApiAdminSecret,
    normalizeSub2ApiRedirectUri,
    normalizeCodex2ApiRedirectUri,
    parseSub2ApiGroupIds,
    normalizeOptionalInteger,
    redactSub2ApiSecret,
    createSub2ApiClient,
    createCodex2ApiClient
};
