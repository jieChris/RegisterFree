const axios = require('axios');

function isEmailApiUrl(value) {
    return /^https?:\/\//i.test(String(value || '').trim());
}

function extractSixDigitCodes(text) {
    const codes = [];
    const re = /\b(\d{6})\b/g;
    let match = re.exec(String(text || ''));
    while (match) {
        const before = String(text || '')[Math.max(0, match.index - 1)] || '';
        if (before !== '#') {
            codes.push(match[1]);
        }
        match = re.exec(String(text || ''));
    }
    return codes;
}

function stripHtmlForOtp(raw) {
    return String(raw || '')
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&#(\d+);/g, (_, code) => {
            const value = Number(code);
            return Number.isFinite(value) ? String.fromCharCode(value) : ' ';
        })
        .replace(/&[a-z]+;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function stringifyResponseBody(body) {
    if (typeof body === 'string') {
        try {
            const parsed = JSON.parse(body);
            return stringifyResponseBody(parsed);
        } catch (_) {
            return stripHtmlForOtp(body);
        }
    }
    if (Buffer.isBuffer(body)) {
        return stringifyResponseBody(body.toString('utf8'));
    }
    if (body && typeof body === 'object') {
        const candidates = [
            body.msg,
            body.message,
            body.html,
            body.body,
            body.data,
            body.result
        ].filter((item) => typeof item === 'string' && item.trim());
        if (candidates.length > 0) {
            return stripHtmlForOtp(candidates.join('\n'));
        }
    }
    try {
        return stripHtmlForOtp(JSON.stringify(body));
    } catch (_) {
        return stripHtmlForOtp(String(body || ''));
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

function getMailRouterUrl() {
    return String(process.env.MAIL_ROUTER_URL || '').trim();
}

async function fetchLatestEmailApiOtpViaRouter({
    email,
    apiUrl,
    maxRetries,
    excludeCode,
    onNoNewCodeFor30Seconds,
    onBeforePoll
}) {
    const routerUrl = getMailRouterUrl();
    if (!routerUrl) {
        return '';
    }
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const excludedCodes = buildExcludedCodeSet(excludeCode);
    let lastResendAt = 0;

    console.log(`📨 [邮箱API路由] 正在为 ${normalizedEmail} 获取验证码...`);
    for (let i = 0; i < Math.max(1, Number(maxRetries || 24)); i += 1) {
        if (i === 0 || (i + 1) % 5 === 0 || i + 1 === Number(maxRetries || 24)) {
            console.log(`📨 [邮箱API路由] 轮询中 ${i + 1}/${maxRetries}...`);
        }

        if (typeof onBeforePoll === 'function') {
            const recovered = await onBeforePoll(i + 1);
            if (recovered) {
                console.log('📨 [邮箱API路由] 页面已恢复，继续等待新验证码...');
            }
        }

        const timeoutMs = Math.max(1000, Math.min(5000, Number(process.env.MAIL_ROUTER_CLIENT_TIMEOUT_MS || 4500) || 4500));
        try {
            const response = await axios.get(routerUrl, {
                timeout: timeoutMs + 2500,
                validateStatus: () => true,
                params: {
                    email: normalizedEmail,
                    apiUrl,
                    exclude: [...excludedCodes].join(','),
                    timeoutMs: String(timeoutMs)
                }
            });
            if (response.status >= 200 && response.status < 300 && response.data?.code) {
                const code = String(response.data.code || '').trim();
                if (code && !excludedCodes.has(code)) {
                    console.log(`📨 [邮箱API路由] 成功获取验证码: ${code}`);
                    return code;
                }
            } else if (i === 0 || (i + 1) % 5 === 0) {
                const message = response.data?.message || `HTTP ${response.status}`;
                console.log(`📨 [邮箱API路由] 暂未取到验证码: ${message}`);
            }
        } catch (error) {
            const message = error.message || String(error);
            if (i === 0 && /ECONNREFUSED|ECONNRESET|ENOTFOUND|403|404/i.test(message)) {
                throw new Error(`邮箱路由不可用: ${message}`);
            }
            console.warn(`📨 [邮箱API路由] 本次轮询失败: ${message}`);
        }

        if (typeof onNoNewCodeFor30Seconds === 'function' && (i + 1) % 6 === 0) {
            const now = Date.now();
            if (now - lastResendAt >= 28000) {
                lastResendAt = now;
                await onNoNewCodeFor30Seconds();
            }
        }
    }
    throw new Error('获取验证码超时');
}

async function fetchLatestEmailApiOtp({
    email,
    apiUrl,
    maxRetries = 24,
    excludeCode = '',
    onNoNewCodeFor30Seconds = null,
    onBeforePoll = null
}) {
    const url = String(apiUrl || '').trim();
    if (!isEmailApiUrl(url)) {
        throw new Error('邮箱 API URL 无效');
    }

    const normalizedEmail = String(email || '').trim().toLowerCase();
    const excludedCodes = buildExcludedCodeSet(excludeCode);
    let lastResendAt = 0;

    console.log(`📨 [邮箱API] 正在为 ${normalizedEmail} 获取验证码...`);

    if (getMailRouterUrl() && String(process.env.PPLUS_EMAIL_API_ROUTER || '1') !== '0') {
        try {
            return await fetchLatestEmailApiOtpViaRouter({
                email: normalizedEmail,
                apiUrl: url,
                maxRetries,
                excludeCode,
                onNoNewCodeFor30Seconds,
                onBeforePoll
            });
        } catch (error) {
            if (!/获取验证码超时/.test(error.message || String(error))) {
                console.warn(`📨 [邮箱API路由] 不可用，回退直连邮箱 API: ${error.message || error}`);
            } else {
                throw error;
            }
        }
    }

    for (let i = 0; i < Math.max(1, Number(maxRetries || 24)); i += 1) {
        if (i === 0 || (i + 1) % 5 === 0 || i + 1 === Number(maxRetries || 24)) {
            console.log(`📨 [邮箱API] 轮询中 ${i + 1}/${maxRetries}...`);
        }

        if (typeof onBeforePoll === 'function') {
            const recovered = await onBeforePoll(i + 1);
            if (recovered) {
                console.log('📨 [邮箱API] 页面已恢复，继续等待新验证码...');
            }
        }

        try {
            const response = await axios.get(url, {
                timeout: 20000,
                validateStatus: () => true
            });
            const bodyText = stringifyResponseBody(response.data);

            if (response.status >= 200 && response.status < 300) {
                const codes = extractSixDigitCodes(bodyText);
                const code = codes.find((item) => item && !excludedCodes.has(item)) || '';
                if (code) {
                    console.log(`📨 [邮箱API] 成功获取验证码: ${code}`);
                    return code;
                }

                if (codes.length > 0 && excludedCodes.size > 0) {
                    console.log('📨 [邮箱API] 当前读取到的验证码都已提交过，继续等待新验证码...');
                } else if (/no email found|暂无|没有|not found|empty|false/i.test(bodyText)) {
                    console.log('📨 [邮箱API] 暂未读取到邮件，继续轮询...');
                } else {
                    console.log('📨 [邮箱API] 暂未提取到 6 位验证码，继续轮询...');
                }
            } else {
                console.warn(`📨 [邮箱API] HTTP ${response.status}，继续轮询...`);
            }
        } catch (error) {
            console.warn(`📨 [邮箱API] 本次轮询失败: ${error.message || error}`);
        }

        if (typeof onNoNewCodeFor30Seconds === 'function' && (i + 1) % 6 === 0) {
            const now = Date.now();
            if (now - lastResendAt >= 28000) {
                lastResendAt = now;
                await onNoNewCodeFor30Seconds();
            }
        }

        await new Promise((resolve) => setTimeout(resolve, 5000));
    }

    throw new Error('获取验证码超时');
}

module.exports = {
    isEmailApiUrl,
    fetchLatestEmailApiOtp
};
