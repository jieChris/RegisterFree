const axios = require('axios');

function buildExcludedCodeList(excludeCode) {
    const values = excludeCode instanceof Set
        ? [...excludeCode]
        : Array.isArray(excludeCode)
            ? excludeCode
            : String(excludeCode || '').split(/[,\s]+/);
    return values.map((item) => String(item || '').trim()).filter(Boolean);
}

function getMailRouterUrl() {
    return String(process.env.MAIL_ROUTER_URL || '').trim();
}

async function fetchOtpFromMailRouter({
    email,
    excludeCode,
    timeoutMs = 12000,
    notBeforeMs = 0
} = {}) {
    const baseUrl = getMailRouterUrl();
    const target = String(email || '').trim().toLowerCase();
    if (!baseUrl || !target) {
        return '';
    }

    const params = {
        email: target,
        timeoutMs: Math.max(1000, Math.min(180000, Number(timeoutMs) || 12000))
    };
    const excluded = buildExcludedCodeList(excludeCode);
    if (excluded.length > 0) {
        params.exclude = excluded.join(',');
    }
    if (Number(notBeforeMs || 0) > 0) {
        params.notBeforeMs = String(Number(notBeforeMs));
    }

    const response = await axios.get(baseUrl, {
        params,
        timeout: params.timeoutMs + 15000,
        validateStatus: () => true
    });
    if (response.status !== 200 || !response.data) {
        return '';
    }
    return String(response.data.code || '').trim();
}

module.exports = {
    fetchOtpFromMailRouter,
    getMailRouterUrl
};
