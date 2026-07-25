function isDirectProxyValue(value) {
    const normalized = String(value || '').trim().toLowerCase();
    return !normalized || ['direct', 'none', 'local', 'localhost', '本机', '直连'].includes(normalized);
}

function normalizePaymentNetworkMode(value, proxyValue = '') {
    const normalized = String(value || '').trim().toLowerCase();
    if (normalized === 'proxy' || normalized === 'direct') {
        return normalized;
    }
    return isDirectProxyValue(proxyValue) ? 'direct' : 'proxy';
}

function shouldUsePaymentProxy(mode, proxyValue = '') {
    return normalizePaymentNetworkMode(mode, proxyValue) === 'proxy'
        && !isDirectProxyValue(proxyValue);
}

module.exports = {
    isDirectProxyValue,
    normalizePaymentNetworkMode,
    shouldUsePaymentProxy
};
