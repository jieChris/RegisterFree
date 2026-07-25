const PAYMENT_CONTEXT_MARKER = 'PAYMENT_CONTEXT';
const CHECKOUT_SESSION_CONTEXT_MARKER = 'CHECKOUT_SESSION_CONTEXT';
const PLUS_VERIFY_CONTEXT_MARKER = 'PLUS_VERIFY_CONTEXT';
const PAYPAL_TERMINAL_STATE_MARKER = 'PAYPAL_TERMINAL_STATE';
const PAYPAL_RECOVERY_ACTION_MARKER = 'PAYPAL_RECOVERY_ACTION';

const RECOVERY_ACTIONS = Object.freeze({
    REBUILD_CHECKOUT_SESSION: 'rebuild_checkout_session',
    REPLACE_CARD: 'replace_card',
    RETRY_SAME_CHECKOUT: 'retry_same_checkout'
});

function sanitizeDiagnosticValue(value, maxLength = 320) {
    if (value == null) {
        return '';
    }
    return String(value)
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/\s{2,}/g, ' ')
        .trim()
        .slice(0, maxLength);
}

function sanitizeDiagnosticPayload(payload = {}) {
    const safe = {};
    for (const [key, value] of Object.entries(payload || {})) {
        if (value == null || value === '') {
            continue;
        }
        if (typeof value === 'boolean' || typeof value === 'number') {
            safe[key] = value;
            continue;
        }
        safe[key] = sanitizeDiagnosticValue(value);
    }
    return safe;
}

function buildDiagnosticLog(marker, payload = {}) {
    return `${marker} ${JSON.stringify(sanitizeDiagnosticPayload(payload))}`;
}

function buildPaymentContextLog(payload = {}) {
    return buildDiagnosticLog(PAYMENT_CONTEXT_MARKER, payload);
}

function buildCheckoutSessionContextLog(payload = {}) {
    return buildDiagnosticLog(CHECKOUT_SESSION_CONTEXT_MARKER, payload);
}

function buildPlusVerifyContextLog(payload = {}) {
    return buildDiagnosticLog(PLUS_VERIFY_CONTEXT_MARKER, payload);
}

function buildPayPalTerminalStateLog(payload = {}) {
    return buildDiagnosticLog(PAYPAL_TERMINAL_STATE_MARKER, payload);
}

function buildPayPalRecoveryActionLog(payload = {}) {
    return buildDiagnosticLog(PAYPAL_RECOVERY_ACTION_MARKER, payload);
}

function parseDiagnosticLines(output, marker) {
    const needle = `${marker} `;
    return String(output || '')
        .split(/\r?\n/)
        .map((line) => {
            const index = line.indexOf(needle);
            if (index < 0) {
                return null;
            }
            const raw = line.slice(index + needle.length).trim();
            if (!raw) {
                return null;
            }
            try {
                const parsed = JSON.parse(raw);
                return parsed && typeof parsed === 'object' ? parsed : null;
            } catch (_) {
                return null;
            }
        })
        .filter(Boolean);
}

function getLatestDiagnostic(output, marker) {
    const lines = parseDiagnosticLines(output, marker);
    return lines.length ? lines[lines.length - 1] : null;
}

function getPayPalRecoveryDiagnostics(output) {
    return {
        paymentContext: getLatestDiagnostic(output, PAYMENT_CONTEXT_MARKER) || {},
        terminalState: getLatestDiagnostic(output, PAYPAL_TERMINAL_STATE_MARKER) || {},
        recoveryAction: getLatestDiagnostic(output, PAYPAL_RECOVERY_ACTION_MARKER) || {}
    };
}

function shouldRebuildCheckoutSession(output) {
    const diagnostics = getPayPalRecoveryDiagnostics(output);
    return diagnostics.recoveryAction?.action === RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION;
}

function describeRecoveryAction(action) {
    const normalized = String(action || '').trim();
    if (normalized === RECOVERY_ACTIONS.REBUILD_CHECKOUT_SESSION) {
        return '重建 checkout session';
    }
    if (normalized === RECOVERY_ACTIONS.REPLACE_CARD) {
        return '更换银行卡';
    }
    if (normalized === RECOVERY_ACTIONS.RETRY_SAME_CHECKOUT) {
        return '复用当前 checkout session 重试';
    }
    return '';
}

module.exports = {
    PAYMENT_CONTEXT_MARKER,
    CHECKOUT_SESSION_CONTEXT_MARKER,
    PLUS_VERIFY_CONTEXT_MARKER,
    PAYPAL_TERMINAL_STATE_MARKER,
    PAYPAL_RECOVERY_ACTION_MARKER,
    RECOVERY_ACTIONS,
    buildPaymentContextLog,
    buildCheckoutSessionContextLog,
    buildPlusVerifyContextLog,
    buildPayPalTerminalStateLog,
    buildPayPalRecoveryActionLog,
    getPayPalRecoveryDiagnostics,
    shouldRebuildCheckoutSession,
    describeRecoveryAction
};
