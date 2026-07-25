'use strict';

const ACTIVATION_ERROR_EVENT_PREFIX = '__PPLUS_ACTIVATION_ERROR__';

const ERROR_CODES = Object.freeze({
    STRIPE_PAYPAL_METHOD_UNAVAILABLE: 'STRIPE_PAYPAL_METHOD_UNAVAILABLE',
    STRIPE_PAYPAL_TRIGGER_TIMEOUT: 'STRIPE_PAYPAL_TRIGGER_TIMEOUT',
    PAYPAL_DATADOME_CHALLENGE: 'PAYPAL_DATADOME_CHALLENGE',
    PAYPAL_APPROVE_STUCK: 'PAYPAL_APPROVE_STUCK',
    CHECKOUT_NO_ORGANIZATION: 'CHECKOUT_NO_ORGANIZATION',
    CHECKOUT_EMPTY_URL: 'CHECKOUT_EMPTY_URL',
    CHECKOUT_TERMINAL_PLUS_PENDING: 'CHECKOUT_TERMINAL_PLUS_PENDING',
    USER_STOPPED: 'USER_STOPPED',
    AMOUNT_VALIDATION_FAILED: 'AMOUNT_VALIDATION_FAILED',
    PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT: 'PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT',
    PAYPAL_CARD_FORM_TIMEOUT: 'PAYPAL_CARD_FORM_TIMEOUT',
    PAYPAL_EMAIL_SUBMISSION_STUCK: 'PAYPAL_EMAIL_SUBMISSION_STUCK',
    PAYPAL_PROXY_SESSION_BAD: 'PAYPAL_PROXY_SESSION_BAD',
    PAYPAL_SMS_PROVIDER_FATAL: 'PAYPAL_SMS_PROVIDER_FATAL',
    PAYPAL_SMS_CODE_REJECTED: 'PAYPAL_SMS_CODE_REJECTED',
    PAYPAL_SMS_RESEND_REQUIRED: 'PAYPAL_SMS_RESEND_REQUIRED',
    PAYPAL_SMS_MODAL_STUCK: 'PAYPAL_SMS_MODAL_STUCK',
    PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED: 'PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED'
});

const CODE_MESSAGES = Object.freeze({
    [ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE]: 'Stripe Checkout did not expose a PayPal payment method',
    [ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT]: 'Stripe PayPal payment method did not redirect to PayPal',
    [ERROR_CODES.PAYPAL_DATADOME_CHALLENGE]: 'PayPal DataDome challenge blocked account creation',
    [ERROR_CODES.PAYPAL_APPROVE_STUCK]: 'PayPal approve page did not render account creation',
    [ERROR_CODES.CHECKOUT_NO_ORGANIZATION]: 'OpenAI checkout API rejected the account because it has no organization',
    [ERROR_CODES.CHECKOUT_EMPTY_URL]: 'OpenAI checkout API did not return a checkout URL',
    [ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING]: 'Checkout reached a terminal page but Plus is not active yet',
    [ERROR_CODES.USER_STOPPED]: 'User stopped the task',
    [ERROR_CODES.AMOUNT_VALIDATION_FAILED]: 'Stripe checkout amount was not zero',
    [ERROR_CODES.PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT]: 'PayPal passive hCaptcha did not release the card form',
    [ERROR_CODES.PAYPAL_CARD_FORM_TIMEOUT]: 'PayPal card form did not render',
    [ERROR_CODES.PAYPAL_EMAIL_SUBMISSION_STUCK]: 'PayPal email signup submission stayed in loading state',
    [ERROR_CODES.PAYPAL_PROXY_SESSION_BAD]: 'Payment proxy session failed',
    [ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL]: 'SMS provider returned a fatal response for the current phone',
    [ERROR_CODES.PAYPAL_SMS_CODE_REJECTED]: 'PayPal rejected the submitted SMS code',
    [ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED]: 'PayPal asked for a new SMS code after submission',
    [ERROR_CODES.PAYPAL_SMS_MODAL_STUCK]: 'PayPal remained on the SMS code modal after code entry',
    [ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED]: 'PayPal SMS same-page phone switching was exhausted'
});

function buildActivationErrorMessage(code, detail = '') {
    const normalizedCode = String(code || '').trim();
    const message = CODE_MESSAGES[normalizedCode] || 'Activation error';
    const suffix = String(detail || '').trim();
    return `${normalizedCode}: ${message}${suffix ? `; ${suffix}` : ''}`;
}

function createActivationError(code, detail = '', options = {}) {
    const error = new Error(buildActivationErrorMessage(code, detail));
    error.code = String(code || '').trim();
    if (options.screenshotCaptured != null) {
        error.screenshotCaptured = Boolean(options.screenshotCaptured);
    }
    if (options.stage) {
        error.stage = String(options.stage);
    }
    if (options.details && typeof options.details === 'object') {
        error.details = options.details;
    }
    return error;
}

function normalizeActivationText(value) {
    return String(value || '').replace(/\s+/g, ' ').trim();
}

function hasActivationErrorCode(text, code) {
    const normalized = normalizeActivationText(text);
    return Boolean(code) && normalized.includes(String(code));
}

function detectActivationErrorCode(text) {
    const normalized = normalizeActivationText(text);
    if (!normalized) {
        return '';
    }
    for (const code of Object.values(ERROR_CODES)) {
        if (normalized.includes(code)) {
            return code;
        }
    }
    if (/no_organization|must be a member of an organization/i.test(normalized)) {
        return ERROR_CODES.CHECKOUT_NO_ORGANIZATION;
    }
    if (/empty checkout URL|missing checkout url|订单创建成功但未返回可用支付链接/i.test(normalized)) {
        return ERROR_CODES.CHECKOUT_EMPTY_URL;
    }
    if (/CHECKOUT_TERMINAL_PLUS_PENDING|checkout 已完成或超时但 Plus 未激活|terminal checkout.*Plus/i.test(normalized)) {
        return ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING;
    }
    if (/PAYPAL_SMS_PROVIDER_FATAL|短信取码服务返回致命|短信供应商.*致命|查询码错误|查询码无效|订单不存在|订单号不存在/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL;
    }
    if (/PAYPAL_SMS_RESEND_REQUIRED|sorry.{0,80}something went wrong.{0,80}get.{0,30}(?:a\s+)?new.{0,20}code|get.{0,30}(?:a\s+)?new.{0,20}code.{0,80}sorry.{0,80}something went wrong/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED;
    }
    if (/PAYPAL_SMS_CODE_REJECTED|短信验证码被 PayPal 拒绝|验证码.*(?:错误|无效|过期)|incorrect.{0,20}(?:code|verification)|invalid.{0,20}(?:code|verification)|expired.{0,20}(?:code|verification)|wrong.{0,20}code/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_SMS_CODE_REJECTED;
    }
    if (/PAYPAL_SMS_MODAL_STUCK|短信验证码已输入.*仍停留|PayPal 短信验证未进入下一步|still on SMS modal|SMS modal.*stuck/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_SMS_MODAL_STUCK;
    }
    if (/PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED|短信.*页内换号.*耗尽|same-page phone switching was exhausted|连续.*手机号.*短信验证失败/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_SMS_INLINE_PHONE_SWITCH_EXHAUSTED;
    }
    if (/geo\.ddc\.paypal\.com|datadome|YWRzZGRjYXB0Y2hh=1/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_DATADOME_CHALLENGE;
    }
    if (/PayPal 审批页卡住|agreements\/approve/i.test(normalized)) {
        return ERROR_CODES.PAYPAL_APPROVE_STUCK;
    }
    if (/无法获取 PayPal 审批链接|Missing PayPal approval URL|Missing PayPal approval URL \/ ba_token|多次尝试后仍未获取到 PayPal 重定向 URL/i.test(normalized)) {
        return ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT;
    }
    if (/PayPal 支付方式不可用|only Card|paypal=no|methods=Card;\s*paypal=no|methods=unknown;\s*paypal=no/i.test(normalized)) {
        return ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE;
    }
    if (/任务已停止|USER_STOPPED/i.test(normalized)) {
        return ERROR_CODES.USER_STOPPED;
    }
    return '';
}

function serializeActivationErrorEvent(event = {}) {
    const code = String(event.code || '').trim();
    if (!code) {
        return '';
    }
    const payload = {
        code,
        stage: String(event.stage || ''),
        message: String(event.message || CODE_MESSAGES[code] || '').slice(0, 500),
        retryScope: String(event.retryScope || ''),
        ts: new Date().toISOString()
    };
    return `${ACTIVATION_ERROR_EVENT_PREFIX}${JSON.stringify(payload)}`;
}

function parseActivationErrorEvents(text) {
    const events = [];
    const lines = String(text || '').split(/\r?\n/);
    for (const line of lines) {
        const index = line.indexOf(ACTIVATION_ERROR_EVENT_PREFIX);
        if (index < 0) {
            continue;
        }
        const rawJson = line.slice(index + ACTIVATION_ERROR_EVENT_PREFIX.length).trim();
        try {
            const parsed = JSON.parse(rawJson);
            const code = String(parsed?.code || '').trim();
            if (code) {
                events.push({
                    code,
                    stage: String(parsed.stage || ''),
                    message: String(parsed.message || ''),
                    retryScope: String(parsed.retryScope || ''),
                    ts: String(parsed.ts || '')
                });
            }
        } catch (_) { }
    }
    return events;
}

function getPrimaryActivationErrorEvent(text) {
    const events = parseActivationErrorEvents(text);
    if (events.length) {
        return events[events.length - 1];
    }
    const code = detectActivationErrorCode(text);
    return code ? { code, stage: '', message: '', retryScope: '', ts: '' } : null;
}

function isPaymentEnvironmentErrorCode(code) {
    return [
        ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE,
        ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT,
        ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING,
        ERROR_CODES.PAYPAL_DATADOME_CHALLENGE,
        ERROR_CODES.PAYPAL_APPROVE_STUCK,
        ERROR_CODES.PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT,
        ERROR_CODES.PAYPAL_CARD_FORM_TIMEOUT,
        ERROR_CODES.PAYPAL_EMAIL_SUBMISSION_STUCK,
        ERROR_CODES.PAYPAL_PROXY_SESSION_BAD
    ].includes(String(code || '').trim());
}

function isAccountQualificationErrorCode(code) {
    return [
        ERROR_CODES.AMOUNT_VALIDATION_FAILED,
        ERROR_CODES.CHECKOUT_NO_ORGANIZATION
    ].includes(String(code || '').trim());
}

function countActivationErrorCodes(text) {
    const counts = {};
    for (const event of parseActivationErrorEvents(text)) {
        counts[event.code] = (counts[event.code] || 0) + 1;
    }
    const detected = detectActivationErrorCode(text);
    if (detected && !counts[detected]) {
        counts[detected] = 1;
    }
    return counts;
}

module.exports = {
    ACTIVATION_ERROR_EVENT_PREFIX,
    ERROR_CODES,
    buildActivationErrorMessage,
    createActivationError,
    countActivationErrorCodes,
    detectActivationErrorCode,
    getPrimaryActivationErrorEvent,
    hasActivationErrorCode,
    isAccountQualificationErrorCode,
    isPaymentEnvironmentErrorCode,
    parseActivationErrorEvents,
    serializeActivationErrorEvent
};
