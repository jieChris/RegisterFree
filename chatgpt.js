const axios = require('axios');
const { ProxyAgent } = require('proxy-agent');
const {
    ERROR_CODES,
    createActivationError
} = require('./activation-error-codes');

class ChatGPTService {
    constructor(request, token, options = {}) {
        this.request = request;
        this.token = token;
        this.options = options && typeof options === 'object' ? options : {};
        this.headers = {
            "Authorization": `Bearer ${this.token}`,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": "https://chatgpt.com",
            "Referer": "https://chatgpt.com/"
        };
        const accountId = this._extractAccountIdFromToken(this.token);
        if (accountId) {
            this.headers["chatgpt-account-id"] = accountId;
        }
        // 固定的 Stripe hosted checkout fragment (从 HAR 抓包获取，所有账号通用)
        this.checkoutFragment = "#fidnandhYHdWcXxpYCc%2FJ2FgY2RwaXEnKSdpamZkaWAnPyd%2FbScpJ3ZwZ3Zmd2x1cWxqa1BrbHRwYGtgdnZAa2RnaWBhJz9jZGl2YCknYnBkZmRoamlgU2R3bGRrcSc%2FJ2Zqa3F3amknKSdkdWxOYHwnPyd1blppbHNgWjA0TUp3VnJGM200a31Cakw2aVFEYldvXFN3fzFhUDZjU0pkZ3xGZk5XNnVnQE9icEZTRGl0Rn1hfUZQc2pXbTRdUnJXZGZTbGpzUDZuSU5zdW5vbTJMdG5SNTVsXVR2b2o2aycpJ2N3amhWYHdzYHcnP3F3cGApJ2dkZm5id2pwa2FGamlqdyc%2FJyZjY2NjY2MnKSdpZHxqcHFRfHVgJz8ndmxrYmlgWmxxYGgnKSdga2RnaWBVaWRmYG1qaWFgd3YnP3F3cGB4JSUl";
        this.checkoutLinkKind = this._normalizeCheckoutLinkKind(
            this.options.checkoutLinkKind
            || process.env.CHECKOUT_LINK_KIND
            || process.env.PPLUS_CHECKOUT_LINK_KIND
            || ''
        );
    }

    _scanPaidSubscriptionSignals(value, path = []) {
        const positiveBooleanKeys = [
            'has_paid_subscription',
            'has_active_subscription',
            'is_paid_user',
            'is_plus_user',
            'is_pro_user',
            'is_team_user',
            'paid_subscription_active',
            'subscription_active',
            'active_subscription'
        ];
        const planKeyPattern = /(plan|subscription|tier|entitlement|sku|product|billing)/i;
        const paidPlanPattern = /(chatgptplusplan|chatgpt_plus|chatgpt-plus|plus|pro|team|business|enterprise)/i;
        const negativePattern = /(free|none|inactive|expired|cancel|canceled|cancelled|trial_expired)/i;

        if (!value || typeof value !== 'object') {
            return null;
        }

        for (const [key, raw] of Object.entries(value)) {
            const nextPath = [...path, key];
            const keyLower = String(key || '').toLowerCase();

            if (typeof raw === 'boolean' && raw === true && positiveBooleanKeys.includes(keyLower)) {
                return { path: nextPath.join('.'), value: raw };
            }

            if (typeof raw === 'string') {
                const text = raw.trim();
                if (text && paidPlanPattern.test(text) && planKeyPattern.test(nextPath.join('.')) && !negativePattern.test(text)) {
                    return { path: nextPath.join('.'), value: text };
                }
            }

            if (raw && typeof raw === 'object') {
                const nested = this._scanPaidSubscriptionSignals(raw, nextPath);
                if (nested) {
                    return nested;
                }
            }
        }

        return null;
    }

    _buildDirectHttpAgent() {
        const proxyUrl = String(this.options.proxyUrl || '').trim();
        if (!proxyUrl || proxyUrl.toLowerCase() === 'direct') {
            return null;
        }
        return new ProxyAgent({ getProxyForUrl: () => proxyUrl });
    }

    async _fetchJsonWithDirectHttp(url) {
        const headers = { ...this.headers };
        const cookieHeader = String(this.options.cookieHeader || '').trim();
        if (cookieHeader) {
            headers.Cookie = cookieHeader;
        }
        const agent = this._buildDirectHttpAgent();
        const response = await axios.get(url, {
            headers,
            timeout: 15000,
            validateStatus: () => true,
            transformResponse: [(data) => data],
            ...(agent ? { httpAgent: agent, httpsAgent: agent, proxy: false } : {})
        });
        const status = response.status;
        const text = typeof response.data === 'string'
            ? response.data
            : JSON.stringify(response.data || '');
        let data = null;
        try {
            data = text ? JSON.parse(text) : null;
        } catch (_) {
            data = null;
        }
        return { status, ok: status >= 200 && status < 300, data, text };
    }

    async _fetchJson(url) {
        if (this.options.directHttp) {
            return this._fetchJsonWithDirectHttp(url);
        }
        if (!this.request || typeof this.request.get !== 'function') {
            throw new Error('ChatGPT request context is not available');
        }
        const response = await this.request.get(url, {
            headers: this.headers,
            timeout: 15000
        });
        const status = response.status();
        const text = await response.text().catch(() => '');
        let data = null;
        try {
            data = text ? JSON.parse(text) : null;
        } catch (_) {
            data = null;
        }
        return { status, ok: response.ok(), data, text };
    }

    async checkPlusActivationOnce() {
        const endpoints = [
            'https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27',
            'https://chatgpt.com/backend-api/accounts/check',
            'https://chatgpt.com/backend-api/payments/subscription'
        ];
        const errors = [];

        for (const endpoint of endpoints) {
            try {
                const result = await this._fetchJson(endpoint);
                if (result.status === 401 || result.status === 403) {
                    return { active: false, reason: `auth_${result.status}`, endpoint };
                }
                if (!result.ok || !result.data) {
                    errors.push(`${endpoint}: HTTP ${result.status}`);
                    continue;
                }

                const signal = this._scanPaidSubscriptionSignals(result.data);
                if (signal) {
                    return {
                        active: true,
                        reason: 'paid_subscription_signal',
                        endpoint,
                        signal
                    };
                }
                errors.push(`${endpoint}: no paid signal`);
            } catch (error) {
                errors.push(`${endpoint}: ${error.message}`);
            }
        }

        return {
            active: false,
            reason: 'no_paid_subscription_signal',
            details: errors.slice(-3)
        };
    }

    async waitForPlusActivation(options = {}) {
        const timeoutMs = Math.max(15000, Number(options.timeoutMs || process.env.PPLUS_PLUS_VERIFY_TIMEOUT_MS || 120000) || 120000);
        const intervalMs = Math.max(2000, Number(options.intervalMs || process.env.PPLUS_PLUS_VERIFY_INTERVAL_MS || 5000) || 5000);
        const startedAt = Date.now();
        let last = null;

        while (Date.now() - startedAt <= timeoutMs) {
            last = await this.checkPlusActivationOnce();
            if (last.active) {
                return { ...last, elapsedMs: Date.now() - startedAt };
            }
            await new Promise((resolve) => setTimeout(resolve, intervalMs));
        }

        return {
            active: false,
            reason: 'timeout_waiting_paid_subscription',
            elapsedMs: Date.now() - startedAt,
            last
        };
    }

    _extractAccountIdFromToken(token) {
        try {
            const payload = JSON.parse(Buffer.from(String(token || '').split('.')[1] || '', 'base64url').toString('utf8'));
            return String(payload.chatgpt_account_id || payload.account_id || '').trim();
        } catch (_) {
            return '';
        }
    }

    _currencyForCountry(country) {
        const code = String(country || '').trim().toUpperCase();
        const map = {
            US: 'USD',
            JP: 'JPY',
            ID: 'IDR',
            DE: 'EUR',
            FR: 'EUR',
            ES: 'EUR',
            IT: 'EUR',
            NL: 'EUR',
            IE: 'EUR',
            PT: 'EUR',
            AT: 'EUR',
            BE: 'EUR',
            FI: 'EUR',
            GB: 'GBP',
            UK: 'GBP',
            CA: 'CAD',
            AU: 'AUD',
            SG: 'SGD'
        };
        return map[code] || 'USD';
    }

    _normalizeBilling(config = {}) {
        const country = String(config.country || process.env.BILLING_COUNTRY || 'US').trim().toUpperCase() || 'US';
        const currency = String(config.currency || process.env.BILLING_CURRENCY || this._currencyForCountry(country)).trim().toUpperCase() || this._currencyForCountry(country);
        return { country, currency };
    }

    _normalizeCheckoutLinkKind(value) {
        const raw = String(value || '').trim().toLowerCase();
        if (!raw || ['default', 'legacy', 'pay_openai', 'pay-openai', 'stripe', 'stripe_fragment', 'stripe-fragment'].includes(raw)) {
            return '';
        }
        return raw.replace(/[^a-z0-9_-]+/g, '').slice(0, 64);
    }

    _buildCheckoutUrl(sessionId) {
        const cleanSessionId = String(sessionId || '').trim();
        if (!cleanSessionId) return '';
        if (this.checkoutLinkKind) {
            return `https://chatgpt.com/checkout/openai_llc/${encodeURIComponent(cleanSessionId)}?kind=${encodeURIComponent(this.checkoutLinkKind)}`;
        }
        return `https://pay.openai.com/c/pay/${cleanSessionId}${this.checkoutFragment}`;
    }

    _normalizeCheckoutUrl(value) {
        const url = String(value || '').trim();
        if (/^https:\/\/pay\.openai\.com\/c\/pay\/[^?#\s]+/i.test(url)
            || /^https:\/\/chatgpt\.com\/checkout\/openai_llc\/[^?#\s]+/i.test(url)) {
            return url;
        }
        return '';
    }

    _extractCheckoutSessionId(data, bodyText = '') {
        const sessionId = String(
            data?.checkout_session_id
            || data?.checkoutSessionId
            || data?.session_id
            || ''
        ).trim();
        if (sessionId) return sessionId;
        return String(bodyText || '').match(/cs_live_[A-Za-z0-9]+/)?.[0] || '';
    }

    _resolveCheckoutUrl(data, bodyText = '') {
        const directUrl = this._normalizeCheckoutUrl(data?.url || data?.checkout_url || data?.checkoutUrl);
        const sessionId = this._extractCheckoutSessionId(data, bodyText);
        if (this.checkoutLinkKind && sessionId) {
            return {
                url: this._buildCheckoutUrl(sessionId),
                sessionId,
                source: this.checkoutLinkKind
            };
        }
        if (directUrl) {
            return {
                url: directUrl,
                sessionId,
                source: 'hosted_checkout_url'
            };
        }
        const fallbackUrl = this._buildCheckoutUrl(sessionId);
        return {
            url: fallbackUrl,
            sessionId,
            source: fallbackUrl ? 'legacy_session_url' : ''
        };
    }

    /**
     * Create the checkout session used by the browser activation flow.
     */
    async getPayPalApprovalUrl(config) {
        try {
            const order = await this._createOrder(config || {});
            if (!order) return null;

            if (!order.checkoutUrl) return null;
            console.log(`✅ 支付链接已生成 (${order.source || this.checkoutLinkKind || 'pay_openai'})`);
            return order.checkoutUrl;
        } catch (e) {
            if (e?.code && Object.values(ERROR_CODES).includes(e.code)) {
                throw e;
            }
            console.error("[-] 获取支付链接异常:", e.message);
            return null;
        }
    }

    async _createOrder(config = {}) {
        // (静默) 准备创建订单（结果会以 ✅/❌ 输出）
        const billing = this._normalizeBilling(config);
        const promoState = await this._checkPlusFreeTrialEligibility();
        if (promoState && promoState !== 'eligible') {
            console.warn(`[-] plus-1-month-free precheck returned ${promoState}; continue to hosted checkout for page-level amount validation.`);
        }
        const payload = {
            entry_point: "all_plans_pricing_modal",
            plan_name: "chatgptplusplan",
            billing_details: billing,
            promo_campaign: {
                promo_campaign_id: "plus-1-month-free",
                is_coupon_from_query_param: false
            },
            checkout_ui_mode: "hosted"
        };
        const response = await this.request.post("https://chatgpt.com/backend-api/payments/checkout", {
            headers: this.headers,
            data: payload
        });
        const body = await response.text().catch(() => "");
        if (response.status() !== 200) {
            console.error(`[-] 订单创建失败 (Status: ${response.status()}, ${billing.country}/${billing.currency})`);
            console.error(`    响应: ${body}`);
            if (/no_organization|must be a member of an organization/i.test(body)) {
                throw createActivationError(
                    ERROR_CODES.CHECKOUT_NO_ORGANIZATION,
                    `checkout HTTP ${response.status()} body=${body.slice(0, 220)}`,
                    { stage: 'checkout_create' }
                );
            }
            if (body.includes('not_eligible') || body.includes('permission') || body.includes('Offer not found')) {
                console.error("❌ [提示] 该账号无激活权限，请丢弃！(无激活权限)");
            }
            return null;
        }
        let data = null;
        try {
            data = body ? JSON.parse(body) : null;
        } catch (_) {
            data = null;
        }
        const resolved = this._resolveCheckoutUrl(data, body);
        const sessionId = resolved.sessionId;
        if (!resolved.url) {
            console.error(`[-] 订单创建成功但未返回可用支付链接 (${billing.country}/${billing.currency})`);
            console.error(`    响应: ${body}`);
            return null;
        }
        console.log(`✅ 订单创建成功 (${billing.country}/${billing.currency})`);
        return {
            checkoutSessionId: sessionId,
            checkoutUrl: resolved.url,
            source: resolved.source,
            data,
            billing
        };
    }

    async _checkPlusFreeTrialEligibility() {
        const response = await this.request.get(
            "https://chatgpt.com/backend-api/promo_campaign/check_coupon?coupon=plus-1-month-free&is_coupon_from_query_param=false",
            {
                headers: this.headers,
                timeout: 30000
            }
        );
        const body = await response.text().catch(() => "");
        if (!response.ok()) {
            return `http_${response.status()}`;
        }
        try {
            const data = JSON.parse(body || "{}");
            return String(data.state || "unknown").trim().toLowerCase() || "unknown";
        } catch (_) {
            return "invalid_response";
        }
    }
}

module.exports = ChatGPTService;
