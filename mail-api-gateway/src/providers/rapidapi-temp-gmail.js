'use strict';

const { fetchJson, jsonBody } = require('../lib/http');
const { collectMessages } = require('../lib/code');

function firstString(...values) {
  for (const value of values) {
    const text = String(value || '').trim();
    if (text) return text;
  }
  return '';
}

class RapidApiTempGmailProvider {
  constructor(options = {}) {
    this.id = 'rapidapi_temp_gmail';
    this.name = 'RapidAPI Temp Gmail API';
    this.host = firstString(options.host, process.env.RAPIDAPI_TEMP_GMAIL_HOST, 'temp-gmail-api.p.rapidapi.com');
    this.baseUrl = firstString(options.baseUrl, process.env.RAPIDAPI_TEMP_GMAIL_BASE_URL, `https://${this.host}`).replace(/\/+$/, '');
    this.apiKey = firstString(options.apiKey, process.env.RAPIDAPI_KEY, process.env.RAPIDAPI_TEMP_GMAIL_KEY);
  }

  assertConfigured() {
    if (!this.apiKey) {
      throw new Error('RapidAPI Key 未配置：请设置 RAPIDAPI_KEY');
    }
  }

  headers(extra = {}) {
    this.assertConfigured();
    return {
      'x-rapidapi-key': this.apiKey,
      'x-rapidapi-host': this.host,
      accept: 'application/json, text/plain, */*',
      ...extra
    };
  }

  async createMailbox(options = {}) {
    const mode = String(options.mode || options.type || 'plus').trim().toLowerCase() === 'dot' ? 'dot' : 'plus';
    const route = mode === 'dot' ? '/get-email-dot' : '/get-email-plus';
    const response = await fetchJson(`${this.baseUrl}${route}`, {
      method: 'GET',
      headers: this.headers(),
      timeoutMs: options.timeoutMs
    });
    const data = response.data;
    const email = firstString(
      data && data.email,
      data && data.mail,
      data && data.address,
      data && data.data && data.data.email,
      typeof data === 'string' ? data : ''
    ).toLowerCase();
    if (!email || !email.includes('@')) {
      throw new Error(`Temp Gmail API 未返回邮箱：${String(response.text || '').slice(0, 240)}`);
    }
    return {
      email,
      mode,
      providerData: {
        route,
        raw: data
      }
    };
  }

  async fetchMessages(mailbox = {}, options = {}) {
    const email = firstString(options.email, mailbox.email).toLowerCase();
    if (!email || !email.includes('@')) {
      throw new Error('mailbox_email_required');
    }
    const count = Math.max(1, Math.min(50, Number(options.count || 10) || 10));
    const response = await fetchJson(`${this.baseUrl}/get-mails`, {
      method: 'POST',
      headers: this.headers({ 'content-type': 'application/json' }),
      body: jsonBody({ email, count }),
      timeoutMs: options.timeoutMs
    });
    const raw = response.data;
    const messages = collectMessages(raw)
      .filter((item) => String(item.searchable || '').trim())
      .slice(0, count);
    return {
      email,
      messages,
      raw
    };
  }

  async stats(options = {}) {
    const response = await fetchJson(`${this.baseUrl}/stats`, {
      method: 'GET',
      headers: this.headers(),
      timeoutMs: options.timeoutMs
    });
    return response.data;
  }
}

module.exports = {
  RapidApiTempGmailProvider
};
