'use strict';

const DEFAULT_KEYWORDS = [
  'openai',
  'chatgpt',
  'verification',
  'verify',
  'code',
  'temporary',
  '验证码',
  '验证代码',
  '確認コード',
  '認証コード'
];

function stripHtml(value) {
  return String(value == null ? '' : value)
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&#(\d+);/g, (_m, code) => {
      try { return String.fromCharCode(Number(code)); } catch (_) { return ' '; }
    })
    .replace(/\s+/g, ' ')
    .trim();
}

function parseDateMs(value) {
  if (value == null || value === '') return 0;
  if (typeof value === 'number') {
    return value > 100000000000 ? value : value * 1000;
  }
  const text = String(value || '').trim();
  if (!text) return 0;
  if (/^\d+$/.test(text)) {
    const n = Number(text);
    return n > 100000000000 ? n : n * 1000;
  }
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? ms : 0;
}

function normalizeMessage(item = {}) {
  const source = item && typeof item === 'object' ? item : { body: String(item || '') };
  const sender = String(source.sender || source.from || source.from_email || source.fromEmail || '').trim();
  const title = String(source.title || source.subject || '').trim();
  const body = String(source.body || source.text || source.message || source.content || '').trim();
  const html = String(source.html || source.htmlBody || source.body_html || '').trim();
  const date = String(source.date || source.received_at || source.receivedAt || source.created_at || source.createdAt || '').trim();
  const receivedMs = parseDateMs(date);
  const searchable = [sender, title, body, stripHtml(html)].filter(Boolean).join('\n');
  return {
    sender,
    title,
    body,
    html,
    date,
    received_at: receivedMs ? new Date(receivedMs).toISOString() : date,
    received_ms: receivedMs,
    searchable,
    raw: source
  };
}

function collectMessages(value, out = [], depth = 0) {
  if (value == null || depth > 6) return out;
  if (Array.isArray(value)) {
    value.forEach((item) => collectMessages(item, out, depth + 1));
    return out;
  }
  if (typeof value !== 'object') {
    if (String(value || '').trim()) out.push(normalizeMessage({ body: String(value) }));
    return out;
  }
  const keys = ['messages', 'mails', 'emails', 'results', 'items', 'data', 'list', 'records', 'rows'];
  let descended = false;
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(value, key)) {
      collectMessages(value[key], out, depth + 1);
      descended = true;
    }
  }
  const hasMessageShape = ['sender', 'from', 'title', 'subject', 'body', 'html', 'text', 'message', 'date'].some((key) => key in value);
  if (!descended || hasMessageShape) {
    out.push(normalizeMessage(value));
  }
  return out;
}

function extractSixDigitCodes(text) {
  const value = stripHtml(text || '');
  const out = [];
  const patterns = [
    /(?:code|otp|verification code|security code|验证码|验证代码|確認コード|認証コード)[^0-9]{0,80}(\d{6})(?!\d)/gi,
    /(?<!\d)(\d{6})(?!\d)/g
  ];
  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(value))) {
      if (match[1]) out.push(match[1]);
    }
  }
  return Array.from(new Set(out));
}

function parseBlockedCodes(value) {
  if (!value) return new Set();
  if (Array.isArray(value)) return new Set(value.map(String).filter(Boolean));
  const text = String(value || '').trim();
  if (!text) return new Set();
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return new Set(parsed.map(String).filter(Boolean));
  } catch (_) {}
  return new Set(text.split(/[\s,;|]+/).map((item) => item.trim()).filter(Boolean));
}

function parseKeywords(value) {
  if (!value) return DEFAULT_KEYWORDS;
  if (Array.isArray(value)) return value.map(String).filter(Boolean);
  return String(value || '').split(/[\s,;|]+/).map((item) => item.trim()).filter(Boolean);
}

function findLatestCode(messages, options = {}) {
  const blocked = parseBlockedCodes(options.blockedCodes || options.blocked || '');
  const sinceMs = parseDateMs(options.since || options.notBefore || options.not_before || 0);
  const keywords = parseKeywords(options.keywords);
  const sorted = [...(messages || [])].sort((a, b) => Number(b.received_ms || 0) - Number(a.received_ms || 0));
  const candidates = [];

  for (const msg of sorted) {
    if (sinceMs && msg.received_ms && msg.received_ms < sinceMs) continue;
    const haystack = String(msg.searchable || '').toLowerCase();
    const keywordHit = keywords.some((kw) => kw && haystack.includes(String(kw).toLowerCase()));
    const codes = extractSixDigitCodes(msg.searchable || '');
    if (!codes.length) continue;
    if (!keywordHit && options.requireKeyword !== false) {
      candidates.push({ message: msg, codes, skipped: 'keyword_miss' });
      continue;
    }
    const code = codes.find((item) => !blocked.has(String(item)));
    if (code) {
      return { code, codes, message: msg, candidates };
    }
    candidates.push({ message: msg, codes, skipped: 'blocked' });
  }

  return { code: '', codes: [], message: null, candidates };
}

module.exports = {
  DEFAULT_KEYWORDS,
  stripHtml,
  parseDateMs,
  normalizeMessage,
  collectMessages,
  extractSixDigitCodes,
  parseBlockedCodes,
  findLatestCode
};
