'use strict';

function normalizeTimeoutMs(value, fallback = 30000) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.max(1000, Math.min(120000, Math.floor(n)));
}

async function fetchText(url, options = {}) {
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs, Number(process.env.REQUEST_TIMEOUT_MS || 30000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers: options.headers || {},
      body: options.body,
      signal: controller.signal
    });
    const text = await res.text();
    return {
      ok: res.ok,
      status: res.status,
      statusText: res.statusText,
      headers: Object.fromEntries(res.headers.entries()),
      text
    };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJson(url, options = {}) {
  const response = await fetchText(url, options);
  let data = null;
  try {
    data = response.text ? JSON.parse(response.text) : null;
  } catch (_) {
    data = null;
  }
  if (!response.ok) {
    const message = data && typeof data === 'object'
      ? (data.message || data.error || JSON.stringify(data).slice(0, 240))
      : String(response.text || response.statusText || '').slice(0, 240);
    const error = new Error(`HTTP ${response.status}: ${message || response.statusText}`);
    error.status = response.status;
    error.responseText = response.text;
    error.data = data;
    throw error;
  }
  return { ...response, data };
}

function jsonBody(payload) {
  return JSON.stringify(payload == null ? {} : payload);
}

module.exports = {
  fetchText,
  fetchJson,
  jsonBody,
  normalizeTimeoutMs
};
