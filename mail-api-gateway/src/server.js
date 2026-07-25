'use strict';

const http = require('http');
const path = require('path');
const fs = require('fs');
const { JsonStore } = require('./lib/store');
const { findLatestCode } = require('./lib/code');
const { createProviders, getProvider, normalizeProviderId } = require('./providers');

function loadDotEnv(filePath = path.join(process.cwd(), '.env')) {
  if (!fs.existsSync(filePath)) return;
  const text = fs.readFileSync(filePath, 'utf8');
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (!Object.prototype.hasOwnProperty.call(process.env, key)) {
      process.env[key] = value;
    }
  }
}

loadDotEnv();

const store = new JsonStore({ dataDir: process.env.DATA_DIR || path.join(process.cwd(), 'data') });
const providers = createProviders();

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store'
  });
  res.end(body);
}

function sendText(res, status, text) {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
  res.end(String(text || ''));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
        reject(new Error('request_body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) return resolve({});
      try {
        resolve(JSON.parse(text));
      } catch (error) {
        reject(new Error('invalid_json_body'));
      }
    });
    req.on('error', reject);
  });
}

function getAuthToken(req) {
  const auth = String(req.headers.authorization || '').trim();
  if (/^bearer\s+/i.test(auth)) return auth.replace(/^bearer\s+/i, '').trim();
  return String(req.headers['x-api-key'] || '').trim();
}

function requireAdmin(req) {
  const expected = String(process.env.MAIL_GATEWAY_API_KEY || '').trim();
  if (!expected) return true;
  return getAuthToken(req) === expected;
}

function requestBaseUrl(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured) return configured;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() || 'http';
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || `127.0.0.1:${process.env.PORT || 3100}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

function buildCodeUrl(req, mailbox) {
  const url = new URL('/api/mailbox/code', requestBaseUrl(req));
  url.searchParams.set('id', mailbox.id);
  url.searchParams.set('token', mailbox.token);
  return url.toString();
}

function publicMailbox(req, mailbox, options = {}) {
  const out = store.publicMailbox(mailbox, options);
  out.code_url = buildCodeUrl(req, mailbox);
  out.import_line = `${mailbox.email}----${out.code_url}`;
  return out;
}

function parseMailboxAccess(url, req) {
  const id = url.searchParams.get('id') || '';
  const token = url.searchParams.get('token') || '';
  const mailbox = store.getMailbox(id);
  if (!mailbox) {
    const err = new Error('mailbox_not_found');
    err.status = 404;
    throw err;
  }
  if (!store.verifyToken(mailbox, token) && !requireAdmin(req)) {
    const err = new Error('invalid_mailbox_token');
    err.status = 403;
    throw err;
  }
  return mailbox;
}

async function handleCreateMailbox(req, res) {
  if (!requireAdmin(req)) return sendJson(res, 401, { success: false, message: 'unauthorized' });
  const body = await readBody(req);
  const providerId = normalizeProviderId(body.provider || process.env.DEFAULT_PROVIDER || 'rapidapi_temp_gmail');
  const provider = getProvider(providers, providerId);
  const count = Math.max(1, Math.min(100, Number(body.count || 1) || 1));
  const mode = String(body.mode || body.type || process.env.DEFAULT_MAIL_MODE || 'plus').trim().toLowerCase() === 'dot' ? 'dot' : 'plus';
  const items = [];
  for (let i = 0; i < count; i += 1) {
    const created = await provider.createMailbox({ mode });
    const mailbox = store.createMailbox({
      provider: provider.id,
      email: created.email,
      mode: created.mode || mode,
      providerData: created.providerData || {},
      meta: {
        requestedBy: body.requestedBy || '',
        note: body.note || ''
      }
    });
    items.push(publicMailbox(req, mailbox, { includeToken: true }));
  }
  sendJson(res, 200, {
    success: true,
    provider: provider.id,
    count: items.length,
    items,
    import_text: items.map((item) => item.import_line).join('\n')
  });
}

async function fetchMailboxMessages(mailbox, url) {
  const provider = getProvider(providers, mailbox.provider);
  const count = Math.max(1, Math.min(50, Number(url.searchParams.get('count') || process.env.DEFAULT_MESSAGE_COUNT || 10) || 10));
  const result = await provider.fetchMessages(mailbox, { count });
  store.updateMailbox(mailbox.id, {
    lastCheckedAt: new Date().toISOString(),
    lastError: ''
  });
  return result.messages;
}

async function handleMailboxMessages(req, res, url) {
  const mailbox = parseMailboxAccess(url, req);
  const messages = await fetchMailboxMessages(mailbox, url);
  sendJson(res, 200, {
    success: true,
    id: mailbox.id,
    provider: mailbox.provider,
    email: mailbox.email,
    messages: messages.map((msg) => ({
      sender: msg.sender,
      title: msg.title,
      subject: msg.title,
      body: msg.body,
      html: msg.html,
      date: msg.date,
      received_at: msg.received_at
    }))
  });
}

async function handleMailboxCode(req, res, url) {
  const mailbox = parseMailboxAccess(url, req);
  const messages = await fetchMailboxMessages(mailbox, url);
  const found = findLatestCode(messages, {
    blocked: url.searchParams.get('blocked') || url.searchParams.get('blocked_codes') || '',
    since: url.searchParams.get('since') || url.searchParams.get('not_before') || '',
    keywords: url.searchParams.get('keywords') || '',
    requireKeyword: url.searchParams.get('require_keyword') !== '0'
  });
  const patch = {
    lastCheckedAt: new Date().toISOString(),
    lastError: ''
  };
  if (found.code) {
    patch.lastCode = found.code;
    patch.lastCodeAt = found.message?.received_at || new Date().toISOString();
  }
  store.updateMailbox(mailbox.id, patch);
  const msg = found.message || null;
  sendJson(res, 200, {
    success: Boolean(found.code),
    provider: mailbox.provider,
    email: mailbox.email,
    code: found.code || '',
    codes: found.codes || [],
    subject: msg ? msg.title : '',
    title: msg ? msg.title : '',
    sender: msg ? msg.sender : '',
    body: msg ? (msg.body || msg.searchable || '') : '',
    html: msg ? msg.html : '',
    received_at: msg ? msg.received_at : '',
    message_count: messages.length,
    reason: found.code ? '' : 'no_usable_code'
  });
}

async function handleStats(req, res, url) {
  if (!requireAdmin(req)) return sendJson(res, 401, { success: false, message: 'unauthorized' });
  const provider = getProvider(providers, url.searchParams.get('provider') || process.env.DEFAULT_PROVIDER || 'rapidapi_temp_gmail');
  if (typeof provider.stats !== 'function') return sendJson(res, 404, { success: false, message: 'provider_stats_not_supported' });
  const data = await provider.stats();
  sendJson(res, 200, { success: true, provider: provider.id, data });
}

async function router(req, res) {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const method = String(req.method || 'GET').toUpperCase();

  if (method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
    return sendJson(res, 200, {
      success: true,
      name: 'mail-api-gateway',
      providers: Object.keys(providers),
      time: new Date().toISOString()
    });
  }

  if (method === 'GET' && url.pathname === '/providers') {
    return sendJson(res, 200, {
      success: true,
      providers: Object.values(providers).map((provider) => ({ id: provider.id, name: provider.name }))
    });
  }

  if (method === 'POST' && url.pathname === '/api/mailboxes/create') {
    return handleCreateMailbox(req, res);
  }

  if (method === 'GET' && url.pathname === '/api/mailboxes') {
    if (!requireAdmin(req)) return sendJson(res, 401, { success: false, message: 'unauthorized' });
    const items = store.listMailboxes().map((mailbox) => publicMailbox(req, mailbox, { includeToken: false }));
    return sendJson(res, 200, { success: true, count: items.length, items });
  }

  if (method === 'GET' && url.pathname === '/api/mailbox/messages') {
    return handleMailboxMessages(req, res, url);
  }

  if (method === 'GET' && url.pathname === '/api/mailbox/code') {
    return handleMailboxCode(req, res, url);
  }

  if (method === 'GET' && url.pathname === '/api/provider/stats') {
    return handleStats(req, res, url);
  }

  return sendJson(res, 404, { success: false, message: 'not_found' });
}

const server = http.createServer((req, res) => {
  router(req, res).catch((error) => {
    const status = Number(error.status || error.statusCode || 500) || 500;
    const message = error.message || String(error || 'server_error');
    if (status >= 500) {
      console.error('[mail-api-gateway]', error.stack || message);
    }
    sendJson(res, status, { success: false, message });
  });
});

const port = Number(process.env.PORT || 3100);
const host = String(process.env.HOST || '0.0.0.0');
server.listen(port, host, () => {
  console.log(`mail-api-gateway listening on http://${host}:${port}`);
});
