'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function randomId(prefix = '') {
  return `${prefix}${crypto.randomBytes(10).toString('hex')}`;
}

class JsonStore {
  constructor(options = {}) {
    this.dataDir = path.resolve(options.dataDir || process.env.DATA_DIR || path.join(process.cwd(), 'data'));
    this.filePath = path.join(this.dataDir, 'mailboxes.json');
    this.data = { version: 1, mailboxes: {} };
    this.loaded = false;
  }

  load() {
    if (this.loaded) return;
    fs.mkdirSync(this.dataDir, { recursive: true });
    if (fs.existsSync(this.filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
        if (parsed && typeof parsed === 'object') {
          this.data = {
            version: Number(parsed.version || 1),
            mailboxes: parsed.mailboxes && typeof parsed.mailboxes === 'object' ? parsed.mailboxes : {}
          };
        }
      } catch (error) {
        const backup = `${this.filePath}.broken-${Date.now()}`;
        fs.copyFileSync(this.filePath, backup);
        this.data = { version: 1, mailboxes: {} };
      }
    }
    this.loaded = true;
  }

  save() {
    this.load();
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  createMailbox(input = {}) {
    this.load();
    const now = new Date().toISOString();
    const id = randomId('mbx_');
    const token = randomId('tok_');
    const mailbox = {
      id,
      token,
      provider: String(input.provider || '').trim(),
      email: String(input.email || '').trim().toLowerCase(),
      mode: String(input.mode || '').trim(),
      status: 'active',
      providerData: input.providerData || {},
      meta: input.meta || {},
      createdAt: now,
      updatedAt: now,
      lastCheckedAt: '',
      lastCode: '',
      lastCodeAt: '',
      lastError: ''
    };
    if (!mailbox.provider) throw new Error('provider_required');
    if (!mailbox.email || !mailbox.email.includes('@')) throw new Error('email_required');
    this.data.mailboxes[id] = mailbox;
    this.save();
    return { ...mailbox };
  }

  getMailbox(id) {
    this.load();
    const mailbox = this.data.mailboxes[String(id || '')];
    return mailbox ? { ...mailbox } : null;
  }

  listMailboxes() {
    this.load();
    return Object.values(this.data.mailboxes)
      .map((item) => ({ ...item }))
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
  }

  updateMailbox(id, patch = {}) {
    this.load();
    const key = String(id || '');
    const current = this.data.mailboxes[key];
    if (!current) return null;
    this.data.mailboxes[key] = {
      ...current,
      ...patch,
      id: current.id,
      token: current.token,
      updatedAt: new Date().toISOString()
    };
    this.save();
    return { ...this.data.mailboxes[key] };
  }

  verifyToken(mailbox, token) {
    if (!mailbox) return false;
    const expected = String(mailbox.token || '');
    const actual = String(token || '');
    if (!expected || !actual) return false;
    try {
      return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
    } catch (_) {
      return false;
    }
  }

  publicMailbox(mailbox, options = {}) {
    const includeToken = Boolean(options.includeToken);
    const out = { ...mailbox };
    if (!includeToken) delete out.token;
    return out;
  }
}

module.exports = {
  JsonStore,
  randomId
};
