/**
 * 进程内环形运行日志（供管理后台「运行日志」页展示）。
 * 重启后清空；与 task_logs 表独立。
 */
const MAX_ENTRIES = 15000;
const MAX_LINE = 8192;

const SAMPLE_WINDOW_MS = Math.max(1000, Number(process.env.PPLUS_LOG_SAMPLE_WINDOW_MS || 30000) || 30000);
const SAMPLE_THRESHOLD = Math.max(0, Number(process.env.PPLUS_LOG_SAMPLE_THRESHOLD || 10) || 10);
const SAMPLE_EMIT_EVERY = Math.max(2, Number(process.env.PPLUS_LOG_SAMPLE_EMIT_EVERY || 50) || 50);
const SAMPLE_KEY_PREFIX = 80;
const NEVER_SAMPLE_LEVELS = new Set(['system', 'error', 'stderr', 'fork']);

let seq = 1;
const buffer = [];
let persistSink = null;
const sampleState = new Map();

function makeSignature(entry) {
    const text = String(entry.text || '');
    const key = text.slice(0, SAMPLE_KEY_PREFIX).replace(/\d+/g, '#');
    return `${entry.jobKey || ''}|${entry.source || ''}|${entry.level || ''}|${key}`;
}

function sampleDecision(entry) {
    if (NEVER_SAMPLE_LEVELS.has(String(entry.level || ''))) {
        return null;
    }
    const signature = makeSignature(entry);
    const now = Date.now();
    let state = sampleState.get(signature);
    if (!state || now - state.firstTs > SAMPLE_WINDOW_MS) {
        state = { firstTs: now, count: 0, suppressed: 0 };
        sampleState.set(signature, state);
    }

    state.count += 1;
    if (state.count <= SAMPLE_THRESHOLD) {
        return null;
    }
    if ((state.count - SAMPLE_THRESHOLD) % SAMPLE_EMIT_EVERY === 0) {
        const suppressed = state.suppressed;
        state.suppressed = 0;
        return { suppressed };
    }

    state.suppressed += 1;
    return { drop: true };
}

function pruneSampleStateIfNeeded() {
    if (sampleState.size <= 5000) {
        return;
    }
    const cutoff = Date.now() - SAMPLE_WINDOW_MS * 2;
    for (const [key, value] of sampleState) {
        if (value.firstTs < cutoff) {
            sampleState.delete(key);
        }
    }
}

function push(entry) {
    let text = String(entry.text || '').replace(/\r/g, '').slice(0, MAX_LINE);
    if (!text.trim()) {
        return;
    }
    const decision = sampleDecision({ ...entry, text });
    if (decision?.drop) {
        return;
    }
    if (decision?.suppressed > 0) {
        text = `${text} (×${decision.suppressed} suppressed)`;
    }
    pruneSampleStateIfNeeded();

    const id = seq++;
    const row = {
        id,
        ts: Date.now(),
        jobKey: String(entry.jobKey || '').slice(0, 80),
        level: String(entry.level || 'log').slice(0, 24),
        source: String(entry.source || '').slice(0, 64),
        text
    };
    buffer.push(row);
    while (buffer.length > MAX_ENTRIES) {
        buffer.shift();
    }
    if (persistSink) {
        try {
            persistSink(row);
        } catch (_) { }
    }
}

function tail(limit) {
    const n = Math.min(MAX_ENTRIES, Math.max(1, Number(limit) || 500));
    return buffer.slice(-n);
}

function after(afterId, limit) {
    const aid = Math.max(0, Number(afterId) || 0);
    const n = Math.min(2000, Math.max(1, Number(limit) || 500));
    const out = [];
    for (let i = 0; i < buffer.length; i += 1) {
        const e = buffer[i];
        if (e.id > aid) {
            out.push(e);
            if (out.length >= n) {
                break;
            }
        }
    }
    return out;
}

function clear() {
    buffer.length = 0;
    sampleState.clear();
}

function stats() {
    return { count: buffer.length, nextSeq: seq, sampleSignatures: sampleState.size };
}

function setPersistSink(fn) {
    persistSink = typeof fn === 'function' ? fn : null;
}

function _resetForTest() {
    buffer.length = 0;
    sampleState.clear();
    seq = 1;
}

module.exports = { push, tail, after, clear, stats, setPersistSink, _resetForTest };
