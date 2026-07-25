const express = require('express');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const PORT = Number(process.env.PPLUS_UPDATER_PORT || 3005);
const STATE_DIR = process.env.PPLUS_UPDATER_STATE_DIR || '/var/lib/pplus-updater';
const STATE_PATH = path.join(STATE_DIR, 'state.json');
const EVENT_LOG_PATH = path.join(STATE_DIR, 'events.log');
const DEPLOY_DIR = process.env.PPLUS_DEPLOY_DIR || '/workspace/deploy';
const ENV_FILE = process.env.PPLUS_ENV_FILE || '.env.docker';
const COMPOSE_FILE = process.env.PPLUS_COMPOSE_FILE || 'docker-compose.deploy.yml';
const APP_SERVICE = process.env.PPLUS_APP_SERVICE || 'app';
const APP_HEALTH_URL = process.env.PPLUS_APP_HEALTH_URL || 'http://app:3000/healthz';
const IMAGE_REPOSITORY = process.env.PPLUS_IMAGE_REPOSITORY || 'ghcr.io/yf9436/pplus-project';
const GITHUB_OWNER = process.env.PPLUS_GITHUB_OWNER || 'YF9436';
const GITHUB_REPO = process.env.PPLUS_GITHUB_REPO || 'pplus-project';
const DEPLOY_USERNAME = process.env.PPLUS_DEPLOY_USERNAME || '';
const DEPLOY_TOKEN = process.env.PPLUS_DEPLOY_TOKEN || '';
const UPDATER_TOKEN = process.env.PPLUS_UPDATER_TOKEN || '';
const CHECK_INTERVAL_MS = Math.max(60 * 1000, Number(process.env.PPLUS_UPDATE_CHECK_INTERVAL_MS || 6 * 60 * 60 * 1000) || 6 * 60 * 60 * 1000);
const COMMAND_TIMEOUT_MS = Math.max(30 * 1000, Number(process.env.PPLUS_UPDATE_COMMAND_TIMEOUT_MS || 15 * 60 * 1000) || 15 * 60 * 1000);
const HEALTH_TIMEOUT_MS = Math.max(10 * 1000, Number(process.env.PPLUS_UPDATE_HEALTH_TIMEOUT_MS || 180 * 1000) || 180 * 1000);

const app = express();
let runningJob = null;

app.use(express.json({ limit: '1mb' }));

function defaultState() {
    return {
        state: 'idle',
        phase: 'idle',
        configured: Boolean(DEPLOY_USERNAME && DEPLOY_TOKEN),
        current: {},
        latest: {},
        hasUpdate: false,
        previous: {},
        target: {},
        lastError: '',
        lastCheckedAt: '',
        startedAt: '',
        completedAt: '',
        events: []
    };
}

function ensureStateDir() {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
}

function readState() {
    ensureStateDir();
    try {
        const parsed = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
        return { ...defaultState(), ...parsed };
    } catch (_) {
        return defaultState();
    }
}

function writeState(nextState) {
    ensureStateDir();
    const state = {
        ...defaultState(),
        ...nextState,
        configured: Boolean(DEPLOY_USERNAME && DEPLOY_TOKEN)
    };
    fs.writeFileSync(STATE_PATH, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    return state;
}

function redactSecret(value) {
    let text = String(value ?? '');
    const secrets = [DEPLOY_TOKEN, process.env.PPLUS_UPDATER_TOKEN]
        .map((item) => String(item || '').trim())
        .filter(Boolean);
    for (const secret of secrets) {
        text = text.split(secret).join('[redacted]');
    }
    text = text.replace(/gh[pousr]_[A-Za-z0-9_]+/g, '[redacted]');
    text = text.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [redacted]');
    return text;
}

function appendEvent(level, message, extra = {}) {
    const state = readState();
    const event = {
        ts: new Date().toISOString(),
        level,
        message: redactSecret(message),
        ...extra
    };
    state.events = [...(Array.isArray(state.events) ? state.events : []), event].slice(-300);
    writeState(state);
    fs.appendFileSync(EVENT_LOG_PATH, `${JSON.stringify(event)}\n`, { mode: 0o600 });
    return event;
}

function publicState(state = readState()) {
    return {
        success: true,
        configured: Boolean(state.configured),
        current: state.current || {},
        latest: state.latest || {},
        previous: state.previous || {},
        target: state.target || {},
        hasUpdate: Boolean(state.hasUpdate),
        state: state.state || 'idle',
        phase: state.phase || 'idle',
        lastError: state.lastError || '',
        lastCheckedAt: state.lastCheckedAt || '',
        startedAt: state.startedAt || '',
        completedAt: state.completedAt || ''
    };
}

function requireInternalAuth(req, res, next) {
    if (!UPDATER_TOKEN) {
        return res.status(503).json({ success: false, message: 'updater token is not configured' });
    }
    const authHeader = String(req.headers.authorization || '');
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    if (token !== UPDATER_TOKEN) {
        return res.status(401).json({ success: false, message: 'unauthorized' });
    }
    return next();
}

function getDeployPath(relativePath) {
    return path.resolve(DEPLOY_DIR, relativePath);
}

function parseEnvFile(content) {
    const values = {};
    for (const line of String(content || '').split(/\r?\n/)) {
        const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
        if (!match) continue;
        values[match[1]] = match[2].trim().replace(/^['"]|['"]$/g, '');
    }
    return values;
}

function readDeployEnv() {
    const envPath = getDeployPath(ENV_FILE);
    const content = fs.existsSync(envPath) ? fs.readFileSync(envPath, 'utf8') : '';
    return {
        path: envPath,
        content,
        values: parseEnvFile(content)
    };
}

function writeEnvValue(key, value) {
    const env = readDeployEnv();
    const backupPath = `${env.path}.bak-${Date.now()}`;
    if (fs.existsSync(env.path)) {
        fs.copyFileSync(env.path, backupPath);
    }
    const lines = env.content.split(/\r?\n/);
    let found = false;
    const nextLines = lines.map((line) => {
        if (new RegExp(`^\\s*${key}=`).test(line)) {
            found = true;
            return `${key}=${value}`;
        }
        return line;
    });
    if (!found) {
        if (nextLines.length && nextLines[nextLines.length - 1] !== '') {
            nextLines.push('');
        }
        nextLines.push(`${key}=${value}`);
    }
    fs.writeFileSync(env.path, `${nextLines.join('\n').replace(/\n+$/g, '')}\n`, { mode: 0o600 });
    appendEvent('log', `updated ${key} in ${ENV_FILE}`, { backup: path.basename(backupPath) });
}

function imageTag(image) {
    const value = String(image || '').trim();
    const slashIndex = value.lastIndexOf('/');
    const colonIndex = value.lastIndexOf(':');
    if (colonIndex > slashIndex) {
        return value.slice(colonIndex + 1);
    }
    return '';
}

function normalizeTag(tag) {
    return String(tag || '').trim().replace(/^refs\/tags\//, '');
}

function normalizeVersionForCompare(tag) {
    return normalizeTag(tag).replace(/^v/i, '');
}

function buildImageForTag(tag) {
    return `${IMAGE_REPOSITORY}:${normalizeTag(tag)}`;
}

function runCommand(command, args, options = {}) {
    return new Promise((resolve, reject) => {
        const child = spawn(command, args, {
            cwd: options.cwd || DEPLOY_DIR,
            env: { ...process.env, ...(options.env || {}) },
            stdio: ['pipe', 'pipe', 'pipe']
        });
        let stdout = '';
        let stderr = '';
        let settled = false;
        const timer = setTimeout(() => {
            if (settled) return;
            child.kill('SIGTERM');
            setTimeout(() => child.kill('SIGKILL'), 5000).unref?.();
            settled = true;
            reject(new Error(`${command} timed out after ${options.timeoutMs || COMMAND_TIMEOUT_MS}ms`));
        }, options.timeoutMs || COMMAND_TIMEOUT_MS);

        child.stdout.on('data', (chunk) => {
            stdout += chunk.toString();
        });
        child.stderr.on('data', (chunk) => {
            stderr += chunk.toString();
        });
        child.on('error', (error) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(error);
        });
        child.on('close', (code) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            const result = { code, stdout: redactSecret(stdout), stderr: redactSecret(stderr) };
            if (code === 0) {
                resolve(result);
                return;
            }
            const detail = [result.stderr, result.stdout].filter(Boolean).join('\n').trim();
            reject(new Error(`${command} ${args.join(' ')} failed with code ${code}${detail ? `: ${detail}` : ''}`));
        });
        if (options.stdin != null) {
            child.stdin.write(String(options.stdin));
        }
        child.stdin.end();
    });
}

async function dockerLogin() {
    if (!DEPLOY_USERNAME || !DEPLOY_TOKEN) {
        throw new Error('PPLUS_DEPLOY_USERNAME/PPLUS_DEPLOY_TOKEN is not configured');
    }
    appendEvent('log', 'logging in to ghcr.io');
    await runCommand('docker', ['login', 'ghcr.io', '-u', DEPLOY_USERNAME, '--password-stdin'], {
        stdin: DEPLOY_TOKEN,
        timeoutMs: 60 * 1000
    });
}

async function inspectImage(image) {
    try {
        const result = await runCommand('docker', ['image', 'inspect', image], { timeoutMs: 60 * 1000 });
        const parsed = JSON.parse(result.stdout);
        const item = Array.isArray(parsed) ? parsed[0] : parsed;
        const labels = item?.Config?.Labels || {};
        return {
            image,
            tag: imageTag(image),
            digest: Array.isArray(item?.RepoDigests) && item.RepoDigests[0] ? item.RepoDigests[0].split('@').pop() : '',
            version: labels['org.opencontainers.image.version'] || imageTag(image),
            revision: labels['org.opencontainers.image.revision'] || '',
            createdAt: labels['org.opencontainers.image.created'] || item?.Created || ''
        };
    } catch (_) {
        return {
            image,
            tag: imageTag(image),
            version: imageTag(image),
            digest: '',
            revision: '',
            createdAt: ''
        };
    }
}

async function getCurrentInfo() {
    const env = readDeployEnv();
    const image = env.values.PPLUS_IMAGE || process.env.PPLUS_IMAGE || `${IMAGE_REPOSITORY}:latest`;
    return inspectImage(image);
}

async function fetchLatestRelease() {
    if (!DEPLOY_TOKEN) {
        throw new Error('PPLUS_DEPLOY_TOKEN is not configured');
    }
    const url = `https://api.github.com/repos/${encodeURIComponent(GITHUB_OWNER)}/${encodeURIComponent(GITHUB_REPO)}/releases/latest`;
    const response = await axios.get(url, {
        timeout: 20000,
        headers: {
            Authorization: `Bearer ${DEPLOY_TOKEN}`,
            Accept: 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'pplus-updater'
        },
        validateStatus: () => true
    });
    if (response.status === 404) {
        throw new Error('未找到最新 Release，请确认账号已加入仓库且仓库已有正式 Release');
    }
    if (response.status === 401 || response.status === 403) {
        throw new Error('GitHub Release 读取失败，请检查 token 权限或账号仓库权限');
    }
    if (response.status < 200 || response.status >= 300) {
        throw new Error(`GitHub Release 读取失败: HTTP ${response.status}`);
    }
    const item = response.data || {};
    return {
        version: normalizeTag(item.tag_name || item.name || ''),
        tag: normalizeTag(item.tag_name || ''),
        name: String(item.name || item.tag_name || ''),
        publishedAt: String(item.published_at || item.created_at || ''),
        htmlUrl: String(item.html_url || ''),
        body: String(item.body || '').slice(0, 4000)
    };
}

async function checkForUpdates(options = {}) {
    const state = readState();
    writeState({ ...state, phase: 'check', lastError: '' });
    try {
        const [current, latest] = await Promise.all([
            getCurrentInfo(),
            fetchLatestRelease()
        ]);
        const currentVersion = normalizeVersionForCompare(current.version || current.tag);
        const latestVersion = normalizeVersionForCompare(latest.tag || latest.version);
        const hasUpdate = Boolean(latestVersion && currentVersion && latestVersion !== currentVersion);
        const nextState = writeState({
            ...readState(),
            state: runningJob ? 'running' : 'idle',
            phase: runningJob ? readState().phase : 'idle',
            configured: true,
            current,
            latest,
            hasUpdate,
            lastCheckedAt: new Date().toISOString(),
            lastError: ''
        });
        if (!options.quiet) {
            appendEvent('log', hasUpdate ? `new version available: ${latest.tag}` : 'no update available');
        }
        return nextState;
    } catch (error) {
        const nextState = writeState({
            ...readState(),
            state: runningJob ? 'running' : 'idle',
            phase: runningJob ? readState().phase : 'idle',
            configured: Boolean(DEPLOY_USERNAME && DEPLOY_TOKEN),
            lastCheckedAt: new Date().toISOString(),
            lastError: redactSecret(error.message || String(error))
        });
        appendEvent('error', nextState.lastError);
        throw error;
    }
}

async function waitForHealth() {
    const deadline = Date.now() + HEALTH_TIMEOUT_MS;
    let lastError = '';
    while (Date.now() < deadline) {
        try {
            const response = await axios.get(APP_HEALTH_URL, { timeout: 5000, validateStatus: () => true });
            if (response.status === 200 && response.data?.ok) {
                return true;
            }
            lastError = `HTTP ${response.status}`;
        } catch (error) {
            lastError = error.message || String(error);
        }
        await new Promise((resolve) => setTimeout(resolve, 3000));
    }
    throw new Error(`app health check failed: ${lastError || 'timeout'}`);
}

async function runUpdate(targetTag) {
    const latestState = await checkForUpdates({ quiet: true });
    const tag = normalizeTag(targetTag || latestState.latest?.tag || latestState.latest?.version);
    if (!tag) {
        throw new Error('没有可更新的目标版本');
    }
    const targetImage = buildImageForTag(tag);
    const previous = await getCurrentInfo();
    writeState({
        ...readState(),
        state: 'running',
        phase: 'preflight',
        target: { version: tag, image: targetImage },
        previous,
        startedAt: new Date().toISOString(),
        completedAt: '',
        lastError: ''
    });
    appendEvent('log', `starting update to ${targetImage}`);

    try {
        writeState({ ...readState(), phase: 'login' });
        await dockerLogin();

        writeState({ ...readState(), phase: 'pull' });
        appendEvent('log', `pulling ${targetImage}`);
        await runCommand('docker', ['pull', targetImage], { timeoutMs: COMMAND_TIMEOUT_MS });
        const pulledInfo = await inspectImage(targetImage);

        writeState({ ...readState(), phase: 'compose' });
        writeEnvValue('PPLUS_IMAGE', targetImage);
        appendEvent('log', `recreating ${APP_SERVICE} service`);
        await runCommand('docker', ['compose', '-f', COMPOSE_FILE, '--env-file', ENV_FILE, 'up', '-d', APP_SERVICE], {
            cwd: DEPLOY_DIR,
            timeoutMs: COMMAND_TIMEOUT_MS
        });

        writeState({ ...readState(), phase: 'healthcheck' });
        appendEvent('log', 'waiting for app health check');
        await waitForHealth();

        const nextState = writeState({
            ...readState(),
            state: 'success',
            phase: 'complete',
            current: pulledInfo,
            previous,
            hasUpdate: false,
            completedAt: new Date().toISOString(),
            lastError: ''
        });
        appendEvent('log', `update completed: ${targetImage}`);
        return nextState;
    } catch (error) {
        const message = redactSecret(error.message || String(error));
        const nextState = writeState({
            ...readState(),
            state: 'failed',
            lastError: message,
            completedAt: new Date().toISOString()
        });
        appendEvent('error', message);
        return nextState;
    }
}

async function runRollback() {
    const state = readState();
    const previousImage = state.previous?.image;
    if (!previousImage) {
        throw new Error('没有可回滚的上一版本镜像');
    }
    writeState({
        ...state,
        state: 'running',
        phase: 'rollback',
        target: { image: previousImage, version: state.previous.version || state.previous.tag || '' },
        startedAt: new Date().toISOString(),
        completedAt: '',
        lastError: ''
    });
    appendEvent('log', `starting rollback to ${previousImage}`);

    try {
        await dockerLogin();
        await runCommand('docker', ['pull', previousImage], { timeoutMs: COMMAND_TIMEOUT_MS });
        writeEnvValue('PPLUS_IMAGE', previousImage);
        await runCommand('docker', ['compose', '-f', COMPOSE_FILE, '--env-file', ENV_FILE, 'up', '-d', APP_SERVICE], {
            cwd: DEPLOY_DIR,
            timeoutMs: COMMAND_TIMEOUT_MS
        });
        await waitForHealth();
        const current = await inspectImage(previousImage);
        const nextState = writeState({
            ...readState(),
            state: 'success',
            phase: 'complete',
            current,
            completedAt: new Date().toISOString(),
            lastError: ''
        });
        appendEvent('log', `rollback completed: ${previousImage}`);
        return nextState;
    } catch (error) {
        const message = redactSecret(error.message || String(error));
        const nextState = writeState({
            ...readState(),
            state: 'failed',
            lastError: message,
            completedAt: new Date().toISOString()
        });
        appendEvent('error', message);
        return nextState;
    }
}

function startJob(kind, runner) {
    if (runningJob) {
        return runningJob;
    }
    runningJob = runner()
        .catch((error) => {
            const message = redactSecret(error.message || String(error));
            appendEvent('error', `${kind} failed: ${message}`);
            writeState({ ...readState(), state: 'failed', lastError: message, completedAt: new Date().toISOString() });
        })
        .finally(() => {
            runningJob = null;
        });
    return runningJob;
}

app.get('/healthz', (_req, res) => {
    res.json({ ok: true, service: 'pplus-updater', configured: Boolean(DEPLOY_USERNAME && DEPLOY_TOKEN) });
});

app.use(requireInternalAuth);

app.get('/status', (_req, res) => {
    const state = readState();
    res.json(publicState({ ...state, state: runningJob ? 'running' : state.state }));
});

app.post('/check', async (_req, res) => {
    try {
        const state = await checkForUpdates();
        res.json(publicState(state));
    } catch (_) {
        res.status(500).json(publicState(readState()));
    }
});

app.post('/update', (req, res) => {
    if (runningJob) {
        return res.status(409).json({ ...publicState(readState()), message: '更新任务正在运行' });
    }
    const tag = normalizeTag(req.body?.tag || '');
    startJob('update', () => runUpdate(tag));
    return res.json({ ...publicState(readState()), success: true, message: '更新任务已启动' });
});

app.post('/rollback', (_req, res) => {
    if (runningJob) {
        return res.status(409).json({ ...publicState(readState()), message: '更新任务正在运行' });
    }
    startJob('rollback', () => runRollback());
    return res.json({ ...publicState(readState()), success: true, message: '回滚任务已启动' });
});

app.get('/logs', (req, res) => {
    const state = readState();
    const limit = Math.max(1, Math.min(500, Number(req.query.limit || 200) || 200));
    const events = Array.isArray(state.events) ? state.events.slice(-limit) : [];
    res.json({ success: true, events });
});

ensureStateDir();
writeState(readState());
setInterval(() => {
    if (!runningJob && DEPLOY_USERNAME && DEPLOY_TOKEN) {
        checkForUpdates({ quiet: true }).catch(() => { });
    }
}, CHECK_INTERVAL_MS).unref?.();

setTimeout(() => {
    if (!runningJob && DEPLOY_USERNAME && DEPLOY_TOKEN) {
        checkForUpdates({ quiet: true }).catch(() => { });
    }
}, 5000).unref?.();

app.listen(PORT, () => {
    appendEvent('log', `updater listening on ${PORT}`);
    console.log(`[updater] listening on ${PORT}`);
});
