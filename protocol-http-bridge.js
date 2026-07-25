// HTTP 协议提取桥接 —— spawn 外部 Python 工具 (X2.2-Windows-register-imap/tools/linux_login_only.py)
// 用 email + password 走 chatgpt.com → auth.openai.com OAuth 链路拿 refresh_token / 完整登录态
// 作为浏览器版 oauth_login.js 的快路径替代；浏览器版仅作兜底
//
// 输入：{ email, password, proxy?, imapHost?, imapPort?, imapUser?, imapPass?, otpApiUrl? }
// 输出：{ ok, email, refreshToken, accessToken, sessionFilePath, rawSuccessPath, error? }

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const DEFAULT_TOOL_ROOT = String(
    process.env.HTTP_AUTH_TOOL_ROOT
    || 'C:\\Users\\Administrator\\Downloads\\X2.2-Windows-register-imap'
).trim();
const DEFAULT_PYTHON = path.join(DEFAULT_TOOL_ROOT, '.venv', 'Scripts', 'python.exe');
const DEFAULT_SCRIPT = path.join(DEFAULT_TOOL_ROOT, 'tools', 'linux_login_only.py');
const DEFAULT_LOGIN_STATE_DIR = path.join(DEFAULT_TOOL_ROOT, 'tools', 'http_auth_tool', '登录态');
const DEFAULT_CREDENTIAL_DIR = path.join(DEFAULT_TOOL_ROOT, 'tools', 'http_auth_tool', '成功凭证');

function sanitizeEmailForFile(email) {
    return String(email || '').replace(/[\\/:*?"<>|]/g, '_').trim();
}

function buildAccountLine({ email, password, otpApiUrl, imapHost, imapPort, imapUser, imapPass, proxy }) {
    // 工具 parse_account_line 接受多种格式，password 必须放第二段
    // 优先级：otpApiUrl > IMAP 凭证 > 仅 email+password
    const parts = [String(email).trim(), String(password).trim()];
    if (otpApiUrl) {
        parts.push(String(otpApiUrl).trim());
    } else if (imapHost && imapUser && imapPass) {
        const hostPort = imapPort ? `${imapHost}:${imapPort}` : String(imapHost);
        parts.push(hostPort, String(imapUser).trim(), String(imapPass).trim());
    }
    // proxy 可以追加在任意位置（工具按前缀 socks5:// http:// https:// 识别）
    if (proxy && /^(?:https?|socks5):\/\//i.test(proxy)) {
        parts.push(String(proxy).trim());
    }
    return parts.join('----');
}

function readJsonSafe(filePath) {
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
    } catch (_) {
        return null;
    }
}

async function extractProtocolViaHttp(params, onProgress = () => { }) {
    const {
        email,
        password,
        proxy = '',
        otpApiUrl = '',
        imapHost = '',
        imapPort = '',
        imapUser = '',
        imapPass = '',
        toolRoot = DEFAULT_TOOL_ROOT,
        pythonPath = DEFAULT_PYTHON,
        scriptPath = DEFAULT_SCRIPT,
        timeoutMs = 6 * 60 * 1000
    } = params || {};

    if (!email || !password) {
        return { ok: false, error: '缺少 email / password' };
    }
    if (!fs.existsSync(pythonPath)) {
        return { ok: false, error: `Python 解释器不存在: ${pythonPath}` };
    }
    if (!fs.existsSync(scriptPath)) {
        return { ok: false, error: `linux_login_only.py 不存在: ${scriptPath}` };
    }

    // 临时工作目录 —— accounts 输入 + run_results.jsonl 输出隔离在这里，避免污染工具自身根目录
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pplus-http-auth-'));
    const accountsPath = path.join(workDir, 'accounts.txt');
    const outputDir = path.join(workDir, 'output');
    fs.mkdirSync(outputDir, { recursive: true });
    fs.writeFileSync(
        accountsPath,
        buildAccountLine({ email, password, otpApiUrl, imapHost, imapPort, imapUser, imapPass, proxy }) + '\n',
        'utf-8'
    );

    onProgress({ stage: 'spawn', message: `已写入临时 accounts 文件 (${workDir})` });

    const args = [
        scriptPath,
        '--accounts', accountsPath,
        '--output', outputDir,
        '--workers', '1',
        '--tls-retry-attempts', '2',
        '--no-trace'
    ];
    if (proxy) {
        args.push('--proxy-url', proxy);
    }

    const child = spawn(pythonPath, args, {
        cwd: toolRoot,
        env: {
            ...process.env,
            PYTHONUTF8: '1',
            PYTHONIOENCODING: 'utf-8'
        },
        windowsHide: true
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    child.stdout.on('data', (chunk) => {
        const text = chunk.toString('utf-8');
        stdoutChunks.push(text);
        // 工具 stdout 里 `[OK] / [FAIL] / [RETRY]` 行就够当进度
        const lines = text.split(/\r?\n/).filter((line) => /^\[(OK|FAIL|RETRY)\]/.test(line));
        for (const line of lines) onProgress({ stage: 'tool', message: line });
    });
    child.stderr.on('data', (chunk) => {
        stderrChunks.push(chunk.toString('utf-8'));
    });

    const exitCode = await new Promise((resolve) => {
        let resolved = false;
        const timer = setTimeout(() => {
            if (resolved) return;
            resolved = true;
            try { child.kill('SIGKILL'); } catch (_) { /* ignore */ }
            resolve(-1);
        }, timeoutMs);
        child.once('exit', (code) => {
            if (resolved) return;
            resolved = true;
            clearTimeout(timer);
            resolve(typeof code === 'number' ? code : -2);
        });
        child.once('error', () => {
            if (resolved) return;
            resolved = true;
            clearTimeout(timer);
            resolve(-3);
        });
    });

    const stdout = stdoutChunks.join('');
    const stderr = stderrChunks.join('');

    if (exitCode === -1) {
        cleanupWorkDir(workDir);
        return { ok: false, error: `Python 工具超时 (>${timeoutMs}ms)`, stdout, stderr };
    }

    // 解析输出：优先看 success/<email>.json，再回退到 run_results.jsonl
    const safeEmail = sanitizeEmailForFile(email);
    const successPath = path.join(outputDir, 'success', `${safeEmail}.json`);
    const failedPath = path.join(outputDir, 'failed', `${safeEmail}.json`);

    if (fs.existsSync(successPath)) {
        const successData = readJsonSafe(successPath) || {};
        // 工具同时落了一份完整 storage_state 到 登录态/<email>.json，refresh_token 在 成功凭证/<email>.json
        const credentialPath = path.join(DEFAULT_CREDENTIAL_DIR, `${safeEmail}.json`);
        const storageStatePath = String(successData.storage_state_path || '').trim()
            || path.join(DEFAULT_LOGIN_STATE_DIR, `${safeEmail}.json`);
        const credentialData = readJsonSafe(credentialPath) || {};

        const refreshToken = String(
            credentialData.refresh_token
            || credentialData.refreshToken
            || successData.refresh_token
            || ''
        ).trim();
        const accessToken = String(
            credentialData.access_token
            || credentialData.accessToken
            || successData.chatgpt_session_access_token
            || successData.activation_account_token
            || ''
        ).trim();

        cleanupWorkDir(workDir);

        if (!refreshToken && !accessToken) {
            return {
                ok: false,
                error: 'Python 工具未返回 refresh_token / access_token',
                stdout,
                stderr,
                successPath,
                credentialPath
            };
        }

        return {
            ok: true,
            email,
            refreshToken,
            accessToken,
            sessionFilePath: storageStatePath,
            credentialFilePath: credentialPath,
            rawSuccessPath: successPath,
            elapsedSeconds: Number(successData.login_elapsed_seconds || 0)
        };
    }

    if (fs.existsSync(failedPath)) {
        const failedData = readJsonSafe(failedPath) || {};
        cleanupWorkDir(workDir);
        return {
            ok: false,
            error: failedData.error || failedData.error_code || 'Python 工具未给出具体错误',
            errorCode: failedData.error_code || '',
            stage: failedData.stage || '',
            stdout,
            stderr,
            rawFailedPath: failedPath
        };
    }

    cleanupWorkDir(workDir);
    return {
        ok: false,
        error: `Python 工具退出 (code=${exitCode}) 但既没 success 也没 failed 文件`,
        exitCode,
        stdout,
        stderr
    };
}

function cleanupWorkDir(workDir) {
    try {
        fs.rmSync(workDir, { recursive: true, force: true });
    } catch (_) {
        // ignore
    }
}

module.exports = { extractProtocolViaHttp };
