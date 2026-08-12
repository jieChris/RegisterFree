#!/usr/bin/env python3
"""母号批量注册单账号链路。

基础流程：邮箱 API 取码 -> HTTP 注册 -> 在邮箱验证码阶段选择“使用密码继续”并设置 12 位随机字母数字密码 -> 输入邮箱验证码 -> 注册完毕。
可选流程：若传入 --enable-mfa，则注册完毕并登录后进入设置页开启 Authenticator MFA，再用全新登录态验证密码+MFA 可登录。
输出最后一行固定为 __MOTHER_BATCH_RESULT__{json}，供 Node 后台解析。
"""
import argparse
import asyncio
import base64
import hmac
import hashlib
import html
import json
import os
import random
import re
import socket
import string
import struct
import subprocess
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}')
SENSITIVE_QUERY_RE = re.compile(r'([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+', re.I)
SECRET_RE = re.compile(r'("(?:accessToken|checkoutAccessToken|refresh_token|sessionToken|secret|mfaSecret|authorization)"\s*:\s*")[^"]+(")', re.I)
PROXY_AUTH_RE = re.compile(r'((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@', re.I)
USED_EMAIL_CODES = set()
USED_EMAIL_CODE_TIMES = {}

try:
    from http_register_bridge import wait_email_api_global_turn, note_email_api_rate_limited  # type: ignore
except Exception:
    def wait_email_api_global_turn(_api_url):
        return 0.0

    def note_email_api_rate_limited(_api_url, _status):
        return 0.0


def redact(value):
    text = str(value or '')
    text = PROXY_AUTH_RE.sub(r'\1[AUTH]@', text)
    text = JWT_RE.sub('[JWT_REDACTED]', text)
    text = SECRET_RE.sub(r'\1[REDACTED]\2', text)
    text = SENSITIVE_QUERY_RE.sub(r'\1[REDACTED]', text)
    return text


def log(message):
    print(redact(message), flush=True)


def normalize_email_code(code):
    value = str(code or '').strip()
    return value if re.fullmatch(r'\d{6}', value) else ''


def mark_email_code_used(code, source=''):
    """记录本账号进程内已经提交/即将提交过的邮箱验证码，避免跨阶段重复使用旧码。"""
    value = normalize_email_code(code)
    if not value:
        return ''
    if value not in USED_EMAIL_CODES:
        origin = str(source or '').strip()
        log(f'记录邮箱验证码为已使用: {value}' + (f'（{origin}）' if origin else ''))
    USED_EMAIL_CODES.add(value)
    USED_EMAIL_CODE_TIMES[value] = time.time()
    return value


def combined_blocked_email_codes(blocked=None):
    values = set()
    for item in list(blocked or []):
        code = normalize_email_code(item)
        if code:
            values.add(code)
    values.update(USED_EMAIL_CODES)
    return values


def mark_email_codes_from_result(result, source=''):
    if not isinstance(result, dict):
        return
    codes = result.get('usedEmailCodes') or result.get('used_email_codes') or []
    if isinstance(codes, str):
        codes = re.findall(r'\b\d{6}\b', codes)
    if not isinstance(codes, list):
        return
    for code in codes:
        mark_email_code_used(code, source)


def proxy_url(args=None):
    value = ''
    if args is not None:
        value = str(getattr(args, 'proxy', '') or '').strip()
    value = value or os.environ.get('MOTHER_BATCH_REGISTER_PROXY', '') or os.environ.get('OPENAI_HTTP_REGISTER_PROXY_URL', '') or os.environ.get('OAI_HTTP_REGISTER_PROXY_URL', '')
    value = str(value or '').strip()
    return '' if value.lower() == 'direct' else value


def is_authenticated_socks_proxy(raw):
    value = str(raw or '').strip()
    if not value:
        return False
    try:
        import urllib.parse
        parsed = urllib.parse.urlsplit(value)
        scheme = str(parsed.scheme or '').lower()
        return scheme in {'socks', 'socks5', 'socks5h'} and bool(parsed.username or parsed.password)
    except Exception:
        return False


def find_free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', 0))
        return int(sock.getsockname()[1])


def wait_tcp_port(host, port, timeout=8.0):
    deadline = time.time() + float(timeout)
    while time.time() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=0.35):
                return True
        except OSError:
            time.sleep(0.12)
    return False


def tail_text(path, limit=1600):
    try:
        data = Path(path).read_text(encoding='utf-8', errors='replace')
        return data[-int(limit):]
    except Exception:
        return ''


def start_account_proxy_bridge(args, manual_dir, safe_email, stamp):
    """Playwright 不支持带账号密码的 socks5 代理；为当前账号启动本地 HTTP bridge。

    server.js 仍然在每个账号开始时只抽取一次 register_proxy。这里把该账号抽到的
    socks5/socks5h 上游封装成 http://127.0.0.1:<port>，后续 HTTP 注册、
    Security 设置密码、MFA、fresh login、analytics 全部继续使用同一个本地入口，从而保持
    “一个账号一个代理，全链路同一上游”。
    """
    raw_proxy = proxy_url(args)
    if not is_authenticated_socks_proxy(raw_proxy):
        return None
    script = Path.cwd() / 'cliproxy-chain.js'
    if not script.exists():
        raise RuntimeError('PROXY_BRIDGE_UNAVAILABLE cliproxy-chain.js not found')
    node_bin = os.environ.get('NODE_BIN') or os.environ.get('NODE') or 'node'
    port = find_free_local_port()
    log_path = Path(manual_dir) / f'proxy-bridge-{safe_email}-{stamp}.log'
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_file = open(log_path, 'a', encoding='utf-8')
    env = {
        **os.environ,
        'CLIPROXY_CHAIN_HOST': '127.0.0.1',
        'CLIPROXY_CHAIN_PORT': str(port),
        'CLIPROXY_UPSTREAM_PROXY': raw_proxy,
        'CLIPROXY_PRE_PROXY_URL': 'direct',
        'CLIPROXY_CONNECT_RETRIES': os.environ.get('CLIPROXY_CONNECT_RETRIES', '3') or '3',
    }
    proc = subprocess.Popen(
        [node_bin, str(script)],
        cwd=str(Path.cwd()),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if not wait_tcp_port('127.0.0.1', port, timeout=8):
        code = proc.poll()
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            log_file.close()
        except Exception:
            pass
        raise RuntimeError(f'PROXY_BRIDGE_START_FAILED port={port} code={code} log={redact(tail_text(log_path))}')
    local_proxy = f'http://127.0.0.1:{port}'
    args.upstream_proxy = raw_proxy
    args.proxy = local_proxy
    args.proxy_bridge_enabled = True
    args.proxy_bridge_log_path = str(log_path)
    for key in ('MOTHER_BATCH_REGISTER_PROXY', 'OPENAI_HTTP_REGISTER_PROXY_URL', 'OAI_HTTP_REGISTER_PROXY_URL'):
        os.environ[key] = local_proxy
    log(f'当前账号代理：认证 SOCKS 上游已封装为本地 HTTP bridge {local_proxy}，后续全链路复用同一上游。')
    return {'proc': proc, 'log_file': log_file, 'port': port, 'local_proxy': local_proxy, 'log_path': str(log_path)}


def stop_account_proxy_bridge(bridge):
    if not bridge:
        return
    proc = bridge.get('proc') if isinstance(bridge, dict) else None
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2.5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=1)
            except Exception:
                pass
    log_file = bridge.get('log_file') if isinstance(bridge, dict) else None
    if log_file:
        try:
            log_file.close()
        except Exception:
            pass


def gen_password(length=12):
    alphabet = string.ascii_letters + string.digits
    rng = random.SystemRandom()
    while True:
        value = ''.join(rng.choice(alphabet) for _ in range(int(length)))
        if re.search(r'[a-z]', value) and re.search(r'[A-Z]', value) and re.search(r'\d', value):
            return value


def extract_mfa_secret_from_link_or_value(value):
    text = str(value or '').strip()
    if not text:
        return ''
    try:
        import urllib.parse
        parsed = urllib.parse.urlsplit(text)
        if parsed.scheme == 'otpauth':
            qs = urllib.parse.parse_qs(parsed.query or '')
            secret = str((qs.get('secret') or [''])[0] or '').strip()
            return re.sub(r'[^A-Z2-7=]+', '', secret.upper())
        if parsed.scheme in {'http', 'https'}:
            qs = urllib.parse.parse_qs(parsed.query or '')
            secret = str((qs.get('secret') or [''])[0] or '').strip()
            if secret:
                return re.sub(r'[^A-Z2-7=]+', '', secret.upper())
            parts = [urllib.parse.unquote(part) for part in str(parsed.path or '').split('/') if part]
            if parts:
                candidate = parts[-1]
                if len(parts) >= 2 and parts[-2].lower() == 'tok':
                    return re.sub(r'[^A-Z2-7=]+', '', candidate.upper())
    except Exception:
        pass
    if re.fullmatch(r'[A-Z2-7=\s]{16,}', text, re.I):
        return re.sub(r'[^A-Z2-7=]+', '', text.upper())
    m = re.search(r'(?:secret=|/tok/)([A-Z2-7=]{16,})', text, re.I)
    if m:
        return re.sub(r'[^A-Z2-7=]+', '', m.group(1).upper())
    return ''


def ensure_url(raw):
    url = str(raw or '').strip()
    if url and not re.match(r'^https?://', url, re.I) and re.search(r'^[A-Za-z0-9.-]+/', url):
        url = 'https://' + url
    return url


def is_truthy(value):
    return str(value or '').strip().lower() in {'1', 'true', 'yes', 'y', 'on'}


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except Exception:
        return {}


def write_json(path, payload):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')


def should_capture_register_failure_screenshot(error_text='', result=None):
    """母号注册链路失败默认保存截图；可用环境变量关闭。"""
    return str(os.environ.get('PPLUS_REGISTER_FAILURE_SCREENSHOT', '1') or '').strip().lower() not in {'0', 'false', 'no', 'off'}


def real_register_screenshot_only_enabled():
    """浏览器注册失败时默认只使用 register_openai.js 保存的现场截图，不再生成诊断报告图。"""
    raw = os.environ.get('PPLUS_REGISTER_TRUE_SCREENSHOT_ONLY')
    if raw is None or str(raw).strip() == '':
        return True
    return str(raw or '').strip().lower() not in {'0', 'false', 'no', 'off'}


def looks_like_cf_blocked(text):
    low = str(text or '').lower()
    return any(marker in low for marker in (
        'cloudflare',
        'cf-browser-verification',
        'cf-challenge',
        'turnstile',
        'verify you are human',
        'verification is taking longer',
        'checking your browser',
        '请确认你是真人',
        '请验证你是真人',
        '安全验证',
    ))


def find_latest_real_register_screenshot(email):
    """查找 register_openai.js 在失败现场保存的真实浏览器截图。"""
    raw_email = str(email or '').strip()
    screenshot_dir = Path.cwd() / 'debug_screenshots' / '注册'
    if not raw_email or not screenshot_dir.exists():
        return None
    candidates = []
    names = []
    try:
        names.append(account_safe_name(raw_email))
    except Exception:
        pass
    try:
        names.append(re.sub(r'[^A-Za-z0-9_.@+-]+', '_', raw_email))
    except Exception:
        pass
    names.append(raw_email)
    seen = set()
    for name in names:
        safe = str(name or '').strip()
        if not safe or safe in seen:
            continue
        seen.add(safe)
        for pattern in (
            f'register_openai_error_{safe}_*.png',
            f'register_openai_error_{safe}.png',
            f'browser_register_error_{safe}_*.png',
            f'browser_register_error_{safe}.png',
        ):
            candidates.extend(screenshot_dir.glob(pattern))
    candidates = [item for item in candidates if item.is_file()]
    if not candidates:
        return None
    latest = max(candidates, key=lambda item: item.stat().st_mtime)
    meta_path = latest.with_suffix('.json')
    meta = load_json(meta_path) if meta_path.exists() else {}
    body = str(meta.get('bodyText') or meta.get('bodyPreview') or '')
    title = str(meta.get('title') or '')
    url = str(meta.get('url') or meta.get('finalUrl') or '')
    result = {
        'success': True,
        'screenshotPath': str(latest),
        'metaPath': str(meta_path) if meta_path.exists() else '',
        'finalUrl': url,
        'title': title,
        'bodyPreview': body[:1200],
        'realBrowserScreenshot': True,
        'diagnosticReport': False,
        'source': 'register_openai_failure_screenshot',
        'capturedAt': str(meta.get('capturedAt') or ''),
        'cfBlocked': looks_like_cf_blocked(' '.join([url, title, body])),
    }
    return result


def find_last_trace_url(trace_path):
    path = Path(trace_path or '')
    if not path.exists():
        return ''
    candidates = []
    try:
        lines = path.read_text(encoding='utf-8', errors='replace').splitlines()[-240:]
    except Exception:
        return ''
    url_re = re.compile(r'https?://[^\s"\'<>]+', re.I)
    keys = re.compile(r'(?:url|uri|continue|location)', re.I)

    def visit(value, key_hint=''):
        if isinstance(value, str):
            for match in url_re.findall(value):
                cleaned = match.rstrip(').,;')
                if re.search(r'(^|//)(?:auth\.openai\.com|chatgpt\.com|[^/]*\.openai\.com)', cleaned, re.I):
                    candidates.append(cleaned)
            if key_hint and re.match(r'^https?://', value, re.I):
                candidates.append(value.strip())
        elif isinstance(value, list):
            for item in value:
                visit(item, key_hint)
        elif isinstance(value, dict):
            for k, v in value.items():
                visit(v, str(k) if keys.search(str(k)) else '')

    for line in reversed(lines):
        try:
            visit(json.loads(line))
        except Exception:
            visit(line)
        if candidates:
            break
    for candidate in candidates:
        if '[REDACTED]' not in candidate and '[JWT' not in candidate and '[AUTH' not in candidate:
            return candidate
    return ''


async def capture_register_failure_screenshot(args, paths, result=None, error_text=''):
    """注册/补密码失败时保存一张可在“报错截图”页面查看的截图。

    browser 注册链路自身会在异常现场调用 page.screenshot()，文件名为
    register_openai_error_<email>_*.png。生产批量任务之前还会再跑
    register_failure_screenshot.js 生成一张诊断报告图，导致前端看到的不是现场截图。
    这里改为默认优先返回真实现场截图；只有显式关闭 true-screenshot-only 时才回退诊断报告图。
    """
    if not should_capture_register_failure_screenshot(error_text, result):
        return None
    real = find_latest_real_register_screenshot(getattr(args, 'email', ''))
    if real:
        log('注册失败真实浏览器截图已关联，可在后台“报错截图 -> 注册”中查看: ' + str(real.get('screenshotPath') or ''))
        return real
    if real_register_screenshot_only_enabled():
        log('未找到 register_openai.js 保存的真实浏览器截图；已按真实截图优先策略跳过诊断报告图生成。')
        return None
    script = Path.cwd() / 'register_failure_screenshot.js'
    if not script.exists():
        log('注册失败截图脚本不存在，跳过。')
        return None
    try:
        safe_email = account_safe_name(args.email)
    except Exception:
        safe_email = re.sub(r'[^A-Za-z0-9_.@+-]+', '_', str(getattr(args, 'email', '') or 'unknown'))
    stamp = f'{int(time.time() * 1000)}_{random.randrange(36**6):06x}'
    screenshot_dir = Path.cwd() / 'debug_screenshots' / '注册'
    screenshot_path = screenshot_dir / f'register_failure_{safe_email}_{stamp}.png'
    meta_path = screenshot_dir / f'register_failure_{safe_email}_{stamp}.json'
    config_path = Path.cwd() / 'logs' / 'mother_batch_register' / f'register-failure-screenshot-{safe_email}-{stamp}.config.json'
    result_dict = result if isinstance(result, dict) else {}
    bridge_result = result_dict.get('bridgeResult') if isinstance(result_dict.get('bridgeResult'), dict) else {}
    bridge_details = bridge_result.get('details') if isinstance(bridge_result.get('details'), dict) else {}
    trace_path = str(
        result_dict.get('tracePath')
        or result_dict.get('otpOnlyTracePath')
        or bridge_result.get('tracePath')
        or bridge_details.get('tracePath')
        or paths.get('trace')
        or paths.get('otp_only_trace')
        or ''
    )
    storage_state_path = str(
        result_dict.get('storageStatePath')
        or bridge_result.get('storageStatePath')
        or bridge_details.get('storageStatePath')
        or paths.get('storage_state')
        or ''
    )
    target_url = find_last_trace_url(trace_path) or 'https://auth.openai.com/create-account'
    payload = {
        'email': args.email,
        'password': str(getattr(args, 'password', '') or ''),
        'codeUrl': args.code_url,
        'proxyUrl': proxy_url(args),
        'storageStatePath': storage_state_path,
        'tracePath': trace_path,
        'targetUrl': target_url,
        'screenshotPath': str(screenshot_path),
        'metaPath': str(meta_path),
        'reason': 'mother_batch_register_failure',
        'error': str(error_text or ''),
        'resultSummary': safe_summary(result or {}, limit=2400),
        'userAgent': str(getattr(args, 'cf_ares_user_agent', '') or ''),
        'gotoTimeoutMs': int(float(os.environ.get('PPLUS_REGISTER_FAILURE_SCREENSHOT_GOTO_TIMEOUT_MS', '45000') or '45000')),
        'waitMs': int(float(os.environ.get('PPLUS_REGISTER_FAILURE_SCREENSHOT_WAIT_MS', '4500') or '4500')),
    }
    write_json(config_path, payload)
    node_bin = os.environ.get('NODE_BIN') or os.environ.get('NODE') or 'node'
    env = {
        **os.environ,
        'NODE_ENV': os.environ.get('NODE_ENV', 'production'),
        'HEADFUL': os.environ.get('PPLUS_REGISTER_FAILURE_SCREENSHOT_HEADFUL', '0'),
    }
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(script),
        '--config',
        str(config_path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        cwd=str(Path.cwd()),
        env=env,
    )
    public_result = None
    assert proc.stdout
    async for raw in proc.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        if line.startswith('__PPLUS_REGISTER_FAILURE_SCREENSHOT__'):
            try:
                public_result = json.loads(line[len('__PPLUS_REGISTER_FAILURE_SCREENSHOT__'):])
            except Exception:
                public_result = {'success': False, 'error': 'parse_failed'}
            continue
        log('[注册失败截图] ' + line)
    rc = await proc.wait()
    if not isinstance(public_result, dict):
        public_result = {'success': False, 'error': f'screenshot_exit_{rc}', 'screenshotPath': str(screenshot_path), 'metaPath': str(meta_path)}
    if public_result.get('success'):
        log('注册失败截图已保存，可在后台“报错截图 -> 注册”中查看: ' + str(public_result.get('screenshotPath') or screenshot_path))
    else:
        log('注册失败截图未成功保存: ' + safe_summary(public_result, limit=800))
    return public_result


def get_register_password_step_status(trace_path):
    """返回是否在邮箱验证码前真实完成注册密码步骤。"""
    path = Path(trace_path)
    if not path.exists():
        return {'completed': False, 'detail': 'trace_missing'}
    password_ok = False
    password_request_seen = False
    skipped_reason = ''
    last_password_error = ''
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        stage = str(item.get('stage') or '')
        if stage == 'http_register_password_step_skipped':
            skipped_reason = str(item.get('reason') or '')
        if stage in {
            'http_register_password_before_otp_fallback_to_otp',
            'http_register_password_before_otp_required_failed',
        }:
            skipped_reason = str(item.get('reason') or 'password_before_otp_fallback_to_otp')
        if stage == 'http_register_password_before_otp_page_invalid':
            last_password_error = str(item.get('reason') or 'password_before_otp_page_invalid')
        if stage == 'http_register_password_before_otp_submit_failed':
            last_password_error = str(item.get('reason') or 'password_before_otp_submit_failed')
        if stage.startswith('http_register_password') and stage != 'http_register_password_step_skipped':
            if 'status' in item:
                password_request_seen = True
                status = int(item.get('status') or 0)
                continue_url = str(item.get('continueUrl') or '').strip().lower()
                page_type = str(item.get('pageType') or '').strip().lower()
                # OpenAI 有时在提交邮箱后直接返回 /create-account/password，
                # 该分支不会出现 password_before_otp_completed 标记；
                # 只要密码提交后的下一步是 email-otp/send，就说明密码已在注册阶段创建。
                if 200 <= status < 300 and ('/email-otp/send' in continue_url or page_type == 'email_otp_send'):
                    password_ok = True
                elif status and not (200 <= status < 300):
                    last_password_error = f'{stage}:HTTP {status}'
            if stage == 'http_register_password_before_otp_completed':
                continue_url = str(item.get('continueUrl') or '').strip().lower()
                page_type = str(item.get('pageType') or '').strip().lower()
                mode = str(item.get('emailVerificationMode') or '').strip().lower()
                if ('/api/accounts/email-otp/send' in continue_url or page_type == 'email_otp_send') and mode != 'passwordless_login':
                    password_ok = True
                else:
                    last_password_error = 'password_before_otp_completed_without_email_otp_send'
            if stage == 'http_register_password_before_otp_not_applied':
                last_password_error = str(item.get('reason') or 'password_before_otp_not_applied')
        if stage == 'password_submitted' and item.get('detail') == 'before_email_otp' and not skipped_reason and password_ok:
            password_ok = True
    if skipped_reason and not password_request_seen:
        return {'completed': False, 'detail': skipped_reason}
    if not password_ok:
        detail = skipped_reason or last_password_error or 'password_submit_not_observed'
        return {'completed': False, 'detail': detail}
    return {'completed': True, 'detail': 'password_submit_observed'}


def should_fallback_to_register_only_otp(password_detail):
    """密码注册分支无法确认写入时，允许降级为 OTP-only 仅注册。"""
    low = str(password_detail or '').strip().lower()
    if not low:
        return False
    positive_markers = (
        'passwordless_login_existing_account_password_not_set',
        'invalid_auth_step',
        'password_before_otp_not_applied',
        'password_before_otp_not_confirmed_by_email_otp_send',
        'password_before_email_otp_not_completed',
        'password_submit_no_next_step',
        'still_password_step',
        'submit_password_failed',
        'invalid_authorization_step',
        'http_register_password_before_otp_submit_failed',
    )
    negative_markers = (
        'password_page_challenge_blocked',
        'challenge_blocked',
        'session_ended',
        'trace_missing',
        'email_otp_no_code',
        'email_api_rate_limited',
        'smsbower',
        'proxy',
        'timeout',
    )
    return any(marker in low for marker in positive_markers) and not any(marker in low for marker in negative_markers)


def register_only_otp_fallback_enabled(args):
    """仅注册 OTP 降级默认关闭；需要环境变量和 CLI 参数同时打开才允许。"""
    return bool(getattr(args, 'allow_register_only_otp_fallback', False)) and is_truthy(
        os.environ.get('PPLUS_REGISTER_ONLY_OTP_FALLBACK_ENABLED') or '0'
    )


def get_mfa_login_step_status(trace_path):
    status = {'seen': False, 'success': False, 'detail': ''}
    path = Path(trace_path)
    if not path.exists():
        status['detail'] = 'trace_missing'
        return status
    last_error = ''
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        stage = str(item.get('stage') or '')
        if 'mfa' not in stage.lower():
            continue
        status['seen'] = True
        code = int(item.get('status') or 0)
        if stage.startswith('http_login_mfa_verify_totp') and 200 <= code < 300:
            status['success'] = True
        elif code >= 400:
            last_error = f'{stage}:HTTP {code}'
    status['detail'] = 'mfa_verify_observed' if status['success'] else (last_error or ('mfa_seen_not_verified' if status['seen'] else 'mfa_not_seen'))
    return status


def get_password_login_step_status(trace_path):
    status = {'seen': False, 'success': False, 'detail': ''}
    path = Path(trace_path)
    if not path.exists():
        status['detail'] = 'trace_missing'
        return status
    last_error = ''
    passwordless_seen = False
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        stage = str(item.get('stage') or '')
        if stage == 'http_login_hint_parsed':
            merged = json.dumps(item, ensure_ascii=False).lower()
            if 'passwordless_login' in merged or 'passwordless_otp' in merged:
                passwordless_seen = True
        if not stage.startswith('http_login_password_verify'):
            continue
        if not stage.endswith('_failed'):
            status['seen'] = True
        code = int(item.get('status') or 0)
        if 200 <= code < 300:
            status['success'] = True
        elif code >= 400:
            last_error = f'{stage}:HTTP {code}'
    if status['success']:
        status['detail'] = 'password_verify_observed'
    elif last_error:
        status['detail'] = last_error
    elif passwordless_seen:
        status['detail'] = 'passwordless_email_otp_without_password'
    else:
        status['detail'] = 'password_verify_not_observed'
    return status


def strip_noise_for_code_search(text):
    value = str(text or '')
    value = re.sub(r'<style\b[^>]*>[\s\S]*?</style>', ' ', value, flags=re.I)
    value = re.sub(r'<script\b[^>]*>[\s\S]*?</script>', ' ', value, flags=re.I)
    value = re.sub(r'<svg\b[^>]*>[\s\S]*?</svg>', ' ', value, flags=re.I)
    value = re.sub(r'<!--[\s\S]*?-->', ' ', value)
    return value


def collect_six_codes_from_text(text):
    value = str(text or '')
    out = []
    for pat in (
        r'验证码候选[^0-9]{0,80}(\d{6})',
        r'(?i)(?:temporary|verification|login|security)\s+(?:code|otp)[^0-9]{0,120}(\d{6})',
        r'(?i)enter\s+(?:this\s+)?(?:temporary\s+)?(?:verification\s+)?code[^0-9]{0,120}(\d{6})',
        r'(?<![#A-Za-z0-9])(\d{6})(?![A-Za-z0-9])',
    ):
        for match in re.finditer(pat, value):
            code = str(match.group(1) or '').strip()
            if code and code not in out:
                out.append(code)
    return out


def extract_six_codes_from_html(text):
    raw = str(text or '')
    if not re.search(r'<(?:html|body|pre|code|style|script)\b', raw, re.I):
        return []
    without_noise = strip_noise_for_code_search(raw)
    out = []
    for match in re.finditer(r'<pre\b[^>]*>([\s\S]*?)</pre>', without_noise, re.I):
        block = html.unescape(re.sub(r'<[^>]+>', ' ', match.group(1) or ''))
        for code in collect_six_codes_from_text(block):
            if code not in out:
                out.append(code)
    for match in re.finditer(r'验证码候选[\s\S]{0,240}?<code\b[^>]*>([\s\S]*?)</code>', without_noise, re.I):
        block = html.unescape(re.sub(r'<[^>]+>', ' ', match.group(1) or ''))
        for code in collect_six_codes_from_text(block):
            if code not in out:
                out.append(code)
    if not out:
        body_match = re.search(r'<body\b[^>]*>([\s\S]*?)</body>', without_noise, re.I)
        body = body_match.group(1) if body_match else without_noise
        plain = html.unescape(re.sub(r'<[^>]+>', ' ', body))
        for code in collect_six_codes_from_text(plain):
            if code not in out:
                out.append(code)
    return out


def extract_six(payload):
    if payload is None:
        return ''
    if not isinstance(payload, str):
        try:
            payload = json.dumps(payload, ensure_ascii=False)
        except Exception:
            payload = str(payload)
    html_codes = extract_six_codes_from_html(payload)
    if html_codes:
        return html_codes[0]
    for pat in (
        r'(?i)"(?:code|otp|verification_code|verifyCode|email_code|data)"\s*:\s*"?(\d{6})"?',
        r'(?<![#A-Za-z0-9])(\d{6})(?![A-Za-z0-9])',
    ):
        m = re.search(pat, payload)
        if m:
            return m.group(1)
    return ''


def extract_received_ts(payload):
    if payload is None:
        return 0.0
    try:
        if isinstance(payload, str):
            data = json.loads(payload)
        else:
            data = payload
    except Exception:
        data = {}
    if not isinstance(data, dict):
        return 0.0
    raw = str(data.get('received_at') or data.get('receivedAt') or data.get('date') or data.get('created_at') or data.get('createdAt') or '').strip()
    if not raw:
        if isinstance(payload, str):
            text = strip_noise_for_code_search(payload)
            match = re.search(r'(?:时间|Time|Date)[^0-9]{0,80}(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)', text, re.I)
            if match:
                raw = match.group(1)
        if not raw:
            return 0.0
    try:
        from datetime import datetime, timezone
        text = raw.replace('Z', '+00:00')
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return float(dt.timestamp())
    except Exception:
        return 0.0


def fetch_url_text(url, timeout=30):
    req = urllib.request.Request(url, headers={
        'accept': 'application/json,text/plain,*/*',
        'user-agent': 'Mozilla/5.0',
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode('utf-8', 'replace')


def build_smsbower_set_status_url(code_url, status=5):
    if str(os.environ.get('PPLUS_SMSBOWER_AUTO_SET_STATUS', '1')).strip().lower() in {'0', 'false', 'no', 'off'}:
        return ''
    try:
        import urllib.parse
        parsed = urllib.parse.urlsplit(str(code_url or '').strip())
        host = str(parsed.netloc or '').lower()
        if not re.search(r'(^|\.)smsbower\.', host):
            return ''
        if 'getcodebysignature' in str(parsed.path or '').lower():
            qs = urllib.parse.parse_qs(parsed.query or '')
            if not str((qs.get('s') or [''])[0] or '').strip():
                return ''
            query = urllib.parse.parse_qsl(parsed.query or '', keep_blank_values=True)
            query = [(key, value) for key, value in query if str(key).lower() != 'status']
            query.append(('status', str(int(status))))
            return urllib.parse.urlunsplit((parsed.scheme or 'https', parsed.netloc, '/api/mail/setStatusBySignature', urllib.parse.urlencode(query), ''))
        qs = urllib.parse.parse_qs(parsed.query or '')
        api_key = str((qs.get('api_key') or qs.get('key') or [''])[0] or '').strip()
        mail_id = str((qs.get('mailId') or qs.get('mail_id') or qs.get('id') or [''])[0] or '').strip()
        if not api_key or not mail_id:
            return ''
        query = urllib.parse.urlencode({'api_key': api_key, 'id': mail_id, 'status': int(status)})
        return urllib.parse.urlunsplit((parsed.scheme or 'https', parsed.netloc, '/api/mail/setStatus', query, ''))
    except Exception:
        return ''


def mark_smsbower_waiting_next_code(code_url):
    status_url = build_smsbower_set_status_url(code_url, status=5)
    if not status_url:
        return 'skipped'
    try:
        text = fetch_url_text(status_url, timeout=8)
        if re.search(r'Maximum\s+number\s+of\s+codes\s+reached|最多.*验证码|代碼.*上限|code.*limit', text or '', re.I):
            log('SMSBower 当前 mailId 已达到可收验证码次数上限，无法再切换等待下一封。')
            return 'max'
        ok = False
        try:
            data = json.loads(text or '{}')
            ok = isinstance(data, dict) and (int(data.get('status') or 0) == 1 or data.get('success') is True)
        except Exception:
            ok = bool(re.search(r'success|status["\']?\s*[:=]\s*1', text or '', re.I))
        if ok:
            log('SMSBower 已切换为等待下一封邮件。')
            return 'ok'
        else:
            log('SMSBower 切换等待下一封未确认: ' + redact(text[:160]))
            return 'bad'
    except Exception as error:
        log('SMSBower 切换等待下一封失败: ' + redact(error)[:160])
        return 'error'


def fetch_email_code(code_url, *, blocked=None, timeout=180, interval=2, not_before_ts=0):
    local_blocked = set()
    for item in list(blocked or []):
        code_item = normalize_email_code(item)
        if code_item:
            local_blocked.add(code_item)
    blocked = combined_blocked_email_codes(local_blocked)
    try:
        fresh_after = float(not_before_ts or 0)
    except Exception:
        fresh_after = 0.0
    deadline = time.time() + float(timeout or 180)
    last_hint = ''
    while time.time() < deadline:
        try:
            waited = wait_email_api_global_turn(code_url)
            if waited >= 1.0:
                hint = f'取码接口全局节流等待 {waited:.1f}s 后继续请求。'
                if hint != last_hint:
                    log(hint)
                    last_hint = hint
            text = fetch_url_text(code_url, timeout=25)
            code = extract_six(text)
            received_ts = extract_received_ts(text)
            code_used_globally = bool(code and code in USED_EMAIL_CODES)
            used_at = float(USED_EMAIL_CODE_TIMES.get(code) or 0.0) if code_used_globally else 0.0
            # local_blocked 只代表本次登录工具内刚提交失败/过期的码；如果同一数字在新邮件中再次出现，
            # 可按 received_at 判断为新码。全局 USED_EMAIL_CODES 代表跨阶段已经用过的码，
            # 必须看到 received_at 晚于上次使用时间，才允许同数字新邮件通过，避免 fresh login
            # 复用 recent login 的旧验证码导致 Invalid authorization step。
            fresh_local_same_code = bool(
                code
                and code in local_blocked
                and not code_used_globally
                and fresh_after
                and received_ts
                and received_ts >= fresh_after - 5
            )
            fresh_global_same_code = bool(
                code
                and code_used_globally
                and received_ts
                and used_at
                and received_ts > used_at + 1.0
            )
            fresh_same_code = fresh_local_same_code or fresh_global_same_code
            if code and code not in blocked:
                log(f'取码成功: {code}')
                mark_smsbower_waiting_next_code(code_url)
                mark_email_code_used(code, 'fetch_email_code')
                return code
            if fresh_same_code:
                log(f'取码成功: {code}（新邮件验证码数字与旧码相同，received_at={time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(received_ts))}）')
                mark_smsbower_waiting_next_code(code_url)
                mark_email_code_used(code, 'fetch_email_code_same_code_new_mail')
                return code
            hint = f'取码接口暂无可用验证码: {redact(text[:180])}'
            if code and code in blocked:
                suffix = ''
                if received_ts:
                    suffix = ' received_at=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(received_ts))
                if code_used_globally:
                    used_suffix = ''
                    if used_at:
                        used_suffix = ' used_at=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(used_at))
                    hint = f'取到跨阶段已使用验证码 {code}{suffix}{used_suffix}，继续等待新码。'
                else:
                    hint = f'取到旧/无效验证码 {code}{suffix}，继续等待新码。'
            if hint != last_hint:
                log(hint)
                last_hint = hint
                if code and code in blocked:
                    if mark_smsbower_waiting_next_code(code_url) == 'max':
                        return ''
        except urllib.error.HTTPError as error:
            if int(getattr(error, 'code', 0) or 0) == 429:
                backoff = note_email_api_rate_limited(code_url, 429)
                hint = f'取码接口 HTTP 429 请求过多，全局退避约 {backoff:.1f}s。'
            else:
                hint = f'取码接口暂不可用: HTTP {getattr(error, "code", 0) or ""} {redact(error)[:160]}'
            if hint != last_hint:
                log(hint)
                last_hint = hint
        except Exception as error:
            hint = f'取码接口暂不可用: {redact(error)[:180]}'
            if hint != last_hint:
                log(hint)
                last_hint = hint
        time.sleep(max(1.0, float(interval or 2)))
    return ''


def dig_token(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in {'accesstoken', 'access_token', 'session_access_token'} and isinstance(v, str) and v.startswith('eyJ'):
                return v
        for v in obj.values():
            got = dig_token(v)
            if got:
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = dig_token(v)
            if got:
                return got
    elif isinstance(obj, str):
        m = JWT_RE.search(obj)
        if m:
            return m.group(0)
    return ''


def safe_summary(obj, limit=1600):
    if isinstance(obj, str):
        return redact(obj[:limit])

    def repl(x):
        if isinstance(x, dict):
            out = {}
            for k, v in x.items():
                if any(w in str(k).lower() for w in ('token', 'secret', 'authorization')) and isinstance(v, str):
                    out[k] = '[REDACTED]'
                else:
                    out[k] = repl(v)
            return out
        if isinstance(x, list):
            return [repl(v) for v in x]
        return x

    return redact(json.dumps(repl(obj), ensure_ascii=False, indent=2)[:limit])


def find_secret(obj):
    stack = [obj]
    seen = set()
    while stack:
        x = stack.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(v, str):
                    if v.startswith('otpauth://'):
                        import urllib.parse
                        q = urllib.parse.parse_qs(urllib.parse.urlsplit(v).query)
                        s = (q.get('secret') or [''])[0]
                        if s:
                            return {'secret': re.sub(r'\s+', '', s), 'source': k, 'uri': v}
                    if re.search('secret', str(k), re.I) and re.fullmatch(r'[A-Z2-7=\s]{16,}', v, re.I):
                        return {'secret': re.sub(r'\s+', '', v), 'source': k}
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(x, list):
            stack.extend([v for v in x if isinstance(v, (dict, list))])
    text = json.dumps(obj, ensure_ascii=False)
    m = re.search(r'otpauth://[^"\\]+', text)
    if m:
        import urllib.parse
        u = m.group(0).replace('\\u0026', '&')
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
        s = (q.get('secret') or [''])[0]
        if s:
            return {'secret': re.sub(r'\s+', '', s), 'source': 'otpauth'}
    m = re.search(r'secret["\s:]+([A-Z2-7]{16,})', text, re.I)
    if m:
        return {'secret': m.group(1), 'source': 'regex'}
    return None


def find_session_id(obj):
    names = {'session_id', 'sessionId', 'enrollment_session_id', 'enrollmentSessionId', 'mfa_session_id', 'mfaSessionId', 'id'}
    stack = [obj]
    seen = set()
    while stack:
        x = stack.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        if isinstance(x, dict):
            for k, v in x.items():
                if k in names and isinstance(v, str) and len(v) > 5:
                    return v
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(x, list):
            stack.extend([v for v in x if isinstance(v, (dict, list))])
    return ''


def normalize_totp_secret_local(secret):
    return re.sub(r'[^A-Z2-7=]', '', str(secret or '').upper()).rstrip('=')


def generate_totp_code_local(secret, interval=30, digits=6):
    normalized = normalize_totp_secret_local(secret)
    if not normalized:
        raise RuntimeError('MFA_TOTP_SECRET_EMPTY')
    remaining = int(interval) - (int(time.time()) % int(interval))
    if remaining <= 2:
        time.sleep(max(1, remaining + 1))
    padded = normalized + ('=' * ((8 - len(normalized) % 8) % 8))
    key = base64.b32decode(padded, casefold=True)
    counter = int(time.time() // int(interval))
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** int(digits))).zfill(int(digits))


def token_from_2fa(secret):
    """本地生成 TOTP，同时保留 2fa.live 链接作为导出 MFA 链接。

    手动跑通时已确认后台 enroll/activate 不需要访问 2fa.live；继续把链接落库只是为了
    保持“邮箱--密码--MFA链接”的导出格式兼容。
    """
    normalized = normalize_totp_secret_local(secret)
    code = generate_totp_code_local(normalized)
    return code, 'https://2fa.live/tok/' + normalized


def limit_type_from_usage(payload):
    try:
        seconds = int(((payload or {}).get('rate_limit') or {}).get('primary_window', {}).get('limit_window_seconds') or 0)
    except Exception:
        seconds = 0
    if 5 * 24 * 3600 <= seconds <= 10 * 24 * 3600:
        return 'weekly'
    if 25 * 24 * 3600 <= seconds <= 35 * 24 * 3600:
        return 'monthly'
    return 'unknown'


def is_register_missing_access_token_result(result):
    if not isinstance(result, dict):
        return False
    parts = [
        str(result.get('errorCode') or ''),
        str(result.get('stage') or ''),
        str(result.get('message') or ''),
    ]
    details = result.get('details')
    if isinstance(details, dict):
        parts.append(str(details.get('missingTokenDiagnosis') or ''))
    text = '\n'.join(parts).lower()
    return (
        'missing_access_token' in text
        or 'missing_chatgpt_session' in text
        or 'session_missing_access_token' in text
        or 'accessToken was not captured'.lower() in text
    )


def is_register_password_before_otp_required_result(result):
    """HTTP 桥接层返回“必须先设置密码”失败时，允许上层决定是否降级 OTP-only。"""
    if not isinstance(result, dict):
        return False
    parts = [
        str(result.get('errorCode') or ''),
        str(result.get('stage') or ''),
        str(result.get('message') or ''),
    ]
    details = result.get('details')
    if isinstance(details, dict):
        parts.extend([
            str(details.get('passwordBeforeEmailOtpReason') or ''),
            str(details.get('continueUrl') or ''),
        ])
    text = '\n'.join(parts).lower()
    return (
        'password_before_email_otp_required' in text
        or 'submit_password_before_email_otp' in text
        or '必须在邮箱验证码前选择' in text
    )


async def recover_register_missing_access_token(args, paths, result, attempts=None):
    """注册桥接已完成但 session/accessToken 暂未落地时，延迟刷新并补写 token。

    使用代理注册时，auth 回调成功但 chatgpt.com session 延迟落 cookie/token 的概率更高；
    这里不立即把该邮箱判失败，先用同一 storage_state + 同一代理刷新几次。
    """
    if not is_register_missing_access_token_result(result):
        return result
    try:
        max_attempts = int(attempts or os.environ.get('PPLUS_MOTHER_REGISTER_TOKEN_RECOVERY_ATTEMPTS', '4') or '4')
    except Exception:
        max_attempts = 4
    max_attempts = max(1, min(8, max_attempts))
    pxy = proxy_url(args)
    log(f'HTTP 注册完成但 accessToken 未落地，开始延迟恢复（{max_attempts} 次，proxy={"yes" if pxy else "no"}）。')
    for attempt in range(1, max_attempts + 1):
        if attempt > 1:
            delay = min(15, attempt * 3)
            log(f'accessToken recovery 第 {attempt}/{max_attempts} 次前等待 {delay}s。')
            await asyncio.sleep(delay)
        try:
            token = await session_token_from_state(paths['storage_state'], pxy)
        except Exception as error:
            log(f'accessToken recovery 第 {attempt}/{max_attempts} 次异常: {redact(error)}')
            token = ''
        if not token:
            log(f'accessToken recovery 第 {attempt}/{max_attempts} 次未命中。')
            continue

        state = load_json(paths['storage_state'])
        if not isinstance(state, dict):
            state = {}
        state['_pplus_accessToken'] = token
        write_json(paths['storage_state'], state)

        recovered = dict(result or {})
        recovered.update({
            'success': True,
            'stage': 'done',
            'errorCode': '',
            'message': 'HTTP 注册 accessToken recovery 成功',
            'accessToken': token,
            'sessionRecoveredAfterMissingAccessToken': True,
        })
        details = dict(recovered.get('details') or {})
        details['sessionRecoveredAfterMissingAccessToken'] = True
        details['sessionRecoveryAttempt'] = attempt
        recovered['details'] = details
        write_json(paths['bridge_result'], recovered)
        log(f'accessToken recovery 成功（attempt={attempt}/{max_attempts}），继续设置密码/MFA。')
        return recovered
    log('accessToken recovery 多次未命中，交由上层按代理/session 质量失败处理。')
    return result


async def run_register_bridge(args, paths, *, password_before_email_otp=True, return_password_required_failure=False):
    log('步骤1：HTTP 注册。' if password_before_email_otp else '步骤1B：直接 OTP 注册/登录回退。')
    pxy = proxy_url(args)
    log('注册代理模式: ' + ('proxy(register_proxy)' if pxy else 'direct'))
    password_before_email_otp = bool(password_before_email_otp)
    env = os.environ.copy()
    save_register_session = register_session_addon_enabled()
    env.update({
        'PYTHONUTF8': '1',
        'PYTHONIOENCODING': 'utf-8',
        'LANG': env.get('LANG', 'C.UTF-8'),
        'HTTP_REGISTER_TOOL_ROOT': env.get('HTTP_REGISTER_TOOL_ROOT', str(Path.cwd() / 'docker' / 'http_auth_tool')),
        'PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS': str(args.timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS': str(args.otp_timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS': str(args.otp_interval_seconds),
        'AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE': env.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136',
        'AIO_HTTP_REGISTER_DIRECT_CREATE_ACCOUNT': env.get('AIO_HTTP_REGISTER_DIRECT_CREATE_ACCOUNT', '0') or '0',
        'PPLUS_REGISTER_PASSWORD_BEFORE_EMAIL_OTP': '1' if password_before_email_otp else '0',
        'PPLUS_HTTP_REGISTER_OTP_ONLY_FALLBACK': '0' if password_before_email_otp else '1',
        'PPLUS_HTTP_REGISTER_ALLOW_PASSWORDLESS_LOGIN': env.get('PPLUS_HTTP_REGISTER_ALLOW_PASSWORDLESS_LOGIN', '0') if password_before_email_otp else '1',
        'REGISTER_SESSION_ADDON_MODE': '1' if save_register_session else '0',
        'PPLUS_DEFAULT_REGISTER_SESSION_ADDON_MODE': '1' if save_register_session else '0',
        'PPLUS_HTTP_REGISTER_SKIP_SESSION_FETCH': '0' if save_register_session else '1',
        'PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS': env.get('PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS', '4') if save_register_session else '0',
        'OPENAI_HTTP_REGISTER_PROXY_URL': pxy,
        'OAI_HTTP_REGISTER_PROXY_URL': pxy,
        'MOTHER_BATCH_REGISTER_PROXY': pxy,
    })
    bridge_args = [
        sys.executable, str(Path.cwd() / 'http_register_bridge.py'),
        '--flow', 'register',
        '--email', args.email,
        '--password', args.password,
        '--email-api-url', args.code_url,
        '--storage-state-path', str(paths['storage_state']),
        '--trace-path', str(paths['trace']),
        '--result-path', str(paths['bridge_result']),
        '--session-artifact-path', str(paths['session_artifact']),
        '--timeout-seconds', str(args.timeout_seconds),
        '--otp-timeout-seconds', str(args.otp_timeout_seconds),
        '--otp-interval-seconds', str(args.otp_interval_seconds),
    ]
    if save_register_session:
        bridge_args += ['--save-session']
    else:
        bridge_args += ['--skip-session-fetch']
    if pxy:
        bridge_args += ['--proxy', pxy]
    proc = await asyncio.create_subprocess_exec(*bridge_args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
    assert proc.stdout
    smsbower_code_limit_seen = False
    async for raw in proc.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        if re.search(r'SMSBower.*(?:可收验证码次数上限|Maximum\s+number\s+of\s+codes\s+reached|code.*limit)', line, re.I):
            smsbower_code_limit_seen = True
        if line.startswith('__HTTP_REGISTER_RESULT__'):
            try:
                data = json.loads(line[len('__HTTP_REGISTER_RESULT__'):])
                log('__HTTP_REGISTER_RESULT__' + json.dumps({
                    'success': data.get('success'),
                    'stage': data.get('stage'),
                    'errorCode': data.get('errorCode'),
                    'message': redact(data.get('message')),
                    'email': data.get('email'),
                    'storageStatePath': data.get('storageStatePath'),
                    'tracePath': data.get('tracePath'),
                    'sessionArtifactPath': data.get('sessionArtifactPath'),
                    'hasAccessToken': bool(data.get('accessToken')),
                }, ensure_ascii=False))
            except Exception:
                log('__HTTP_REGISTER_RESULT__[REDACTED]')
        else:
            log(line)
    rc = await proc.wait()
    result = load_json(paths['bridge_result'])
    log(f'注册桥接结果: rc={rc}, success={result.get("success")}, stage={result.get("stage")}')
    if rc != 0 or not result.get('success'):
        result = await recover_register_missing_access_token(args, paths, result)
    if (
        password_before_email_otp
        and not result.get('success')
        and is_register_password_before_otp_required_result(result)
    ):
        if return_password_required_failure:
            result['passwordRequiredFailureReturnedForCleanRetry'] = True
            write_json(paths['bridge_result'], result)
            log('HTTP 注册密码前置分支失败；先返回上层，准备执行验证码登录诊断。')
            return result
        if register_only_otp_fallback_enabled(args):
            log('HTTP 注册密码前置分支失败，但已显式启用仅注册 OTP 回退；返回上层执行直接 OTP 注册。')
            return result
    if (rc != 0 and not result.get('sessionRecoveredAfterMissingAccessToken')) or not result.get('success'):
        if pxy and is_register_missing_access_token_result(result):
            raise RuntimeError('REGISTER_PROXY_SESSION_MISSING_ACCESS_TOKEN ' + safe_summary(result))
        raise RuntimeError('REGISTER_FAILED ' + safe_summary(result))
    if smsbower_code_limit_seen and str(os.environ.get('PPLUS_MOTHER_BATCH_SKIP_ADD_PASSWORD_ON_SMSBOWER_LIMIT', '1')).strip().lower() not in {'0', 'false', 'no', 'off'}:
        raise RuntimeError('SMSBOWER_CODE_LIMIT_BEFORE_ADD_PASSWORD HTTP 注册阶段 SMSBower mailId 已达到可收验证码次数上限，跳过添加密码以避免必然失败')
    return result


async def run_browser_register_bridge(args, paths):
    """使用真实 Playwright 浏览器执行注册，失败时由 register_openai.js 保存现场截图。"""
    log('步骤1：浏览器注册（真实页面，可保存现场错误截图）。')
    pxy = proxy_url(args)
    log('浏览器注册代理模式: ' + ('proxy(register_proxy)' if pxy else 'direct'))
    node_bin = os.environ.get('NODE_BIN') or os.environ.get('NODE') or 'node'
    result_path = Path(paths['bridge_result'])
    try:
        result_path.unlink(missing_ok=True)
    except Exception:
        pass
    headful = str(
        os.environ.get('PPLUS_MOTHER_BATCH_BROWSER_HEADFUL')
        or os.environ.get('HEADFUL')
        or os.environ.get('BROWSER_HEADFUL')
        or '0'
    ).strip()
    headful_enabled = headful.lower() in {'1', 'true', 'yes', 'on'}
    env = os.environ.copy()
    env.update({
        'NODE_ENV': env.get('NODE_ENV', 'production'),
        'EMAIL_SOURCE': 'pool',
        'POOL_EMAIL_ID': str(int(getattr(args, 'pool_email_id', 0) or -9007199254740991)),
        'POOL_EMAIL': args.email,
        'POOL_EMAIL_PASSWORD': args.code_url,
        'POOL_EMAIL_API_ENABLED': '1',
        'OPENAI_ACCOUNT_PASSWORD': args.password,
        'PPLUS_BROWSER_REGISTER_ACCOUNT_PASSWORD': args.password,
        'PPLUS_REGISTER_ACCOUNT_PASSWORD': args.password,
        'REGISTER_STORAGE_STATE_PATH': str(paths['storage_state']),
        'PPLUS_REGISTER_STORAGE_STATE_PATH': str(paths['storage_state']),
        'REGISTER_SESSION_ARTIFACT_PATH': str(paths['session_artifact']),
        'PPLUS_REGISTER_SESSION_ARTIFACT_PATH': str(paths['session_artifact']),
        'REGISTER_SESSION_ADDON_MODE': '1' if register_session_addon_enabled() else '0',
        'PPLUS_BROWSER_REGISTER_SKIP_SESSION_FETCH_AFTER_REGISTER': '1',
        'PRECREATE_PAYPAL_URL': '0',
        'REQUIRE_PRECREATE_PAYPAL_URL': '0',
        'PPLUS_BROWSER_REGISTER_DB_WRITE': '0',
        'PPLUS_BROWSER_REGISTER_DIAGNOSTIC_DB_WRITE': '0',
        'PPLUS_BROWSER_REGISTER_PASSWORD_BEFORE_EMAIL_OTP': '1',
        'PPLUS_REGISTER_PASSWORD_BEFORE_EMAIL_OTP': '1',
        'BROWSER_REGISTER_RESULT_PATH': str(result_path),
        'HEADFUL': '1' if headful_enabled else '0',
        'DEBUG_PAUSE_ON_ERROR_MS': env.get('DEBUG_PAUSE_ON_ERROR_MS', '0'),
    })
    if pxy:
        env.update({
            'BROWSER_REGISTER_PROXY': pxy,
            'PPLUS_BROWSER_REGISTER_PROXY': pxy,
            'MOTHER_BATCH_REGISTER_PROXY': pxy,
            'OPENAI_HTTP_REGISTER_PROXY_URL': pxy,
            'OAI_HTTP_REGISTER_PROXY_URL': pxy,
        })
    browser_cmd = [
        node_bin,
        str(Path.cwd() / 'mother_browser_register_bridge.js'),
        '--result-path',
        str(result_path),
    ]
    if headful_enabled and not str(env.get('DISPLAY') or '').strip():
        xvfb_bin = shutil.which(str(os.environ.get('XVFB_RUN_BIN') or 'xvfb-run'))
        if xvfb_bin:
            browser_cmd = [xvfb_bin, '-a', '-s', '-screen 0 1365x900x24'] + browser_cmd
            log('浏览器注册有头模式：未检测到 DISPLAY，已通过 xvfb-run 虚拟显示启动。')
        else:
            env['HEADFUL'] = '0'
            headful_enabled = False
            log('浏览器注册有头模式：未检测到 DISPLAY 且 xvfb-run 不存在，已自动降级为 headless 真实浏览器截图模式。')
    proc = await asyncio.create_subprocess_exec(
        *browser_cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        cwd=str(Path.cwd()),
        env=env,
    )
    assert proc.stdout
    public_result = None
    async for raw in proc.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        if line.startswith('__BROWSER_REGISTER_RESULT__'):
            try:
                public_result = json.loads(line[len('__BROWSER_REGISTER_RESULT__'):])
                log('__BROWSER_REGISTER_RESULT__' + json.dumps({
                    'success': public_result.get('success'),
                    'stage': public_result.get('stage'),
                    'errorCode': public_result.get('errorCode'),
                    'message': redact(public_result.get('message')),
                    'email': public_result.get('email'),
                    'storageStatePath': public_result.get('storageStatePath'),
                    'sessionArtifactPath': public_result.get('sessionArtifactPath'),
                    'hasAccessToken': bool(public_result.get('accessToken') and public_result.get('accessToken') != '[REDACTED]'),
                    'passwordSetBeforeEmailOtp': bool(public_result.get('passwordSetBeforeEmailOtp')),
                }, ensure_ascii=False))
            except Exception:
                log('__BROWSER_REGISTER_RESULT__[PARSE_FAILED]')
            continue
        log(line)
    rc = await proc.wait()
    result = load_json(result_path)
    if not isinstance(result, dict) or not result:
        result = public_result if isinstance(public_result, dict) else {}
    result.setdefault('browserRegister', True)
    result.setdefault('storageStatePath', str(paths['storage_state']))
    result.setdefault('sessionArtifactPath', str(paths['session_artifact']))
    result.setdefault('tracePath', '')
    result.setdefault('password', args.password)
    write_json(result_path, result)
    log(f'浏览器注册结果: rc={rc}, success={result.get("success")}, stage={result.get("stage")}')
    if rc != 0 or not result.get('success'):
        raise RuntimeError('BROWSER_REGISTER_FAILED ' + safe_summary(result))
    return result


def browser_register_password_step_status(result):
    if not isinstance(result, dict):
        return {'completed': False, 'detail': 'browser_register_result_missing'}
    completed = bool(
        result.get('passwordSetBeforeEmailOtp')
        or result.get('registerPasswordVerified')
        or (result.get('passwordSetBeforeMfa') and result.get('passwordSetDuringRegistration'))
    )
    return {
        'completed': completed,
        'detail': 'browser_register_password_before_email_otp' if completed else 'browser_register_password_submit_not_observed'
    }


def cf_ares_warmup_enabled():
    # Add password 分支当前最容易卡在 Auth/CF 风控；默认启用预热。
    # 如果运行环境缺少依赖，run_cf_ares_warmup 会记录失败并继续走原 Playwright 流程。
    return str(os.environ.get('PPLUS_CF_ARES_WARMUP', '1') or '').strip().lower() in {'1', 'true', 'yes', 'y', 'on'}


async def run_cf_ares_warmup(args, paths, *, input_state_path=None):
    """在进入 Security/Add password 前用同一代理预热 Cloudflare cookies。"""
    if not cf_ares_warmup_enabled():
        return None
    script = Path.cwd() / 'cf_ares_warmup.py'
    if not script.exists():
        log('CF-Ares 预热脚本不存在，跳过。')
        return None
    source_state = Path(input_state_path or paths.get('storage_state') or '')
    if not source_state.exists():
        log('CF-Ares 预热缺少输入 storageState，跳过。')
        return None
    output_state = Path(paths.get('cf_ares_warmup_state') or source_state)
    result_path = Path(paths.get('cf_ares_warmup_result') or (Path.cwd() / 'logs' / 'mother_batch_register' / f'cf-ares-warmup-{int(time.time())}.json'))
    pxy = proxy_url(args)
    log('CF-Ares 预热：使用当前账号同一代理打开 chatgpt.com，尝试获取/刷新 Cloudflare cookies。')
    nodebug = str(os.environ.get('PPLUS_CF_ARES_DEBUG', '1')).strip().lower() in {'0', 'false', 'no', 'off'}
    cf_python = str(os.environ.get('PPLUS_CF_ARES_PYTHON') or '').strip()
    if not cf_python:
        venv_python = Path.cwd() / '.venv-cf-ares' / 'bin' / 'python'
        cf_python = str(venv_python) if venv_python.exists() else sys.executable
    cmd = [
        cf_python,
        str(script),
        '--url', 'https://chatgpt.com/',
        '--input-storage-state', str(source_state),
        '--output-storage-state', str(output_state),
        '--result-path', str(result_path),
        '--timeout', str(int(float(os.environ.get('PPLUS_CF_ARES_TIMEOUT', '75') or '75'))),
        '--dwell-seconds', str(float(os.environ.get('PPLUS_CF_ARES_DWELL_SECONDS', '8') or '8')),
        '--engine', str(os.environ.get('PPLUS_CF_ARES_ENGINE', 'seleniumbase_uc') or 'seleniumbase_uc'),
    ]
    if pxy:
        cmd += ['--proxy', pxy]
    if str(os.environ.get('PPLUS_CF_ARES_HEADFUL', '1')).strip().lower() in {'1', 'true', 'yes', 'on'}:
        cmd += ['--headful']
    else:
        cmd += ['--headless']
    env = {
        **os.environ,
        'PYTHONUTF8': '1',
        'PYTHONIOENCODING': 'utf-8',
        'LANG': os.environ.get('LANG', 'C.UTF-8'),
    }
    if not env.get('PPLUS_CF_ARES_PATH'):
        local_cf_ares_src = Path.cwd() / '.cf-ares-src'
        if local_cf_ares_src.exists():
            env['PPLUS_CF_ARES_PATH'] = str(local_cf_ares_src)
    if env.get('BROWSER_VIEW_DISPLAY') and not env.get('DISPLAY'):
        env['DISPLAY'] = env.get('BROWSER_VIEW_DISPLAY') or ':99'
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd=str(Path.cwd()), env=env)
    assert proc.stdout
    public_result = None
    async for raw in proc.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        if line.startswith('__CF_ARES_WARMUP_RESULT__'):
            try:
                public_result = json.loads(line[len('__CF_ARES_WARMUP_RESULT__'):])
            except Exception:
                public_result = {'success': False, 'error': 'parse_failed'}
            continue
        if not nodebug:
            log('[CF-Ares] ' + redact(line))
    rc = await proc.wait()
    result = load_json(result_path)
    if not isinstance(result, dict) or not result:
        result = public_result if isinstance(public_result, dict) else {'success': False, 'error': f'cf_ares_exit_{rc}'}
    log('CF-Ares 预热结果: ' + json.dumps({
        'success': bool(result.get('success')),
        'exitIp': result.get('exitIp') or '',
        'cfCookieNames': result.get('cfCookieNames') or [],
        'mergedCookieNames': result.get('mergedCookieNames') or [],
        'challengeStillVisible': bool(result.get('challengeStillVisible')),
        'error': redact(result.get('error') or ''),
        'hasUserAgent': bool(result.get('userAgent')),
        'state': str(output_state),
        'result': str(result_path),
    }, ensure_ascii=False))
    if result.get('userAgent'):
        setattr(args, 'cf_ares_user_agent', str(result.get('userAgent') or ''))
    use_partial = str(os.environ.get('PPLUS_CF_ARES_USE_PARTIAL_COOKIES', '1') or '').strip().lower() not in {'0', 'false', 'no', 'off'}
    usable_partial = (
        use_partial
        and output_state.exists()
        and bool(result.get('mergedCookieNames') or result.get('cfCookieNames'))
        and not bool(result.get('challengeStillVisible'))
    )
    if (result.get('success') or usable_partial) and output_state.exists():
        paths['storage_state'] = output_state
        paths['cf_ares_effective_state'] = output_state
        if usable_partial and not result.get('success'):
            paths['cf_ares_partial_state'] = output_state
        return result
    return result


def prefer_http_tool_paths():
    """Put configured HTTP toolcore before the bundled fallback on sys.path."""
    bundled_root = Path.cwd() / 'docker' / 'http_auth_tool'
    configured_root = Path(str(os.environ.get('HTTP_REGISTER_TOOL_ROOT') or '').strip() or bundled_root)
    roots = []
    for root in (bundled_root, configured_root):
        root = Path(root)
        if root not in roots:
            roots.append(root)
    # insert fallback first, configured last so configured ends up with highest precedence
    for root in roots:
        for path in (root, root / '_toolcore'):
            text = str(path)
            if text in sys.path:
                try:
                    sys.path.remove(text)
                except ValueError:
                    pass
            sys.path.insert(0, text)


async def run_recent_login(args, paths):
    log('密码登录刷新：recent-auth 登录。')
    prefer_http_tool_paths()
    import _toolcore.chatgpt_login_http as login_mod
    from _toolcore.chatgpt_login_http import ChatGptHttpLoginProfile, ChatGptHttpLoginConfig, run_chatgpt_http_login

    def poller(*, email, otp_timeout_sec, otp_interval_sec, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, blocked_codes, not_before_ts, log, loop):
        print('密码登录需要邮箱验证码，正在通过取码 URL 自动获取。', flush=True)
        return fetch_email_code(args.code_url, blocked=blocked_codes, timeout=float(otp_timeout_sec or args.otp_timeout_seconds), interval=float(otp_interval_sec or args.otp_interval_seconds), not_before_ts=not_before_ts)

    login_mod._poll_imap_code_sync = poller
    os.environ.pop('PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY', None)
    os.environ['AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK'] = '0'
    os.environ['AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE'] = os.environ.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE') or 'chrome136'
    pxy = proxy_url(args)
    res = await run_chatgpt_http_login(
        profile=ChatGptHttpLoginProfile(email=args.email, password=args.password),
        config=ChatGptHttpLoginConfig(
            timeoutSeconds=args.timeout_seconds,
            traceEnabled=True,
            tracePath=str(paths['recent_trace']),
            storageStatePath=str(paths['recent_state']),
            proxyUrl=pxy,
            useManagedMailOtp=False,
            useImapOtp=True,
            otpTimeoutSeconds=args.otp_timeout_seconds,
            otpIntervalSeconds=args.otp_interval_seconds,
            imapUser=args.email,
            imapPass='code-url',
        ),
        logInfo=lambda m: print(redact(m), flush=True),
        logWarn=lambda m: print(redact(m), flush=True),
        logError=lambda m: print(redact(m), flush=True),
    )
    log('密码登录结果: ' + json.dumps({
        'success': res.success,
        'stage': res.stage,
        'errorCode': res.errorCode,
        'message': redact(res.message),
        'state': str(paths['recent_state']),
        'trace': str(paths['recent_trace']),
    }, ensure_ascii=False))
    if not res.success:
        raise RuntimeError('RECENT_LOGIN_FAILED ' + redact(res.message))
    details = res.details if isinstance(getattr(res, 'details', None), dict) else {}
    password_step = get_password_login_step_status(paths['recent_trace'])
    password_verified = bool(details.get('passwordVerified')) or bool(password_step.get('success'))
    log('密码登录密码步骤核验: ' + json.dumps({
        'passwordVerified': password_verified,
        'passwordStepSeen': bool(details.get('passwordStepSeen')) or bool(password_step.get('seen')),
        'passwordlessEmailOtpSeen': bool(details.get('passwordlessEmailOtpSeen')),
        'detail': password_step.get('detail') or '',
    }, ensure_ascii=False))
    if not password_verified:
        raise RuntimeError('RECENT_LOGIN_PASSWORD_NOT_VERIFIED ' + str(password_step.get('detail') or 'password_verify_not_observed'))
    return load_json(paths['recent_state'])


def is_add_password_proxy_timeout_error(text):
    value = str(text or '').lower()
    return 'add_password_proxy_timeout' in value or 'add_password_timeout' in value or (
        'operation timed out' in value
        and ('add_password' in value or '添加密码' in value or 'reset-password/new-password' in value)
    )


def is_existing_password_without_current_error(text):
    value = str(text or '').lower()
    return 'existing_password_current_password_missing' in value


def is_add_password_cf_challenge_error(text):
    """识别添加密码/新环境重登阶段遇到的 Cloudflare/安全验证。"""
    value = str(text or '').lower()
    return any(marker in value for marker in (
        'add_password_challenge_blocked',
        'http_auth_challenge_blocked',
        'challenge_blocked',
        'cloudflare',
        '__cf_chl',
        'cf_chl',
        'challenge-error-text',
        'enable javascript and cookies',
        'enable javascript and cookies to continue',
        'just a moment',
        'verification successful. waiting for chatgpt.com to respond',
        'cf验证',
        '安全验证页面',
        '安全验证',
    ))


def add_password_cf_limit():
    try:
        value = int(os.environ.get('PPLUS_ADD_PASSWORD_CF_RELOGIN_LIMIT', '3') or '3')
    except Exception:
        value = 3
    return max(1, min(10, value))


def random_desktop_user_agent():
    """为 CF 后的新浏览器环境准备一个常见桌面 UA，避免复用同一指纹。"""
    major = random.choice([136, 137, 138, 139])
    build = random.randrange(6600, 7300)
    patch = random.randrange(20, 180)
    templates = [
        f'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.{build}.{patch} Safari/537.36',
        f'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.{build}.{patch} Safari/537.36',
        f'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.{build}.{patch} Safari/537.36',
    ]
    return random.choice(templates)


def account_safe_name(email):
    return re.sub(r'[^A-Za-z0-9_.@+-]+', '_', str(email or '').strip().lower() or 'account')


def rotate_add_password_artifact_paths(args, paths, *, label='retry'):
    """每次重试写入独立结果/state，避免复用上一次失败产物。"""
    manual_dir = Path(paths.get('password_set_result') or (Path.cwd() / 'logs' / 'mother_batch_register' / 'password-set.json')).parent
    safe_email = account_safe_name(args.email)
    stamp = f'{int(time.time() * 1000)}_{random.randrange(36**6):06x}'
    clean_label = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(label or 'retry'))
    paths['password_set_config'] = manual_dir / f'password-set-{safe_email}-{clean_label}-{stamp}.config.json'
    paths['password_set_result'] = manual_dir / f'password-set-{safe_email}-{clean_label}-{stamp}.json'
    paths['password_set_state'] = manual_dir / f'password-set-{safe_email}-{clean_label}-{stamp}.state.json'
    for key in ('password_set_config', 'password_set_result', 'password_set_state'):
        try:
            Path(paths[key]).parent.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass


def build_passwordless_login_paths(args, paths, *, label='passwordless'):
    """为同账号新环境 OTP/passwordless 登录生成全新的 state/trace/result 路径。"""
    base = Path.cwd()
    safe_email = account_safe_name(args.email)
    stamp = f'{int(time.time() * 1000)}_{random.randrange(36**6):06x}'
    clean_label = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(label or 'passwordless'))
    out = dict(paths)
    out.update({
        'storage_state': base / 'logs' / 'http_register' / 'state' / f'{safe_email}.{clean_label}.{stamp}.json',
        'trace': base / 'logs' / 'http_register' / 'trace' / f'{safe_email}_{clean_label}_{stamp}.jsonl',
        'bridge_result': base / 'logs' / 'http_register' / 'result' / f'{safe_email}_{clean_label}_{stamp}.json',
        'session_artifact': base / 'product_files' / 'session' / f'{safe_email}.{clean_label}.{stamp}.json',
    })
    for key in ('storage_state', 'trace', 'bridge_result', 'session_artifact'):
        try:
            Path(out[key]).parent.mkdir(parents=True, exist_ok=True)
            Path(out[key]).unlink(missing_ok=True)
        except Exception:
            pass
    return out


def register_session_addon_enabled():
    raw = os.environ.get('REGISTER_SESSION_ADDON_MODE')
    if raw is None or str(raw).strip() == '':
        raw = os.environ.get('PPLUS_DEFAULT_REGISTER_SESSION_ADDON_MODE')
    return str(raw if raw is not None else '0').strip().lower() in {'1', 'true', 'yes', 'on'}


def password_required_clean_retry_enabled():
    return str(os.environ.get('PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY', '1') or '').strip().lower() not in {
        '0', 'false', 'no', 'off'
    }


def password_required_clean_retry_max_attempts():
    try:
        value = int(str(os.environ.get('PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_MAX_ATTEMPTS', '1') or '1').strip())
    except Exception:
        value = 1
    return max(0, min(3, value))


def password_required_clean_retry_new_proxy_enabled():
    return str(os.environ.get('PPLUS_REGISTER_PASSWORD_REQUIRED_CLEAN_RETRY_NEW_PROXY', '1') or '').strip().lower() not in {
        '0', 'false', 'no', 'off'
    }


def password_required_otp_diagnosis_enabled():
    return str(os.environ.get('PPLUS_REGISTER_PASSWORD_REQUIRED_OTP_DIAGNOSIS', '1') or '').strip().lower() not in {
        '0', 'false', 'no', 'off'
    }


def trace_text_for_classification(trace_path, limit=200000):
    try:
        return Path(trace_path).read_text(encoding='utf-8', errors='replace')[-int(limit):]
    except Exception:
        return ''


def classify_password_required_otp_diagnosis(diag_result, trace_path=''):
    if not isinstance(diag_result, dict):
        return 'unknown'
    details = diag_result.get('details') if isinstance(diag_result.get('details'), dict) else {}
    merged = '\n'.join([
        str(diag_result.get('success') or ''),
        str(diag_result.get('stage') or ''),
        str(diag_result.get('errorCode') or ''),
        str(diag_result.get('message') or ''),
        json.dumps(details, ensure_ascii=False, default=str),
        trace_text_for_classification(trace_path),
    ]).lower()
    if bool(diag_result.get('success')):
        return 'login_success_existing_account'
    if (
        'passwordless_login_reached_register_flow' in merged
        or 'passwordlessafterotpregisterflow' in merged
        or 'http_login_passwordless_reached_register_flow' in merged
        or 'about_you_after_email_otp' in merged
        or 'about-you' in merged
        or '/create-account' in merged
        or 'create_account' in merged
        or 'signup' in merged
        or 'sign-up' in merged
    ):
        return 'register_flow_unable_to_set_password'
    if 'passwordless_not_available' in merged or '当前登录页未开放邮箱验证码登录' in merged:
        return 'passwordless_not_available'
    return 'unknown'


async def run_passwordless_login_diagnosis(args, paths, *, label='password-required-otp-diagnose'):
    """用全新环境走一次纯验证码登录，用于判断邮箱是已注册账号还是进入注册流程。"""
    diag_paths = build_passwordless_login_paths(args, paths, label=label)
    pxy = proxy_url(args)
    log('验证码登录诊断：使用全新 storage_state/trace 走纯 OTP 登录' + ('（proxy=yes）' if pxy else '（direct）') + '。')
    env = os.environ.copy()
    save_register_session = register_session_addon_enabled()
    env.update({
        'PYTHONUTF8': '1',
        'PYTHONIOENCODING': 'utf-8',
        'LANG': env.get('LANG', 'C.UTF-8'),
        'HTTP_REGISTER_TOOL_ROOT': env.get('HTTP_REGISTER_TOOL_ROOT', str(Path.cwd() / 'docker' / 'http_auth_tool')),
        'PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS': str(args.timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS': str(args.otp_timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS': str(args.otp_interval_seconds),
        'AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE': env.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136',
        'PPLUS_HTTP_REGISTER_ALLOW_PASSWORDLESS_LOGIN': '1',
        'PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY': '1',
        'AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK': '1',
        'REGISTER_SESSION_ADDON_MODE': '1' if save_register_session else '0',
        'PPLUS_DEFAULT_REGISTER_SESSION_ADDON_MODE': '1' if save_register_session else '0',
        'PPLUS_HTTP_REGISTER_SKIP_SESSION_FETCH': '0' if save_register_session else '1',
        'PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS': env.get('PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS', '4') if save_register_session else '0',
        'OPENAI_HTTP_REGISTER_PROXY_URL': pxy,
        'OAI_HTTP_REGISTER_PROXY_URL': pxy,
        'MOTHER_BATCH_REGISTER_PROXY': pxy,
    })
    bridge_args = [
        sys.executable, str(Path.cwd() / 'http_register_bridge.py'),
        '--flow', 'login',
        '--email', args.email,
        '--email-api-url', args.code_url,
        '--storage-state-path', str(diag_paths['storage_state']),
        '--trace-path', str(diag_paths['trace']),
        '--result-path', str(diag_paths['bridge_result']),
        '--session-artifact-path', str(diag_paths['session_artifact']),
        '--timeout-seconds', str(args.timeout_seconds),
        '--otp-timeout-seconds', str(args.otp_timeout_seconds),
        '--otp-interval-seconds', str(args.otp_interval_seconds),
    ]
    if save_register_session:
        bridge_args += ['--save-session']
    else:
        bridge_args += ['--skip-session-fetch']
    if pxy:
        bridge_args += ['--proxy', pxy]
    proc = await asyncio.create_subprocess_exec(*bridge_args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
    assert proc.stdout
    async for raw in proc.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        if line.startswith('__HTTP_REGISTER_RESULT__'):
            try:
                data = json.loads(line[len('__HTTP_REGISTER_RESULT__'):])
                log('__HTTP_OTP_LOGIN_DIAGNOSIS_RESULT__' + json.dumps({
                    'success': data.get('success'),
                    'stage': data.get('stage'),
                    'errorCode': data.get('errorCode'),
                    'message': redact(data.get('message')),
                    'email': data.get('email'),
                    'storageStatePath': data.get('storageStatePath'),
                    'tracePath': data.get('tracePath'),
                    'hasAccessToken': bool(data.get('accessToken')),
                }, ensure_ascii=False))
            except Exception:
                log('__HTTP_OTP_LOGIN_DIAGNOSIS_RESULT__[REDACTED]')
        else:
            log(line)
    rc = await proc.wait()
    diag_result = load_json(diag_paths['bridge_result'])
    diag_result['otpDiagnosisRc'] = rc
    diag_result['otpDiagnosisStorageStatePath'] = str(diag_paths['storage_state'])
    diag_result['otpDiagnosisTracePath'] = str(diag_paths['trace'])
    diag_result['otpDiagnosisResultPath'] = str(diag_paths['bridge_result'])
    diag_result['otpDiagnosisSessionArtifactPath'] = str(diag_paths['session_artifact'])
    classification = classify_password_required_otp_diagnosis(diag_result, diag_paths['trace'])
    diag_result['otpDiagnosisClassification'] = classification
    write_json(diag_paths['bridge_result'], diag_result)
    log(f'验证码登录诊断完成: rc={rc}, success={diag_result.get("success")}, classification={classification}')
    return diag_result


async def run_password_registration_with_clean_retry(args, paths, result=None):
    """密码注册遇到 password-before-email-OTP 强制失败时，不再重试注册；改用 OTP 登录诊断账号状态。"""
    first_result = await run_register_bridge(
        args,
        paths,
        password_before_email_otp=True,
        return_password_required_failure=True,
    )
    if first_result.get('success') or not is_register_password_before_otp_required_result(first_result):
        return first_result

    first_trace = str(paths.get('trace') or '')
    first_state = str(paths.get('storage_state') or '')
    first_result_path = str(paths.get('bridge_result') or '')
    first_session_artifact = str(paths.get('session_artifact') or '')

    if isinstance(result, dict):
        result['passwordRequiredOtpDiagnosisAttempted'] = True
        result['passwordRequiredOtpDiagnosisFirstTracePath'] = first_trace
        result['passwordRequiredOtpDiagnosisFirstStorageStatePath'] = first_state
        result['passwordRequiredOtpDiagnosisFirstResultPath'] = first_result_path
        result['passwordRequiredOtpDiagnosisFirstSessionArtifactPath'] = first_session_artifact
        result['passwordRequiredOtpDiagnosisFirstResult'] = first_result
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)

    if not password_required_otp_diagnosis_enabled():
        raise RuntimeError('REGISTER_PASSWORD_BEFORE_EMAIL_OTP_FAILED ' + safe_summary(first_result))

    log('遇到“必须在邮箱验证码前选择使用密码继续并完成密码设置”；按新策略不换 IP/不重跑注册，改用验证码登录诊断该邮箱状态。')
    diag_result = await run_passwordless_login_diagnosis(args, paths)
    classification = str(diag_result.get('otpDiagnosisClassification') or '').strip()
    if isinstance(result, dict):
        result['passwordRequiredOtpDiagnosisResult'] = diag_result
        result['passwordRequiredOtpDiagnosis'] = classification
        result['passwordRequiredOtpDiagnosisTracePath'] = str(diag_result.get('otpDiagnosisTracePath') or '')
        result['passwordRequiredOtpDiagnosisResultPath'] = str(diag_result.get('otpDiagnosisResultPath') or '')
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)

    if classification == 'login_success_existing_account':
        existing = dict(first_result or {})
        diag_state = str(diag_result.get('storageStatePath') or diag_result.get('otpDiagnosisStorageStatePath') or first_state)
        diag_trace = str(diag_result.get('tracePath') or diag_result.get('otpDiagnosisTracePath') or first_trace)
        diag_session_artifact = str(diag_result.get('sessionArtifactPath') or diag_result.get('otpDiagnosisSessionArtifactPath') or first_session_artifact)
        existing.update({
            'success': True,
            'stage': 'password_required_otp_diagnosis',
            'errorCode': '',
            'message': '验证码登录诊断成功：该邮箱可直接 OTP 登录，判定为已注册账号并下放仅注册号池，不按注册失败处理。',
            'failureCategory': '',
            'passwordRequiredOtpDiagnosis': classification,
            'passwordRequiredOtpDiagnosisResult': diag_result,
            'registerOnly': True,
            'registrationOnly': True,
            'registrationCompleted': True,
            'partialSuccessCode': 'otp_login_existing_account_registered_only',
            'registerOnlyReason': 'otp_login_existing_account',
            'password': '',
            'attemptedPassword': args.password,
            'mfaSkipped': True,
            'mfaSkippedByOtpLoginExistingAccount': True,
            'freshLoginVerified': False,
            'usageLimitType': 'register_only',
            'usageLimitMarked': False,
            'tracePath': diag_trace,
            'otpOnlyTracePath': diag_trace,
            'storageStatePath': diag_state,
            'sessionArtifactPath': diag_session_artifact,
        })
        write_json(paths['bridge_result'], existing)
        if isinstance(result, dict):
            result.update({
                'stage': existing['stage'],
                'errorCode': existing['errorCode'],
                'message': existing['message'],
                'failureCategory': existing['failureCategory'],
                'passwordRequiredOtpDiagnosis': classification,
                'registerOnly': True,
                'registrationOnly': True,
                'registrationCompleted': True,
                'partialSuccessCode': existing['partialSuccessCode'],
                'registerOnlyReason': existing['registerOnlyReason'],
                'password': '',
                'attemptedPassword': args.password,
                'tracePath': diag_trace,
                'otpOnlyTracePath': diag_trace,
                'storageStatePath': diag_state,
                'sessionArtifactPath': diag_session_artifact,
                'savedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            })
            write_json(args.result_path, result)
        log('验证码登录诊断成功：账号已存在且可 OTP 登录；返回“仅注册/已注册”结果，不计入失败。')
        return existing

    unable = dict(first_result or {})
    unable.update({
        'success': False,
        'stage': 'password_required_otp_diagnosis',
        'errorCode': 'password_before_email_otp_unable_to_set_password',
        'message': '验证码登录诊断未直接登录成功；若 OTP 后进入注册资料/创建账号流程，则判定为无法在注册阶段设置密码的失败。',
        'failureCategory': 'password_before_email_otp_unable_to_set_password',
        'passwordRequiredOtpDiagnosis': classification or 'unknown',
        'passwordRequiredOtpDiagnosisResult': diag_result,
        'tracePath': first_trace,
        'storageStatePath': first_state,
        'sessionArtifactPath': first_session_artifact,
    })
    if classification == 'register_flow_unable_to_set_password':
        unable['message'] = '验证码登录诊断进入注册资料/创建账号流程：判定为无法在 OTP 前设置密码的失败。'
    elif classification == 'passwordless_not_available':
        unable['message'] = '验证码登录诊断不可用：当前登录页未开放邮箱验证码登录，保持无法设置密码失败分类。'
    write_json(paths['bridge_result'], unable)
    if isinstance(result, dict):
        result.update({
            'stage': unable['stage'],
            'errorCode': unable['errorCode'],
            'message': unable['message'],
            'failureCategory': unable['failureCategory'],
            'passwordRequiredOtpDiagnosis': unable['passwordRequiredOtpDiagnosis'],
            'savedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        })
        write_json(args.result_path, result)
    raise RuntimeError('REGISTER_PASSWORD_BEFORE_EMAIL_OTP_UNABLE_TO_SET_PASSWORD ' + safe_summary(unable))


async def run_passwordless_login_new_environment(args, paths, *, label='passwordless', reason=''):
    """丢弃当前浏览器/storage 环境，通过邮箱 OTP 重新登录同一账号。"""
    login_paths = build_passwordless_login_paths(args, paths, label=label)
    reason_text = str(reason or '').strip()
    log('新环境重登：使用全新 storage_state/trace，通过邮箱 OTP 重新登录当前账号' + (f'（{reason_text[:180]}）' if reason_text else '') + '。')
    result = await run_register_bridge(args, login_paths, password_before_email_otp=False)
    mark_email_codes_from_result(result, 'passwordless_new_environment_login')
    if not bool(result.get('success')):
        raise RuntimeError('PASSWORDLESS_NEW_ENV_LOGIN_FAILED ' + safe_summary(result))
    paths['storage_state'] = login_paths['storage_state']
    paths['trace'] = login_paths['trace']
    paths['bridge_result'] = login_paths['bridge_result']
    paths['session_artifact'] = login_paths['session_artifact']
    paths['passwordless_relogin_state'] = login_paths['storage_state']
    paths['passwordless_relogin_trace'] = login_paths['trace']
    paths['passwordless_relogin_result'] = login_paths['bridge_result']
    if str(os.environ.get('PPLUS_ADD_PASSWORD_CF_RELOGIN_RANDOM_UA', '1') or '').strip().lower() not in {'0', 'false', 'no', 'off'}:
        setattr(args, 'cf_ares_user_agent', random_desktop_user_agent())
        log('新环境重登完成：后续添加密码将使用新的浏览器上下文和随机桌面 UA。')
    else:
        log('新环境重登完成：后续添加密码将使用新的浏览器上下文。')
    return result


async def verify_password_after_add_password_timeout(args, paths, last_error):
    """添加密码提交后遇到 Operation timed out 时，先验证密码是否其实已经生效。

    这类超时发生在密码提交后的 reset-password/new-password 页面。之前直接抛
    ADD_PASSWORD_PROXY_TIMEOUT 给 server，会触发换代理后从 HTTP 注册重跑同一邮箱，
    导致 SMSBower mailId 很快达到收码上限。这里先用目标密码做一次登录验证：
    - 登录成功：说明密码已设置，直接用 recent_state 继续 MFA；
    - 登录失败：把错误归类为添加密码未确认，交给邮箱冷却，不再重跑 HTTP 注册。
    """
    if not is_add_password_proxy_timeout_error(last_error):
        return None
    log('添加密码提交后出现代理/页面超时，先验证目标密码是否已实际生效，避免同邮箱重新 HTTP 注册耗尽 SMSBower 验证码。')
    try:
        state = await run_recent_login(args, paths)
        token = dig_token(state)
        if not token:
            refreshed = await session_token_from_state(paths['recent_state'], proxy_url(args))
            if refreshed:
                if not isinstance(state, dict):
                    state = {}
                state['_pplus_accessToken'] = refreshed
                write_json(paths['recent_state'], state)
                token = refreshed
        if token:
            log('添加密码超时后密码登录验证成功：判定密码已设置，继续 MFA。')
            return {
                'success': True,
                'alreadySet': False,
                'storageStatePath': str(paths['recent_state']),
                'verifiedByPasswordLoginAfterTimeout': True,
                'originalError': str(last_error or '')[:500],
            }
        log('添加密码超时后密码登录未拿到 accessToken，不能判定密码已设置。')
    except Exception as error:
        log('添加密码超时后密码登录验证失败: ' + redact(error))
        try:
            password_step = get_password_login_step_status(paths['recent_trace'])
            if password_step.get('success'):
                fallback_state = paths.get('password_set_state') or paths.get('storage_state')
                log('添加密码超时后 recent-login 虽未完成登录态，但已观察到目标密码校验 200；判定密码已设置，沿用当前登录态继续 MFA。')
                return {
                    'success': True,
                    'alreadySet': False,
                    'storageStatePath': str(fallback_state),
                    'verifiedByPasswordLoginAfterTimeout': True,
                    'passwordVerifyObservedWithoutToken': True,
                    'originalError': str(last_error or '')[:500],
                }
        except Exception as parse_error:
            log('解析 recent-login 密码校验 trace 失败: ' + redact(parse_error))
    return None


async def verify_existing_target_password(args, paths, last_error):
    """Security 已显示 Password ****** 但没有 currentPassword 时，用目标密码登录核验。

    新版注册/添加密码链路有时在 UI 结果落地前页面就显示已有密码；此时不能盲目标记成功，
    但如果全新密码登录能拿到 accessToken，就可以确认保存的 12 位随机密码就是当前密码。
    """
    if not is_existing_password_without_current_error(last_error):
        return None
    log('Security 页面显示已有密码但缺少 currentPassword，改用目标密码做一次 fresh recent-auth 验证。')
    try:
        state = await run_recent_login(args, paths)
        token = dig_token(state)
        if not token:
            refreshed = await session_token_from_state(paths['recent_state'], proxy_url(args))
            if refreshed:
                if not isinstance(state, dict):
                    state = {}
                state['_pplus_accessToken'] = refreshed
                write_json(paths['recent_state'], state)
                token = refreshed
        if token:
            log('目标密码登录验证成功：判定该账号已存在目标密码，继续 MFA。')
            return {
                'success': True,
                'alreadySet': True,
                'storageStatePath': str(paths['recent_state']),
                'verifiedByPasswordLoginExistingPassword': True,
                'originalError': str(last_error or '')[:500],
            }
    except Exception as error:
        log('目标密码登录验证失败，不能判定已有密码属于本轮目标密码: ' + redact(error))
    return None


async def run_security_add_password(args, paths):
    log('步骤2：打开 Security 页面设置 12 位随机字母数字密码。')
    node_bin = os.environ.get('NODE_BIN') or os.environ.get('NODE') or 'node'
    try:
        max_attempts = int(os.environ.get('PPLUS_ADD_PASSWORD_NORMAL_RETRY_LIMIT', '3') or '3')
    except Exception:
        max_attempts = 3
    max_attempts = max(1, min(8, max_attempts))
    cf_limit = add_password_cf_limit()
    last_error = ''
    final = None
    normal_attempt = 0
    cf_count = 0
    total_runs = 0

    while normal_attempt < max_attempts:
        normal_attempt += 1
        total_runs += 1
        if total_runs > 1:
            if cf_count:
                log(f'添加密码：已换新环境，继续原流程第 {normal_attempt}/{max_attempts} 次（CF {cf_count}/{cf_limit}）。')
            else:
                log(f'添加密码页面未稳定打开，使用同一登录态重试第 {normal_attempt}/{max_attempts} 次。')
            await asyncio.sleep(4)
        if total_runs > 1:
            rotate_add_password_artifact_paths(args, paths, label=f'cf{cf_count}-try{normal_attempt}')
        try:
            Path(paths['password_set_result']).unlink(missing_ok=True)
        except Exception:
            pass
        config = {
            'email': args.email,
            'password': args.password,
            'currentPassword': str(getattr(args, 'current_password', '') or ''),
            'codeUrl': args.code_url,
            'mfaTotpSecret': str(getattr(args, 'mfa_secret', '') or ''),
            'inputStorageStatePath': str(paths['storage_state']),
            'outputStorageStatePath': str(paths['password_set_state']),
            'resultPath': str(paths['password_set_result']),
            'timeoutMs': int(float(args.password_set_timeout_seconds or 420) * 1000),
            'otpTimeoutMs': int(float(args.otp_timeout_seconds or 180) * 1000),
            'otpIntervalMs': int(float(args.otp_interval_seconds or 2) * 1000),
            'proxyUrl': proxy_url(args),
        }
        if str(getattr(args, 'cf_ares_user_agent', '') or '').strip():
            config['userAgent'] = str(getattr(args, 'cf_ares_user_agent', '') or '').strip()
        write_json(paths['password_set_config'], config)
        proc = await asyncio.create_subprocess_exec(
            node_bin,
            str(Path.cwd() / 'chatgpt_security_password.js'),
            '--config',
            str(paths['password_set_config']),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(Path.cwd()),
            env={
                **os.environ,
                'NODE_ENV': os.environ.get('NODE_ENV', 'production'),
                # Add password 页面容易触发 Cloudflare；容器已提供 Browser View/Xvfb 时优先 headful。
                # 若无可用 DISPLAY，chatgpt_security_password.js 会自动回退 headless。
                'HEADFUL': os.environ.get(
                    'PPLUS_MOTHER_BATCH_ADD_PASSWORD_HEADFUL',
                    '1' if (os.environ.get('DISPLAY') or os.environ.get('BROWSER_VIEW_DISPLAY')) else '0',
                ),
            },
        )
        final = None
        assert proc.stdout
        async for raw in proc.stdout:
            line = raw.decode('utf-8', 'replace').rstrip('\n')
            if line.startswith('__PPLUS_PASSWORD_SET_RESULT__'):
                try:
                    final = json.loads(line[len('__PPLUS_PASSWORD_SET_RESULT__'):])
                except Exception:
                    final = {'success': False, 'error': 'password_set_result_parse_failed'}
                continue
            log('[添加密码] ' + line)
        rc = await proc.wait()
        if final is None:
            final = load_json(paths['password_set_result'])
        mark_email_codes_from_result(final, 'add_password')
        last_error = redact(final.get('error') or f'node_exit_{rc}')
        log('添加密码结果: ' + json.dumps({
            'success': bool(final.get('success')),
            'alreadySet': bool(final.get('alreadySet')),
            'error': last_error,
            'state': final.get('storageStatePath') or str(paths['password_set_state']),
            'usedEmailCodeCount': len(final.get('usedEmailCodes') or []),
            'attempt': normal_attempt,
            'run': total_runs,
            'cfCount': cf_count,
        }, ensure_ascii=False))
        if rc == 0 and final.get('success'):
            effective_state = Path(final.get('storageStatePath') or paths['password_set_state'])
            paths['password_effective_state'] = effective_state
            paths['mfa_base_state'] = effective_state
            paths['recent_state'] = effective_state
            return final

        if is_add_password_cf_challenge_error(last_error):
            cf_count += 1
            if cf_count >= cf_limit:
                raise RuntimeError(f'ADD_PASSWORD_CF_CHALLENGE_FAILED 连续 {cf_count}/{cf_limit} 次遇到 Cloudflare/安全验证，判定失败：{last_error[:900]}')
            log(f'添加密码遇到 Cloudflare/安全验证，第 {cf_count}/{cf_limit} 次；直接换一个全新登录环境重新登录该账号后继续原流程。')
            while cf_count < cf_limit:
                try:
                    await run_passwordless_login_new_environment(
                        args,
                        paths,
                        label=f'cf-relogin-{cf_count}',
                        reason=last_error,
                    )
                    normal_attempt = 0
                    break
                except Exception as relog_error:
                    relog_text = redact(relog_error)
                    last_error = relog_text
                    if is_add_password_cf_challenge_error(relog_text):
                        cf_count += 1
                        if cf_count >= cf_limit:
                            raise RuntimeError(f'ADD_PASSWORD_CF_CHALLENGE_FAILED 连续 {cf_count}/{cf_limit} 次遇到 Cloudflare/安全验证，判定失败：{last_error[:900]}')
                        log(f'新环境重登也遇到 Cloudflare/安全验证，第 {cf_count}/{cf_limit} 次；继续换下一个全新环境。')
                        continue
                    raise RuntimeError('ADD_PASSWORD_CF_RELOGIN_FAILED ' + relog_text[:1200])
            continue

        recovered = await verify_password_after_add_password_timeout(args, paths, last_error)
        if recovered and recovered.get('success'):
            effective_state = Path(recovered.get('storageStatePath') or paths.get('recent_state') or paths.get('password_set_state'))
            paths['password_effective_state'] = effective_state
            paths['mfa_base_state'] = effective_state
            paths['recent_state'] = effective_state
            return recovered
        recovered_existing = await verify_existing_target_password(args, paths, last_error)
        if recovered_existing and recovered_existing.get('success'):
            effective_state = Path(recovered_existing.get('storageStatePath') or paths.get('recent_state') or paths.get('password_set_state'))
            paths['password_effective_state'] = effective_state
            paths['mfa_base_state'] = effective_state
            paths['recent_state'] = effective_state
            return recovered_existing
        if is_add_password_proxy_timeout_error(last_error):
            last_error = 'ADD_PASSWORD_UNCONFIRMED_AFTER_TIMEOUT ' + str(last_error or '')[:900]
            break
        retryable = re.search(r'ADD_PASSWORD_BUTTON_NOT_FOUND|NOT_LOGGED_IN_ON_SECURITY_PAGE|Security 页面可见文本未命中|target closed|browser has been closed', last_error, re.I)
        if not retryable:
            break
    raise RuntimeError('ADD_PASSWORD_FAILED ' + last_error)


async def run_fresh_mfa_login(args, paths, mfa_secret):
    """使用全新登录态验证：注册阶段保存的密码 + 当前 MFA secret 必须能真实登录。"""
    log('可选 MFA：全新登录态验证随机密码 + MFA。')
    secret = str(mfa_secret or '').strip()
    if not secret:
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED missing_mfa_secret')
    prefer_http_tool_paths()
    import _toolcore.chatgpt_login_http as login_mod
    from _toolcore.chatgpt_login_http import ChatGptHttpLoginProfile, ChatGptHttpLoginConfig, run_chatgpt_http_login

    def poller(*, email, otp_timeout_sec, otp_interval_sec, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, blocked_codes, not_before_ts, log, loop):
        print('全新登录验证需要邮箱验证码，正在通过取码 URL 自动获取。', flush=True)
        return fetch_email_code(args.code_url, blocked=blocked_codes, timeout=float(otp_timeout_sec or args.otp_timeout_seconds), interval=float(otp_interval_sec or args.otp_interval_seconds), not_before_ts=not_before_ts)

    # chatgpt_login_http 已按真实浏览器路径区分：登录前置邮箱 OTP 走邮箱取码，
    # 密码后的 /mfa-challenge 走 /mfa/issue_challenge + /mfa/verify 提交 TOTP。
    mfa_submit_state = {'seen': False, 'success': False}

    login_mod._poll_imap_code_sync = poller
    os.environ.pop('PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY', None)
    os.environ['AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK'] = '0'
    os.environ['AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE'] = os.environ.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE') or 'chrome136'
    pxy = proxy_url(args)
    for key in ('fresh_verify_state', 'fresh_verify_trace'):
        try:
            Path(paths[key]).unlink(missing_ok=True)
        except Exception:
            pass
    res = await run_chatgpt_http_login(
        profile=ChatGptHttpLoginProfile(email=args.email, password=args.password, mfaTotpSecret=secret),
        config=ChatGptHttpLoginConfig(
            timeoutSeconds=args.timeout_seconds,
            traceEnabled=True,
            tracePath=str(paths['fresh_verify_trace']),
            storageStatePath=str(paths['fresh_verify_state']),
            proxyUrl=pxy,
            useManagedMailOtp=False,
            useImapOtp=True,
            otpTimeoutSeconds=args.otp_timeout_seconds,
            otpIntervalSeconds=args.otp_interval_seconds,
            imapUser=args.email,
            imapPass='code-url',
        ),
        logInfo=lambda m: print(redact(m), flush=True),
        logWarn=lambda m: print(redact(m), flush=True),
        logError=lambda m: print(redact(m), flush=True),
    )
    details = res.details if isinstance(getattr(res, 'details', None), dict) else {}
    mfa_submit_state['seen'] = bool(details.get('mfaChallengeSeen'))
    mfa_submit_state['success'] = bool(details.get('mfaChallengePassed'))
    if not mfa_submit_state['success']:
        trace_mfa = get_mfa_login_step_status(paths['fresh_verify_trace'])
        mfa_submit_state['seen'] = mfa_submit_state['seen'] or bool(trace_mfa.get('seen'))
        mfa_submit_state['success'] = mfa_submit_state['success'] or bool(trace_mfa.get('success'))
    log('全新密码+MFA登录验证结果: ' + json.dumps({
        'success': res.success,
        'stage': res.stage,
        'errorCode': res.errorCode,
        'message': redact(res.message),
        'mfaChallengeSeen': bool(mfa_submit_state['seen']),
        'mfaChallengePassed': bool(mfa_submit_state['success']),
        'state': str(paths['fresh_verify_state']),
        'trace': str(paths['fresh_verify_trace']),
    }, ensure_ascii=False))
    if not res.success:
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED ' + redact(res.message))
    password_step = get_password_login_step_status(paths['fresh_verify_trace'])
    password_verified = bool(details.get('passwordVerified')) or bool(password_step.get('success'))
    log('全新登录密码步骤核验: ' + json.dumps({
        'passwordVerified': password_verified,
        'passwordStepSeen': bool(details.get('passwordStepSeen')) or bool(password_step.get('seen')),
        'passwordlessEmailOtpSeen': bool(details.get('passwordlessEmailOtpSeen')),
        'detail': password_step.get('detail') or '',
    }, ensure_ascii=False))
    if not password_verified:
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED password_not_verified ' + str(password_step.get('detail') or 'password_verify_not_observed'))
    if not mfa_submit_state['success']:
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED mfa_challenge_not_verified')
    verified_state = load_json(paths['fresh_verify_state'])
    if not dig_token(verified_state):
        refreshed_token = await session_token_from_state(paths['fresh_verify_state'], pxy)
        if refreshed_token:
            if isinstance(verified_state, dict):
                verified_state['_pplus_accessToken'] = refreshed_token
                write_json(paths['fresh_verify_state'], verified_state)
            else:
                verified_state = {'_pplus_accessToken': refreshed_token}
                write_json(paths['fresh_verify_state'], verified_state)
    if not dig_token(verified_state):
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED no_access_token_after_verify')
    return verified_state


async def api_req(ctx, method, url, token, body=None):
    from _toolcore.codex_oauth import _request_with_context
    headers = {
        'accept': 'application/json',
        'authorization': f'Bearer {token}',
        'origin': 'https://chatgpt.com',
        'referer': 'https://chatgpt.com/',
    }
    body_text = ''
    if body is not None:
        headers['content-type'] = 'application/json'
        body_text = json.dumps(body, separators=(',', ':'))
    payload, status, text, response_url, response_headers = await _request_with_context(
        ctx, method=method, url=url, headers=headers, body_text=body_text, timeout_ms=60000, max_redirects=0
    )
    return {'ok': 200 <= int(status) < 300, 'status': int(status), 'data': payload if payload else text, 'text': text, 'url': response_url, 'headers': response_headers}


async def session_token_from_state(storage_state_path, proxy=''):
    """从当前 ChatGPT storage_state/cookies 刷新出可用 accessToken。"""
    prefer_http_tool_paths()
    from _toolcore.codex_oauth import _build_http_provider_request_context, _request_with_context
    ctx = _build_http_provider_request_context(
        storage_state_path=str(storage_state_path),
        proxy_url=proxy,
        impersonate=os.environ.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136',
    )
    try:
        payload, status, text, response_url, response_headers = await _request_with_context(
            ctx,
            method='GET',
            url='https://chatgpt.com/api/auth/session',
            headers={
                'accept': 'application/json',
                'referer': 'https://chatgpt.com/',
                'origin': 'https://chatgpt.com',
            },
            body_text='',
            timeout_ms=60000,
            max_redirects=0,
        )
        if 200 <= int(status) < 300:
            token = dig_token(payload if payload else text)
            if token:
                log('已从当前 storage_state 刷新 ChatGPT accessToken。')
                return token
        log(f'刷新 ChatGPT accessToken 失败: {status} {safe_summary(payload if payload else text)}')
        return ''
    finally:
        try:
            await ctx.dispose()
        except Exception:
            pass



async def ensure_recent_login_before_mfa(args, paths, state, result, *, reason='before_mfa'):
    state_path = paths.get('mfa_base_state') or paths.get('recent_state') or paths.get('storage_state') or ''
    pxy = proxy_url(args)
    token = None
    try:
        token = await session_token_from_state(state_path, pxy)
    except Exception as token_error:
        log('MFA 前 session token 检查失败，将改用密码登录刷新 recent-auth: ' + redact(token_error))
    token = token or dig_token(state) or dig_token(load_json(paths.get('session_artifact') or ''))
    if token:
        return state
    log('MFA 前未命中可用 accessToken/recent-auth；注册阶段已跳过 session 获取，现在进入 MFA 阶段，用已设置密码重新登录刷新登录态。')
    refreshed_state = await run_recent_login(args, paths)
    paths['mfa_base_state'] = paths['recent_state']
    result['recentLoginStatePath'] = str(paths['recent_state'])
    result['recentAuthRefreshedBeforeMfa'] = True
    result['recentAuthRefreshReason'] = reason
    result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    write_json(args.result_path, result)
    return refreshed_state


async def enable_mfa(args, paths, state, bridge_result):
    log('可选 MFA：开启 Authenticator app MFA。')
    state_path = paths.get('mfa_base_state') or paths.get('recent_state') or paths.get('storage_state') or ''
    pxy = proxy_url(args)
    token = await session_token_from_state(state_path, pxy)
    token = token or dig_token(state) or dig_token(bridge_result) or dig_token(load_json(paths['session_artifact']))
    if not token:
        raise RuntimeError('NO_ACCESS_TOKEN')
    prefer_http_tool_paths()
    from _toolcore.codex_oauth import _build_http_provider_request_context
    ctx = _build_http_provider_request_context(storage_state_path=str(state_path), proxy_url=pxy, impersonate=os.environ.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136')
    try:
        info = await api_req(ctx, 'GET', 'https://chatgpt.com/backend-api/accounts/mfa_info', token)
        log(f'mfa_info: {info["status"]} {safe_summary(info["data"])}')
        if info['ok'] and isinstance(info['data'], dict) and info['data'].get('mfa_enabled_v2'):
            return {'mfaLink': '', 'mfaSecret': '', 'alreadyEnabled': True, 'accessToken': token}
        enroll = None
        for body in ({'factor_type': 'totp'}, {'factor_type': 'authenticator'}, {'factorType': 'totp'}, {'type': 'totp'}):
            enroll = await api_req(ctx, 'POST', 'https://chatgpt.com/backend-api/accounts/mfa/enroll', token, body)
            log(f'enroll: {json.dumps(body, ensure_ascii=False)} {enroll["status"]} {safe_summary(enroll["data"])}')
            if enroll['ok'] and find_secret(enroll['data']):
                break
            if enroll['status'] not in (400, 422):
                break
        if not enroll or not enroll['ok']:
            raise RuntimeError('ENROLL_FAILED_' + str(enroll['status'] if enroll else 'none') + ' ' + safe_summary(enroll['data'] if enroll else ''))
        found = find_secret(enroll['data'])
        if not found:
            raise RuntimeError('NO_MFA_SECRET ' + safe_summary(enroll['data']))
        sid = find_session_id(enroll['data'])
        log(f'MFA secret 来源={found.get("source")}, 长度={len(found["secret"])}, session_id={"有" if sid else "无"}')
        code, mfa_link = token_from_2fa(found['secret'])
        log('2fa.live 取到 TOTP: ' + code)
        bodies = []
        if sid:
            bodies += [
                {'code': code, 'factor_type': 'totp', 'session_id': sid},
                {'code': code, 'factor_type': 'authenticator', 'session_id': sid},
                {'code': code, 'factorType': 'totp', 'sessionId': sid},
                {'code': code, 'enrollment_session_id': sid, 'factor_type': 'totp'},
            ]
        bodies.append({'code': code, 'factor_type': 'totp'})
        act = None
        for body in bodies:
            logged = dict(body)
            logged['code'] = '[CODE]'
            act = await api_req(ctx, 'POST', 'https://chatgpt.com/backend-api/accounts/mfa/user/activate_enrollment', token, body)
            log(f'activate: {json.dumps(logged, ensure_ascii=False)} {act["status"]} {safe_summary(act["data"])}')
            if act['ok']:
                break
        if not act or not act['ok']:
            raise RuntimeError('ACTIVATE_FAILED_' + str(act['status'] if act else 'none') + ' ' + safe_summary(act['data'] if act else ''))
        verify = await api_req(ctx, 'GET', 'https://chatgpt.com/backend-api/accounts/mfa_info', token)
        log(f'mfa_info_verify: {verify["status"]} {safe_summary(verify["data"])}')
        return {'mfaLink': mfa_link, 'mfaSecret': found['secret'], 'alreadyEnabled': False, 'accessToken': token}
    finally:
        try:
            await ctx.dispose()
        except Exception:
            pass


async def check_codex_usage(args, paths, token):
    log('可选检查：检查 Codex analytics 用量周期。')
    prefer_http_tool_paths()
    from _toolcore.codex_oauth import _build_http_provider_request_context
    ctx = _build_http_provider_request_context(storage_state_path=str(paths.get('fresh_verify_state') or paths['recent_state']), proxy_url=proxy_url(args), impersonate=os.environ.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136')
    try:
        usage = await api_req(ctx, 'GET', 'https://chatgpt.com/backend-api/wham/usage', token)
        log(f'codex_usage: {usage["status"]} {safe_summary(usage["data"])}')
        if not usage['ok'] or not isinstance(usage['data'], dict):
            return {'usageLimitType': 'unknown', 'usageLimitMarked': False, 'usage': usage['data']}
        limit_type = limit_type_from_usage(usage['data'])
        primary = ((usage['data'].get('rate_limit') or {}).get('primary_window') or {})
        used_percent = primary.get('used_percent')
        reset_at = primary.get('reset_at')
        marked = limit_type == 'weekly'
        if marked:
            log('Codex 用量周期为 weekly：需要标记。')
        elif limit_type == 'monthly':
            log('Codex 用量周期为 monthly：按规则无视，不标记。')
        else:
            log('Codex 用量周期未知：不标记。')
        return {
            'usageLimitType': limit_type,
            'usageLimitMarked': marked,
            'usageUsedPercent': used_percent,
            'usageRemainingPercent': None if used_percent is None else max(0, 100 - int(used_percent)),
            'usageResetAt': reset_at,
            'usage': usage['data'],
        }
    finally:
        try:
            await ctx.dispose()
        except Exception:
            pass


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--email', required=True)
    parser.add_argument('--code-url', required=True)
    parser.add_argument('--password', default='')
    parser.add_argument('--pool-email-id', type=int, default=0)
    parser.add_argument('--result-path', required=True)
    parser.add_argument('--timeout-seconds', type=float, default=420)
    parser.add_argument('--password-set-timeout-seconds', type=float, default=420)
    parser.add_argument('--otp-timeout-seconds', type=float, default=180)
    parser.add_argument('--otp-interval-seconds', type=float, default=2)
    parser.add_argument('--proxy', default=os.environ.get('MOTHER_BATCH_REGISTER_PROXY') or os.environ.get('OPENAI_HTTP_REGISTER_PROXY_URL') or os.environ.get('OAI_HTTP_REGISTER_PROXY_URL') or '')
    parser.add_argument('--resume-registered', action='store_true', help='从已创建账号 checkpoint 恢复，跳过重复 HTTP 注册')
    parser.add_argument('--resume-password-known', action='store_true', help='checkpoint 中已有已验证/已设置的当前密码')
    parser.add_argument('--mfa-link', default='', help='checkpoint 中已保存的 MFA 链接')
    parser.add_argument('--enable-mfa', action='store_true', help='注册完成后继续添加 Authenticator MFA 并验证可登录')
    parser.add_argument('--allow-register-only-otp-fallback', action='store_true', help='注册阶段密码写入无法确认时，降级为直接 OTP 仅注册并返回 registerOnly 结果')
    parser.add_argument('--register-mode', choices=['http', 'browser'], default=os.environ.get('MOTHER_BATCH_REGISTRATION_MODE') or os.environ.get('PPLUS_MOTHER_BATCH_REGISTRATION_MODE') or 'http', help='母号批量注册阶段使用 HTTP 桥接或真实浏览器')
    args = parser.parse_args()
    args.register_mode = 'browser' if str(args.register_mode or '').strip().lower() == 'browser' else 'http'
    args.email = str(args.email or '').strip().lower()
    args.code_url = ensure_url(args.code_url)
    args.initial_password = str(args.password or '').strip() or gen_password(12)
    args.password = args.initial_password
    if not args.email or '@' not in args.email:
        raise RuntimeError('invalid_email')
    if not args.code_url:
        raise RuntimeError('missing_code_url')

    safe_email = re.sub(r'[^A-Za-z0-9_.@+-]+', '_', args.email)
    stamp = f'{int(time.time() * 1000)}_{random.randrange(36**6):06x}'
    base = Path.cwd()
    manual_dir = base / 'logs' / 'mother_batch_register'
    paths = {
        'storage_state': base / 'logs' / 'http_register' / 'state' / f'{safe_email}_{stamp}.json',
        'trace': base / 'logs' / 'http_register' / 'trace' / f'{args.email}_{stamp}.jsonl',
        'otp_only_trace': base / 'logs' / 'http_register' / 'trace' / f'{args.email}_{stamp}_otp_only.jsonl',
        'bridge_result': base / 'logs' / 'http_register' / 'result' / f'{args.email}_{stamp}.json',
        'otp_only_bridge_result': base / 'logs' / 'http_register' / 'result' / f'{args.email}_{stamp}_otp_only.json',
        'session_artifact': base / 'product_files' / 'session' / f'{args.email}.json',
        'password_set_config': manual_dir / f'password-set-{args.email}-{stamp}.config.json',
        'password_set_result': manual_dir / f'password-set-{args.email}-{stamp}.json',
        'password_set_state': manual_dir / f'password-set-{args.email}-{stamp}.state.json',
        'cf_ares_warmup_result': manual_dir / f'cf-ares-warmup-{args.email}-{stamp}.json',
        'cf_ares_warmup_state': manual_dir / f'cf-ares-warmup-{args.email}-{stamp}.state.json',
        'recent_state': manual_dir / f'recent-login-{args.email}.json',
        'recent_trace': manual_dir / f'recent-login-{args.email}-{int(time.time())}.jsonl',
        'fresh_verify_state': manual_dir / f'fresh-mfa-login-{args.email}-{stamp}.json',
        'fresh_verify_trace': manual_dir / f'fresh-mfa-login-{args.email}-{stamp}.jsonl',
    }
    for p in paths.values():
        Path(p).parent.mkdir(parents=True, exist_ok=True)

    result = {
        'success': False,
        'email': args.email,
        'poolEmailId': args.pool_email_id,
        'password': args.password,
        'codeUrl': args.code_url,
        'storageStatePath': str(paths['storage_state']),
        'tracePath': str(paths['trace']),
        'otpOnlyTracePath': str(paths['otp_only_trace']),
        'sessionArtifactPath': str(paths['session_artifact']),
        'registrationMode': args.register_mode,
        'passwordSetResultPath': str(paths['password_set_result']),
        'passwordSetStatePath': str(paths['password_set_state']),
        'cfAresWarmupResultPath': str(paths['cf_ares_warmup_result']),
        'cfAresWarmupStatePath': str(paths['cf_ares_warmup_state']),
        'recentLoginStatePath': str(paths['recent_state']),
        'recentLoginTracePath': str(paths['recent_trace']),
        'freshMfaLoginStatePath': str(paths['fresh_verify_state']),
        'freshMfaLoginTracePath': str(paths['fresh_verify_trace']),
        'registerPasswordVerified': False,
        'passwordAddedViaSecurity': False,
        'passwordSetBeforeMfa': False,
        'passwordDerivedFromMfa': False,
        'passwordUsesFullMfaSecret': False,
        'passwordSetDuringRegistration': False,
        'freshLoginVerified': False,
        'mfaRequested': bool(args.enable_mfa),
        'mfaSkipped': not bool(args.enable_mfa),
        'registrationCompleted': False,
        'usageLimitType': '',
        'usageLimitMarked': False,
        'savedAt': '',
    }

    proxy_bridge = None
    try:
        log(f'账号: {args.email}')
        proxy_bridge = start_account_proxy_bridge(args, manual_dir, safe_email, stamp)
        result['proxyBridgeEnabled'] = bool(getattr(args, 'proxy_bridge_enabled', False))
        result['proxyBridgeLocal'] = str(getattr(args, 'proxy', '') or '') if getattr(args, 'proxy_bridge_enabled', False) else ''
        if args.enable_mfa:
            log('最终密码使用 12 位随机字母+数字；链路顺序为注册完成后再开启 MFA 并验证可登录。')
        else:
            if args.register_mode == 'browser':
                log('最终密码使用 12 位随机字母+数字；基础链路为提取邮箱 -> 浏览器注册 -> 使用密码继续 -> 输入邮箱验证码 -> 注册完毕。')
            else:
                log('最终密码使用 12 位随机字母+数字；基础链路为提取邮箱 -> HTTP 注册 -> 使用密码继续 -> 输入邮箱验证码 -> 注册完毕。')

        checkpoint_mfa_link = str(getattr(args, 'mfa_link', '') or '').strip()
        checkpoint_mfa_secret = extract_mfa_secret_from_link_or_value(checkpoint_mfa_link)
        if args.resume_registered:
            resume_label = '密码/MFA 阶段' if args.enable_mfa else '密码阶段'
            log(f'检测到数据库 checkpoint：账号已创建，跳过重复 HTTP 注册，直接从{resume_label}恢复。')
            result['resumeRegisteredCheckpoint'] = True
            bridge_result = {
                'success': True,
                'stage': 'checkpoint_resume',
                'errorCode': '',
                'message': '从母号 checkpoint 恢复，跳过重复注册',
                'email': args.email,
                'storageStatePath': str(paths['storage_state']),
                'sessionArtifactPath': str(paths['session_artifact']),
            }
            result['bridgeResult'] = bridge_result
            password_status = {
                'completed': bool(args.resume_password_known),
                'detail': 'checkpoint_password_known' if args.resume_password_known else 'checkpoint_registered_without_password'
            }
            result['registerPasswordStep'] = password_status
            if checkpoint_mfa_secret:
                result['checkpointMfaLinkPresent'] = True
        else:
            if args.register_mode == 'browser':
                bridge_result = await run_browser_register_bridge(args, paths)
            else:
                bridge_result = await run_password_registration_with_clean_retry(args, paths, result)
            result['bridgeResult'] = bridge_result
            result['storageStatePath'] = str(bridge_result.get('storageStatePath') or paths['storage_state'])
            result['tracePath'] = str(bridge_result.get('tracePath') or paths['trace'])
            result['sessionArtifactPath'] = str(bridge_result.get('sessionArtifactPath') or paths['session_artifact'])
            result['browserRegister'] = bool(bridge_result.get('browserRegister'))
            if bool(bridge_result.get('registrationCompleted')):
                result['registrationCompleted'] = True
                result['registrationCompletedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            write_json(args.result_path, result)
            if bool(bridge_result.get('registerOnly') or bridge_result.get('registrationOnly')) and bool(bridge_result.get('registrationCompleted')):
                result.update({
                    'success': True,
                    'password': '',
                    'attemptedPassword': args.password,
                    'registrationCompleted': True,
                    'registrationCompletedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                    'partialSuccessCode': bridge_result.get('partialSuccessCode') or 'otp_login_existing_account_registered_only',
                    'registerOnly': True,
                    'registrationOnly': True,
                    'registerOnlyReason': bridge_result.get('registerOnlyReason') or 'otp_login_existing_account',
                    'registerOnlyCompletedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                    'registerPasswordVerified': False,
                    'passwordAddedViaSecurity': False,
                    'passwordSetBeforeMfa': False,
                    'passwordSetDuringRegistration': False,
                    'mfaSkipped': True,
                    'mfaSkippedByOtpLoginExistingAccount': bool(bridge_result.get('mfaSkippedByOtpLoginExistingAccount')),
                    'freshLoginVerified': False,
                    'usageLimitType': 'register_only',
                    'usageLimitMarked': False,
                    'savedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                })
                write_json(args.result_path, result)
                latest = manual_dir / f'latest-{safe_email}.json'
                write_json(latest, result)
                log('验证码登录诊断确认账号已注册；已作为“仅注册/已注册”结果返回，由后端下放仅注册号池。')
                public_result = dict(result)
                public_result.pop('bridgeResult', None)
                public_result.pop('passwordRequiredOtpDiagnosisResult', None)
                public_result.pop('mfaSecret', None)
                public_result.pop('codeUrl', None)
                public_result.pop('usage', None)
                print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
                return
            password_status = browser_register_password_step_status(bridge_result) if args.register_mode == 'browser' else get_register_password_step_status(paths['trace'])
            result['registerPasswordStep'] = password_status

        if password_status.get('completed'):
            result['registerPasswordVerified'] = True
            args.current_password = args.initial_password
            result['passwordSetBeforeMfa'] = True
            result['passwordSetDuringRegistration'] = True
            result['passwordSetMethod'] = 'checkpoint' if args.resume_registered else 'register_before_email_otp'
            if args.resume_registered:
                log('checkpoint 已保存当前 12 位密码，跳过 Security 添加密码。')
            else:
                if args.enable_mfa:
                    log('邮箱验证码前已完成 12 位随机密码设置；验证码注册完成后继续可选 MFA 流程。')
                else:
                    log('邮箱验证码前已完成 12 位随机密码设置；验证码注册完成后基础流程可直接完成。')
        else:
            result['passwordSetBeforeMfa'] = False
            result['passwordSetDuringRegistration'] = False
            result['passwordRegistrationRequired'] = True
            password_detail = str(password_status.get('detail') or 'password_submit_not_observed')
            if (
                register_only_otp_fallback_enabled(args)
                and not args.resume_registered
                and should_fallback_to_register_only_otp(password_detail)
            ):
                log(
                    '注册流程未能确认密码写入：'
                    + f'{password_detail}；按策略降级为直接 OTP 仅注册，成功后进入“仅注册号池”。'
                )
                otp_paths = dict(paths)
                otp_paths['trace'] = paths['otp_only_trace']
                otp_paths['bridge_result'] = paths['otp_only_bridge_result']
                otp_bridge_result = await run_register_bridge(args, otp_paths, password_before_email_otp=False)
                result['otpOnlyFallback'] = True
                result['registerOnly'] = True
                result['registrationOnly'] = True
                result['registerOnlyReason'] = password_detail
                result['otpOnlyFallbackBridgeResult'] = otp_bridge_result
                result['otpOnlyTracePath'] = str(otp_paths['trace'])
                result['bridgeResult'] = otp_bridge_result
                result['tracePath'] = str(otp_paths['trace'])
                result['storageStatePath'] = str(otp_paths['storage_state'])
                result['sessionArtifactPath'] = str(otp_paths['session_artifact'])
                result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
                write_json(args.result_path, result)
                if not bool(otp_bridge_result.get('success')):
                    raise RuntimeError(
                        'REGISTER_ONLY_OTP_FALLBACK_FAILED '
                        + str(otp_bridge_result.get('message') or otp_bridge_result.get('errorCode') or 'unknown')
                    )
                result.update({
                    'success': True,
                    'password': '',
                    'attemptedPassword': args.password,
                    'registrationCompleted': True,
                    'registrationCompletedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                    'partialSuccessCode': 'register_only_otp_completed',
                    'registerOnlyCompletedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                    'registerPasswordVerified': False,
                    'passwordAddedViaSecurity': False,
                    'passwordSetBeforeMfa': False,
                    'passwordSetDuringRegistration': False,
                    'mfaSkipped': True,
                    'mfaSkippedByRegisterOnlyFallback': True,
                    'freshLoginVerified': False,
                    'usageLimitType': 'register_only',
                    'usageLimitMarked': False,
                    'savedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                })
                write_json(args.result_path, result)
                latest = manual_dir / f'latest-{safe_email}.json'
                write_json(latest, result)
                log('直接 OTP 仅注册完成；未保存账号密码/MFA，交由后端下放“仅注册号池”。')
                public_result = dict(result)
                public_result.pop('bridgeResult', None)
                public_result.pop('otpOnlyFallbackBridgeResult', None)
                public_result.pop('mfaSecret', None)
                public_result.pop('codeUrl', None)
                public_result.pop('usage', None)
                print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
                return
            if args.resume_registered:
                log(
                    'checkpoint 仅确认账号已创建但没有已验证密码：'
                    + f'{password_detail}；先换新环境通过邮箱 OTP 登录，再进入 Security 添加 12 位随机密码。'
                )
                resume_login_result = await run_passwordless_login_new_environment(
                    args,
                    paths,
                    label='resume-register-only',
                    reason='checkpoint_registered_without_password',
                )
                result['resumePasswordlessLoginResult'] = resume_login_result
                bridge_result = resume_login_result
                result['bridgeResult'] = resume_login_result
                result['tracePath'] = str(paths['trace'])
                result['storageStatePath'] = str(paths['storage_state'])
                result['sessionArtifactPath'] = str(paths['session_artifact'])
                result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
                write_json(args.result_path, result)
                if cf_ares_warmup_enabled():
                    await run_cf_ares_warmup(args, paths, input_state_path=paths['storage_state'])
                add_password_result = await run_security_add_password(args, paths)
                result['passwordAddResult'] = add_password_result
                result['passwordAddedViaSecurity'] = True
                result['registerPasswordVerified'] = True
                result['passwordSetBeforeMfa'] = True
                result['passwordSetDuringRegistration'] = False
                result['passwordSetMethod'] = 'security_after_register_only'
                result['passwordRegistrationRequired'] = False
                result['passwordSetStatePath'] = str(paths.get('password_effective_state') or add_password_result.get('storageStatePath') or paths['password_set_state'])
                result['recentLoginStatePath'] = result['passwordSetStatePath']
                password_status = {
                    'completed': True,
                    'detail': 'security_add_password_after_register_only',
                }
                result['registerPasswordStep'] = password_status
                args.current_password = args.password
            else:
                log(
                    '注册流程未在邮箱验证码前完成密码设置'
                    + f'：{password_detail}，拒绝在注册完成后再补设置密码。'
                )
                raise RuntimeError(f'REGISTER_PASSWORD_BEFORE_EMAIL_OTP_FAILED {password_detail}')
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)

        state = load_json(paths['storage_state'])
        effective_password_state = paths.get('password_effective_state')
        if effective_password_state:
            state = load_json(effective_password_state)
            paths['mfa_base_state'] = effective_password_state
            paths['recent_state'] = effective_password_state
            result['passwordSetStatePath'] = str(effective_password_state)
            result['recentLoginStatePath'] = str(effective_password_state)
        elif not password_status.get('completed'):
            effective_password_state = paths.get('password_effective_state') or paths['password_set_state']
            state = load_json(effective_password_state)
            paths['mfa_base_state'] = effective_password_state
            paths['recent_state'] = effective_password_state
            result['recentLoginStatePath'] = str(effective_password_state)
        else:
            paths['mfa_base_state'] = paths['storage_state']

        if not args.enable_mfa:
            result.update({
                'success': True,
                'registrationCompleted': True,
                'registrationCompletedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                'mfaRequested': False,
                'mfaSkipped': True,
                'mfaLink': '',
                'mfaSecret': '',
                'mfaAlreadyEnabled': False,
                'freshLoginVerified': False,
                'usageLimitType': '',
                'usageLimitMarked': False,
                'password': args.password,
                'passwordDerivedFromMfa': False,
                'passwordUsesFullMfaSecret': False,
                'savedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            })
            write_json(args.result_path, result)
            latest = manual_dir / f'latest-{safe_email}.json'
            write_json(latest, result)
            log('基础注册流程完成，已保存邮箱和 12 位随机密码。')
            public_result = dict(result)
            public_result.pop('bridgeResult', None)
            public_result.pop('mfaSecret', None)
            public_result.pop('codeUrl', None)
            public_result.pop('usage', None)
            print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
            return

        if not checkpoint_mfa_secret:
            if args.resume_registered and args.resume_password_known:
                log('待补 MFA checkpoint 开启前刷新 recent-auth，避免 OpenAI enroll 因 recent_auth/session 缺失失败。')
            state = await ensure_recent_login_before_mfa(
                args,
                paths,
                state,
                result,
                reason='checkpoint_resume_before_mfa' if args.resume_registered else 'registered_skip_session_before_mfa'
            )

        if checkpoint_mfa_secret:
            mfa = {
                'mfaLink': checkpoint_mfa_link,
                'mfaSecret': checkpoint_mfa_secret,
                'alreadyEnabled': True,
                'accessToken': dig_token(state) or dig_token(load_json(paths['session_artifact'])),
            }
            log('checkpoint 已保存 MFA 链接，跳过重复开启 MFA，直接做全新登录验证。')
        else:
            mfa = await enable_mfa(args, paths, state, bridge_result)
        result.update({
            'mfaLink': mfa.get('mfaLink') or checkpoint_mfa_link,
            'mfaSecret': mfa.get('mfaSecret') or checkpoint_mfa_secret,
            'mfaAlreadyEnabled': bool(mfa.get('alreadyEnabled')),
            'mfaEnabledAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        })
        if not (mfa.get('mfaLink') or mfa.get('mfaSecret')):
            raise RuntimeError('NO_MFA_LINK_FOR_EXPORT')
        args.mfa_secret = mfa.get('mfaSecret') or extract_mfa_secret_from_link_or_value(mfa.get('mfaLink') or '')
        result['password'] = args.password
        result['passwordDerivedFromMfa'] = False
        result['passwordUsesFullMfaSecret'] = False
        result['registrationCompleted'] = True
        result['registrationCompletedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        result['mfaRequested'] = True
        result['mfaSkipped'] = False
        result['mfaBound'] = True
        result['freshLoginPending'] = True
        result['freshLoginVerified'] = False
        result['partialSuccessCode'] = 'registered_mfa_bound_fresh_login_pending'
        log('MFA 已开启，注册/MFA 绑定已完成；保持 12 位随机密码不变，开始全新登录验证。')
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)
        try:
            verified_state = await run_fresh_mfa_login(args, paths, mfa.get('mfaSecret') or '')
        except Exception as verify_error:
            result['freshLoginPending'] = False
            result['freshLoginVerified'] = False
            result['freshLoginVerificationStage'] = True
            result['freshLoginVerificationFailed'] = True
            result['freshLoginError'] = redact(repr(verify_error))
            result['partialSuccessCode'] = 'registered_mfa_bound_unverified'
            result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            write_json(args.result_path, result)
            raise
        verified_token = dig_token(verified_state)
        result['freshLoginVerified'] = True
        result['freshLoginPending'] = False
        result['freshLoginVerificationStage'] = True
        result['freshLoginVerificationFailed'] = False
        result['freshLoginVerifiedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        if is_truthy(os.environ.get('PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE') or '1'):
            usage = await check_codex_usage(args, paths, verified_token or mfa.get('accessToken') or '')
            result.update(usage)
        else:
            result.update({'usageLimitType': '', 'usageLimitMarked': False})
            log('已按环境变量配置跳过 Codex analytics 用量周期判断。')
        result['registrationCompleted'] = True
        result['registrationCompletedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        result['mfaRequested'] = True
        result['mfaSkipped'] = False
        result['partialSuccessCode'] = ''
        result['success'] = True
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)
        latest = manual_dir / f'latest-{safe_email}.json'
        write_json(latest, result)
        log('MFA 可选流程完成，已保存结果。')
        public_result = dict(result)
        public_result.pop('bridgeResult', None)
        public_result.pop('mfaSecret', None)
        public_result.pop('codeUrl', None)
        public_result.pop('usage', None)
        print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
    except Exception as error:
        result['error'] = redact(repr(error))
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        try:
            screenshot_result = await capture_register_failure_screenshot(args, paths, result, repr(error))
            if isinstance(screenshot_result, dict):
                result['registerFailureScreenshot'] = screenshot_result
                if screenshot_result.get('screenshotPath'):
                    result['registerFailureScreenshotPath'] = str(screenshot_result.get('screenshotPath') or '')
                if screenshot_result.get('cfBlocked'):
                    result['registerFailureCfBlocked'] = True
                    registration_done = bool(
                        result.get('registrationCompleted')
                        or result.get('mfaBound')
                        or 'registered_mfa_bound' in str(result.get('partialSuccessCode') or '')
                    )
                    if not registration_done:
                        result['failureCategory'] = 'cloudflare_challenge'
                        if 'REGISTER_FAILURE_SCREENSHOT_CF_BLOCKED' not in str(result.get('error') or ''):
                            result['error'] = (str(result.get('error') or '').strip() + ' REGISTER_FAILURE_SCREENSHOT_CF_BLOCKED').strip()
                        log('注册失败诊断报告显示实际错误包含 Cloudflare/安全验证标记；本次按代理/环境失败处理。')
                    else:
                        log('注册失败诊断报告显示实际错误包含 Cloudflare/安全验证标记，但账号注册/MFA 已完成；不按重新注册代理失败处理。')
                result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        except Exception as screenshot_error:
            result['registerFailureScreenshotError'] = redact(repr(screenshot_error))
            log('注册失败截图保存异常: ' + repr(screenshot_error))
        write_json(args.result_path, result)
        log('ERROR=' + repr(error))
        public_result = dict(result)
        public_result.pop('bridgeResult', None)
        public_result.pop('mfaSecret', None)
        public_result.pop('codeUrl', None)
        public_result.pop('usage', None)
        print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
        sys.exit(1)
    finally:
        stop_account_proxy_bridge(proxy_bridge)


if __name__ == '__main__':
    asyncio.run(main())
