#!/usr/bin/env python3
"""母号批量注册单账号链路。

流程：邮箱 API 取码 -> HTTP 注册 -> 设置 12 位随机字母数字密码 -> 开启 Authenticator MFA -> 全新登录态验证密码+MFA -> Codex 用量周期判断。
输出最后一行固定为 __MOTHER_BATCH_RESULT__{json}，供 Node 后台解析。
"""
import argparse
import asyncio
import json
import os
import random
import re
import socket
import string
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}')
SENSITIVE_QUERY_RE = re.compile(r'([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+', re.I)
SECRET_RE = re.compile(r'("(?:accessToken|checkoutAccessToken|refresh_token|sessionToken|secret|mfaSecret|authorization)"\s*:\s*")[^"]+(")', re.I)
PROXY_AUTH_RE = re.compile(r'((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@', re.I)
USED_EMAIL_CODES = set()
USED_EMAIL_CODE_TIMES = {}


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


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except Exception:
        return {}


def write_json(path, payload):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')


def get_register_password_step_status(trace_path):
    """返回注册阶段是否真实完成密码步骤；passwordless signup 需要后续 Security 补密码。"""
    path = Path(trace_path)
    if not path.exists():
        return {'completed': False, 'detail': 'trace_missing'}
    password_ok = False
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
        if stage.startswith('http_register_password'):
            status = int(item.get('status') or 0)
            if 200 <= status < 300:
                password_ok = True
            elif status:
                last_password_error = f'{stage}:HTTP {status}'
        if stage == 'password_submitted':
            password_ok = True
    if not password_ok:
        detail = skipped_reason or last_password_error or 'password_submit_not_observed'
        return {'completed': False, 'detail': detail}
    return {'completed': True, 'detail': 'password_submit_observed'}


def extract_six(payload):
    if payload is None:
        return ''
    if not isinstance(payload, str):
        try:
            payload = json.dumps(payload, ensure_ascii=False)
        except Exception:
            payload = str(payload)
    for pat in (
        r'(?i)"(?:code|otp|verification_code|verifyCode|email_code|data)"\s*:\s*"?(\d{6})"?',
        r'(?<!\d)(\d{6})(?!\d)',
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


def token_from_2fa(secret):
    url = 'https://2fa.live/tok/' + secret
    text = fetch_url_text(url, timeout=30)
    code = ''
    try:
        j = json.loads(text)
        code = str(j.get('token') or j.get('code') or j.get('otp') or '')
    except Exception:
        pass
    if not re.fullmatch(r'\d{6}', code or ''):
        m = re.search(r'\b(\d{6})\b', text)
        code = m.group(1) if m else ''
    if not re.fullmatch(r'\d{6}', code or ''):
        raise RuntimeError('2fa.live 未返回 6 位验证码: ' + text[:200])
    return code, url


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


async def run_register_bridge(args, paths):
    log('步骤1/6：HTTP 注册。')
    pxy = proxy_url(args)
    log('注册代理模式: ' + ('proxy(register_proxy)' if pxy else 'direct'))
    env = os.environ.copy()
    env.update({
        'PYTHONUTF8': '1',
        'PYTHONIOENCODING': 'utf-8',
        'LANG': env.get('LANG', 'C.UTF-8'),
        'HTTP_REGISTER_TOOL_ROOT': env.get('HTTP_REGISTER_TOOL_ROOT', str(Path.cwd() / 'docker' / 'http_auth_tool')),
        'PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS': str(args.timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS': str(args.otp_timeout_seconds),
        'PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS': str(args.otp_interval_seconds),
        'AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE': env.get('AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE', 'chrome136') or 'chrome136',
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
        '--save-session',
        '--timeout-seconds', str(args.timeout_seconds),
        '--otp-timeout-seconds', str(args.otp_timeout_seconds),
        '--otp-interval-seconds', str(args.otp_interval_seconds),
    ]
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
    if (rc != 0 and not result.get('sessionRecoveredAfterMissingAccessToken')) or not result.get('success'):
        if pxy and is_register_missing_access_token_result(result):
            raise RuntimeError('REGISTER_PROXY_SESSION_MISSING_ACCESS_TOKEN ' + safe_summary(result))
        raise RuntimeError('REGISTER_FAILED ' + safe_summary(result))
    if smsbower_code_limit_seen and str(os.environ.get('PPLUS_MOTHER_BATCH_SKIP_ADD_PASSWORD_ON_SMSBOWER_LIMIT', '1')).strip().lower() not in {'0', 'false', 'no', 'off'}:
        raise RuntimeError('SMSBOWER_CODE_LIMIT_BEFORE_ADD_PASSWORD HTTP 注册阶段 SMSBower mailId 已达到可收验证码次数上限，跳过添加密码以避免必然失败')
    return result


async def run_recent_login(args, paths):
    log('步骤3/6：密码 recent-auth 登录。')
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool'))
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool' / '_toolcore'))
    import _toolcore.chatgpt_login_http as login_mod
    from _toolcore.chatgpt_login_http import ChatGptHttpLoginProfile, ChatGptHttpLoginConfig, run_chatgpt_http_login

    def poller(*, email, otp_timeout_sec, otp_interval_sec, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, blocked_codes, not_before_ts, log, loop):
        print('密码登录需要邮箱验证码，正在通过取码 URL 自动获取。', flush=True)
        return fetch_email_code(args.code_url, blocked=blocked_codes, timeout=float(otp_timeout_sec or args.otp_timeout_seconds), interval=float(otp_interval_sec or args.otp_interval_seconds), not_before_ts=not_before_ts)

    login_mod._poll_imap_code_sync = poller
    os.environ.pop('PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY', None)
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
    return load_json(paths['recent_state'])


def is_add_password_proxy_timeout_error(text):
    value = str(text or '').lower()
    return 'add_password_proxy_timeout' in value or (
        'operation timed out' in value
        and ('add_password' in value or '添加密码' in value or 'reset-password/new-password' in value)
    )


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
    return None


async def run_security_add_password(args, paths):
    log('步骤2/6：打开 Security 页面设置 12 位随机字母数字密码。')
    node_bin = os.environ.get('NODE_BIN') or os.environ.get('NODE') or 'node'
    max_attempts = 3
    last_error = ''
    final = None
    for attempt in range(1, max_attempts + 1):
        if attempt > 1:
            log(f'添加密码页面未稳定打开，使用同一登录态重试第 {attempt}/{max_attempts} 次。')
            await asyncio.sleep(4)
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
            'attempt': attempt,
        }, ensure_ascii=False))
        if rc == 0 and final.get('success'):
            return final
        recovered = await verify_password_after_add_password_timeout(args, paths, last_error)
        if recovered and recovered.get('success'):
            return recovered
        if is_add_password_proxy_timeout_error(last_error):
            last_error = 'ADD_PASSWORD_UNCONFIRMED_AFTER_TIMEOUT ' + str(last_error or '')[:900]
            break
        retryable = re.search(r'ADD_PASSWORD_BUTTON_NOT_FOUND|NOT_LOGGED_IN_ON_SECURITY_PAGE|Security 页面可见文本未命中|target closed|browser has been closed', last_error, re.I)
        if not retryable:
            break
    raise RuntimeError('ADD_PASSWORD_FAILED ' + last_error)


async def run_fresh_mfa_login(args, paths, mfa_secret):
    """使用全新登录态验证：保存的密码 + 当前 MFA secret 必须能真实登录。"""
    log('步骤4/6：全新登录态验证随机密码 + MFA。')
    secret = str(mfa_secret or '').strip()
    if not secret:
        raise RuntimeError('FRESH_MFA_LOGIN_FAILED missing_mfa_secret')
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool'))
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool' / '_toolcore'))
    import _toolcore.chatgpt_login_http as login_mod
    from _toolcore.chatgpt_login_http import ChatGptHttpLoginProfile, ChatGptHttpLoginConfig, run_chatgpt_http_login

    def poller(*, email, otp_timeout_sec, otp_interval_sec, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, blocked_codes, not_before_ts, log, loop):
        print('全新登录验证需要邮箱验证码，正在通过取码 URL 自动获取。', flush=True)
        return fetch_email_code(args.code_url, blocked=blocked_codes, timeout=float(otp_timeout_sec or args.otp_timeout_seconds), interval=float(otp_interval_sec or args.otp_interval_seconds), not_before_ts=not_before_ts)

    # 登录工具默认会把所有 OTP 页面都优先用 TOTP 提交。
    # 这里做混合验证：登录前置邮箱 OTP 用邮箱取码；密码后的 OTP 必须使用 MFA TOTP。
    original_submit = getattr(login_mod, '__pplus_original_submit_http_otp_if_required', None)
    if original_submit is None:
        original_submit = login_mod._submit_http_otp_if_required
        setattr(login_mod, '__pplus_original_submit_http_otp_if_required', original_submit)
    mfa_submit_state = {'seen': False, 'success': False}

    async def mixed_submit_http_otp_if_required(**kwargs):
        preferred_send_path = str(kwargs.get('preferred_send_path') or '').strip()
        payload = kwargs.get('payload')
        is_otp = False
        is_mfa_challenge = False
        mfa_continue_url = ''
        mfa_factor_id = ''
        try:
            is_otp = bool(login_mod._is_email_otp_verification_step(payload))
        except Exception:
            is_otp = False
        try:
            if isinstance(payload, dict):
                page = payload.get('page')
                if isinstance(page, dict):
                    is_mfa_challenge = str(page.get('type') or '').strip().lower() == 'mfa_challenge'
                    page_payload = page.get('payload')
                    if isinstance(page_payload, dict):
                        mfa_factor_id = str(page_payload.get('factor_id') or '').strip()
                        factors = page_payload.get('factors')
                        if not mfa_factor_id and isinstance(factors, list):
                            for factor in factors:
                                if isinstance(factor, dict) and str(factor.get('factor_type') or '').lower() == 'totp':
                                    mfa_factor_id = str(factor.get('id') or '').strip()
                                    break
                mfa_continue_url = str(payload.get('continue_url') or payload.get('redirect_url') or '')
            is_mfa_challenge = is_mfa_challenge or '/mfa-challenge' in mfa_continue_url.lower()
        except Exception:
            is_mfa_challenge = False
        if is_mfa_challenge and str(kwargs.get('normalized_totp_secret') or '').strip():
            mfa_submit_state['seen'] = True
            request_ctx = kwargs.get('request_ctx')
            trace = kwargs.get('trace')
            timeout_sec = float(kwargs.get('timeout_sec') or args.timeout_seconds or 420)
            if not mfa_factor_id:
                raise RuntimeError('http_auth_otp_failed: MFA challenge 缺少 factor_id')
            issue = await login_mod._request_auth_api_with_context(
                request_ctx,
                stage='http_login_mfa_issue_challenge',
                path='/mfa/issue_challenge',
                method='POST',
                timeout_ms=int(max(15_000, timeout_sec * 1000.0 / 3.0)),
                trace=trace,
                referer_url=mfa_continue_url or 'https://auth.openai.com/mfa-challenge',
                json_body={'id': mfa_factor_id, 'type': 'totp', 'force_fresh_challenge': False},
            )
            issue_status = int(issue.get('status') or 0)
            if not (200 <= issue_status < 300):
                err_code, err_msg = login_mod._extract_error(issue.get('payload'), str(issue.get('text') or ''))
                raise RuntimeError(f'http_auth_otp_failed: MFA issue_challenge 失败：{err_msg or err_code or issue_status}')
            last_error = ''
            for attempt in range(1, 4):
                remaining_seconds = login_mod.totp_seconds_remaining()
                code_value = login_mod.generate_totp_code(str(kwargs.get('normalized_totp_secret') or '').strip())
                print(f'【ChatGPT HTTP 登录】使用 TOTP 提交 MFA challenge（attempt={attempt}/3, 剩余 {remaining_seconds}s）。', flush=True)
                verify = await login_mod._request_auth_api_with_context(
                    request_ctx,
                    stage=f'http_login_mfa_verify_totp_{attempt}',
                    path='/mfa/verify',
                    method='POST',
                    timeout_ms=int(max(15_000, timeout_sec * 1000.0 / 3.0)),
                    trace=trace,
                    referer_url=mfa_continue_url or 'https://auth.openai.com/mfa-challenge',
                    json_body={'id': mfa_factor_id, 'type': 'totp', 'code': str(code_value)},
                )
                verify_status = int(verify.get('status') or 0)
                verify_payload = verify.get('payload')
                verify_text = str(verify.get('text') or '')
                verify_continue_url = str(login_mod._extract_continue_url(verify_payload) or '').strip()
                if verify_continue_url:
                    await login_mod._open_continue_url(
                        request_ctx=request_ctx,
                        continue_url=verify_continue_url,
                        trace=trace,
                        timeout_ms=int(max(15_000, timeout_sec * 1000.0 / 3.0)),
                        stage_name=f'http_login_mfa_verify_continue_{attempt}',
                    )
                if 200 <= verify_status < 300:
                    mfa_submit_state['success'] = True
                    return {'handled': True, 'payload': verify_payload, 'continue_url': verify_continue_url}
                err_code, err_msg = login_mod._extract_error(verify_payload, verify_text)
                last_error = str(err_code or err_msg or f'HTTP {verify_status}')
                if verify_status in (400, 401) and any(marker in (last_error + '\n' + verify_text).lower() for marker in ('wrong', 'invalid', 'expired')):
                    wait_seconds = 1.0 if remaining_seconds > 3 else float(max(1, remaining_seconds + 1))
                    await asyncio.sleep(wait_seconds)
                    continue
                break
            raise RuntimeError(f'http_auth_otp_failed: MFA TOTP 提交失败：{last_error or "unknown"}')
        if not preferred_send_path and not is_mfa_challenge:
            # 登录 hint 阶段：如果遇到 OTP，只能是邮箱验证码，不能把 MFA TOTP 投过去。
            kwargs['normalized_totp_secret'] = ''
            return await original_submit(**kwargs)
        if (is_otp or is_mfa_challenge) and str(kwargs.get('normalized_totp_secret') or '').strip():
            mfa_submit_state['seen'] = True
        result = await original_submit(**kwargs)
        if mfa_submit_state['seen'] and bool(result.get('handled')):
            mfa_submit_state['success'] = True
        return result

    login_mod._submit_http_otp_if_required = mixed_submit_http_otp_if_required
    login_mod._poll_imap_code_sync = poller
    os.environ.pop('PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY', None)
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
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool'))
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool' / '_toolcore'))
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


async def enable_mfa(args, paths, state, bridge_result):
    log('步骤3/6：开启 Authenticator app MFA。')
    state_path = paths.get('mfa_base_state') or paths.get('recent_state') or paths.get('storage_state') or ''
    pxy = proxy_url(args)
    token = await session_token_from_state(state_path, pxy)
    token = token or dig_token(state) or dig_token(bridge_result) or dig_token(load_json(paths['session_artifact']))
    if not token:
        raise RuntimeError('NO_ACCESS_TOKEN')
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool'))
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool' / '_toolcore'))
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
    log('步骤5/6：检查 Codex analytics 用量周期。')
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool'))
    sys.path.insert(0, str(Path.cwd() / 'docker' / 'http_auth_tool' / '_toolcore'))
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
    args = parser.parse_args()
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
        'storage_state': base / 'logs' / 'http_register' / 'state' / f'{args.email}.json',
        'trace': base / 'logs' / 'http_register' / 'trace' / f'{args.email}_{stamp}.jsonl',
        'bridge_result': base / 'logs' / 'http_register' / 'result' / f'{args.email}_{stamp}.json',
        'session_artifact': base / 'product_files' / 'session' / f'{args.email}.json',
        'password_set_config': manual_dir / f'password-set-{args.email}-{stamp}.config.json',
        'password_set_result': manual_dir / f'password-set-{args.email}-{stamp}.json',
        'password_set_state': manual_dir / f'password-set-{args.email}-{stamp}.state.json',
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
        'sessionArtifactPath': str(paths['session_artifact']),
        'passwordSetResultPath': str(paths['password_set_result']),
        'passwordSetStatePath': str(paths['password_set_state']),
        'recentLoginStatePath': str(paths['recent_state']),
        'recentLoginTracePath': str(paths['recent_trace']),
        'freshMfaLoginStatePath': str(paths['fresh_verify_state']),
        'freshMfaLoginTracePath': str(paths['fresh_verify_trace']),
        'registerPasswordVerified': False,
        'passwordAddedViaSecurity': False,
        'passwordSetBeforeMfa': False,
        'passwordDerivedFromMfa': False,
        'passwordUsesFullMfaSecret': False,
        'freshLoginVerified': False,
        'savedAt': '',
    }

    proxy_bridge = None
    try:
        log(f'账号: {args.email}')
        proxy_bridge = start_account_proxy_bridge(args, manual_dir, safe_email, stamp)
        result['proxyBridgeEnabled'] = bool(getattr(args, 'proxy_bridge_enabled', False))
        result['proxyBridgeLocal'] = str(getattr(args, 'proxy', '') or '') if getattr(args, 'proxy_bridge_enabled', False) else ''
        log('最终密码使用 12 位随机字母+数字；链路顺序为先设置密码，再开启 MFA。')
        bridge_result = await run_register_bridge(args, paths)
        result['bridgeResult'] = bridge_result
        password_status = get_register_password_step_status(paths['trace'])
        result['registerPasswordStep'] = password_status
        if password_status.get('completed'):
            result['registerPasswordVerified'] = True
            args.current_password = args.initial_password
            result['passwordSetBeforeMfa'] = True
            result['passwordSetMethod'] = 'register'
            log('注册阶段已完成 12 位随机密码设置；继续开启 MFA。')
        else:
            args.current_password = ''
            log('注册阶段未完成真实密码步骤：' + str(password_status.get('detail') or '') + '，先进入 Security 设置 12 位随机密码。')
            password_set = await run_security_add_password(args, paths)
            result['passwordAddedViaSecurity'] = True
            result['passwordSetBeforeMfa'] = True
            result['passwordSetMethod'] = 'security'
            password_state_path = Path(password_set.get('storageStatePath') or paths['password_set_state'])
            paths['password_effective_state'] = password_state_path
            result['passwordSetResult'] = {
                'success': bool(password_set.get('success')),
                'alreadySet': bool(password_set.get('alreadySet')),
                'storageStatePath': str(password_state_path),
                'verifiedByPasswordLoginAfterTimeout': bool(password_set.get('verifiedByPasswordLoginAfterTimeout')),
            }

        state = load_json(paths['storage_state'])
        if not password_status.get('completed'):
            effective_password_state = paths.get('password_effective_state') or paths['password_set_state']
            state = load_json(effective_password_state)
            paths['mfa_base_state'] = effective_password_state
            paths['recent_state'] = effective_password_state
            result['recentLoginStatePath'] = str(effective_password_state)
        else:
            paths['mfa_base_state'] = paths['storage_state']
        mfa = await enable_mfa(args, paths, state, bridge_result)
        result.update({
            'mfaLink': mfa.get('mfaLink') or '',
            'mfaSecret': mfa.get('mfaSecret') or '',
            'mfaAlreadyEnabled': bool(mfa.get('alreadyEnabled')),
            'mfaEnabledAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        })
        if not (mfa.get('mfaLink') or mfa.get('mfaSecret')):
            raise RuntimeError('NO_MFA_LINK_FOR_EXPORT')
        args.mfa_secret = mfa.get('mfaSecret') or extract_mfa_secret_from_link_or_value(mfa.get('mfaLink') or '')
        result['password'] = args.password
        result['passwordDerivedFromMfa'] = False
        result['passwordUsesFullMfaSecret'] = False
        log('MFA 已开启，保持 12 位随机密码不变，开始全新登录验证。')
        verified_state = await run_fresh_mfa_login(args, paths, mfa.get('mfaSecret') or '')
        verified_token = dig_token(verified_state)
        result['freshLoginVerified'] = True
        result['freshLoginVerifiedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        usage = await check_codex_usage(args, paths, verified_token or mfa['accessToken'])
        result.update(usage)
        result['success'] = True
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(args.result_path, result)
        latest = manual_dir / f'latest-{safe_email}.json'
        write_json(latest, result)
        log('步骤6/6：保存结果。')
        public_result = dict(result)
        public_result.pop('bridgeResult', None)
        public_result.pop('mfaSecret', None)
        public_result.pop('codeUrl', None)
        public_result.pop('usage', None)
        print('__MOTHER_BATCH_RESULT__' + json.dumps(public_result, ensure_ascii=False), flush=True)
    except Exception as error:
        result['error'] = redact(repr(error))
        result['savedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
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
