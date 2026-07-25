from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import copy
import datetime as _dt
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from chatgpt_api_health import (
    fetch_access_token_from_storage_state_curl_cffi,
    fetch_access_token_from_storage_state_ipv4,
)
from chatgpt_login_http import (
    ChatGptHttpLoginConfig,
    ChatGptHttpLoginProfile,
    run_chatgpt_http_login,
)
from chatgpt_register_http import (
    ChatGptHttpRegisterConfig,
    ChatGptHttpRegisterProfile,
    run_chatgpt_http_register,
)
from codex_oauth import run_codex_oauth_flow


_THIS_DIR = Path(__file__).resolve().parent
BASE_DIR = _THIS_DIR.parent if _THIS_DIR.name == "_toolcore" else _THIS_DIR
SUCCESS_DIR = BASE_DIR / "成功凭证"
FAIL_DIR = BASE_DIR / "失败记录"
STATE_DIR = BASE_DIR / "登录态"
AT_DIR = BASE_DIR / "AT文本"
TRACE_DIR = BASE_DIR / "trace"


@dataclass(slots=True)
class CommandResult:
    success: bool
    mode: str
    email: str
    message: str
    storage_state_path: str = ""
    at_txt_path: str = ""
    trace_path: str = ""
    success_credential_path: str = ""
    stage: str = ""
    error_code: str = ""


class ConsoleLogSink:
    def _emit(self, level: str, message: str) -> None:
        text = str(message or "").strip()
        if not text:
            return
        print(f"[{str(level or 'INFO').upper()}] {text}")

    def info(self, message: str) -> None:
        self._emit("INFO", message)

    def warn(self, message: str) -> None:
        self._emit("WARN", message)

    def error(self, message: str) -> None:
        self._emit("ERROR", message)

    def success(self, message: str) -> None:
        self._emit("SUCCESS", message)


def ensure_runtime_dirs() -> None:
    for path in (SUCCESS_DIR, FAIL_DIR, STATE_DIR, AT_DIR, TRACE_DIR):
        path.mkdir(parents=True, exist_ok=True)


def now_utc_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_name(text: str, *, fallback: str = "unknown") -> str:
    value = str(text or "").strip()
    if not value:
        return fallback
    safe = re.sub(r'[<>:"/\\|?*]+', "_", value)
    safe = safe.strip(" .")
    return safe or fallback


def _trace_path(mode: str, email_hint: str) -> str:
    stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    return str((TRACE_DIR / f"{_safe_name(mode)}_{_safe_name(email_hint)}_{stamp}.jsonl").resolve())


def state_path_for(email_hint: str) -> str:
    return str((STATE_DIR / f"{_safe_name(email_hint)}.json").resolve())


def at_path_for(email_hint: str) -> str:
    return str((AT_DIR / f"{_safe_name(email_hint)}.txt").resolve())


def success_path_for(email_hint: str) -> str:
    return str((SUCCESS_DIR / f"{_safe_name(email_hint)}.json").resolve())


def fail_path_for(email_hint: str) -> str:
    return str((FAIL_DIR / f"{_safe_name(email_hint)}.json").resolve())


def load_json(path: str | Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"JSON 根节点不是对象：{path}")
    return payload


def write_json(path: str | Path, payload: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(target)


def write_text(path: str | Path, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(str(text or ""), encoding="utf-8")
    temp.replace(target)


def derive_email_from_state(storage_state_path: str) -> str:
    try:
        payload = load_json(storage_state_path)
    except Exception:
        payload = {}
    for key in ("email", "oauth_email", "outlook_email"):
        value = str(payload.get(key) or "").strip()
        if "@" in value:
            return value
    session_summary = payload.get("session_summary")
    if isinstance(session_summary, dict):
        for key in ("email", "userEmail"):
            value = str(session_summary.get(key) or "").strip()
            if "@" in value:
                return value
    return Path(storage_state_path).stem


def parse_access_token_exp(token: str) -> tuple[int, str]:
    raw = str(token or "").strip()
    if raw.count(".") < 2:
        return 0, ""
    try:
        payload_part = raw.split(".", 2)[1]
        padding = "=" * ((4 - len(payload_part) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode((payload_part + padding).encode("ascii")).decode("utf-8"))
    except Exception:
        return 0, ""
    try:
        exp = int(payload.get("exp") or 0)
    except Exception:
        exp = 0
    if exp <= 0:
        return 0, ""
    try:
        exp_iso = _dt.datetime.fromtimestamp(exp, tz=_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except Exception:
        exp_iso = ""
    return exp, exp_iso


def read_access_token_from_storage_state(storage_state_path: str) -> str:
    try:
        payload = load_json(storage_state_path)
    except Exception:
        return ""
    for key in ("session_access_token", "accessToken"):
        value = str(payload.get(key) or "").strip()
        if value:
            return value
    return ""


def update_storage_state_token_fields(
    storage_state_path: str,
    *,
    token: str,
    status: int = 200,
    error_text: str = "",
    email: str = "",
) -> None:
    payload = load_json(storage_state_path)
    exp, exp_iso = parse_access_token_exp(token)
    payload["session_access_token"] = str(token or "").strip()
    payload["session_access_token_status"] = int(status or 0)
    payload["session_access_token_error"] = str(error_text or "")
    payload["session_access_token_updated_at"] = now_utc_iso()
    payload["session_access_token_exp"] = int(exp or 0)
    payload["session_access_token_expires_at"] = str(exp_iso or "")
    payload["accessToken"] = str(token or "").strip()
    if str(email or "").strip():
        payload.setdefault("email", str(email or "").strip())
    write_json(storage_state_path, payload)


def save_at_txt(email_hint: str, token: str, *, at_txt_path: str = "") -> str:
    target = str(at_txt_path or "").strip() or at_path_for(email_hint)
    write_text(target, str(token or "").strip())
    return target


async def extract_at_from_storage_state(
    *,
    storage_state_path: str,
    email_hint: str = "",
    at_txt_path: str = "",
) -> tuple[str, str]:
    existing_token = read_access_token_from_storage_state(storage_state_path)
    if existing_token:
        update_storage_state_token_fields(
            storage_state_path,
            token=existing_token,
            status=200,
            error_text="",
            email=email_hint,
        )
        return existing_token, save_at_txt(
            email_hint or derive_email_from_state(storage_state_path),
            existing_token,
            at_txt_path=at_txt_path,
        )
    last_error: Exception | None = None
    token = ""
    for runner in (fetch_access_token_from_storage_state_curl_cffi, fetch_access_token_from_storage_state_ipv4):
        try:
            token = await runner(storage_state_path=storage_state_path, timeout_ms=60_000)
            if token:
                break
        except Exception as error:  # noqa: BLE001
            last_error = error
    if not token:
        raise RuntimeError(str(last_error or "未能从 storage_state 提取到可用 accessToken。"))
    update_storage_state_token_fields(
        storage_state_path,
        token=token,
        status=200,
        error_text="",
        email=email_hint,
    )
    return token, save_at_txt(email_hint or derive_email_from_state(storage_state_path), token, at_txt_path=at_txt_path)


def parse_error_stage_code(message: str, *, default_stage: str = "exception", default_code: str = "runtime_error") -> tuple[str, str]:
    text = str(message or "").strip()
    if ":" in text:
        prefix = str(text.split(":", 1)[0] or "").strip()
        if prefix:
            return prefix, prefix
    return default_stage, default_code


def persist_failure_record(
    *,
    mode: str,
    email_hint: str,
    stage: str,
    error_code: str,
    message: str,
    storage_state_path: str = "",
    trace_path: str = "",
) -> str:
    email_text = str(email_hint or "").strip() or "unknown"
    path = fail_path_for(email_text)
    payload = {
        "email": email_text,
        "mode": str(mode or "").strip(),
        "stage": str(stage or "").strip(),
        "errorCode": str(error_code or "").strip(),
        "message": str(message or "").strip(),
        "storage_state_path": str(storage_state_path or "").strip(),
        "trace_path": str(trace_path or "").strip(),
        "updated_at": now_utc_iso(),
        "status": "failed",
    }
    write_json(path, payload)
    return path


def enrich_success_credential(
    *,
    success_path: str,
    email: str,
    password: str,
    storage_state_path: str,
    at_txt_path: str,
    trace_path: str,
) -> None:
    payload = load_json(success_path)
    token_exchange = payload.get("token_exchange")
    if not isinstance(token_exchange, dict):
        token_exchange = {
            "access_token": str(payload.get("access_token") or "").strip(),
            "refresh_token": str(payload.get("refresh_token") or "").strip(),
            "id_token": str(payload.get("id_token") or "").strip(),
        }
    payload["email"] = str(email or payload.get("email") or "").strip()
    payload["oauth_email"] = str(payload.get("oauth_email") or email or "").strip()
    payload["outlook_email"] = str(payload.get("outlook_email") or email or "").strip()
    payload["status"] = "success"
    payload["updated_at"] = now_utc_iso()
    payload["mode"] = "auth"
    payload["oai_password"] = str(password or "")
    payload["signup_route"] = str(payload.get("signup_route") or "chatgpt_http_auth_tool").strip()
    payload["storage_state_path"] = str(storage_state_path or "").strip()
    payload["at_txt_path"] = str(at_txt_path or "").strip()
    payload["trace_path"] = str(trace_path or payload.get("trace_path") or "").strip()
    payload["token_exchange"] = token_exchange
    write_json(success_path, payload)


@contextlib.contextmanager
def temporary_proxy_env(proxy_url: str) -> Iterator[None]:
    proxy = str(proxy_url or "").strip()
    if not proxy:
        yield
        return
    previous = os.environ.get("AIO_API_PROXY")
    os.environ["AIO_API_PROXY"] = proxy
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("AIO_API_PROXY", None)
        else:
            os.environ["AIO_API_PROXY"] = previous


def temporary_http_env() -> dict[str, str | None]:
    previous = {
        "AIO_CODEX_OAUTH_ENABLE_HTTP_PROVIDER": os.environ.get("AIO_CODEX_OAUTH_ENABLE_HTTP_PROVIDER"),
    }
    os.environ["AIO_CODEX_OAUTH_ENABLE_HTTP_PROVIDER"] = "1"
    return previous


def restore_env(previous: dict[str, str | None]) -> None:
    for key, value in previous.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def add_shared_network_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--proxy-url", default="", help="可选 HTTP 代理 URL")
    parser.add_argument("--trace", action="store_true", help="启用并落库 trace 文件")
    parser.add_argument("--timeout-seconds", type=float, default=360.0, help="主流程超时，默认 360 秒")
    parser.add_argument("--otp-timeout-seconds", type=float, default=180.0, help="OTP 总超时，默认 180 秒")
    parser.add_argument("--otp-interval-seconds", type=float, default=1.0, help="OTP 轮询间隔，默认 1 秒")


def add_managed_mail_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--managed-mail-provider", default="", help="托管邮箱 provider")
    parser.add_argument("--managed-mail-jwt", default="", help="托管邮箱 JWT")
    parser.add_argument("--managed-mail-api-base", default="", help="托管邮箱 API Base URL")
    parser.add_argument("--managed-mail-frontend-base", default="", help="托管邮箱前端 Base URL")
    parser.add_argument("--managed-mail-latest-n", type=int, default=20, help="托管邮箱最近邮件条数")
    parser.add_argument("--disable-managed-mail-otp", action="store_true", help="关闭 managed mail OTP")


def add_imap_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--use-imap-otp", action="store_true", help="启用 IMAP OTP")
    parser.add_argument("--imap-host", default="imap.2925.com", help="IMAP host")
    parser.add_argument("--imap-port", type=int, default=993, help="IMAP port")
    parser.add_argument("--imap-user", default="", help="IMAP 用户名")
    parser.add_argument("--imap-pass", default="", help="IMAP 密码")
    parser.add_argument("--imap-folder", default="Inbox", help="IMAP 文件夹")
    parser.add_argument("--imap-latest-n", type=int, default=80, help="IMAP 扫描最近邮件数")


def add_headless_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--headless", action="store_true", help="启用无头模式")


def add_login_identity_args(parser: argparse.ArgumentParser, *, require_password: bool = True) -> None:
    parser.add_argument("--email", required=True, help="账号邮箱")
    parser.add_argument("--password", required=require_password, help="账号密码")


def add_register_identity_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--email", required=True, help="账号邮箱")
    parser.add_argument("--password", required=True, help="账号密码")
    parser.add_argument("--full-name", default="Alex Walker", help="注册姓名")
    parser.add_argument("--birth-date", default="2000-06-15", help="生日，格式 YYYY-MM-DD")


def add_mfa_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mfa-totp-secret", default="", help="可选 TOTP 密钥")


def summarize_success(result: CommandResult) -> None:
    print(result.message)
    if result.storage_state_path:
        print(f"登录态: {result.storage_state_path}")
    if result.at_txt_path:
        print(f"AT文本: {result.at_txt_path}")
    if result.success_credential_path:
        print(f"成功凭证: {result.success_credential_path}")
    if result.trace_path:
        print(f"Trace: {result.trace_path}")


def summarize_failure(result: CommandResult, *, failure_record_path: str) -> None:
    print(result.message)
    if result.storage_state_path:
        print(f"登录态: {result.storage_state_path}")
    if result.trace_path:
        print(f"Trace: {result.trace_path}")
    print(f"失败记录: {failure_record_path}")


async def run_register_flow(args: argparse.Namespace) -> CommandResult:
    ensure_runtime_dirs()
    email = str(args.email or "").strip().lower()
    state_path = state_path_for(email)
    trace_path = _trace_path("register", email) if bool(args.trace) else ""
    log = ConsoleLogSink()
    with temporary_proxy_env(str(args.proxy_url or "")):
        result = await run_chatgpt_http_register(
            profile=ChatGptHttpRegisterProfile(
                email=email,
                password=str(args.password or ""),
                fullName=str(args.full_name or "").strip(),
                birthDate=str(args.birth_date or "").strip(),
            ),
            config=ChatGptHttpRegisterConfig(
                timeoutSeconds=float(args.timeout_seconds or 360.0),
                traceEnabled=bool(args.trace),
                tracePath=trace_path,
                storageStatePath=state_path,
                proxyUrl=str(args.proxy_url or "").strip(),
                useManagedMailOtp=not bool(args.disable_managed_mail_otp),
                managedMailProvider=str(args.managed_mail_provider or "").strip(),
                managedMailJwt=str(args.managed_mail_jwt or "").strip(),
                managedMailApiBase=str(args.managed_mail_api_base or "").strip(),
                managedMailFrontendBase=str(args.managed_mail_frontend_base or "").strip(),
                managedMailLatestN=int(args.managed_mail_latest_n or 20),
                useImapOtp=bool(args.use_imap_otp),
                otpTimeoutSeconds=float(args.otp_timeout_seconds or 180.0),
                otpIntervalSeconds=float(args.otp_interval_seconds or 1.0),
                imapHost=str(args.imap_host or "imap.2925.com").strip() or "imap.2925.com",
                imapPort=int(args.imap_port or 993),
                imapUser=str(args.imap_user or "").strip(),
                imapPass=str(args.imap_pass or ""),
                imapFolder=str(args.imap_folder or "Inbox").strip() or "Inbox",
                imapLatestN=int(args.imap_latest_n or 80),
            ),
            logInfo=log.info,
            logWarn=log.warn,
            logError=log.error,
        )
    details = dict(getattr(result, "details", {}) or {})
    final_state_path = str(details.get("storageStatePath") or state_path).strip()
    final_trace_path = str(details.get("tracePath") or trace_path).strip()
    if not bool(getattr(result, "success", False)):
        return CommandResult(
            success=False,
            mode="register",
            email=email,
            message=str(getattr(result, "message", "") or "HTTP 注册失败"),
            storage_state_path=final_state_path,
            trace_path=final_trace_path,
            stage=str(getattr(result, "stage", "") or "register_failed"),
            error_code=str(getattr(result, "errorCode", "") or "register_failed"),
        )
    _token, at_txt_path = await extract_at_from_storage_state(
        storage_state_path=final_state_path,
        email_hint=email,
    )
    return CommandResult(
        success=True,
        mode="register",
        email=email,
        message="HTTP 注册成功，AT 已落库",
        storage_state_path=final_state_path,
        at_txt_path=at_txt_path,
        trace_path=final_trace_path,
    )


async def run_login_flow(args: argparse.Namespace) -> CommandResult:
    ensure_runtime_dirs()
    email = str(args.email or "").strip().lower()
    state_path = state_path_for(email)
    trace_path = _trace_path("login", email) if bool(args.trace) else ""
    log = ConsoleLogSink()
    with temporary_proxy_env(str(args.proxy_url or "")):
        result = await run_chatgpt_http_login(
            profile=ChatGptHttpLoginProfile(
                email=email,
                password=str(args.password or ""),
                mfaTotpSecret=str(args.mfa_totp_secret or "").strip(),
            ),
            config=ChatGptHttpLoginConfig(
                timeoutSeconds=float(args.timeout_seconds or 240.0),
                traceEnabled=bool(args.trace),
                tracePath=trace_path,
                storageStatePath=state_path,
                proxyUrl=str(args.proxy_url or "").strip(),
                useManagedMailOtp=not bool(args.disable_managed_mail_otp),
                managedMailProvider=str(args.managed_mail_provider or "").strip(),
                managedMailJwt=str(args.managed_mail_jwt or "").strip(),
                managedMailApiBase=str(args.managed_mail_api_base or "").strip(),
                managedMailFrontendBase=str(args.managed_mail_frontend_base or "").strip(),
                managedMailLatestN=int(args.managed_mail_latest_n or 20),
                useImapOtp=bool(args.use_imap_otp),
                otpTimeoutSeconds=float(args.otp_timeout_seconds or 180.0),
                otpIntervalSeconds=float(args.otp_interval_seconds or 1.0),
                imapHost=str(args.imap_host or "imap.2925.com").strip() or "imap.2925.com",
                imapPort=int(args.imap_port or 993),
                imapUser=str(args.imap_user or "").strip(),
                imapPass=str(args.imap_pass or ""),
                imapFolder=str(args.imap_folder or "Inbox").strip() or "Inbox",
                imapLatestN=int(args.imap_latest_n or 80),
            ),
            logInfo=log.info,
            logWarn=log.warn,
            logError=log.error,
        )
    details = dict(getattr(result, "details", {}) or {})
    final_state_path = str(details.get("storageStatePath") or state_path).strip()
    final_trace_path = str(details.get("tracePath") or trace_path).strip()
    if not bool(getattr(result, "success", False)):
        return CommandResult(
            success=False,
            mode="login",
            email=email,
            message=str(getattr(result, "message", "") or "HTTP 登录失败"),
            storage_state_path=final_state_path,
            trace_path=final_trace_path,
            stage=str(getattr(result, "stage", "") or "login_failed"),
            error_code=str(getattr(result, "errorCode", "") or "login_failed"),
        )
    _token, at_txt_path = await extract_at_from_storage_state(
        storage_state_path=final_state_path,
        email_hint=email,
    )
    return CommandResult(
        success=True,
        mode="login",
        email=email,
        message="HTTP 登录成功，AT 已落库",
        storage_state_path=final_state_path,
        at_txt_path=at_txt_path,
        trace_path=final_trace_path,
    )


async def run_extract_at_flow(args: argparse.Namespace) -> CommandResult:
    ensure_runtime_dirs()
    storage_state_path = str(args.storage_state or "").strip()
    if not storage_state_path:
        return CommandResult(
            success=False,
            mode="extract_at",
            email="unknown",
            message="提取 AT 失败：缺少 storage_state 路径。",
            stage="validate_args",
            error_code="missing_storage_state",
        )
    email_hint = str(args.email or "").strip() or derive_email_from_state(storage_state_path)
    at_target = str(args.at_file or "").strip()
    try:
        _token, at_txt_path = await extract_at_from_storage_state(
            storage_state_path=storage_state_path,
            email_hint=email_hint,
            at_txt_path=at_target,
        )
    except Exception as error:  # noqa: BLE001
        stage, error_code = parse_error_stage_code(str(error), default_stage="extract_at_failed", default_code="extract_at_failed")
        return CommandResult(
            success=False,
            mode="extract_at",
            email=email_hint,
            message=f"提取 AT 失败：{error}",
            storage_state_path=storage_state_path,
            stage=stage,
            error_code=error_code,
        )
    return CommandResult(
        success=True,
        mode="extract_at",
        email=email_hint,
        message="AT 已落库",
        storage_state_path=storage_state_path,
        at_txt_path=at_txt_path,
    )


async def run_auth_flow(args: argparse.Namespace) -> CommandResult:
    ensure_runtime_dirs()
    requested_state_path = str(args.storage_state or "").strip()
    email = str(args.email or "").strip().lower()
    password = str(args.password or "")
    trace_path = _trace_path("auth", email or requested_state_path or "state") if bool(args.trace) else ""

    state_path = requested_state_path
    at_txt_path = ""
    if state_path:
        if not email:
            email = derive_email_from_state(state_path)
        try:
            _token, at_txt_path = await extract_at_from_storage_state(storage_state_path=state_path, email_hint=email)
        except Exception as error:  # noqa: BLE001
            stage, error_code = parse_error_stage_code(str(error), default_stage="extract_at_failed", default_code="extract_at_failed")
            return CommandResult(
                success=False,
                mode="auth",
                email=email or "unknown",
                message=f"认证前提取 AT 失败：{error}",
                storage_state_path=state_path,
                stage=stage,
                error_code=error_code,
            )
    else:
        if not email or "@" not in email:
            return CommandResult(
                success=False,
                mode="auth",
                email=email or "unknown",
                message="认证失败：未提供有效邮箱，也没有可复用 storage_state。",
                stage="validate_args",
                error_code="missing_email",
            )
        if not password:
            return CommandResult(
                success=False,
                mode="auth",
                email=email,
                message="认证失败：未提供密码，且没有可复用 storage_state。",
                stage="validate_args",
                error_code="missing_password",
            )
        login_result = await run_login_flow(copy.deepcopy(args))
        if not login_result.success:
            return CommandResult(
                success=False,
                mode="auth",
                email=email,
                message=f"认证失败：前置 HTTP 登录未完成。{login_result.message}",
                storage_state_path=login_result.storage_state_path,
                trace_path=login_result.trace_path,
                stage=login_result.stage or "login_failed",
                error_code=login_result.error_code or "login_failed",
            )
        state_path = login_result.storage_state_path
        at_txt_path = login_result.at_txt_path

    success_path = success_path_for(email or derive_email_from_state(state_path))
    log = ConsoleLogSink()
    env_snapshot = temporary_http_env()
    try:
        with temporary_proxy_env(str(args.proxy_url or "")):
            oauth_result = await run_codex_oauth_flow(
                email=email,
                password=password,
                storage_state_path=state_path,
                output_path=success_path,
                headless=bool(args.headless),
                log=log,
                otp_timeout_sec=float(args.otp_timeout_seconds or 180.0),
                otp_interval_sec=float(args.otp_interval_seconds or 1.0),
                mfa_totp_secret=str(args.mfa_totp_secret or "").strip(),
                use_imap_otp=bool(args.use_imap_otp),
                use_managed_mail_otp=not bool(args.disable_managed_mail_otp),
                managed_mail_provider=str(args.managed_mail_provider or "").strip(),
                managed_mail_jwt=str(args.managed_mail_jwt or "").strip(),
                managed_mail_api_base=str(args.managed_mail_api_base or "").strip(),
                managed_mail_frontend_base=str(args.managed_mail_frontend_base or "").strip(),
                managed_mail_latest_n=int(args.managed_mail_latest_n or 20),
                imap_host=str(args.imap_host or "imap.2925.com").strip() or "imap.2925.com",
                imap_port=int(args.imap_port or 993),
                imap_user=str(args.imap_user or "").strip(),
                imap_pass=str(args.imap_pass or ""),
                imap_folder=str(args.imap_folder or "Inbox").strip() or "Inbox",
                imap_latest_n=int(args.imap_latest_n or 80),
                timeout_sec=float(args.timeout_seconds or 360.0),
                provider="http",
                expected_workspace_id=str(args.expected_workspace_id or "").strip(),
            )
    except Exception as error:  # noqa: BLE001
        restore_env(env_snapshot)
        stage, error_code = parse_error_stage_code(str(error), default_stage="auth_failed", default_code="auth_failed")
        return CommandResult(
            success=False,
            mode="auth",
            email=email or "unknown",
            message=f"HTTP 认证失败：{error}",
            storage_state_path=state_path,
            trace_path=trace_path,
            stage=stage,
            error_code=error_code,
        )
    restore_env(env_snapshot)
    final_trace_path = str(oauth_result.get("trace_path") or trace_path).strip()
    if not at_txt_path:
        _token, at_txt_path = await extract_at_from_storage_state(storage_state_path=state_path, email_hint=email)
    enrich_success_credential(
        success_path=success_path,
        email=email,
        password=password,
        storage_state_path=state_path,
        at_txt_path=at_txt_path,
        trace_path=final_trace_path,
    )
    return CommandResult(
        success=True,
        mode="auth",
        email=email,
        message="HTTP 认证成功，AT 已落库",
        storage_state_path=state_path,
        at_txt_path=at_txt_path,
        trace_path=final_trace_path,
        success_credential_path=success_path,
    )
