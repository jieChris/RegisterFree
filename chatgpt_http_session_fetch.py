#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from argparse import Namespace
from pathlib import Path
from typing import Any

MARKER = "__CHATGPT_HTTP_SESSION_FETCH_RESULT__"

from mother_batch_register import (  # noqa: E402
    account_safe_name,
    dig_token,
    ensure_url,
    extract_mfa_secret_from_link_or_value,
    fetch_email_code,
    load_json,
    prefer_http_tool_paths,
    redact,
    start_account_proxy_bridge,
    stop_account_proxy_bridge,
    write_json,
)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def compact(value: Any, limit: int = 1000) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return redact(text[: max(1, int(limit or 1000))])


def load_config(path: str) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8") or "{}")
    if not isinstance(payload, dict):
        raise RuntimeError("Session/AT HTTP config must be a JSON object")
    return payload


def first_non_empty(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def make_paths(config: dict[str, Any], email: str) -> dict[str, str]:
    base = Path.cwd()
    safe = re.sub(r"[^A-Za-z0-9_.@+-]+", "_", email or "account")
    stamp = f"{int(time.time() * 1000)}_{os.getpid()}"
    storage_state = first_non_empty(
        config.get("storageStatePath"),
        config.get("storage_state_path"),
        str(base / "logs" / "sub_account_session_fetch" / "state" / f"{safe}.json"),
    )
    session_artifact = first_non_empty(
        config.get("sessionArtifactPath"),
        config.get("session_artifact_path"),
        str(base / "logs" / "sub_account_sessions" / f"{safe}_{stamp}.json"),
    )
    trace_path = first_non_empty(
        config.get("tracePath"),
        config.get("trace_path"),
        str(base / "logs" / "sub_account_session_fetch" / "trace" / f"{safe}_{stamp}.jsonl"),
    )
    result_path = first_non_empty(
        config.get("resultPath"),
        config.get("result_path"),
        str(base / "logs" / "sub_account_session_fetch" / "result" / f"{safe}_{stamp}.json"),
    )
    for p in (storage_state, session_artifact, trace_path, result_path):
        Path(p).expanduser().parent.mkdir(parents=True, exist_ok=True)
    return {
        "storageStatePath": str(Path(storage_state).expanduser()),
        "sessionArtifactPath": str(Path(session_artifact).expanduser()),
        "tracePath": str(Path(trace_path).expanduser()),
        "resultPath": str(Path(result_path).expanduser()),
    }


def install_code_url_poller(login_mod: Any, code_url: str, *, default_timeout: float, default_interval: float) -> None:
    def poller(*, email, otp_timeout_sec, otp_interval_sec, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, blocked_codes, not_before_ts, log, loop):
        _ = email, imap_host, imap_port, imap_user, imap_pass, imap_folder, imap_latest_n, log, loop
        print("【Session/AT HTTP】登录需要邮箱验证码，正在通过原邮箱取码 URL 自动获取。", flush=True)
        return fetch_email_code(
            code_url,
            blocked=blocked_codes,
            timeout=float(otp_timeout_sec or default_timeout or 180),
            interval=float(otp_interval_sec or default_interval or 2),
            not_before_ts=not_before_ts,
        )

    login_mod._poll_imap_code_sync = poller


async def fetch_session_payload_from_state(storage_state_path: str, proxy_url: str, *, timeout_ms: int = 60000) -> tuple[dict[str, Any], int, str]:
    prefer_http_tool_paths()
    from _toolcore.codex_oauth import _build_http_provider_request_context, _request_with_context  # type: ignore

    ctx = _build_http_provider_request_context(
        storage_state_path=str(storage_state_path),
        proxy_url=str(proxy_url or "").strip(),
        impersonate=os.environ.get("AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE", "chrome136") or "chrome136",
    )
    try:
        payload, status, text, _response_url, _response_headers = await _request_with_context(
            ctx,
            method="GET",
            url="https://chatgpt.com/api/auth/session",
            headers={
                "accept": "application/json",
                "referer": "https://chatgpt.com/",
                "origin": "https://chatgpt.com",
            },
            body_text="",
            timeout_ms=max(15000, int(timeout_ms or 60000)),
            max_redirects=0,
        )
        if isinstance(payload, dict):
            return payload, int(status or 0), str(text or "")
        try:
            parsed = json.loads(str(text or "{}"))
            if isinstance(parsed, dict):
                return parsed, int(status or 0), str(text or "")
        except Exception:
            pass
        return {}, int(status or 0), str(text or "")
    finally:
        try:
            await ctx.dispose()
        except Exception:
            pass


async def run_flow(config: dict[str, Any]) -> dict[str, Any]:
    email = str(config.get("email") or "").strip().lower()
    if not email or "@" not in email:
        raise RuntimeError("Session/AT HTTP 获取失败：邮箱格式无效")
    password = str(config.get("password") or "")
    if not password.strip():
        raise RuntimeError("Session/AT HTTP 获取失败：账号密码为空")
    mfa_secret = extract_mfa_secret_from_link_or_value(
        first_non_empty(config.get("mfaTotpSecret"), config.get("mfa_totp_secret"), config.get("mfaSecret"), config.get("mfa_secret"), config.get("mfaLink"), config.get("mfa_link"))
    )
    if not mfa_secret:
        raise RuntimeError("Session/AT HTTP 获取失败：账号 MFA 为空")
    code_url = ensure_url(first_non_empty(config.get("codeUrl"), config.get("code_url"), config.get("mailCodeUrl"), config.get("mail_code_url")))
    proxy = str(config.get("proxy") or config.get("proxyUrl") or config.get("proxy_url") or "").strip()
    timeout_ms = max(60000, int(float(config.get("timeoutMs") or config.get("timeout_ms") or 480000)))
    timeout_sec = max(60.0, timeout_ms / 1000.0)
    otp_timeout_sec = max(30.0, float(config.get("otpTimeoutSeconds") or config.get("otp_timeout_seconds") or min(timeout_sec, 240.0)))
    otp_interval_sec = max(1.0, float(config.get("otpIntervalSeconds") or config.get("otp_interval_seconds") or 2.0))
    paths = make_paths(config, email)

    os.environ["AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK"] = "0"
    os.environ["AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE"] = os.environ.get("AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE") or "chrome136"
    flow_name = first_non_empty(config.get("fingerprintFlow"), config.get("fingerprint_flow"), (config.get("fingerprint") or {}).get("flowName") if isinstance(config.get("fingerprint"), dict) else "")
    if flow_name:
        os.environ["AIO_CODEX_OAUTH_HTTP_FINGERPRINT_FLOW"] = flow_name
    if proxy:
        os.environ["AIO_API_PROXY"] = proxy

    prefer_http_tool_paths()
    import _toolcore.chatgpt_login_http as login_mod  # type: ignore
    from _toolcore.chatgpt_login_http import ChatGptHttpLoginConfig, ChatGptHttpLoginProfile, run_chatgpt_http_login  # type: ignore

    if code_url:
        install_code_url_poller(login_mod, code_url, default_timeout=otp_timeout_sec, default_interval=otp_interval_sec)

    safe_email = account_safe_name(email)
    stamp = f"{int(time.time() * 1000)}_{os.getpid()}"
    proxy_bridge = None
    args = Namespace(
        email=email,
        code_url=code_url,
        password=password,
        proxy=proxy,
        timeout_seconds=timeout_sec,
        otp_timeout_seconds=otp_timeout_sec,
        otp_interval_seconds=otp_interval_sec,
    )
    try:
        proxy_bridge = start_account_proxy_bridge(args, Path.cwd() / "logs" / "sub_account_session_fetch", safe_email, stamp)
        effective_proxy = str(getattr(args, "proxy", "") or "").strip()
        print(f"【Session/AT HTTP】开始纯 HTTP 登录获取 Session：{email} proxy={'yes' if effective_proxy else 'direct'}", flush=True)
        res = await run_chatgpt_http_login(
            profile=ChatGptHttpLoginProfile(email=email, password=password, mfaTotpSecret=mfa_secret),
            config=ChatGptHttpLoginConfig(
                timeoutSeconds=timeout_sec,
                traceEnabled=True,
                tracePath=paths["tracePath"],
                storageStatePath=paths["storageStatePath"],
                proxyUrl=effective_proxy,
                useManagedMailOtp=False,
                useImapOtp=bool(code_url),
                otpTimeoutSeconds=otp_timeout_sec,
                otpIntervalSeconds=otp_interval_sec,
                imapUser=email,
                imapPass="code-url" if code_url else "",
            ),
            logInfo=lambda m: print(redact(m), flush=True),
            logWarn=lambda m: print(redact(m), flush=True),
            logError=lambda m: print(redact(m), flush=True),
        )
        details = res.details if isinstance(getattr(res, "details", None), dict) else {}
        if not res.success:
            raise RuntimeError(str(res.message or "HTTP 登录失败"))

        state = load_json(paths["storageStatePath"])
        state_token = dig_token(state)
        session_payload, session_status, session_text = await fetch_session_payload_from_state(
            paths["storageStatePath"],
            effective_proxy,
            timeout_ms=min(timeout_ms, 90000),
        )
        session_token = dig_token(session_payload)
        access_token = first_non_empty(session_token, state_token)
        if access_token and not session_token:
            session_payload = dict(session_payload or {})
            session_payload["accessToken"] = access_token
        if not access_token:
            raise RuntimeError(f"Session/AT HTTP 获取失败：/api/auth/session 未找到 access token（status={session_status}, body={compact(session_text, 220)}）")

        artifact = {
            "email": email,
            "capturedAt": now_iso(),
            "source": "session_fetch_http_login",
            "httpStatus": int(session_status or 0),
            "httpLogin": {
                "success": bool(res.success),
                "stage": str(res.stage or ""),
                "errorCode": str(res.errorCode or ""),
                "message": str(res.message or ""),
                "details": details,
            },
            "proxySourceKey": str(config.get("proxySourceKey") or ""),
            "proxyBridgeEnabled": bool(getattr(args, "proxy_bridge_enabled", False)),
            "fingerprintFlow": flow_name,
            "session": session_payload or {"accessToken": access_token},
            "accessToken": access_token,
            "storageStatePath": paths["storageStatePath"],
            "tracePath": paths["tracePath"],
        }
        write_json(paths["sessionArtifactPath"], artifact)
        result = {
            "success": True,
            "mode": "http_session_fetch",
            "email": email,
            "accessToken": access_token,
            "sessionData": artifact["session"],
            "sessionArtifactPath": paths["sessionArtifactPath"],
            "storageStatePath": paths["storageStatePath"],
            "tracePath": paths["tracePath"],
            "sessionStatus": int(session_status or 0),
            "proxyBridgeEnabled": bool(getattr(args, "proxy_bridge_enabled", False)),
            "completedAt": now_iso(),
        }
        write_json(paths["resultPath"], result)
        print("【Session/AT HTTP】已获取完整 Session 和 AccessToken。", flush=True)
        return result
    finally:
        stop_account_proxy_bridge(proxy_bridge)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    return parser.parse_args()


async def amain() -> int:
    args = parse_args()
    config: dict[str, Any] = {}
    result_path = ""
    try:
        config = load_config(args.config)
        result_path = first_non_empty(config.get("resultPath"), config.get("result_path"))
        result = await run_flow(config)
        print(MARKER + json.dumps(result, ensure_ascii=False, separators=(",", ":")), flush=True)
        return 0
    except Exception as error:
        payload = {
            "success": False,
            "mode": "http_session_fetch",
            "email": str(config.get("email") or "").strip() if isinstance(config, dict) else "",
            "error": compact(error, 1000),
            "message": compact(error, 1000),
            "completedAt": now_iso(),
        }
        if result_path:
            try:
                write_json(result_path, payload)
            except Exception:
                pass
        print(MARKER + json.dumps(payload, ensure_ascii=False, separators=(",", ":")), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(amain()))
