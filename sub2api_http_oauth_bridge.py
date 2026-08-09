#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

MARKER = "__SUB2API_OAUTH_RESULT__"
DEFAULT_TIGER_SMS_BASE_URL = "https://api.tiger-sms.com"
TIGER_SMS_ENDPOINT_PATH = "/stubs/handler_api.php"


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def compact(value: Any, limit: int = 500) -> str:
    text = str(value or "").strip()
    text = re.sub(r"\s+", " ", text)
    return text[: max(1, int(limit or 500))]


def redact_tiger(value: Any) -> str:
    return re.sub(
        r"([?&](?:api_key|apiKey|key|token)=)[^&\s]+",
        r"\1[REDACTED]",
        str(value or ""),
        flags=re.I,
    )


def write_json(path: str, payload: Any) -> None:
    if not str(path or "").strip():
        return
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def load_json(path: str) -> dict[str, Any]:
    target = Path(str(path or "").strip()).expanduser()
    payload = json.loads(target.read_text(encoding="utf-8") or "{}")
    if not isinstance(payload, dict):
        raise RuntimeError("Sub2API HTTP OAuth config must be a JSON object")
    return payload


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def normalize_base_url(value: Any, fallback: str = DEFAULT_TIGER_SMS_BASE_URL) -> str:
    raw = str(value or fallback).strip() or fallback
    if not re.match(r"^https?://", raw, flags=re.I):
        raw = "https://" + raw
    raw = re.sub(r"/+$", "", raw)
    if raw.lower().endswith(TIGER_SMS_ENDPOINT_PATH.lower()):
        raw = raw[: -len(TIGER_SMS_ENDPOINT_PATH)]
    return re.sub(r"/+$", "", raw)


def digits_only(value: Any) -> str:
    return "".join(ch for ch in str(value or "") if ch.isdigit())


def extract_code(value: Any) -> str:
    text = str(value or "")
    matches = re.findall(r"\b(\d{4,8})\b", text)
    return str(matches[-1]).strip() if matches else ""


def get_nested_dicts(payload: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        out.append(payload)
        for key in ("data", "result", "activation", "response"):
            child = payload.get(key)
            if isinstance(child, dict):
                out.append(child)
    return out


@dataclass
class TigerPhoneCandidate:
    phone: str
    activation_id: str
    source: str = "tiger_sms"
    phone_e164: str = ""
    national_number: str = ""
    country_code: str = ""
    calling_code: str = ""
    raw: Any = None


class TigerSmsBridgeClient:
    def __init__(self, *, api_key: str, base_url: str, service_code: str, country: str = "6", max_price: str = "", log_fn: Optional[Callable[[str], None]] = None) -> None:
        self.api_key = str(api_key or "").strip()
        self.base_url = normalize_base_url(base_url)
        self.service_code = str(service_code or "").strip()
        self.country = str(country or "6").strip() or "6"
        self.max_price = str(max_price or "").strip()
        self.log_fn = log_fn
        if not self.api_key:
            raise RuntimeError("Tiger SMS API Key 未配置")
        if not self.service_code:
            raise RuntimeError("Tiger SMS 服务 code 未配置")

    def log(self, message: str) -> None:
        if callable(self.log_fn):
            self.log_fn(str(message or ""))

    def build_url(self, action: str, params: Optional[dict[str, Any]] = None) -> str:
        url = urllib.parse.urlsplit(f"{self.base_url}{TIGER_SMS_ENDPOINT_PATH}")
        query = {
            "action": str(action or "").strip(),
            "api_key": self.api_key,
        }
        for key, value in dict(params or {}).items():
            if value is None or value == "":
                continue
            query[str(key)] = str(value)
        return urllib.parse.urlunsplit((url.scheme, url.netloc, url.path, urllib.parse.urlencode(query), ""))

    def request(self, action: str, params: Optional[dict[str, Any]] = None, *, timeout: float = 30.0) -> tuple[Any, str, int]:
        url = self.build_url(action, params)
        req = urllib.request.Request(
            url,
            headers={
                "accept": "application/json,text/plain,*/*",
                "user-agent": "PPlus-Sub2API-TigerSMS/1.0",
            },
            method="GET",
        )
        status = 0
        raw = ""
        try:
            with urllib.request.urlopen(req, timeout=max(3.0, float(timeout or 30.0))) as resp:
                status = int(getattr(resp, "status", 0) or 0)
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            status = int(getattr(error, "code", 0) or 0)
            try:
                raw = error.read().decode("utf-8", errors="replace")
            except Exception:
                raw = str(error)
        except Exception as error:
            raise RuntimeError(f"Tiger SMS {action} 请求失败: {redact_tiger(error)}") from error

        parsed: Any = None
        try:
            parsed = json.loads(raw or "")
        except Exception:
            parsed = None
        detail = raw.strip()
        body_token = detail.split()[0].split(":")[0] if detail else ""
        if status == 429 or re.search(r"too\s+many\s+requests", detail, flags=re.I):
            raise RuntimeError(f"Tiger SMS {action} 失败 HTTP 429: Too Many Requests")
        if status < 200 or status >= 300:
            raise RuntimeError(f"Tiger SMS {action} 失败 HTTP {status}: {redact_tiger(compact(detail, 240))}")
        if isinstance(parsed, dict):
            for obj in get_nested_dicts(parsed):
                title = str(obj.get("title") or obj.get("error") or "").strip()
                status_text = str(obj.get("status") or "").strip().lower()
                if title:
                    raise RuntimeError(f"Tiger SMS {action} 失败: {redact_tiger(title)}")
                if status_text and status_text not in {"success", "ok"}:
                    raise RuntimeError(f"Tiger SMS {action} 失败: {redact_tiger(status_text)}")
        elif re.match(r"^(BAD_|NO_|WRONG_|ACCESS_CANCEL|STATUS_CANCEL|Too\s+Many\s+Requests)\b", body_token, flags=re.I):
            raise RuntimeError(f"Tiger SMS {action} 失败: {redact_tiger(compact(detail, 240))}")
        return parsed if parsed is not None else raw, raw, status

    def get_number(self) -> TigerPhoneCandidate:
        params: dict[str, Any] = {
            "service": self.service_code,
            "country": self.country,
        }
        if self.max_price:
            params["maxPrice"] = self.max_price
        last_error = ""
        for action in ("getNumberV2", "getNumber"):
            try:
                data, text, _status = self.request(action, params, timeout=35.0)
                candidate = self._parse_activation(data, text)
                if candidate:
                    self.log(f"[Sub2API HTTP OAuth][Tiger SMS] number acquired: activation={candidate.activation_id} phone={mask_phone(candidate.phone)}")
                    return candidate
                last_error = f"{action} 未返回可用号码: {compact(text or data, 240)}"
            except Exception as error:
                last_error = str(error or "")
                if action == "getNumberV2" and "BAD_ACTION" in last_error.upper():
                    continue
                raise
        raise RuntimeError(last_error or "Tiger SMS 未返回可用号码")

    def _parse_activation(self, data: Any, text: str) -> Optional[TigerPhoneCandidate]:
        for obj in get_nested_dicts(data):
            activation_id = str(obj.get("activationId") or obj.get("activation_id") or obj.get("id") or "").strip()
            phone_number = digits_only(obj.get("phoneNumber") or obj.get("phone_number") or obj.get("number") or obj.get("phone") or "")
            if activation_id and phone_number:
                calling_code = digits_only(obj.get("countryPhoneCode") or obj.get("country_phone_code") or obj.get("callingCode") or obj.get("calling_code") or "")
                country_code = str(obj.get("countryCode") or obj.get("country_code") or self.country or "").strip()
                phone_e164, national = build_phone_variants(phone_number, calling_code)
                return TigerPhoneCandidate(
                    phone=phone_e164 or phone_number,
                    activation_id=activation_id,
                    phone_e164=phone_e164,
                    national_number=national,
                    country_code=country_code,
                    calling_code=calling_code,
                    raw=data,
                )
        match = re.match(r"^ACCESS_NUMBER:([^:]+):([^:]+)$", str(text or "").strip(), flags=re.I)
        if match:
            activation_id = str(match.group(1) or "").strip()
            phone_number = digits_only(match.group(2) or "")
            phone_e164, national = build_phone_variants(phone_number, "")
            return TigerPhoneCandidate(
                phone=phone_e164 or phone_number,
                activation_id=activation_id,
                phone_e164=phone_e164,
                national_number=national,
                country_code=self.country,
                calling_code="",
                raw=text,
            )
        return None

    def wait_for_code(self, candidate: TigerPhoneCandidate, *, timeout: int = 180, interval: float = 3.0) -> str:
        deadline = time.monotonic() + max(30.0, float(timeout or 180))
        attempt = 0
        last_error = ""
        while time.monotonic() < deadline:
            attempt += 1
            if attempt == 1 or attempt % 5 == 0:
                self.log(f"[Sub2API HTTP OAuth][Tiger SMS] polling activation={candidate.activation_id} attempt={attempt}")
            for action in ("getStatusV2", "getStatus"):
                try:
                    data, text, _status = self.request(action, {"id": candidate.activation_id}, timeout=20.0)
                    code = self._parse_status_code(data, text)
                    if code:
                        self.log(f"[Sub2API HTTP OAuth][Tiger SMS] code received: activation={candidate.activation_id} code=****")
                        return code
                    body = str(text or data or "")
                    if re.search(r"STATUS_CANCEL|NO_ACTIVATION", body, flags=re.I):
                        raise RuntimeError(compact(body, 180))
                    last_error = compact(body, 180)
                    break
                except Exception as error:
                    last_error = str(error or "")
                    if action == "getStatusV2" and "BAD_ACTION" in last_error.upper():
                        continue
                    if "HTTP 429" in last_error or "Too Many Requests" in last_error:
                        time.sleep(max(5.0, float(interval or 3.0)))
                        break
                    raise
            time.sleep(max(1.0, float(interval or 3.0)))
        raise RuntimeError(f"Tiger SMS 取码超时: activation={candidate.activation_id}{f' last={last_error}' if last_error else ''}")

    def _parse_status_code(self, data: Any, text: str) -> str:
        for obj in get_nested_dicts(data):
            sms = obj.get("sms") if isinstance(obj, dict) else None
            if isinstance(sms, dict):
                code = str(sms.get("code") or "").strip() or extract_code(sms.get("text") or sms.get("message") or "")
                if code:
                    return code
            code = str(obj.get("code") or obj.get("otp") or obj.get("verificationCode") or "").strip()
            if code:
                return code
            text_value = obj.get("text") or obj.get("message") or obj.get("sms") or ""
            code = extract_code(text_value)
            if code:
                return code
        body = str(text or "").strip()
        ok = re.match(r"^STATUS_OK:(.+)$", body, flags=re.I) or re.match(r"^STATUS_WAIT_RETRY:(.+)$", body, flags=re.I)
        if ok:
            payload = str(ok.group(1) or "").strip()
            return extract_code(payload) or payload
        return ""

    def set_status(self, candidate: TigerPhoneCandidate, status_value: int) -> None:
        last_error = ""
        for action in ("setStatusV2", "setStatus"):
            try:
                self.request(action, {"id": candidate.activation_id, "status": str(int(status_value))}, timeout=15.0)
                return
            except Exception as error:
                last_error = str(error or "")
                if action == "setStatusV2" and "BAD_ACTION" in last_error.upper():
                    continue
                return
        if last_error:
            self.log(f"[Sub2API HTTP OAuth][Tiger SMS] setStatus ignored: {redact_tiger(last_error)}")


def build_phone_variants(phone_number: str, calling_code: str) -> tuple[str, str]:
    digits = digits_only(phone_number)
    call = digits_only(calling_code)
    national = digits
    if call and digits.startswith(call) and len(digits) > len(call):
        national = digits[len(call):]
    elif len(digits) == 11 and digits.startswith("1"):
        call = call or "1"
        national = digits[1:]
    phone_e164 = f"+{digits}" if digits else ""
    if call and national and not digits.startswith(call):
        phone_e164 = f"+{call}{national}"
    return phone_e164, national


def mask_phone(phone: Any) -> str:
    value = str(phone or "").strip()
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}***{value[-3:]}"


def extract_totp_secret(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("otpauth://") or "secret=" in raw.lower():
        try:
            parsed = urllib.parse.urlsplit(raw)
            params = urllib.parse.parse_qs(parsed.query or "")
            secret = str((params.get("secret") or [""])[0] or "").strip()
            if secret:
                return secret.replace(" ", "")
        except Exception:
            match = re.search(r"[?&]secret=([^&]+)", raw, flags=re.I)
            if match:
                return urllib.parse.unquote(match.group(1)).replace(" ", "")
    match = re.search(r"(?:^|/)tok/([A-Za-z2-7=\s]+)(?:[/?#]|$)", raw, flags=re.I)
    if match:
        return re.sub(r"\s+", "", urllib.parse.unquote(match.group(1) or ""))
    return raw.replace(" ", "").strip()


def resolve_tool_core(tool_root_raw: Any) -> tuple[Path, Path]:
    here = Path(__file__).resolve().parent
    candidates: list[Path] = []
    for raw in (
        tool_root_raw,
        os.getenv("HTTP_REGISTER_TOOL_ROOT", ""),
        here / "docker" / "http_auth_tool",
        here / "docker" / "http_auth_tool" / "_toolcore",
        Path("/opt/http_auth_tool"),
    ):
        text = str(raw or "").strip()
        if text:
            candidates.append(Path(text).expanduser())
    seen: set[str] = set()
    for root in candidates:
        try:
            resolved = root.resolve()
        except Exception:
            resolved = root
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        if (resolved / "_toolcore" / "codex_oauth.py").exists():
            return resolved, (resolved / "_toolcore").resolve()
        if (resolved / "codex_oauth.py").exists():
            return resolved.parent, resolved.resolve()
    raise RuntimeError("未找到 HTTP OAuth toolcore（codex_oauth.py）")


class LogSink:
    def info(self, message: str) -> None:
        print(str(message or ""), flush=True)

    def warn(self, message: str) -> None:
        print(str(message or ""), flush=True)

    def error(self, message: str) -> None:
        print(str(message or ""), flush=True)

    def success(self, message: str) -> None:
        print(str(message or ""), flush=True)


def install_tiger_phone_provider(oauth_mod: Any, tiger_cfg: dict[str, Any], *, otp_timeout_seconds: float, otp_interval_seconds: float) -> None:
    client_holder: dict[str, TigerSmsBridgeClient] = {}

    def get_client(log_fn: Optional[Callable[[str], None]] = None) -> TigerSmsBridgeClient:
        client = client_holder.get("client")
        if client is None:
            client = TigerSmsBridgeClient(
                api_key=str(tiger_cfg.get("apiKey") or tiger_cfg.get("api_key") or "").strip(),
                base_url=str(tiger_cfg.get("baseUrl") or tiger_cfg.get("base_url") or DEFAULT_TIGER_SMS_BASE_URL).strip(),
                service_code=str(tiger_cfg.get("serviceCode") or tiger_cfg.get("service_code") or tiger_cfg.get("service") or "").strip(),
                country=str(tiger_cfg.get("country") or "6").strip() or "6",
                max_price=str(tiger_cfg.get("maxPrice") or tiger_cfg.get("max_price") or "").strip(),
                log_fn=log_fn,
            )
            client_holder["client"] = client
        elif callable(log_fn):
            client.log_fn = log_fn
        return client

    def acquire(_cfg: dict[str, Any], *, log_fn: Optional[Callable[[str], None]] = None, local_phone_usage_mode: str = "", owner_key: str = "") -> TigerPhoneCandidate:
        _ = local_phone_usage_mode
        _ = owner_key
        return get_client(log_fn).get_number()

    def wait(candidate: TigerPhoneCandidate, *, timeout: Optional[int] = None, log_fn: Optional[Callable[[str], None]] = None) -> str:
        client = get_client(log_fn)
        return client.wait_for_code(candidate, timeout=int(timeout or otp_timeout_seconds or 180), interval=float(otp_interval_seconds or 3.0))

    def completed(candidate: TigerPhoneCandidate) -> None:
        get_client().set_status(candidate, 6)

    def sent(candidate: TigerPhoneCandidate) -> None:
        get_client().set_status(candidate, 1)

    def cancel(candidate: TigerPhoneCandidate) -> None:
        get_client().set_status(candidate, 8)

    def mark_owner_completed(_cfg: dict[str, Any], *, owner_key: str, log_fn: Optional[Callable[[str], None]] = None, local_phone_usage_mode: str = "") -> bool:
        _ = owner_key
        _ = log_fn
        _ = local_phone_usage_mode
        return False

    oauth_mod.acquire_http_phone_candidate = acquire
    oauth_mod.wait_for_http_phone_code = wait
    oauth_mod.mark_http_phone_sent = sent
    oauth_mod.mark_http_phone_completed = completed
    oauth_mod.cancel_http_phone = cancel
    oauth_mod.blacklist_http_phone = cancel
    oauth_mod.mark_http_phone_completed_for_owner = mark_owner_completed


def parse_auth_query(auth_url: str) -> dict[str, str]:
    try:
        parsed = urllib.parse.urlsplit(str(auth_url or "").strip())
        query = urllib.parse.parse_qs(parsed.query or "", keep_blank_values=True)
        return {key: str((values or [""])[0] or "").strip() for key, values in query.items()}
    except Exception:
        return {}


def strip_prompt_login_from_auth_url(auth_url: str) -> str:
    raw = str(auth_url or "").strip()
    if not raw:
        return raw
    try:
        parsed = urllib.parse.urlsplit(raw)
        pairs = urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True)
        filtered = [
            (key, value)
            for key, value in pairs
            if str(key or "").strip().lower() != "prompt"
        ]
        if len(filtered) == len(pairs):
            return raw
        return urllib.parse.urlunsplit((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            urllib.parse.urlencode(filtered),
            parsed.fragment,
        ))
    except Exception:
        return raw


async def run_flow(config: dict[str, Any]) -> dict[str, Any]:
    auth_url = str(config.get("authUrl") or config.get("auth_url") or "").strip()
    if not auth_url:
        raise RuntimeError("Sub2API HTTP OAuth 缺少 authUrl")
    email = str(config.get("email") or "").strip()
    if not email or "@" not in email:
        raise RuntimeError("Sub2API HTTP OAuth 邮箱格式无效")
    password = str(config.get("password") or "")
    if not password.strip():
        raise RuntimeError("Sub2API HTTP OAuth 缺少账号密码")

    proxy = str(config.get("proxy") or "").strip()
    os.environ["AIO_API_PROXY"] = proxy if proxy else "direct"
    fingerprint_cfg = config.get("fingerprint") if isinstance(config.get("fingerprint"), dict) else {}
    fingerprint_flow = str(
        config.get("fingerprintFlow")
        or config.get("fingerprint_flow")
        or fingerprint_cfg.get("flowName")
        or fingerprint_cfg.get("flow_name")
        or ""
    ).strip()
    if fingerprint_flow:
        os.environ["AIO_CODEX_OAUTH_HTTP_FINGERPRINT_FLOW"] = fingerprint_flow
    os.environ.setdefault("AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK", "0")
    os.environ.setdefault("AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE", "chrome136")

    tool_root, core_dir = resolve_tool_core(config.get("toolRoot") or config.get("tool_root") or "")
    os.environ["HTTP_REGISTER_TOOL_ROOT"] = str(tool_root)
    if str(core_dir) not in sys.path:
        sys.path.insert(0, str(core_dir))

    import codex_oauth as oauth_mod  # type: ignore

    storage_state_path = str(config.get("storageStatePath") or config.get("storage_state_path") or "").strip()
    if storage_state_path and Path(storage_state_path).expanduser().is_file() and parse_bool(config.get("stripPromptLogin", True)):
        auth_url = strip_prompt_login_from_auth_url(auth_url)

    query = parse_auth_query(auth_url)
    redirect_uri = str(config.get("redirectUri") or config.get("redirect_uri") or query.get("redirect_uri") or oauth_mod.DEFAULT_REDIRECT_URI).strip()
    state = str(config.get("state") or query.get("state") or "").strip()
    client_id = str(query.get("client_id") or oauth_mod.DEFAULT_CLIENT_ID).strip()
    timeout_ms = max(60_000, int(float(config.get("timeoutMs") or config.get("timeout_ms") or 480_000)))
    timeout_sec = max(60.0, timeout_ms / 1000.0)
    otp_timeout_sec = max(30.0, float(config.get("otpTimeoutSeconds") or config.get("otp_timeout_seconds") or min(timeout_sec, 240.0)))
    otp_interval_sec = max(1.0, float(config.get("otpIntervalSeconds") or config.get("otp_interval_seconds") or 3.0))
    install_tiger_phone_provider(
        oauth_mod,
        dict(config.get("tiger") or {}),
        otp_timeout_seconds=otp_timeout_sec,
        otp_interval_seconds=otp_interval_sec,
    )

    log = LogSink()
    trace = oauth_mod._TraceWriter(email=email)
    pkce = oauth_mod.PKCECodes(code_verifier="", code_challenge=str(query.get("code_challenge") or ""))
    oauth_cfg = oauth_mod.OAuthRuntimeConfig(
        client_id=client_id,
        redirect_uri=redirect_uri,
        callback_bind_host="0.0.0.0",
        callback_port=0,
        callback_url_hints=(),
    )
    print(
        f"[Sub2API HTTP OAuth] start email={email} proxy={'on' if proxy else 'direct'} redirect_uri={redirect_uri}",
        flush=True,
    )
    result = await oauth_mod.run_codex_oauth_http_flow(
        email=email,
        password=password,
        storage_state_path=storage_state_path,
        output_path=str(config.get("outputPath") or config.get("output_path") or ""),
        headless=True,
        log=log,
        oauth_cfg=oauth_cfg,
        auth_url=auth_url,
        pkce=pkce,
        state=state,
        timeout_sec=timeout_sec,
        trace=trace,
        mfa_totp_secret=extract_totp_secret(config.get("mfaTotpSecret") or config.get("mfa_totp_secret") or config.get("mfaLink") or config.get("mfa_link") or ""),
        use_imap_otp=False,
        use_managed_mail_otp=False,
        otp_timeout_sec=otp_timeout_sec,
        otp_interval_sec=otp_interval_sec,
        return_callback_only=True,
    )
    callback_url = str(result.get("callbackUrl") or result.get("callback_url") or "").strip()
    phone = str(result.get("phone_number") or result.get("bound_phone") or "").strip()
    return {
        "success": True,
        "mode": "http",
        "email": email,
        "code": str(result.get("code") or "").strip(),
        "state": str(result.get("state") or state or "").strip(),
        "callbackUrl": callback_url,
        "phone": phone,
        "tracePath": str(result.get("tracePath") or result.get("trace_path") or trace.path or ""),
        "boundPhoneNumbers": result.get("bound_phone_numbers") or ([phone] if phone else []),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    return parser.parse_args()


async def amain() -> int:
    args = parse_args()
    config = load_json(args.config)
    result_path = str(config.get("resultPath") or config.get("result_path") or "").strip()
    try:
        result = await run_flow(config)
        result["completedAt"] = now_iso()
        write_json(result_path, result)
        print(MARKER + json.dumps(result, ensure_ascii=False, separators=(",", ":")), flush=True)
        return 0
    except Exception as error:
        payload = {
            "success": False,
            "mode": "http",
            "email": str(config.get("email") or "").strip(),
            "error": redact_tiger(compact(error, 1000)),
            "message": redact_tiger(compact(error, 1000)),
            "completedAt": now_iso(),
        }
        write_json(result_path, payload)
        print(MARKER + json.dumps(payload, ensure_ascii=False, separators=(",", ":")), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(amain()))
