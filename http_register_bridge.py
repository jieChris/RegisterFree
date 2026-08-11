from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


BRIDGE_DIR = Path(__file__).resolve().parent
BUNDLED_TOOL_ROOT = BRIDGE_DIR / "docker" / "http_auth_tool"
DEFAULT_TOOL_ROOT = str(BUNDLED_TOOL_ROOT)
CHECKOUT_FRAGMENT = "#fidnandhYHdWcXxpYCc%2FJ2FgY2RwaXEnKSdpamZkaWAnPyd%2FbScpJ3ZwZ3Zmd2x1cWxqa1BrbHRwYGtgdnZAa2RnaWBhJz9jZGl2YCknYnBkZmRoamlgU2R3bGRrcSc%2FJ2Zqa3F3amknKSdkdWxOYHwnPyd1blppbHNgWjA0TUp3VnJGM200a31Cakw2aVFEYldvXFN3fzFhUDZjU0pkZ3xGZk5XNnVnQE9icEZTRGl0Rn1hfUZQc2pXbTRdUnJXZGZTbGpzUDZuSU5zdW5vbTJMdG5SNTVsXVR2b2o2aycpJ2N3amhWYHdzYHcnP3F3cGApJ2dkZm5id2pwa2FGamlqdyc%2FJyZjY2NjY2MnKSdpZHxqcHFRfHVgJz8ndmxrYmlgWmxxYGgnKSdga2RnaWBVaWRmYG1qaWFgd3YnP3F3cGB4JSUl"
CHECKOUT_NO_ORGANIZATION = "CHECKOUT_NO_ORGANIZATION"
CHECKOUT_EMPTY_URL = "CHECKOUT_EMPTY_URL"

LEGACY_CHECKOUT_LINK_KINDS = {
    "",
    "default",
    "legacy",
    "pay_openai",
    "pay-openai",
    "stripe",
    "stripe_fragment",
    "stripe-fragment",
}


def normalize_checkout_link_kind(value: str | None) -> str:
    raw = str(
        value
        or os.getenv("CHECKOUT_LINK_KIND", "")
        or os.getenv("PPLUS_CHECKOUT_LINK_KIND", "")
        or ""
    ).strip().lower()
    if raw in LEGACY_CHECKOUT_LINK_KINDS:
        return ""
    return re.sub(r"[^a-z0-9_-]+", "", raw)[:64]


def build_checkout_url(session_id: str, checkout_link_kind: str | None = None) -> str:
    session_id = str(session_id or "").strip()
    if not session_id:
        return ""
    kind = normalize_checkout_link_kind(checkout_link_kind)
    if kind:
        session_part = urllib.parse.quote(session_id, safe="")
        query = urllib.parse.urlencode({"kind": kind})
        return f"https://chatgpt.com/checkout/openai_llc/{session_part}?{query}"
    return f"https://pay.openai.com/c/pay/{session_id}{CHECKOUT_FRAGMENT}"


def normalize_project_checkout_url(value: Any) -> str:
    url = str(value or "").strip()
    if re.search(r"^https://pay\.openai\.com/c/pay/[^?#\s]+", url, re.I):
        return url
    if re.search(r"^https://chatgpt\.com/checkout/openai_llc/[^?#\s]+", url, re.I):
        return url
    return ""


def extract_checkout_session_id(data: dict[str, Any], body_text: str = "") -> str:
    session_id = str(
        data.get("checkout_session_id")
        or data.get("checkoutSessionId")
        or data.get("session_id")
        or ""
    ).strip()
    if session_id:
        return session_id
    match = re.search(r"cs_live_[A-Za-z0-9]+", str(body_text or ""))
    return match.group(0) if match else ""


def resolve_project_pay_url(data: dict[str, Any], body_text: str, checkout_link_kind: str | None = None) -> str:
    session_id = extract_checkout_session_id(data, body_text)
    kind = normalize_checkout_link_kind(checkout_link_kind)
    if kind and session_id:
        return build_checkout_url(session_id, kind)

    direct_url = normalize_project_checkout_url(
        data.get("url")
        or data.get("checkout_url")
        or data.get("checkoutUrl")
    )
    if direct_url:
        return direct_url

    return build_checkout_url(session_id, "")


def mask_ip_for_log(value: Any) -> str:
    text = str(value or "").strip()
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$", text)
    if match:
        return f"***.***.{match.group(3)}.{match.group(4)}"
    if ":" in text:
        parts = [part for part in text.split(":") if part]
        if len(parts) >= 2:
            return f"****:****:{parts[-2]}:{parts[-1]}"
    return text


def open_url_with_proxy(req: urllib.request.Request, *, timeout: float, proxy_url: str = ""):
    proxy = str(proxy_url or "").strip()
    if not proxy:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )
    return opener.open(req, timeout=timeout)


def probe_proxy_exit_geo(
    health_mod: Any,
    *,
    storage_state_path: str,
    proxy_url: str,
) -> dict[str, str]:
    proxy = str(proxy_url or "").strip()
    if not proxy:
        return {}
    create_session = getattr(health_mod, "_create_curl_cffi_session_from_storage_state", None)
    headers = {
        "accept": "application/json",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    }

    def request_text(url: str, *, via_proxy: bool, timeout: float = 12.0) -> tuple[int, str]:
        if callable(create_session):
            session_proxy = proxy if via_proxy else ""
            session = create_session(storage_state_path=storage_state_path, proxy_url=session_proxy, impersonate="")
            response = session.request("GET", url, headers=headers, timeout=timeout, allow_redirects=False)
            status = int(getattr(response, "status_code", 0) or 0)
            text = str(getattr(response, "text", "") or "")
            return status, text
        req = urllib.request.Request(url, headers=headers, method="GET")
        with open_url_with_proxy(req, timeout=timeout, proxy_url=proxy if via_proxy else "") as resp:
            return int(getattr(resp, "status", 0) or 0), resp.read().decode("utf-8", errors="replace")

    def parse_ipwho(text: str) -> dict[str, str]:
        data = json.loads(text or "{}")
        if not isinstance(data, dict) or data.get("success") is False:
            message = str(data.get("message") or data.get("error") or "response_not_success") if isinstance(data, dict) else "invalid_json"
            return {"error": message}
        return {
            "ip": str(data.get("ip") or ""),
            "country": str(data.get("country") or ""),
            "countryCode": str(data.get("country_code") or ""),
            "region": str(data.get("region_code") or ""),
            "city": str(data.get("city") or ""),
        }

    errors: list[str] = []
    try:
        status, text = request_text("https://ipwho.is/", via_proxy=True)
        if 200 <= status < 300:
            parsed = parse_ipwho(text)
            if parsed.get("countryCode") or parsed.get("ip"):
                return parsed
            errors.append(f"ipwho:{parsed.get('error') or 'empty'}")
        else:
            errors.append(f"ipwho:http_{status}")
    except Exception as exc:
        errors.append(f"ipwho:{str(exc)[:120]}")

    exit_ip = ""
    try:
        status, text = request_text("https://api.ipify.org?format=json", via_proxy=True)
        if 200 <= status < 300:
            data = json.loads(text or "{}")
            if isinstance(data, dict):
                exit_ip = str(data.get("ip") or "").strip()
        else:
            errors.append(f"ipify:http_{status}")
    except Exception as exc:
        errors.append(f"ipify:{str(exc)[:120]}")

    if exit_ip:
        for geo_url in (
            f"https://ipwho.is/{urllib.parse.quote(exit_ip, safe='')}",
            f"http://ip-api.com/json/{urllib.parse.quote(exit_ip, safe='')}?fields=status,message,country,countryCode,region,regionName,city,query",
        ):
            try:
                status, text = request_text(geo_url, via_proxy=False)
                if status < 200 or status >= 300:
                    errors.append(f"geo_lookup:http_{status}")
                    continue
                data = json.loads(text or "{}")
                if not isinstance(data, dict):
                    errors.append("geo_lookup:invalid_json")
                    continue
                if "country_code" in data:
                    parsed = parse_ipwho(text)
                    if parsed.get("countryCode") or parsed.get("ip"):
                        return parsed
                    errors.append(f"geo_lookup:{parsed.get('error') or 'empty'}")
                    continue
                if data.get("status") == "success":
                    return {
                        "ip": str(data.get("query") or exit_ip),
                        "country": str(data.get("country") or ""),
                        "countryCode": str(data.get("countryCode") or ""),
                        "region": str(data.get("region") or ""),
                        "city": str(data.get("city") or ""),
                    }
                errors.append(f"geo_lookup:{data.get('message') or 'not_success'}")
            except Exception as exc:
                errors.append(f"geo_lookup:{str(exc)[:120]}")

        return {"ip": exit_ip, "error": "; ".join(errors[-4:])}

    return {"error": "; ".join(errors[-4:]) or "probe_failed"}


def describe_proxy_exit_geo(geo: dict[str, str]) -> str:
    if not geo:
        return "unknown"
    parts = []
    country_code = str(geo.get("countryCode") or "").strip()
    country = str(geo.get("country") or "").strip()
    region = str(geo.get("region") or "").strip()
    city = str(geo.get("city") or "").strip()
    ip = mask_ip_for_log(geo.get("ip") or "")
    if country_code:
        parts.append(f"country={country_code}")
    if country and country != country_code:
        parts.append(f"name={country}")
    if region:
        parts.append(f"region={region}")
    if city:
        parts.append(f"city={city}")
    if ip:
        parts.append(f"ip={ip}")
    error = str(geo.get("error") or "").strip()
    if error:
        parts.append(f"probe_error={error[:180]}")
    return ", ".join(parts) or "unknown"


def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


configure_stdio()


def log(message: str) -> None:
    print(str(message), flush=True)


def env_float(name: str, default: float, *, minimum: float | None = None, maximum: float | None = None) -> float:
    raw = str(os.getenv(name, "") or "").strip()
    try:
        value = float(raw) if raw else float(default)
    except ValueError:
        value = float(default)
    if minimum is not None:
        value = max(float(minimum), value)
    if maximum is not None:
        value = min(float(maximum), value)
    return value


def env_int(name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    value = int(round(env_float(name, float(default))))
    if minimum is not None:
        value = max(int(minimum), value)
    if maximum is not None:
        value = min(int(maximum), value)
    return value


def env_flag(name: str, default: bool = False) -> bool:
    raw = str(os.getenv(name, "") or "").strip().lower()
    if not raw:
        return bool(default)
    if raw in {"1", "true", "yes", "y", "on"}:
        return True
    if raw in {"0", "false", "no", "n", "off"}:
        return False
    return bool(default)


def extract_totp_secret_from_link_or_value(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower().startswith("otpauth://"):
        try:
            parsed = urllib.parse.urlsplit(text)
            params = urllib.parse.parse_qs(parsed.query or "")
            secret = str((params.get("secret") or [""])[0] or "").strip()
            if secret:
                return re.sub(r"\s+", "", secret)
        except Exception:
            return ""
    return re.sub(r"\s+", "", text)


def load_tool_modules(tool_root: str):
    candidates: list[Path] = []
    for item in (
        tool_root,
        os.getenv("HTTP_REGISTER_TOOL_ROOT", ""),
        str(BUNDLED_TOOL_ROOT),
    ):
        value = str(item or "").strip()
        if not value:
            continue
        path = Path(value)
        if path not in candidates:
            candidates.append(path)

    selected_root: Path | None = None
    for root in candidates:
        if (root / "_toolcore").is_dir():
            selected_root = root
            break

    if selected_root is None:
        checked = ", ".join(str(path / "_toolcore") for path in candidates) or "<empty>"
        raise RuntimeError(f"HTTP register toolcore not found, checked: {checked}")

    core = selected_root / "_toolcore"
    log(f"[HTTP注册] using toolcore: {selected_root}")
    sys.path.insert(0, str(core))

    import chatgpt_api_health as health_mod  # type: ignore
    import chatgpt_login_http as login_mod  # type: ignore
    import chatgpt_register_http as register_mod  # type: ignore
    import codex_oauth as oauth_mod  # type: ignore

    return health_mod, login_mod, register_mod, oauth_mod


def extract_six_digit_codes(text: str) -> list[str]:
    return re.findall(r"(?<!#)\b(\d{6})\b", str(text or ""))


def strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(text or ""))).strip()


def stringify_response_body(body: bytes, content_type: str = "") -> str:
    raw = body.decode("utf-8", errors="replace")
    if "json" in str(content_type or "").lower():
        try:
            parsed = json.loads(raw)
            return stringify_json_candidate(parsed)
        except Exception:
            pass
    try:
        parsed = json.loads(raw)
        return stringify_json_candidate(parsed)
    except Exception:
        return strip_html(raw)


def stringify_json_candidate(value: Any) -> str:
    if isinstance(value, str):
        return strip_html(value)
    if isinstance(value, dict):
        parts: list[str] = []
        for key in ("msg", "message", "subject", "html", "body", "raw", "data", "result", "text"):
            item = value.get(key)
            if isinstance(item, str) and item.strip():
                parts.append(item)
            elif isinstance(item, (dict, list)):
                parts.append(stringify_json_candidate(item))
        if not parts:
            parts.append(json.dumps(value, ensure_ascii=False))
        return strip_html("\n".join(parts))
    if isinstance(value, list):
        return strip_html("\n".join(stringify_json_candidate(item) for item in value))
    return strip_html(str(value or ""))


def parse_email_api_received_ts(value: Any) -> float:
    if not isinstance(value, dict):
        return 0.0

    for key in (
        "received_at",
        "receivedAt",
        "date",
        "created_at",
        "createdAt",
        "time",
        "timestamp",
    ):
        raw = value.get(key)
        if raw is None or raw == "":
            continue

        if isinstance(raw, (int, float)):
            number = float(raw)
            return number / 1000.0 if number > 100000000000 else number

        text = str(raw or "").strip()
        if not text:
            continue

        try:
            if text.isdigit():
                number = float(text)
                return number / 1000.0 if number > 100000000000 else number
            normalized = text.replace("Z", "+00:00")
            return datetime.fromisoformat(normalized).astimezone(timezone.utc).timestamp()
        except Exception:
            continue

    return 0.0


def parse_email_api_payload(raw_text: str, body_text: str) -> tuple[Any, str]:
    parsed: Any = None
    for candidate in (raw_text, body_text):
        try:
            parsed = json.loads(candidate or "{}")
            break
        except Exception:
            parsed = None

    if parsed is None:
        return None, body_text

    return parsed, stringify_json_candidate(parsed)


def build_email_api_headers(headers: dict[str, str] | None = None) -> dict[str, str]:
    merged = {
        "accept": "application/json, text/plain, */*",
        "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
        "cache-control": "no-cache",
        "pragma": "no-cache",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/136.0.0.0 Safari/537.36"
        ),
    }
    for key, value in (headers or {}).items():
        if value is not None:
            merged[str(key)] = str(value)
    return merged


def http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 20.0) -> tuple[int, str, str]:
    req_headers = build_email_api_headers(headers)
    try:
        from curl_cffi import requests as curl_requests  # type: ignore

        try:
            response = curl_requests.get(
                str(url),
                headers=req_headers,
                timeout=max(3.0, float(timeout or 20.0)),
                impersonate="chrome136",
            )
        except TypeError:
            response = curl_requests.get(
                str(url),
                headers=req_headers,
                timeout=max(3.0, float(timeout or 20.0)),
            )
        raw_bytes = bytes(getattr(response, "content", b"") or b"")
        raw_text = str(getattr(response, "text", "") or raw_bytes.decode("utf-8", errors="replace"))
        return (
            int(getattr(response, "status_code", 0) or 0),
            stringify_response_body(raw_bytes or raw_text.encode("utf-8", errors="replace"), str(response.headers.get("content-type", ""))),
            raw_text,
        )
    except Exception:
        pass

    req = urllib.request.Request(str(url), headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=max(3.0, float(timeout or 20.0))) as resp:
            body = resp.read()
            return int(getattr(resp, "status", 0) or 0), stringify_response_body(body, resp.headers.get("content-type", "")), body.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return int(getattr(exc, "code", 0) or 0), stringify_response_body(body, exc.headers.get("content-type", "")), body.decode("utf-8", errors="replace")


def http_get_plain(url: str, headers: dict[str, str] | None = None, timeout: float = 20.0) -> tuple[int, str, str]:
    req_headers = build_email_api_headers({
        "connection": "close",
        **(headers or {}),
    })
    req = urllib.request.Request(str(url), headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=max(1.0, float(timeout or 20.0))) as resp:
            body = resp.read()
            raw = body.decode("utf-8", errors="replace")
            return int(getattr(resp, "status", 0) or 0), stringify_response_body(body, resp.headers.get("content-type", "")), raw
    except urllib.error.HTTPError as exc:
        body = exc.read()
        raw = body.decode("utf-8", errors="replace")
        return int(getattr(exc, "code", 0) or 0), stringify_response_body(body, exc.headers.get("content-type", "")), raw


def email_api_rate_limit_scope(api_url: str) -> str:
    mode = str(os.getenv("PPLUS_HTTP_REGISTER_EMAIL_API_RATE_LIMIT_SCOPE", "host") or "host").strip().lower()
    if mode in {"0", "off", "none", "disabled"}:
        return ""
    if mode == "global":
        return "global"
    try:
        parsed = urllib.parse.urlsplit(str(api_url or "").strip())
        host = str(parsed.netloc or "").lower() or "unknown"
        if mode == "origin":
            return f"{parsed.scheme or 'http'}://{host}"
        if mode == "path":
            return f"{host}{parsed.path or ''}"
        return host
    except Exception:
        return "global"


def email_api_rate_limit_file_path() -> str:
    return str(os.getenv("PPLUS_HTTP_REGISTER_EMAIL_API_RATE_LIMIT_FILE", "/tmp/pplus-email-api-rate-limit.json") or "").strip() \
        or "/tmp/pplus-email-api-rate-limit.json"


def read_email_api_rate_limit_state(handle: Any) -> dict[str, Any]:
    try:
        handle.seek(0)
        raw = handle.read()
        data = json.loads(raw or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_email_api_rate_limit_state(handle: Any, state: dict[str, Any]) -> None:
    handle.seek(0)
    handle.truncate()
    json.dump(state, handle, ensure_ascii=False, separators=(",", ":"))
    handle.flush()
    try:
        os.fsync(handle.fileno())
    except Exception:
        pass


def with_email_api_rate_limit_lock(callback: Any) -> Any:
    path = email_api_rate_limit_file_path()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+", encoding="utf-8") as handle:
        try:
            import fcntl  # type: ignore
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except Exception:
            pass
        try:
            state = read_email_api_rate_limit_state(handle)
            result = callback(state)
            write_email_api_rate_limit_state(handle, state)
            return result
        finally:
            try:
                import fcntl  # type: ignore
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass


def wait_email_api_global_turn(api_url: str) -> float:
    scope = email_api_rate_limit_scope(api_url)
    min_interval = env_float(
        "PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_MIN_INTERVAL_SECONDS",
        2.5,
        minimum=0.0,
        maximum=30.0,
    )
    if not scope or min_interval <= 0:
        return 0.0
    jitter = env_float(
        "PPLUS_HTTP_REGISTER_EMAIL_API_GLOBAL_JITTER_SECONDS",
        0.5,
        minimum=0.0,
        maximum=10.0,
    )
    started = time.time()
    while True:
        wait_seconds = with_email_api_rate_limit_lock(lambda state: reserve_email_api_global_turn(state, scope, min_interval, jitter))
        if wait_seconds <= 0:
            return max(0.0, time.time() - started)
        time.sleep(min(max(0.05, wait_seconds), 5.0))


def reserve_email_api_global_turn(state: dict[str, Any], scope: str, min_interval: float, jitter: float) -> float:
    now = time.time()
    # 清理旧 key，避免 /tmp 状态文件无限增长。
    stale_before = now - 3600.0
    for key in list(state.keys()):
        try:
            if float(state.get(key) or 0.0) < stale_before:
                state.pop(key, None)
        except Exception:
            state.pop(key, None)
    next_allowed = max(
        float(state.get(f"scope:{scope}") or 0.0),
        float(state.get("global_backoff_until") or 0.0),
    )
    if next_allowed > now:
        return next_allowed - now
    state[f"scope:{scope}"] = now + float(min_interval) + random.uniform(0.0, float(jitter or 0.0))
    return 0.0


def note_email_api_rate_limited(api_url: str, status: int) -> float:
    if int(status or 0) != 429:
        return 0.0
    scope = email_api_rate_limit_scope(api_url)
    if not scope:
        return 0.0
    backoff = env_float(
        "PPLUS_HTTP_REGISTER_EMAIL_API_429_BACKOFF_SECONDS",
        15.0,
        minimum=1.0,
        maximum=180.0,
    )
    jitter = env_float(
        "PPLUS_HTTP_REGISTER_EMAIL_API_429_JITTER_SECONDS",
        3.0,
        minimum=0.0,
        maximum=60.0,
    )
    delay = backoff + random.uniform(0.0, jitter)

    def update_state(state: dict[str, Any]) -> None:
        until = time.time() + delay
        state[f"scope:{scope}"] = max(float(state.get(f"scope:{scope}") or 0.0), until)
        if env_flag("PPLUS_HTTP_REGISTER_EMAIL_API_429_GLOBAL_BACKOFF", True):
            state["global_backoff_until"] = max(float(state.get("global_backoff_until") or 0.0), until)

    with_email_api_rate_limit_lock(update_state)
    return delay


def http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 20.0) -> tuple[int, str, str]:
    req_headers = build_email_api_headers({
        "content-type": "application/json",
        **(headers or {}),
    })
    body = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        from curl_cffi import requests as curl_requests  # type: ignore

        try:
            response = curl_requests.post(
                str(url),
                headers=req_headers,
                data=body,
                timeout=max(3.0, float(timeout or 20.0)),
                impersonate="chrome136",
            )
        except TypeError:
            response = curl_requests.post(
                str(url),
                headers=req_headers,
                data=body,
                timeout=max(3.0, float(timeout or 20.0)),
            )
        raw_bytes = bytes(getattr(response, "content", b"") or b"")
        raw_text = str(getattr(response, "text", "") or raw_bytes.decode("utf-8", errors="replace"))
        return (
            int(getattr(response, "status_code", 0) or 0),
            stringify_response_body(raw_bytes or raw_text.encode("utf-8", errors="replace"), str(response.headers.get("content-type", ""))),
            raw_text,
        )
    except Exception:
        pass

    req = urllib.request.Request(str(url), data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=max(3.0, float(timeout or 20.0))) as resp:
            raw = resp.read()
            return int(getattr(resp, "status", 0) or 0), stringify_response_body(raw, resp.headers.get("content-type", "")), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return int(getattr(exc, "code", 0) or 0), stringify_response_body(raw, exc.headers.get("content-type", "")), raw.decode("utf-8", errors="replace")


def build_smsbower_set_status_url(api_url: str, status: int = 5) -> str:
    if str(os.getenv("PPLUS_SMSBOWER_AUTO_SET_STATUS", "1")).strip().lower() in {"0", "false", "no", "off"}:
        return ""
    try:
        parsed = urllib.parse.urlsplit(str(api_url or "").strip())
        host = str(parsed.netloc or "").lower()
        if not re.search(r"(^|\.)smsbower\.", host):
            return ""
        if "getcodebysignature" in str(parsed.path or "").lower():
            qs = urllib.parse.parse_qs(parsed.query or "")
            if not str((qs.get("s") or [""])[0] or "").strip():
                return ""
            query = urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True)
            query = [(key, value) for key, value in query if str(key).lower() != "status"]
            query.append(("status", str(int(status))))
            return urllib.parse.urlunsplit((parsed.scheme or "https", parsed.netloc, "/api/mail/setStatusBySignature", urllib.parse.urlencode(query), ""))
        qs = urllib.parse.parse_qs(parsed.query or "")
        api_key = str((qs.get("api_key") or qs.get("key") or [""])[0] or "").strip()
        mail_id = str((qs.get("mailId") or qs.get("mail_id") or qs.get("id") or [""])[0] or "").strip()
        if not api_key or not mail_id:
            return ""
        query = urllib.parse.urlencode({
            "api_key": api_key,
            "id": mail_id,
            "status": int(status),
        })
        return urllib.parse.urlunsplit((parsed.scheme or "https", parsed.netloc, "/api/mail/setStatus", query, ""))
    except Exception:
        return ""


def mark_smsbower_waiting_next_code(api_url: str) -> str:
    status_url = build_smsbower_set_status_url(api_url, status=5)
    if not status_url:
        return "skipped"
    try:
        status, body_text, raw_text = http_get_plain(status_url, timeout=8.0)
        combined = f"{body_text}\n{raw_text}"
        if re.search(r"maximum\s+number\s+of\s+codes\s+reached|最多.*验证码|代碼.*上限|code.*limit", combined, re.I):
            log("[HTTP注册][SMSBower] 当前 mailId 已达到可收验证码次数上限，无法再切换等待下一封。")
            return "max"
        ok = False
        try:
            payload = json.loads(raw_text or body_text or "{}")
            ok = isinstance(payload, dict) and (int(payload.get("status") or 0) == 1 or payload.get("success") is True)
        except Exception:
            ok = 200 <= int(status or 0) < 300 and re.search(r"success|status[\"']?\s*[:=]\s*1", body_text or raw_text or "", re.I)
        if ok:
            log("[HTTP注册][SMSBower] 已切换为等待下一封邮件。")
            return "ok"
        else:
            log(f"[HTTP注册][SMSBower] 切换等待下一封未确认: HTTP {status} {strip_html(body_text)[:120]}")
            return "bad"
    except Exception as exc:
        log(f"[HTTP注册][SMSBower] 切换等待下一封失败: {redact(str(exc))[:160]}")
        return "error"


def poll_email_api_code(
    api_url: str,
    blocked_codes: set[str],
    timeout_sec: float,
    interval_sec: float,
    not_before_ts: float = 0.0,
) -> str:
    deadline = time.time() + max(30.0, float(timeout_sec or 300.0))
    attempt = 0
    last_status = 0
    poll_interval = max(1.0, float(interval_sec or 1.0))
    request_timeout = env_float("PPLUS_HTTP_REGISTER_EMAIL_API_TIMEOUT_SECONDS", 8.0, minimum=3.0, maximum=30.0)
    # 内部取码代理是本机 Express HTTP 接口，不需要也不应该走 curl_cffi 的浏览器伪装。
    # curl_cffi impersonate 在访问本机服务时可能携带 Upgrade 类握手头，导致本地服务返回
    # "HTTP 400: Invalid Upgrade header"。内部代理统一使用 urllib 普通 GET。
    use_plain_get = "/api/internal/mail-code/" in str(api_url or "").lower()
    while time.time() < deadline:
        attempt += 1
        if attempt == 1 or attempt % 5 == 0:
            log(f"[HTTP注册][邮箱API] polling {attempt}")
        try:
            waited = wait_email_api_global_turn(api_url)
            if waited >= 1.0 and (attempt == 1 or attempt % 5 == 0):
                log(f"[HTTP注册][邮箱API] 全局节流等待 {waited:.1f}s 后继续请求。")
            if use_plain_get:
                status, body_text, raw_text = http_get_plain(api_url, timeout=request_timeout)
            else:
                status, body_text, raw_text = http_get(api_url, timeout=request_timeout)
            if 200 <= status < 300:
                parsed, searchable_text = parse_email_api_payload(raw_text, body_text)
                received_ts = parse_email_api_received_ts(parsed)
                if received_ts and not_before_ts and received_ts < float(not_before_ts):
                    if attempt == 1 or attempt % 5 == 0:
                        log("[HTTP注册][邮箱API] latest mail is older than current OTP request; retrying")
                else:
                    codes = extract_six_digit_codes(searchable_text)
                    for code in codes:
                        if code and code not in blocked_codes:
                            log(f"[HTTP注册][邮箱API] code received: {code}")
                            mark_smsbower_waiting_next_code(api_url)
                            return code
                    if attempt == 1 or attempt % 5 == 0:
                        if codes and blocked_codes:
                            log("[HTTP注册][邮箱API] latest code was already submitted; retrying")
                            mark_result = mark_smsbower_waiting_next_code(api_url)
                            if mark_result == "max":
                                return ""
                        else:
                            log("[HTTP注册][邮箱API] no usable code in latest response; retrying")
            else:
                if status != last_status or attempt == 1 or attempt % 5 == 0:
                    snippet = strip_html(body_text)[:180]
                    log(f"[HTTP注册][邮箱API] HTTP {status}: {snippet or 'empty response'}; retrying")
                else:
                    log(f"[HTTP注册][邮箱API] HTTP {status}, retrying")
                if status == 429:
                    backoff = note_email_api_rate_limited(api_url, status)
                    if backoff > 0:
                        log(f"[HTTP注册][邮箱API] 命中 429，全局退避约 {backoff:.1f}s。")
                last_status = status
        except Exception as exc:
            log(f"[HTTP注册][邮箱API] poll failed: {exc}")
        time.sleep(poll_interval)
    return ""


def collect_message_candidates(value: Any, out: list[Any] | None = None, depth: int = 0) -> list[Any]:
    if out is None:
        out = []
    if depth > 5 or value is None:
        return out
    if isinstance(value, list):
        for item in value:
            collect_message_candidates(item, out, depth + 1)
        return out
    if not isinstance(value, dict):
        return out

    descended = False
    for key in ("list", "mailList", "emailList", "emails", "messages", "mails", "results", "items", "records", "rows"):
        if key in value:
            collect_message_candidates(value.get(key), out, depth + 1)
            descended = True
    for key in ("data", "result"):
        if key in value:
            collect_message_candidates(value.get(key), out, depth + 1)
            descended = True

    text = stringify_json_candidate(value)
    has_message_shape = bool(re.search(r"openai|chatgpt|verification|verify|验证码|認証|確認コード|\b\d{6}\b", text, re.I)) or any(
        key in value for key in ("subject", "body", "html", "text", "content", "raw", "code")
    )
    if (not descended) or has_message_shape:
        out.append(value)
    return out


def cloudmail_recipients(message: Any) -> str:
    if not isinstance(message, dict):
        return ""
    return stringify_json_candidate([
        message.get("to"),
        message.get("toEmail"),
        message.get("targetEmail"),
        message.get("recipient"),
        message.get("recipients"),
        message.get("email"),
        message.get("mail"),
    ]).lower()


def poll_cloudmail_code(base_url: str, token: str, email: str, blocked_codes: set[str], timeout_sec: float, interval_sec: float) -> str:
    base = str(base_url or "").rstrip("/")
    auth_token = str(token or "").strip()
    target_email = str(email or "").strip().lower()
    if not base or not auth_token or not target_email:
        return ""

    url = f"{base}/api/public/emailList"
    deadline = time.time() + max(30.0, float(timeout_sec or 300.0))
    attempt = 0
    poll_interval = max(1.0, float(interval_sec or 1.0))
    request_timeout = env_float("PPLUS_HTTP_REGISTER_CLOUDMAIL_TIMEOUT_SECONDS", 8.0, minimum=3.0, maximum=30.0)
    auth_variants = [auth_token]
    if not auth_token.lower().startswith("bearer "):
        auth_variants.append(f"Bearer {auth_token}")

    while time.time() < deadline:
        attempt += 1
        if attempt == 1 or attempt % 5 == 0:
            log(f"[HTTP注册][CloudMail] polling {attempt}")
        try:
            status = 0
            body_text = ""
            raw = ""
            for auth in auth_variants:
                status, body_text, raw = http_post_json(
                    url,
                    {"toEmail": target_email, "timeSort": "desc"},
                    headers={"Authorization": auth},
                    timeout=request_timeout,
                )
                if status != 401:
                    break

            if 200 <= status < 300:
                try:
                    parsed = json.loads(raw or "{}")
                except Exception:
                    parsed = body_text
                messages = collect_message_candidates(parsed)
                for item in messages:
                    recipients = cloudmail_recipients(item)
                    if recipients and target_email not in recipients:
                        continue
                    text = stringify_json_candidate(item)
                    has_code_field = isinstance(item, dict) and any(key in item for key in ("code", "verificationCode", "verifyCode", "otp"))
                    if not has_code_field and not re.search(r"openai|chatgpt|verification|verify|验证码|認証|確認コード", text, re.I):
                        continue
                    for code in extract_six_digit_codes(text):
                        if code and code not in blocked_codes:
                            log(f"[HTTP注册][CloudMail] code received: {code}")
                            return code
                log("[HTTP注册][CloudMail] no new code; retrying")
            else:
                snippet = strip_html(body_text)[:180]
                log(f"[HTTP注册][CloudMail] HTTP {status}: {snippet or 'empty response'}; retrying")
        except Exception as exc:
            log(f"[HTTP注册][CloudMail] poll failed: {exc}")
        time.sleep(poll_interval)
    return ""


def poll_inbox_code(base_url: str, jwt: str, blocked_codes: set[str], timeout_sec: float, interval_sec: float) -> str:
    base = str(base_url or "").rstrip("/")
    if not base or not jwt:
        return ""
    url = f"{base}/api/mails?limit=10&offset=0"
    deadline = time.time() + max(30.0, float(timeout_sec or 300.0))
    attempt = 0
    poll_interval = max(1.0, float(interval_sec or 1.0))
    request_timeout = env_float("PPLUS_HTTP_REGISTER_INBOX_TIMEOUT_SECONDS", 8.0, minimum=3.0, maximum=30.0)
    while time.time() < deadline:
        attempt += 1
        if attempt == 1 or attempt % 5 == 0:
            log(f"[HTTP注册][Inbox] polling {attempt}")
        try:
            req = urllib.request.Request(url, headers={"Authorization": f"Bearer {jwt}"}, method="GET")
            with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw or "{}")
            messages = parsed.get("results") if isinstance(parsed, dict) else []
            if isinstance(messages, list):
                messages = sorted(messages, key=lambda item: int(item.get("id") or 0) if isinstance(item, dict) else 0, reverse=True)
                for item in messages:
                    if not isinstance(item, dict):
                        continue
                    text = stringify_json_candidate(item)
                    if not re.search(r"openai|chatgpt|verification|verify|验证码", text, re.I):
                        continue
                    for code in extract_six_digit_codes(text):
                        if code and code not in blocked_codes:
                            log(f"[HTTP注册][Inbox] code received: {code}")
                            return code
        except Exception as exc:
            log(f"[HTTP注册][Inbox] poll failed: {exc}")
        time.sleep(poll_interval)
    return ""


def poll_mail_router_code(
    router_url: str,
    email: str,
    blocked_codes: set[str],
    timeout_sec: float,
    interval_sec: float,
    not_before_ts: float = 0.0,
    api_url: str = "",
) -> str:
    base = str(router_url or "").strip()
    target = str(email or "").strip().lower()
    if not base or not target:
        return ""
    deadline = time.time() + max(10.0, float(timeout_sec or 180.0))
    attempt = 0
    poll_interval = max(1.0, float(interval_sec or 1.0))
    while time.time() < deadline:
        attempt += 1
        remaining_ms = max(1000, int((deadline - time.time()) * 1000))
        router_timeout_ms = min(15000, remaining_ms)
        params = {
            "email": target,
            "timeoutMs": str(router_timeout_ms),
        }
        if blocked_codes:
            params["exclude"] = ",".join(sorted(str(code) for code in blocked_codes if str(code or "").strip()))
        if float(not_before_ts or 0.0) > 0:
            params["notBeforeMs"] = str(int(float(not_before_ts) * 1000))
        if str(api_url or "").strip().lower().startswith(("http://", "https://")):
            params["apiUrl"] = str(api_url or "").strip()
            params["preferImap"] = "1"
        url = f"{base}{'&' if '?' in base else '?'}{urllib.parse.urlencode(params)}"
        log(
            "[HTTP注册][邮箱路由] polling "
            f"{attempt}，本次最多等待 {router_timeout_ms // 1000}s，剩余 {max(0, remaining_ms // 1000)}s"
        )
        try:
            status, body_text, raw = http_get_plain(url, timeout=max(2.0, router_timeout_ms / 1000.0 + 2.0))
            if 200 <= status < 300:
                try:
                    payload = json.loads(raw or body_text or "{}")
                except Exception:
                    payload = {}
                code = str(payload.get("code") or "").strip() if isinstance(payload, dict) else ""
                if code and code not in blocked_codes:
                    source = str(payload.get("source") or "").strip() if isinstance(payload, dict) else ""
                    log(f"[HTTP注册][邮箱路由] code received: {code}{f' ({source})' if source else ''}")
                    return code
            else:
                log(f"[HTTP注册][邮箱路由] HTTP {status}: {body_text[:160]}")
        except Exception as exc:
            log(f"[HTTP注册][邮箱路由] poll failed: {exc}")
        time.sleep(poll_interval)
    if float(not_before_ts or 0.0) > 0 and str(os.getenv("HTTP_REGISTER_MAIL_ROUTER_RELAXED_FALLBACK", "0")).strip() == "1":
        params = {
            "email": target,
            "timeoutMs": "3000",
        }
        if blocked_codes:
            params["exclude"] = ",".join(sorted(str(code) for code in blocked_codes if str(code or "").strip()))
        if str(api_url or "").strip().lower().startswith(("http://", "https://")):
            params["apiUrl"] = str(api_url or "").strip()
            params["preferImap"] = "1"
        url = f"{base}{'&' if '?' in base else '?'}{urllib.parse.urlencode(params)}"
        log("[HTTP注册][邮箱路由] 常规时间过滤未命中，尝试同目标邮箱宽松兜底。")
        try:
            status, body_text, raw = http_get_plain(url, timeout=5.0)
            if 200 <= status < 300:
                try:
                    payload = json.loads(raw or body_text or "{}")
                except Exception:
                    payload = {}
                code = str(payload.get("code") or "").strip() if isinstance(payload, dict) else ""
                if code and code not in blocked_codes:
                    source = str(payload.get("source") or "").strip() if isinstance(payload, dict) else ""
                    log(f"[HTTP注册][邮箱路由] relaxed code received: {code}{f' ({source})' if source else ''}")
                    return code
        except Exception as exc:
            log(f"[HTTP注册][邮箱路由] relaxed poll failed: {exc}")
    elif float(not_before_ts or 0.0) > 0:
        log("[HTTP注册][邮箱路由] 常规时间过滤未命中，已跳过旧码宽松兜底。")
    return ""


def patch_otp_pollers(
    login_mod: Any,
    oauth_mod: Any,
    *,
    email_api_url: str,
    inbox_api_base: str,
    inbox_jwt: str,
    cloudmail_base_url: str,
    cloudmail_token: str,
    mail_router_url: str,
    allow_imap: bool = False,
) -> None:
    original_login_imap_poller = getattr(login_mod, "_poll_imap_code_sync", None)
    original_oauth_imap_poller = getattr(oauth_mod, "_poll_imap_code_sync", None)

    def poll_current_mailbox_code_sync(
        *,
        email: str,
        otp_timeout_sec: float,
        otp_interval_sec: float,
        imap_host: str,
        imap_port: int,
        imap_user: str,
        imap_pass: str,
        imap_folder: str,
        imap_latest_n: int,
        blocked_codes: set[str],
        not_before_ts: float,
        log: Any,
        loop: Any,
    ) -> str:
        blocked = set(str(item) for item in (blocked_codes or set()))
        if cloudmail_base_url and cloudmail_token:
            return poll_cloudmail_code(cloudmail_base_url, cloudmail_token, email, blocked, otp_timeout_sec, otp_interval_sec)
        if email_api_url and mail_router_url:
            routed_code = poll_mail_router_code(
                mail_router_url,
                email,
                blocked,
                otp_timeout_sec,
                otp_interval_sec,
                not_before_ts,
                api_url=email_api_url,
            )
            if routed_code:
                return routed_code
            if str(os.getenv("HTTP_REGISTER_MAIL_ROUTER_DIRECT_API_FALLBACK", "0")).strip() == "1":
                log.info("[HTTP注册][邮箱路由] 未取到验证码，回退邮箱 API 直取。")
                return poll_email_api_code(email_api_url, blocked, otp_timeout_sec, otp_interval_sec, not_before_ts)
            log.info("[HTTP注册][邮箱路由] 未取到验证码，已跳过邮箱 API 直取以避免旧码。")
            return ""
        if email_api_url:
            return poll_email_api_code(email_api_url, blocked, otp_timeout_sec, otp_interval_sec, not_before_ts)
        if inbox_api_base and inbox_jwt:
            return poll_inbox_code(inbox_api_base, inbox_jwt, blocked, otp_timeout_sec, otp_interval_sec)
        if mail_router_url:
            routed_code = poll_mail_router_code(mail_router_url, email, blocked, otp_timeout_sec, otp_interval_sec, not_before_ts)
            if routed_code:
                return routed_code
            return ""
        if allow_imap:
            original = original_oauth_imap_poller or original_login_imap_poller
            if callable(original):
                return str(original(
                    email=email,
                    otp_timeout_sec=otp_timeout_sec,
                    otp_interval_sec=otp_interval_sec,
                    imap_host=imap_host,
                    imap_port=imap_port,
                    imap_user=imap_user,
                    imap_pass=imap_pass,
                    imap_folder=imap_folder,
                    imap_latest_n=imap_latest_n,
                    blocked_codes=blocked,
                    not_before_ts=not_before_ts,
                    log=log,
                    loop=loop,
                ) or "").strip()
        return ""

    login_mod._poll_imap_code_sync = poll_current_mailbox_code_sync
    oauth_mod._poll_imap_code_sync = poll_current_mailbox_code_sync


async def fetch_session_payload(health_mod: Any, storage_state_path: str, proxy_url: str = "") -> dict[str, Any]:
    proxy = str(proxy_url or "").strip()
    if proxy:
        cookie_header = health_mod.load_cookie_header_from_storage_state(
            storage_state_path=storage_state_path,
            target_host="chatgpt.com",
        )
        if not cookie_header:
            raise RuntimeError("storage_state 缺少 chatgpt.com Cookie，无法 session 检活")
        headers = {
            "accept": "application/json",
            "accept-language": "zh-CN,zh;q=0.9",
            "cookie": cookie_header,
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        }
        create_session = getattr(health_mod, "_create_curl_cffi_session_from_storage_state", None)
        status = 0
        text = ""
        session_error = ""
        if callable(create_session):
            session = None
            try:
                session = create_session(
                    storage_state_path=storage_state_path,
                    proxy_url=proxy,
                    impersonate=os.getenv("AIO_CODEX_OAUTH_HTTP_PROVIDER_CURL_IMPERSONATE", "chrome136") or "chrome136",
                )
                response = await asyncio.to_thread(
                    session.request,
                    "GET",
                    "https://chatgpt.com/api/auth/session",
                    headers=headers,
                    timeout=60.0,
                    allow_redirects=False,
                )
                status = int(getattr(response, "status_code", 0) or 0)
                text = str(getattr(response, "text", "") or "")
            except Exception as error:
                session_error = str(error or "")
            finally:
                close_fn = getattr(session, "close", None) if session is not None else None
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
        if (not callable(create_session)) or session_error:
            req = urllib.request.Request(
                "https://chatgpt.com/api/auth/session",
                headers=headers,
                method="GET",
            )
            try:
                with open_url_with_proxy(req, timeout=60.0, proxy_url=proxy) as resp:
                    status = int(getattr(resp, "status", 0) or 0)
                    text = resp.read().decode("utf-8", errors="replace")
            except Exception as error:
                if session_error:
                    raise RuntimeError(f"session 代理刷新失败: curl={session_error}; urllib={error}") from None
                raise
        if status < 200 or status >= 300:
            raise RuntimeError(f"session 获取失败：HTTP {status}: {text[:240]}")
        parsed = json.loads(text or "{}")
        return parsed if isinstance(parsed, dict) else {}

    try:
        from playwright.async_api import async_playwright  # type: ignore

        async with async_playwright() as pw:
            ctx = await pw.request.new_context()
            try:
                payload = await health_mod.fetch_session_payload_from_storage_state(
                    ctx,
                    storage_state_path=storage_state_path,
                    timeout_ms=60_000,
                )
            finally:
                await ctx.dispose()
        return payload if isinstance(payload, dict) else {}
    except Exception:
        cookie_header = health_mod.load_cookie_header_from_storage_state(
            storage_state_path=storage_state_path,
            target_host="chatgpt.com",
        )
        req = urllib.request.Request(
            "https://chatgpt.com/api/auth/session",
            headers={
                "accept": "application/json",
                "cookie": cookie_header,
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace") or "{}")


def write_json(path: str, payload: Any) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def read_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}


def load_cached_session_payload(storage_state_path: str) -> tuple[dict[str, Any], str]:
    state = read_json(storage_state_path)
    if not isinstance(state, dict):
        return {}, ""

    session = state.get("session")
    session_payload = dict(session) if isinstance(session, dict) else {}
    token = str(
        state.get("accessToken")
        or state.get("session_access_token")
        or session_payload.get("accessToken")
        or session_payload.get("access_token")
        or ""
    ).strip()
    if not token:
        return {}, ""

    session_payload["accessToken"] = token
    summary = state.get("session_summary")
    if isinstance(summary, dict):
        session_payload.setdefault("_cachedSessionSummary", summary)
    session_payload.setdefault("_source", "storage_state_cache")
    return session_payload, token


def diagnose_missing_access_token(
    *,
    session_payload: dict[str, Any],
    trace_path: str,
    storage_state_path: str,
    precreate_paypal_url: bool = False,
) -> tuple[str, str, dict[str, Any]]:
    trace_text = ""
    try:
        trace_text = Path(trace_path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        trace_text = ""
    state = read_json(storage_state_path)
    cookies = state.get("cookies") if isinstance(state, dict) else []
    cookie_names = [
        str(cookie.get("name") or "")
        for cookie in cookies
        if isinstance(cookie, dict)
    ] if isinstance(cookies, list) else []
    has_real_session_cookie = any(
        "session-token" in name.lower() or "authjs" in name.lower()
        for name in cookie_names
    )
    payload_keys = sorted(str(key) for key in session_payload.keys()) if isinstance(session_payload, dict) else []
    warning_only = payload_keys == ["WARNING_BANNER"]
    trace_lower = trace_text.lower()
    diagnosis = {
        "payloadKeys": payload_keys[:40],
        "warningBannerOnly": warning_only,
        "cookieCount": len(cookie_names),
        "hasRealSessionCookie": has_real_session_cookie,
        "lastAuthContinueUrl": "",
    }

    matches = re.findall(r'"continueUrl"\s*:\s*"([^"]+)"|"continue_url"\s*:\s*"([^"]+)"', trace_text)
    for left, right in matches:
        value = str(left or right or "").strip()
        if value:
            diagnosis["lastAuthContinueUrl"] = value.replace("\\/", "/")

    if "identity_verification" in trace_lower or "verify-your-identity" in trace_lower:
        return (
            "requires_identity_verification",
            "HTTP 注册未完成：OpenAI 返回 verify-your-identity，未生成 ChatGPT 登录态",
            diagnosis,
        )
    if warning_only and not has_real_session_cookie:
        message = "HTTP 注册未完成：session 接口只有 WARNING_BANNER，且没有真实登录 session cookie"
        if precreate_paypal_url:
            message += "，无法生成支付长链"
        return (
            "missing_chatgpt_session",
            message,
            diagnosis,
        )
    return (
        "missing_access_token",
        "HTTP register finished but accessToken was not captured",
        diagnosis,
    )


def trace_has_oauth_callback_error(trace_path: str) -> bool:
    try:
        trace_text = Path(trace_path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        trace_text = ""
    return "OAuthCallback" in trace_text or "error=OAuthCallback" in trace_text


def account_id_from_token(health_mod: Any, token: str) -> str:
    getter = getattr(health_mod, "extract_chatgpt_account_id_from_jwt", None)
    if callable(getter):
        try:
            return str(getter(token) or "").strip()
        except Exception:
            return ""
    return ""


def check_plus_free_trial_eligibility(
    health_mod: Any,
    *,
    storage_state_path: str,
    token: str,
    proxy_url: str = "",
) -> tuple[bool, str]:
    if not token:
        return False, "missing_token"
    cookie_header = health_mod.load_cookie_header_from_storage_state(
        storage_state_path=storage_state_path,
        target_host="chatgpt.com",
    )
    headers = {
        "accept": "application/json",
        "accept-language": "en-US,en;q=0.9",
        "authorization": f"Bearer {token}",
        "content-type": "application/json",
        "origin": "https://chatgpt.com",
        "referer": "https://chatgpt.com/",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    }
    if cookie_header:
        headers["cookie"] = cookie_header
    account_id = account_id_from_token(health_mod, token)
    if account_id:
        headers["chatgpt-account-id"] = account_id

    url = (
        "https://chatgpt.com/backend-api/promo_campaign/check_coupon"
        "?coupon=plus-1-month-free&is_coupon_from_query_param=false"
    )
    create_session = getattr(health_mod, "_create_curl_cffi_session_from_storage_state", None)
    try:
        if callable(create_session):
            session = create_session(storage_state_path=storage_state_path, proxy_url=str(proxy_url or "").strip(), impersonate="")
            response = session.request("GET", url, headers=headers, timeout=30.0, allow_redirects=False)
            status = int(getattr(response, "status_code", 0) or 0)
            text = str(getattr(response, "text", "") or "")
        else:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with open_url_with_proxy(req, timeout=30.0, proxy_url=proxy_url) as resp:
                status = int(getattr(resp, "status", 0) or 0)
                text = resp.read().decode("utf-8", errors="replace")
        if status < 200 or status >= 300:
            return False, f"http_{status}"
        data = json.loads(text or "{}")
        state = str(data.get("state") or "").strip().lower()
        return state == "eligible", state or "unknown"
    except Exception as exc:
        return False, f"check_failed:{exc}"


def create_project_pay_url(
    health_mod: Any,
    *,
    storage_state_path: str,
    token: str,
    country: str,
    currency: str,
    proxy_url: str,
    checkout_link_kind: str = "",
) -> str:
    if not token:
        return ""
    eligible, eligibility_state = check_plus_free_trial_eligibility(
        health_mod,
        storage_state_path=storage_state_path,
        token=token,
        proxy_url=proxy_url,
    )
    if not eligible:
        log(
            "[HTTP注册][长链] plus free trial coupon precheck returned "
            f"{eligibility_state}; continue to create hosted checkout for page-level amount validation."
        )
    payload = {
        "entry_point": "all_plans_pricing_modal",
        "plan_name": "chatgptplusplan",
        "billing_details": {"country": country or "US", "currency": currency or "USD"},
        "promo_campaign": {
            "promo_campaign_id": "plus-1-month-free",
            "is_coupon_from_query_param": False,
        },
        "checkout_ui_mode": "hosted",
    }
    cookie_header = health_mod.load_cookie_header_from_storage_state(
        storage_state_path=storage_state_path,
        target_host="chatgpt.com",
    )
    headers = {
        "accept": "application/json",
        "accept-language": "en-US,en;q=0.9",
        "authorization": f"Bearer {token}",
        "content-type": "application/json",
        "origin": "https://chatgpt.com",
        "referer": "https://chatgpt.com/",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    }
    if cookie_header:
        headers["cookie"] = cookie_header
    account_id = account_id_from_token(health_mod, token)
    if account_id:
        headers["chatgpt-account-id"] = account_id

    create_session = getattr(health_mod, "_create_curl_cffi_session_from_storage_state", None)
    proxy_candidates: list[str] = []
    primary_proxy = str(proxy_url or "").strip()
    if primary_proxy:
        proxy_candidates.append(primary_proxy)
        geo = probe_proxy_exit_geo(
            health_mod,
            storage_state_path=storage_state_path,
            proxy_url=primary_proxy,
        )
        log(f"[HTTP注册][长链] 长链代理出口: {describe_proxy_exit_geo(geo)}")
    else:
        log("[HTTP注册][长链] 未配置长链代理，已禁止直连创建长链。")
        return ""

    last_error = ""
    for candidate_index, candidate_proxy in enumerate(dict.fromkeys(proxy_candidates), start=1):
        label = "configured proxy" if candidate_proxy else "direct"
        for attempt in range(1, 4):
            try:
                if callable(create_session):
                    session = create_session(storage_state_path=storage_state_path, proxy_url=candidate_proxy, impersonate="")
                    response = session.request(
                        "POST",
                        "https://chatgpt.com/backend-api/payments/checkout",
                        headers=headers,
                        json=payload,
                        timeout=45.0,
                        allow_redirects=False,
                    )
                    status = int(getattr(response, "status_code", 0) or 0)
                    text = str(getattr(response, "text", "") or "")
                else:
                    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    req = urllib.request.Request(
                        "https://chatgpt.com/backend-api/payments/checkout",
                        data=body,
                        headers=headers,
                        method="POST",
                    )
                    with open_url_with_proxy(req, timeout=45.0, proxy_url=candidate_proxy) as resp:
                        status = int(getattr(resp, "status", 0) or 0)
                        text = resp.read().decode("utf-8", errors="replace")
                if status < 200 or status >= 300:
                    log(f"[HTTP注册][长链] checkout HTTP {status} ({label}, attempt={attempt}/3): {text[:220]}")
                    if "no_organization" in text or "must be a member of an organization" in text.lower():
                        raise RuntimeError(f"{CHECKOUT_NO_ORGANIZATION}: checkout HTTP {status}: {text[:220]}")
                    if 400 <= status < 500:
                        raise RuntimeError(f"{CHECKOUT_EMPTY_URL}: checkout HTTP {status}: {text[:220]}")
                    last_error = f"HTTP {status}"
                else:
                    parsed = json.loads(text or "{}")
                    data = parsed if isinstance(parsed, dict) else {}
                    pay_url = resolve_project_pay_url(data, text, checkout_link_kind)
                    if pay_url:
                        if candidate_index > 1 or attempt > 1:
                            log(f"[HTTP注册][长链] checkout recovered via {label} attempt={attempt}/3")
                        return pay_url
                    last_error = f"missing url: {text[:220]}"
                    log(f"[HTTP注册][长链] checkout missing url ({label}, attempt={attempt}/3): {text[:220]}")
            except Exception as exc:
                last_error = str(exc)
                log(f"[HTTP注册][长链] create failed ({label}, attempt={attempt}/3): {exc}")
            if attempt < 3:
                time.sleep(1.5 * attempt)

    log(f"[HTTP注册][长链] create exhausted: {last_error or 'unknown'}")
    raise RuntimeError(f"{CHECKOUT_EMPTY_URL}: checkout create exhausted: {last_error or 'unknown'}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--flow", choices=("register", "login"), default="register")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", default="")
    parser.add_argument("--mfa-totp-secret", default=os.getenv("MFA_TOTP_SECRET", ""))
    parser.add_argument("--mfa-link", default=os.getenv("MFA_LINK", ""))
    parser.add_argument("--proxy", default="")
    parser.add_argument("--pay-proxy", default="")
    parser.add_argument("--email-api-url", default="")
    parser.add_argument("--inbox-api-base", default="")
    parser.add_argument("--inbox-jwt", default="")
    parser.add_argument("--cloudmail-base-url", default="")
    parser.add_argument("--cloudmail-token", default="")
    parser.add_argument("--mail-router-url", default=os.getenv("MAIL_ROUTER_URL", ""))
    parser.add_argument("--imap-host", default="imap.mail.me.com")
    parser.add_argument("--imap-port", type=int, default=993)
    parser.add_argument("--imap-user", default="")
    parser.add_argument("--imap-pass", default="")
    parser.add_argument("--imap-folder", default="INBOX")
    parser.add_argument("--tool-root", default=os.getenv("HTTP_REGISTER_TOOL_ROOT", DEFAULT_TOOL_ROOT))
    parser.add_argument("--storage-state-path", required=True)
    parser.add_argument("--trace-path", required=True)
    parser.add_argument("--session-artifact-path", default="")
    parser.add_argument("--result-path", default="")
    parser.add_argument("--country", default="US")
    parser.add_argument("--currency", default="USD")
    parser.add_argument("--checkout-link-kind", default=os.getenv("CHECKOUT_LINK_KIND", ""))
    parser.add_argument("--precreate-paypal-url", action="store_true")
    parser.add_argument("--save-session", action="store_true")
    parser.add_argument("--skip-session-fetch", action="store_true", help="Skip /api/auth/session materialization after register/login success")
    parser.add_argument("--timeout-seconds", type=float, default=env_float("PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS", 360.0, minimum=60.0))
    parser.add_argument("--otp-timeout-seconds", type=float, default=env_float("PPLUS_HTTP_REGISTER_OTP_TIMEOUT_SECONDS", 180.0, minimum=30.0))
    parser.add_argument("--otp-interval-seconds", type=float, default=env_float("PPLUS_HTTP_REGISTER_OTP_INTERVAL_SECONDS", 1.0, minimum=1.0, maximum=15.0))
    parser.add_argument("--imap-latest-n", type=int, default=env_int("PPLUS_HTTP_REGISTER_IMAP_LATEST_N", 80, minimum=1, maximum=200))
    return parser.parse_args()


async def amain() -> int:
    args = parse_args()
    health_mod, login_mod, register_mod, oauth_mod = load_tool_modules(args.tool_root)
    patch_otp_pollers(
        login_mod,
        oauth_mod,
        email_api_url=str(args.email_api_url or "").strip(),
        inbox_api_base=str(args.inbox_api_base or "").strip(),
        inbox_jwt=str(args.inbox_jwt or "").strip(),
        cloudmail_base_url=str(args.cloudmail_base_url or "").strip(),
        cloudmail_token=str(args.cloudmail_token or "").strip(),
        mail_router_url=str(args.mail_router_url or "").strip(),
        allow_imap=bool(str(args.imap_user or "").strip() and str(args.imap_pass or "")),
    )

    Path(args.storage_state_path).parent.mkdir(parents=True, exist_ok=True)
    Path(args.trace_path).parent.mkdir(parents=True, exist_ok=True)

    flow = str(args.flow or "register").strip().lower()
    skip_session_fetch = bool(args.skip_session_fetch) or env_flag("PPLUS_HTTP_REGISTER_SKIP_SESSION_FETCH", False)
    otp_only_register_fallback = env_flag("PPLUS_HTTP_REGISTER_OTP_ONLY_FALLBACK", False)
    login_mfa_secret = (
        extract_totp_secret_from_link_or_value(args.mfa_totp_secret)
        or extract_totp_secret_from_link_or_value(args.mfa_link)
    )

    async def run_login_result(*, passwordless_only: bool = False, reason: str = ""):
        login_password = "" if passwordless_only else str(args.password or "")
        if not passwordless_only and not str(login_password or "").strip():
            raise RuntimeError("HTTP 登录需要账号密码；当前流程不再自动退回邮箱验证码 passwordless 登录。")
        old_passwordless_env = os.environ.get("PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY")
        old_fallback_env = os.environ.get("AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK")
        if passwordless_only:
            os.environ["PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY"] = "1"
            log(f"[HTTP注册] starting pure HTTP passwordless login for {args.email}{f' ({reason})' if reason else ''}")
        else:
            os.environ["PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY"] = "0"
            os.environ["AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK"] = "0"
            log(f"[HTTP注册] starting pure HTTP password login for {args.email}{f' ({reason})' if reason else ''}")
        try:
            return await login_mod.run_chatgpt_http_login(
                profile=login_mod.ChatGptHttpLoginProfile(
                    email=args.email,
                    password=login_password,
                    mfaTotpSecret="" if passwordless_only else login_mfa_secret,
                ),
                config=login_mod.ChatGptHttpLoginConfig(
                    timeoutSeconds=float(args.timeout_seconds or 360.0),
                    traceEnabled=True,
                    tracePath=args.trace_path,
                    storageStatePath=args.storage_state_path,
                    proxyUrl=args.proxy or "",
                    useManagedMailOtp=False,
                    useImapOtp=True,
                    otpTimeoutSeconds=float(args.otp_timeout_seconds or 180.0),
                    otpIntervalSeconds=float(args.otp_interval_seconds or 1.0),
                    imapHost=str(args.imap_host or "imap.mail.me.com").strip() or "imap.mail.me.com",
                    imapPort=int(args.imap_port or 993),
                    imapUser=str(args.imap_user or args.email).strip(),
                    imapPass=str(args.imap_pass or "__URL_QUERY_OTP__"),
                    imapFolder=str(args.imap_folder or "INBOX").strip() or "INBOX",
                    imapLatestN=int(args.imap_latest_n or 80),
                ),
                logInfo=lambda msg: log(str(msg)),
                logWarn=lambda msg: log(str(msg)),
                logError=lambda msg: log(str(msg)),
            )
        finally:
            if old_passwordless_env is None:
                os.environ.pop("PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY", None)
            else:
                os.environ["PPLUS_HTTP_LOGIN_PASSWORDLESS_ONLY"] = old_passwordless_env
            if old_fallback_env is None:
                os.environ.pop("AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK", None)
            else:
                os.environ["AIO_CODEX_OAUTH_HTTP_PASSWORDLESS_FALLBACK"] = old_fallback_env

    async def run_passwordless_login_result(reason: str = "explicit_passwordless_compat"):
        # 旧兼容入口，仅在显式允许时使用。默认注册/登录链路都必须走密码页。
        # 唯一例外：母号注册的“仅注册 OTP 回退”明确不保存密码/MFA，
        # 遇到 /log-in/password 时应切到 passwordless OTP 登录，避免注册模块误提交密码。
        return await run_login_result(passwordless_only=True, reason=reason or "explicit_passwordless_compat")

    async def run_register_result():
        if not str(args.password or "").strip():
            raise RuntimeError("register flow requires --password")
        log(f"[HTTP注册] starting pure HTTP register for {args.email}")
        return await register_mod.run_chatgpt_http_register(
            profile=register_mod.ChatGptHttpRegisterProfile(
                email=args.email,
                password=args.password,
                fullName="Alex Walker",
                birthDate="2000-06-15",
            ),
            config=register_mod.ChatGptHttpRegisterConfig(
                timeoutSeconds=float(args.timeout_seconds or 360.0),
                traceEnabled=True,
                tracePath=args.trace_path,
                storageStatePath=args.storage_state_path,
                proxyUrl=args.proxy or "",
                useManagedMailOtp=False,
                useImapOtp=True,
                otpTimeoutSeconds=float(args.otp_timeout_seconds or 180.0),
                otpIntervalSeconds=float(args.otp_interval_seconds or 1.0),
                imapHost=str(args.imap_host or "imap.mail.me.com").strip() or "imap.mail.me.com",
                imapPort=int(args.imap_port or 993),
                imapUser=str(args.imap_user or args.email).strip(),
                imapPass=str(args.imap_pass or "__URL_QUERY_OTP__"),
                imapFolder=str(args.imap_folder or "INBOX").strip() or "INBOX",
                imapLatestN=int(args.imap_latest_n or 80),
            ),
            logInfo=lambda msg: log(str(msg)),
            logWarn=lambda msg: log(str(msg)),
            logError=lambda msg: log(str(msg)),
        )

    if flow == "login":
        if str(args.password or "").strip():
            result = await run_login_result(passwordless_only=False, reason="flow_login")
        elif env_flag("PPLUS_HTTP_REGISTER_ALLOW_PASSWORDLESS_LOGIN", False):
            result = await run_passwordless_login_result()
        else:
            raise RuntimeError("HTTP 登录流程缺少 --password；已禁用自动 passwordless OTP 登录。")
    else:
        result = await run_register_result()
        if not bool(getattr(result, "success", False)):
            failure_text = "\n".join(
                [
                    str(getattr(result, "stage", "") or ""),
                    str(getattr(result, "errorCode", "") or ""),
                    str(getattr(result, "message", "") or ""),
                    json.dumps(dict(getattr(result, "details", {}) or {}), ensure_ascii=False, default=str),
                ]
            ).lower()
            otp_only_should_try_passwordless = bool(
                otp_only_register_fallback
                and (
                    "otp_only_login_password_redirect" in failure_text
                    or "invalid_auth_step" in failure_text
                    or "invalid type for 'password'" in failure_text
                    or "expected a string, but got an object" in failure_text
                )
            )
            if otp_only_should_try_passwordless:
                log(
                    "[HTTP注册] 仅注册 OTP 回退遇到登录密码页/注册密码提交不适用；"
                    "切换到纯 passwordless OTP 登录。"
                )
                result = await run_passwordless_login_result(reason="otp_only_login_password_redirect")
            elif "user_already_exists" in failure_text or "already exists" in failure_text or "已被注册" in failure_text:
                log("[HTTP注册] register reported existing account; switching to password login (no passwordless fallback).")
                result = await run_login_result(passwordless_only=False, reason="register_user_already_exists")

    output: dict[str, Any] | None = None
    for materialize_attempt in range(1, 3):
        details = dict(getattr(result, "details", {}) or {})
        output = {
            "success": bool(getattr(result, "success", False)),
            "stage": str(getattr(result, "stage", "") or ""),
            "errorCode": str(getattr(result, "errorCode", "") or ""),
            "message": str(getattr(result, "message", "") or ""),
            "details": details,
            "email": args.email,
            "storageStatePath": args.storage_state_path,
            "tracePath": args.trace_path,
            "sessionArtifactPath": "",
            "prebuiltPayPalUrl": "",
            "accessToken": "",
            "sessionData": None,
        }

        if not output["success"]:
            break

        if skip_session_fetch and not args.save_session and not args.precreate_paypal_url:
            output["details"]["sessionFetchSkipped"] = True
            output["message"] = output["message"] or "HTTP 注册成功：已跳过注册阶段 Session/AT 捕获"
            log("[HTTP注册] 注册/登录核心流程成功；按配置跳过注册阶段 Session/AT 捕获。")
            break

        session_payload, token = load_cached_session_payload(args.storage_state_path)
        if token:
            log("[HTTP注册] local storage_state accessToken loaded; skip session refetch")
        else:
            session_payload = {}
            session_fetch_errors: list[str] = []
            try:
                max_session_fetch_attempts = int(os.getenv("PPLUS_HTTP_REGISTER_SESSION_FETCH_ATTEMPTS", "4") or "4")
            except Exception:
                max_session_fetch_attempts = 4
            max_session_fetch_attempts = max(1, min(8, max_session_fetch_attempts))
            for session_fetch_attempt in range(1, max_session_fetch_attempts + 1):
                if session_fetch_attempt > 1:
                    delay_seconds = min(12, 2 * session_fetch_attempt)
                    log(
                        f"[HTTP注册] accessToken 未命中，等待 {delay_seconds}s 后刷新 session "
                        f"第 {session_fetch_attempt}/{max_session_fetch_attempts} 次。"
                    )
                    await asyncio.sleep(delay_seconds)
                try:
                    session_payload = await fetch_session_payload(
                        health_mod,
                        args.storage_state_path,
                        proxy_url=args.proxy or "",
                    )
                    token = str(health_mod.extract_access_token_from_session_payload(session_payload) or "").strip()
                    if token:
                        if session_fetch_attempt > 1:
                            log(
                                f"[HTTP注册] accessToken 延迟刷新成功 "
                                f"（attempt={session_fetch_attempt}/{max_session_fetch_attempts}）。"
                            )
                        break
                except Exception as error:
                    session_fetch_errors.append(str(error or ""))
                    token = ""
            if session_fetch_errors:
                output["details"]["sessionFetchErrors"] = session_fetch_errors[-3:]
        output["accessToken"] = token
        output["sessionData"] = session_payload
        if not token:
            error_code, message, diagnosis = diagnose_missing_access_token(
                session_payload=session_payload,
                trace_path=args.trace_path,
                storage_state_path=args.storage_state_path,
                precreate_paypal_url=bool(args.precreate_paypal_url),
            )
            if trace_has_oauth_callback_error(args.trace_path) and materialize_attempt < 2:
                log("[HTTP注册] ChatGPT OAuth callback 未落 session，重新执行一次密码登录。")
                if str(args.password or "").strip():
                    result = await run_login_result(passwordless_only=False, reason="oauth_callback_session_missing")
                elif env_flag("PPLUS_HTTP_REGISTER_ALLOW_PASSWORDLESS_LOGIN", False):
                    result = await run_passwordless_login_result()
                else:
                    output["details"]["materializeRetrySkipped"] = "missing_password_passwordless_disabled"
                    break
                continue
            output["success"] = False
            output["errorCode"] = error_code
            output["message"] = message
            output["details"]["missingTokenDiagnosis"] = diagnosis
            break

        if args.save_session and args.session_artifact_path:
            artifact = {
                "email": args.email,
                "capturedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "source": "http_register_storage_state",
                "session": session_payload,
            }
            write_json(args.session_artifact_path, artifact)
            output["sessionArtifactPath"] = args.session_artifact_path
            log(f"[HTTP注册] full session saved: {args.session_artifact_path}")
        if args.precreate_paypal_url:
            pay_proxy_url = str(args.pay_proxy or "").strip()
            if not pay_proxy_url:
                raise RuntimeError("长链代理地址未配置，已禁止使用注册代理/本机出口生成支付长链")
            pay_url = create_project_pay_url(
                health_mod,
                storage_state_path=args.storage_state_path,
                token=token,
                country=str(args.country or "US").upper(),
                currency=str(args.currency or "USD").upper(),
                proxy_url=pay_proxy_url,
                checkout_link_kind=str(args.checkout_link_kind or ""),
            )
            output["prebuiltPayPalUrl"] = pay_url
            if pay_url:
                link_kind_label = normalize_checkout_link_kind(str(args.checkout_link_kind or "")) or "pay_openai"
                log(f"[HTTP注册] project pay URL precreated ({args.country}/{args.currency}, {link_kind_label})")
        break

    assert output is not None
    write_json(args.result_path, output)
    stdout_payload = dict(output)
    stdout_payload["sessionData"] = None
    print("__HTTP_REGISTER_RESULT__" + json.dumps(stdout_payload, ensure_ascii=False, separators=(",", ":")), flush=True)
    return 0 if output["success"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(amain()))
    except Exception as exc:
        result_path = ""
        email = ""
        trace_path = ""
        storage_state_path = ""
        try:
            parsed_args = parse_args()
            result_path = str(parsed_args.result_path or "")
            email = str(parsed_args.email or "")
            trace_path = str(parsed_args.trace_path or "")
            storage_state_path = str(parsed_args.storage_state_path or "")
        except Exception:
            pass
        payload = {
            "success": False,
            "stage": "exception",
            "errorCode": "http_register_bridge_failed",
            "message": str(exc or type(exc).__name__),
            "email": email,
            "tracePath": trace_path,
            "storageStatePath": storage_state_path,
        }
        if result_path:
            try:
                write_json(result_path, payload)
            except Exception:
                pass
        print("__HTTP_REGISTER_RESULT__" + json.dumps(payload, ensure_ascii=False, separators=(",", ":")), flush=True)
        raise SystemExit(1)
