"""Authentication API: password login, JWT session, TOTP 2FA."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json as _json
import os
import secrets
import struct
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

_bearer = HTTPBearer(auto_error=False)


# ── Config helpers ─────────────────────────────────────────────────────────────

def _cfg():
    from core.config_store import config_store
    return config_store


# ── JWT (HS256, stdlib only) ───────────────────────────────────────────────────

def _jwt_secret() -> str:
    env_secret = os.getenv("APP_JWT_SECRET", "")
    if env_secret:
        return env_secret
    stored = _cfg().get("auth_jwt_secret", "")
    if not stored:
        stored = secrets.token_hex(32)
        _cfg().set("auth_jwt_secret", stored)
    return stored


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.urlsafe_b64decode(s)


def create_token(expire_seconds: int = 86400 * 7) -> str:
    header = _b64url_encode(_json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url_encode(_json.dumps({
        "sub": "admin",
        "exp": int(time.time()) + expire_seconds,
        "iat": int(time.time()),
    }).encode())
    sig = _b64url_encode(
        hmac.new(_jwt_secret().encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    return f"{header}.{payload}.{sig}"


def verify_token(token: str) -> dict:
    try:
        header, payload, sig = token.split(".")
    except ValueError:
        raise HTTPException(status_code=401, detail="无效的令牌")
    expected = _b64url_encode(
        hmac.new(_jwt_secret().encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="令牌签名无效")
    try:
        data = _json.loads(_b64url_decode(payload))
    except Exception:
        raise HTTPException(status_code=401, detail="令牌格式错误")
    if data.get("exp", 0) < time.time():
        raise HTTPException(status_code=401, detail="令牌已过期，请重新登录")
    return data


def require_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> None:
    if credentials is None:
        raise HTTPException(status_code=401, detail="未认证")
    verify_token(credentials.credentials)


# ── Password ───────────────────────────────────────────────────────────────────

def _hash_pw(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# ── TOTP (RFC 6238, stdlib only) ───────────────────────────────────────────────

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_uri(secret: str, issuer: str = "AccountManager") -> str:
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}?secret={secret}&issuer={quote(issuer)}"


def _totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret.upper())
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 1_000_000).zfill(6)


def verify_totp(secret: str, code: str) -> bool:
    counter = int(time.time()) // 30
    user_code = str(code).strip().zfill(6)
    for delta in (-1, 0, 1):
        if hmac.compare_digest(_totp_at(secret, counter + delta), user_code):
            return True
    return False


# ── Pending 2FA sessions (in-memory) ──────────────────────────────────────────

_pending_2fa: dict[str, float] = {}  # temp_token -> expires_at


# ── IP ban / login throttling ─────────────────────────────────────────────────

def _json_cfg_get(key: str, default):
    raw = _cfg().get(key, "")
    if not raw:
        return default
    try:
        value = _json.loads(raw)
        return value if isinstance(value, type(default)) else default
    except Exception:
        return default


def _json_cfg_set(key: str, value) -> None:
    _cfg().set(key, _json.dumps(value, ensure_ascii=False))


def _int_cfg(key: str, default: int) -> int:
    try:
        value = int(_cfg().get(key, str(default)) or default)
        return value if value > 0 else default
    except Exception:
        return default


def get_client_ip(request: Request) -> str:
    """Resolve client IP. Proxy headers are honored only when explicitly enabled."""
    if os.getenv("APP_TRUST_PROXY_HEADERS", "").lower() in {"1", "true", "yes"}:
        forwarded = str(request.headers.get("x-forwarded-for") or "").split(",", 1)[0].strip()
        if forwarded:
            return forwarded
        real_ip = str(request.headers.get("x-real-ip") or "").strip()
        if real_ip:
            return real_ip
    return request.client.host if request.client else ""


def _ban_settings() -> dict:
    return {
        "max_failures": _int_cfg("auth_ban_max_failures", int(os.getenv("AUTH_BAN_MAX_FAILURES", "5"))),
        "ban_minutes": _int_cfg("auth_ban_minutes", int(os.getenv("AUTH_BAN_MINUTES", "60"))),
    }


def _load_bans() -> dict:
    bans = _json_cfg_get("auth_banned_ips_json", {})
    now = time.time()
    changed = False
    for ip in list(bans.keys()):
        try:
            until = float((bans.get(ip) or {}).get("until") or 0)
        except Exception:
            until = 0
        if until <= now:
            bans.pop(ip, None)
            changed = True
    if changed:
        _json_cfg_set("auth_banned_ips_json", bans)
    return bans


def _save_bans(bans: dict) -> None:
    _json_cfg_set("auth_banned_ips_json", bans)


def _load_failures() -> dict:
    return _json_cfg_get("auth_failed_logins_json", {})


def _save_failures(failures: dict) -> None:
    _json_cfg_set("auth_failed_logins_json", failures)


def is_ip_banned(ip: str) -> tuple[bool, dict]:
    ip = str(ip or "").strip()
    if not ip:
        return False, {}
    bans = _load_bans()
    item = bans.get(ip) or {}
    try:
        until = float(item.get("until") or 0)
    except Exception:
        until = 0
    if until > time.time():
        return True, item
    return False, {}


def assert_not_banned(request: Request) -> str:
    ip = get_client_ip(request)
    banned, item = is_ip_banned(ip)
    if banned:
        until_text = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(item.get("until") or 0)))
        raise HTTPException(status_code=403, detail=f"IP 已封禁至 {until_text}")
    return ip


def _record_login_failure(ip: str, reason: str) -> None:
    ip = str(ip or "").strip()
    if not ip:
        return
    settings = _ban_settings()
    now = time.time()
    failures = _load_failures()
    item = failures.get(ip) or {"count": 0, "first_at": now}
    item["count"] = int(item.get("count") or 0) + 1
    item["last_at"] = now
    item["reason"] = reason
    failures[ip] = item

    if item["count"] >= settings["max_failures"]:
        bans = _load_bans()
        bans[ip] = {
            "until": now + settings["ban_minutes"] * 60,
            "created_at": now,
            "reason": reason,
            "failures": item["count"],
        }
        _save_bans(bans)
        failures.pop(ip, None)
    _save_failures(failures)


def _clear_login_failures(ip: str) -> None:
    ip = str(ip or "").strip()
    if not ip:
        return
    failures = _load_failures()
    if ip in failures:
        failures.pop(ip, None)
        _save_failures(failures)


def _format_ban_item(ip: str, item: dict) -> dict:
    until = float(item.get("until") or 0)
    created_at = float(item.get("created_at") or 0)
    return {
        "ip": ip,
        "until": until,
        "until_text": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(until)) if until else "",
        "created_at": created_at,
        "created_at_text": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(created_at)) if created_at else "",
        "reason": item.get("reason", ""),
        "failures": item.get("failures", 0),
    }


# ── Schemas ────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    password: str


class TotpVerifyRequest(BaseModel):
    temp_token: str
    code: str


class SetupPasswordRequest(BaseModel):
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class EnableTotpRequest(BaseModel):
    secret: str
    code: str


class BanIpRequest(BaseModel):
    ip: str
    minutes: int = 60
    reason: str = "manual"


class UnbanIpRequest(BaseModel):
    ip: str


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/status")
def auth_status(request: Request):
    cfg = _cfg()
    ip = get_client_ip(request)
    banned, ban_item = is_ip_banned(ip)
    return {
        "has_password": bool(cfg.get("auth_password_hash", "")),
        "has_totp": bool(cfg.get("auth_totp_secret", "")),
        "client_ip": ip,
        "client_banned": banned,
        "client_ban": _format_ban_item(ip, ban_item) if banned else None,
        "ban_settings": _ban_settings(),
    }


@router.post("/setup")
def setup_password(
    request: Request,
    body: SetupPasswordRequest,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
):
    """Set initial password, or update it only when the caller is already authenticated."""
    ip = assert_not_banned(request)
    if not body.password or len(body.password) < 6:
        raise HTTPException(status_code=400, detail="密码至少需要 6 位")
    cfg = _cfg()
    if cfg.get("auth_password_hash", ""):
        if credentials is None:
            raise HTTPException(status_code=401, detail="未认证")
        verify_token(credentials.credentials)
    cfg.set("auth_password_hash", _hash_pw(body.password))
    _clear_login_failures(ip)
    token = create_token()
    return {"ok": True, "access_token": token, "token_type": "bearer"}


@router.post("/disable")
def disable_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    """Disable password protection. Requires auth only if a password is currently set."""
    cfg = _cfg()
    if cfg.get("auth_password_hash", ""):
        if credentials is None:
            raise HTTPException(status_code=401, detail="未认证")
        verify_token(credentials.credentials)
    cfg.set("auth_password_hash", "")
    cfg.set("auth_totp_secret", "")
    return {"ok": True}


@router.post("/login")
def login(request: Request, body: LoginRequest):
    ip = assert_not_banned(request)
    cfg = _cfg()
    stored = cfg.get("auth_password_hash", "")
    if not stored:
        raise HTTPException(status_code=403, detail="no_password_set")
    if not hmac.compare_digest(_hash_pw(body.password), stored):
        _record_login_failure(ip, "password")
        banned, item = is_ip_banned(ip)
        if banned:
            until_text = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(item.get("until") or 0)))
            raise HTTPException(status_code=403, detail=f"密码错误次数过多，IP 已封禁至 {until_text}")
        raise HTTPException(status_code=401, detail="密码错误")
    totp_secret = cfg.get("auth_totp_secret", "")
    if totp_secret:
        temp = secrets.token_hex(24)
        _pending_2fa[temp] = time.time() + 300  # 5 min expiry
        return {"requires_2fa": True, "temp_token": temp}
    _clear_login_failures(ip)
    token = create_token()
    return {"requires_2fa": False, "access_token": token, "token_type": "bearer"}


@router.post("/verify-totp")
def verify_totp_route(request: Request, body: TotpVerifyRequest):
    ip = assert_not_banned(request)
    expiry = _pending_2fa.get(body.temp_token)
    if not expiry or time.time() > expiry:
        _record_login_failure(ip, "2fa_temp_token")
        raise HTTPException(status_code=401, detail="临时令牌无效或已过期，请重新登录")
    cfg = _cfg()
    secret = cfg.get("auth_totp_secret", "")
    if not secret:
        raise HTTPException(status_code=400, detail="2FA 未启用")
    if not verify_totp(secret, body.code):
        _record_login_failure(ip, "2fa")
        banned, item = is_ip_banned(ip)
        if banned:
            until_text = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(item.get("until") or 0)))
            raise HTTPException(status_code=403, detail=f"验证码错误次数过多，IP 已封禁至 {until_text}")
        raise HTTPException(status_code=400, detail="验证码错误")
    _pending_2fa.pop(body.temp_token, None)
    _clear_login_failures(ip)
    token = create_token()
    return {"access_token": token, "token_type": "bearer"}


@router.get("/bans", dependencies=[Depends(require_auth)])
def list_bans():
    bans = _load_bans()
    failures = _load_failures()
    return {
        "now": time.time(),
        "settings": _ban_settings(),
        "items": [_format_ban_item(ip, item) for ip, item in sorted(bans.items())],
        "failures": [
            {
                "ip": ip,
                "count": int((item or {}).get("count") or 0),
                "first_at": (item or {}).get("first_at", 0),
                "last_at": (item or {}).get("last_at", 0),
                "reason": (item or {}).get("reason", ""),
            }
            for ip, item in sorted(failures.items())
        ],
    }


@router.post("/ban", dependencies=[Depends(require_auth)])
def ban_ip(body: BanIpRequest):
    ip = str(body.ip or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP 不能为空")
    minutes = max(int(body.minutes or 60), 1)
    now = time.time()
    bans = _load_bans()
    bans[ip] = {
        "until": now + minutes * 60,
        "created_at": now,
        "reason": body.reason or "manual",
        "failures": 0,
    }
    _save_bans(bans)
    _clear_login_failures(ip)
    return {"ok": True, "item": _format_ban_item(ip, bans[ip])}


@router.post("/unban", dependencies=[Depends(require_auth)])
def unban_ip(body: UnbanIpRequest):
    ip = str(body.ip or "").strip()
    bans = _load_bans()
    existed = ip in bans
    bans.pop(ip, None)
    _save_bans(bans)
    _clear_login_failures(ip)
    return {"ok": True, "removed": existed}


@router.post("/logout")
def logout():
    return {"ok": True}


@router.post("/change-password", dependencies=[Depends(require_auth)])
def change_password(body: ChangePasswordRequest):
    cfg = _cfg()
    stored = cfg.get("auth_password_hash", "")
    if stored and not hmac.compare_digest(_hash_pw(body.current_password), stored):
        raise HTTPException(status_code=400, detail="当前密码错误")
    if not body.new_password or len(body.new_password) < 6:
        raise HTTPException(status_code=400, detail="新密码至少需要 6 位")
    cfg.set("auth_password_hash", _hash_pw(body.new_password))
    return {"ok": True}


@router.get("/2fa/setup", dependencies=[Depends(require_auth)])
def setup_2fa():
    secret = generate_totp_secret()
    return {"secret": secret, "uri": totp_uri(secret)}


@router.post("/2fa/enable", dependencies=[Depends(require_auth)])
def enable_2fa(body: EnableTotpRequest):
    if not body.secret or len(body.secret) < 16:
        raise HTTPException(status_code=400, detail="无效的密钥")
    if not verify_totp(body.secret, body.code):
        raise HTTPException(status_code=400, detail="验证码错误，请重试")
    _cfg().set("auth_totp_secret", body.secret)
    return {"ok": True}


@router.post("/2fa/disable", dependencies=[Depends(require_auth)])
def disable_2fa():
    _cfg().set("auth_totp_secret", "")
    return {"ok": True}
