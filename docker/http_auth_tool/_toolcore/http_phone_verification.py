from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

try:
    from local_phone_api import (
        LOCAL_PHONE_USAGE_MODE_SINGLE_USE,
        LocalPhoneApiError,
        LocalPhoneApiPhoneService,
        LocalPhoneApiTimeoutError,
        uses_local_phone_api_file,
    )
except Exception:  # pragma: no cover - optional provider
    LOCAL_PHONE_USAGE_MODE_SINGLE_USE = "single_use"
    LocalPhoneApiError = RuntimeError
    LocalPhoneApiTimeoutError = RuntimeError
    LocalPhoneApiPhoneService = None  # type: ignore[assignment]

    def uses_local_phone_api_file(_config: Optional[dict[str, Any]] = None) -> bool:
        return False


@dataclass
class HttpPhoneCandidate:
    phone: str
    source: str
    codes: list[str] = field(default_factory=list)
    service: Any = None
    entry: Any = None
    owner_key: str = ""


def _safe_log(log_fn: Optional[Callable[[str], None]], message: str) -> None:
    if callable(log_fn):
        log_fn(str(message))


def _iter_config_scopes(config: dict[str, Any]):
    if isinstance(config, dict):
        yield config
        for key in ("registration_flow", "http_auth", "phone_verification", "add_phone"):
            value = config.get(key)
            if isinstance(value, dict):
                yield value
        register_cfg = config.get("register")
        if isinstance(register_cfg, dict):
            yield register_cfg
            phone_cfg = register_cfg.get("phone")
            if isinstance(phone_cfg, dict):
                yield phone_cfg


def _get_config_value(config: dict[str, Any], *keys: str) -> str:
    for scope in _iter_config_scopes(config):
        for key in keys:
            value = str(scope.get(key) or "").strip()
            if value:
                return value
    return ""


def _get_configured_phone_number(config: dict[str, Any]) -> str:
    raw = _get_config_value(
        config,
        "chatgpt_add_phone_number",
        "openai_add_phone_number",
        "chatgpt_phone_number",
        "openai_phone_number",
    )
    if not raw:
        return ""
    normalized = "".join(ch for ch in raw if ch.isdigit() or ch == "+")
    if normalized.startswith("+"):
        return normalized
    country = _get_config_value(
        config,
        "chatgpt_add_phone_country_code",
        "openai_add_phone_country_code",
        "chatgpt_phone_country_code",
        "openai_phone_country_code",
    )
    country_digits = "".join(ch for ch in country if ch.isdigit())
    return f"+{country_digits}{normalized}" if country_digits else normalized


def _get_configured_phone_codes(config: dict[str, Any]) -> list[str]:
    raw = _get_config_value(
        config,
        "chatgpt_add_phone_otp_codes",
        "chatgpt_add_phone_otp_code",
        "openai_add_phone_otp_codes",
        "openai_add_phone_otp_code",
        "chatgpt_phone_otp_codes",
        "chatgpt_phone_otp_code",
        "openai_phone_otp_codes",
        "openai_phone_otp_code",
    )
    if not raw:
        return []
    codes: list[str] = []
    for chunk in raw.replace("\n", ",").replace(";", ",").split(","):
        code = "".join(ch for ch in str(chunk or "") if ch.isdigit()).strip()
        if code:
            codes.append(code)
    return codes


def acquire_http_phone_candidate(
    config: dict[str, Any],
    *,
    log_fn: Optional[Callable[[str], None]] = None,
    local_phone_usage_mode: str = LOCAL_PHONE_USAGE_MODE_SINGLE_USE,
    owner_key: str = "",
) -> HttpPhoneCandidate:
    cfg = dict(config or {})
    configured_phone = _get_configured_phone_number(cfg)
    if configured_phone:
        _safe_log(log_fn, "http_add_phone using configured phone number")
        return HttpPhoneCandidate(
            phone=configured_phone,
            source="configured",
            codes=_get_configured_phone_codes(cfg),
            owner_key=str(owner_key or "").strip(),
        )

    if uses_local_phone_api_file(cfg):
        if LocalPhoneApiPhoneService is None:
            raise RuntimeError("local_phone_api provider is unavailable")
        service = LocalPhoneApiPhoneService(
            cfg,
            log_fn=log_fn,
            usage_mode=str(local_phone_usage_mode or LOCAL_PHONE_USAGE_MODE_SINGLE_USE).strip()
            or LOCAL_PHONE_USAGE_MODE_SINGLE_USE,
        )
        entry = service.acquire_phone(owner_key=str(owner_key or "").strip())
        if entry is None:
            raise RuntimeError("local phone provider did not return a phone number")
        return HttpPhoneCandidate(
            phone=str(getattr(entry, "phone", "") or "").strip(),
            source="local_api_file",
            service=service,
            entry=entry,
            owner_key=str(owner_key or "").strip(),
        )

    raise RuntimeError(
        "add-phone requires a phone provider. Configure chatgpt_add_phone_number/openai_add_phone_number "
        "or register.phone.provider=local_api_file."
    )


def wait_for_http_phone_code(
    candidate: HttpPhoneCandidate,
    *,
    timeout: Optional[int] = None,
) -> str:
    if candidate.codes:
        return str(candidate.codes.pop(0) or "").strip()
    service = candidate.service
    entry = candidate.entry
    if service is not None and entry is not None:
        return str(service.wait_for_code(entry, timeout=timeout) or "").strip()
    return ""


def mark_http_phone_completed(candidate: HttpPhoneCandidate) -> None:
    service = candidate.service
    entry = candidate.entry
    if service is not None and entry is not None:
        service.mark_order_completed(entry)


def mark_http_phone_completed_for_owner(
    config: dict[str, Any],
    *,
    owner_key: str,
    log_fn: Optional[Callable[[str], None]] = None,
    local_phone_usage_mode: str = LOCAL_PHONE_USAGE_MODE_SINGLE_USE,
) -> bool:
    cfg = dict(config or {})
    if not owner_key or not uses_local_phone_api_file(cfg) or LocalPhoneApiPhoneService is None:
        return False
    service = LocalPhoneApiPhoneService(
        cfg,
        log_fn=log_fn,
        usage_mode=str(local_phone_usage_mode or LOCAL_PHONE_USAGE_MODE_SINGLE_USE).strip()
        or LOCAL_PHONE_USAGE_MODE_SINGLE_USE,
    )
    marker = getattr(service, "mark_pending_owner_completed", None)
    if not callable(marker):
        return False
    return bool(marker(owner_key))


def cancel_http_phone(candidate: HttpPhoneCandidate) -> None:
    service = candidate.service
    entry = candidate.entry
    if service is not None and entry is not None:
        service.cancel_order(entry)


def blacklist_http_phone(candidate: HttpPhoneCandidate) -> None:
    service = candidate.service
    if service is not None and candidate.phone:
        service.mark_blacklisted(candidate.phone)


def is_phone_provider_timeout(error: BaseException) -> bool:
    return isinstance(error, LocalPhoneApiTimeoutError)
