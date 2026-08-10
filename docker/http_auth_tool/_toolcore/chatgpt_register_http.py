from __future__ import annotations

import asyncio
import dataclasses
import json
import os
from html.parser import HTMLParser
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urljoin

from chatgpt_api_health import (
    extract_access_token_from_session_payload,
    extract_session_summary_from_payload,
    resolve_proxy_for_url,
)
from chatgpt_login_http import (
    _LogSink,
    _report_http_stage,
    _TraceWriter,
    _augment_storage_state_payload,
    _bootstrap_http_login_session,
    _build_sanitized_http_login_bootstrap_storage_state,
    _compress_debug_text,
    _fetch_session_after_login,
    _iso_now,
    _normalize_state_output_path,
    _open_continue_url,
    _rebuild_request_context_with_storage_state,
    _sanitize_url_for_log,
    _submit_http_otp_if_required,
    _try_http_login_direct_token_exchange_from_continue_url,
    _write_json_file,
)
from codex_oauth import (
    _build_empty_storage_state_payload,
    _build_http_html_headers,
    _build_http_provider_request_context,
    _collect_auth_step_hints,
    _collect_http_sentinel_header_candidates_for_flows,
    _extract_continue_url,
    _extract_error,
    _is_invalid_authorization_step,
    _is_unknown_parameter_error,
    _mask_email,
    _read_request_context_storage_state,
    _request_auth_api_with_context,
    _request_json_with_context,
    _request_with_context,
    _resolve_http_provider_curl_impersonate,
    _resolve_request_ctx_impersonate,
)
from http_stage_features import activate_http_stage_feature_session, get_http_stage_feature_summary


LogFn = Callable[[str], None]

_SUCCESS_STATUS = {200, 201, 202, 204}
_REGISTER_AUTHORIZE_FLOW = "authorize_continue"
_REGISTER_PASSWORD_FLOW = "username_password_create"
_REGISTER_PROFILE_FLOW = "oauth_create_account"


@dataclasses.dataclass(frozen=True, slots=True)
class ChatGptHttpRegisterProfile:
    email: str
    password: str
    fullName: str = ""
    birthDate: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class ChatGptHttpRegisterConfig:
    timeoutSeconds: float = 360.0
    traceEnabled: bool = False
    tracePath: str = ""
    storageStatePath: str = ""
    proxyUrl: str = ""
    useManagedMailOtp: bool = True
    managedMailProvider: str = ""
    managedMailJwt: str = ""
    managedMailApiBase: str = ""
    managedMailFrontendBase: str = ""
    managedMailLatestN: int = 20
    useImapOtp: bool = False
    otpTimeoutSeconds: float = 300.0
    otpIntervalSeconds: float = 1.0
    imapHost: str = "imap.2925.com"
    imapPort: int = 993
    imapUser: str = ""
    imapPass: str = ""
    imapFolder: str = "Inbox"
    imapLatestN: int = 80


@dataclasses.dataclass(frozen=True, slots=True)
class ChatGptHttpRegisterResult:
    success: bool
    stage: str
    errorCode: str
    message: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)


def _env_flag(name: str, default: bool) -> bool:
    raw = str(os.getenv(name, "") or "").strip().lower()
    if not raw:
        return bool(default)
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return bool(default)


def _prefer_direct_create_account() -> bool:
    # about-you 页面现在有稳定的 HTML form；默认先走真实页面表单，
    # 再回退 create_account API。直接 API 优先容易在部分会话触发
    # registration_disallowed，并可能污染后续表单提交状态。
    return _env_flag("AIO_HTTP_REGISTER_DIRECT_CREATE_ACCOUNT", False)


def _prefer_direct_register_token_exchange() -> bool:
    return _env_flag("AIO_HTTP_REGISTER_DIRECT_TOKEN_EXCHANGE", True)


@dataclasses.dataclass(frozen=True, slots=True)
class _HtmlInputField:
    name: str
    value: str
    input_type: str
    checked: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class _HtmlFormSnapshot:
    action: str
    method: str
    inputs: tuple[_HtmlInputField, ...]


class _AboutYouHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self._in_title = False
        self._title_parts: list[str] = []
        self._body_parts: list[str] = []

    @property
    def forms(self) -> list[dict[str, Any]]:
        return list(self._forms)

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    @property
    def body_text(self) -> str:
        return " ".join(part.strip() for part in self._body_parts if str(part or "").strip()).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {str(key or "").strip().lower(): str(value or "") for key, value in attrs}
        tag_name = str(tag or "").strip().lower()
        if tag_name == "title":
            self._in_title = True
            return
        if tag_name == "form":
            self._current_form = {
                "action": str(attr_map.get("action") or "").strip(),
                "method": str(attr_map.get("method") or "GET").strip().upper() or "GET",
                "inputs": [],
            }
            return
        if self._current_form is None or tag_name != "input":
            return
        field_name = str(attr_map.get("name") or "").strip()
        if not field_name:
            return
        self._current_form["inputs"].append(
            _HtmlInputField(
                name=field_name,
                value=str(attr_map.get("value") or ""),
                input_type=str(attr_map.get("type") or "text").strip().lower() or "text",
                checked="checked" in attr_map,
            )
        )

    def handle_endtag(self, tag: str) -> None:
        tag_name = str(tag or "").strip().lower()
        if tag_name == "title":
            self._in_title = False
            return
        if tag_name == "form" and self._current_form is not None:
            self._forms.append(dict(self._current_form))
            self._current_form = None

    def handle_data(self, data: str) -> None:
        text = str(data or "")
        if not text.strip():
            return
        if self._in_title:
            self._title_parts.append(text)
            return
        self._body_parts.append(text)


def _noop_log(_: str) -> None:
    return None


def _build_result(
    *,
    success: bool,
    stage: str,
    error_code: str,
    message: str,
    trace_path: str,
    extra: Optional[dict[str, Any]] = None,
) -> ChatGptHttpRegisterResult:
    details: dict[str, Any] = {}
    if trace_path:
        details["tracePath"] = str(trace_path)
    if isinstance(extra, dict):
        details.update(extra)
    return ChatGptHttpRegisterResult(
        success=bool(success),
        stage=str(stage or ""),
        errorCode=str(error_code or ""),
        message=str(message or ""),
        details=details,
    )


def _resolve_profile_name_birthday(profile: ChatGptHttpRegisterProfile) -> tuple[str, str]:
    full_name = str(profile.fullName or "").strip() or "Alex Walker"
    birth_date = str(profile.birthDate or "").strip() or "2000-06-15"
    return full_name, birth_date


def _extract_auth_page_type(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    page_payload = payload.get("page")
    if not isinstance(page_payload, dict):
        return ""
    return str(page_payload.get("type") or "").strip().lower()


def _extract_auth_page_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    page_payload = payload.get("page")
    if not isinstance(page_payload, dict):
        return {}
    nested_payload = page_payload.get("payload")
    return dict(nested_payload) if isinstance(nested_payload, dict) else {}


def _payload_points_to_about_you(payload: Any) -> bool:
    continue_url = str(_extract_continue_url(payload) or "").strip().lower()
    page_type = _extract_auth_page_type(payload)
    return page_type == "about_you" or "/about-you" in continue_url


def _extract_register_email_verification_mode(payload: Any) -> str:
    candidates: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        candidates.append(payload)
        auth_session = payload.get("oai-client-auth-session")
        if isinstance(auth_session, dict):
            candidates.append(auth_session)
        page_obj = payload.get("page")
        if isinstance(page_obj, dict):
            page_payload = page_obj.get("payload")
            if isinstance(page_payload, dict):
                candidates.append(page_payload)
    for item in candidates:
        mode = str(item.get("email_verification_mode") or "").strip().lower()
        if mode:
            return mode
        if bool(item.get("passwordless_otp_from_password_redirect")):
            return "passwordless_login"
    return ""


def _extract_register_login_method_types(payload: Any) -> set[str]:
    page_payload = _extract_auth_page_payload(payload)
    login_methods = page_payload.get("login_methods")
    if not isinstance(login_methods, list):
        return set()
    return {
        str(item.get("type") or item.get("method") or "").strip().lower()
        for item in login_methods
        if isinstance(item, dict)
    }


def _payload_offers_login_password_from_email_otp(payload: Any) -> bool:
    return bool(
        _extract_auth_page_type(payload) == "email_otp_verification"
        and "password" in _extract_register_login_method_types(payload)
    )


def _payload_points_to_password_step(payload: Any) -> bool:
    continue_url = str(_extract_continue_url(payload) or "").strip().lower()
    page_type = _extract_auth_page_type(payload)
    verification_mode = _extract_register_email_verification_mode(payload)
    if page_type == "email_otp_verification" and verification_mode == "passwordless_login":
        return False
    return page_type in {"signup_password", "login_password"} or any(
        marker in continue_url
        for marker in (
            "/create-account/password",
            "/log-in/password",
            "/password",
        )
    )


def _prefer_register_password_before_email_otp() -> bool:
    value = str(os.environ.get("PPLUS_REGISTER_PASSWORD_BEFORE_EMAIL_OTP") or "1").strip().lower()
    return value not in {"0", "false", "no", "off"}


def _payload_allows_register_password_before_email_otp(payload: Any) -> bool:
    if not _prefer_register_password_before_email_otp():
        return False
    page_type = _extract_auth_page_type(payload)
    continue_url = str(_extract_continue_url(payload) or "").strip().lower()
    # 这是注册模块；邮箱提交后只要出现「密码页」或「邮箱验证码页上可选择
    # Continue with password / 使用密码继续」，都必须先走密码，再看下一步
    # 是否需要邮箱 OTP。即使 passwordless/send-otp 可用，也不再绕过密码。
    #
    # 三类正常入口：
    #   1) email_otp_verification / email-verification：在 OTP 页选择“使用密码继续”；
    #   2) signup_password / /create-account/password：注册流程直接进入设置密码；
    #   3) login_password / /log-in/password：邮箱实际已注册，走密码登录分支。
    #
    # 实测有些注册会话 payload 会标成 passwordless_login，但页面路径仍可进入
    # /create-account/password；因此不能只限定 passwordless_signup。
    return bool(
        _payload_points_to_password_step(payload)
        or page_type in {"signup_password", "login_password"}
        or page_type == "email_otp_verification"
        or "email-verification" in continue_url
    )


def _resolve_register_password_before_email_otp_url(payload: Any) -> str:
    continue_url = str(_extract_continue_url(payload) or "").strip()
    lowered_url = continue_url.lower()
    page_type = _extract_auth_page_type(payload)
    if continue_url and (
        "/log-in/password" in lowered_url
        or "/create-account/password" in lowered_url
        or lowered_url.endswith("/password")
        or "/password?" in lowered_url
    ):
        return str(urljoin("https://auth.openai.com/", continue_url)).strip()
    if page_type == "login_password":
        return "https://auth.openai.com/log-in/password"
    # 这是注册流程：即使邮箱验证码页 payload 暴露 password 登录选项，
    # 也应优先尝试创建账号密码页，而不是登录密码页。后者在
    # passwordless_login/验证码优先分支里会把新注册任务拉回登录态，
    # 常见结果是 invalid_auth_step，导致误判为注册密码不可写入。
    if page_type == "email_otp_verification" or _payload_offers_login_password_from_email_otp(payload):
        return "https://auth.openai.com/create-account/password"
    return "https://auth.openai.com/create-account/password"


def _build_after_page_payload(*, url: str) -> dict[str, Any]:
    normalized_url = str(url or "").strip()
    lowered_url = normalized_url.lower()
    payload: dict[str, Any] = {}
    if normalized_url and "/about-you" not in lowered_url:
        payload["continue_url"] = normalized_url
    page_type = ""
    if "/log-in/password" in lowered_url:
        page_type = "login_password"
    elif "email-verification" in lowered_url:
        page_type = "email_otp_verification"
    if page_type:
        payload["page"] = {"type": page_type}
    return payload


def _response_looks_blocked(*, status: int, response_url: str, text: str) -> bool:
    merged = "\n".join([str(response_url or ""), str(text or "")]).lower()
    return int(status or 0) >= 429 or any(
        marker in merged
        for marker in (
            "just a moment",
            "attention required",
            "cf_chl",
            "cloudflare",
            "verify you are human",
            "captcha",
        )
    )


def _parse_about_you_html(*, url: str, html_text: str) -> tuple[str, str, _HtmlFormSnapshot | None]:
    parser = _AboutYouHtmlParser()
    try:
        parser.feed(str(html_text or ""))
        parser.close()
    except Exception:
        return "", "", None
    selected_form: _HtmlFormSnapshot | None = None
    for form in parser.forms:
        inputs = tuple(form.get("inputs") or ())
        input_names = {str(item.name or "").strip().lower() for item in inputs}
        if "name" in input_names or "birthday" in input_names:
            selected_form = _HtmlFormSnapshot(
                action=str(form.get("action") or "").strip(),
                method=str(form.get("method") or "GET").strip().upper() or "GET",
                inputs=inputs,
            )
            break
    if selected_form is None and parser.forms:
        first = parser.forms[0]
        selected_form = _HtmlFormSnapshot(
            action=str(first.get("action") or "").strip(),
            method=str(first.get("method") or "GET").strip().upper() or "GET",
            inputs=tuple(first.get("inputs") or ()),
        )
    return parser.title, parser.body_text, selected_form


def _looks_like_about_you_page(*, url: str, title: str, body_text: str, form: _HtmlFormSnapshot | None) -> bool:
    normalized_url = str(url or "").strip().lower()
    normalized_title = str(title or "").strip().lower()
    normalized_body = str(body_text or "").strip().lower()
    if "/about-you" in normalized_url:
        return True
    if form is not None:
        field_names = {str(item.name or "").strip().lower() for item in form.inputs}
        if "name" in field_names and ("birthday" in field_names or "finish creating account" in normalized_body):
            return True
    return (
        "finish creating account" in normalized_title
        or "finish creating account" in normalized_body
        or "confirm your age" in normalized_title
        or "confirm your age" in normalized_body
    )


def _build_about_you_form_body(*, form: _HtmlFormSnapshot, full_name: str, birthdate: str) -> str:
    year_text, month_text, day_text = "", "", ""
    parts = str(birthdate or "").strip().split("-")
    if len(parts) == 3:
        year_text, month_text, day_text = parts
    birthdate_slash = str(birthdate or "").replace("-", "/")
    fields: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    for item in form.inputs:
        name = str(item.name or "").strip()
        if not name:
            continue
        lowered_name = name.lower()
        value = str(item.value or "")
        if item.input_type in {"checkbox", "radio"} and not item.checked:
            continue
        if lowered_name == "name":
            value = str(full_name or "")
        elif lowered_name == "birthday":
            value = str(birthdate or "")
        elif ("birth" in lowered_name) and any(part in lowered_name for part in ("year", "yyyy")):
            value = year_text
        elif ("birth" in lowered_name) and "month" in lowered_name:
            value = month_text
        elif ("birth" in lowered_name) and "day" in lowered_name:
            value = day_text
        elif ("birth" in lowered_name) and item.input_type == "date":
            value = str(birthdate or "")
        elif ("birth" in lowered_name) and item.input_type != "hidden":
            value = birthdate_slash
        fields.append((name, value))
        seen_names.add(lowered_name)
    if "name" not in seen_names:
        fields.append(("name", str(full_name or "")))
    if "birthday" not in seen_names:
        fields.append(("birthday", str(birthdate or "")))
    return urlencode(fields, doseq=True)


async def _request_html_page(
    *,
    request_ctx: Any,
    stage: str,
    url: str,
    trace: _TraceWriter,
    timeout_ms: int,
    method: str = "GET",
    referer_url: str = "",
    body_text: str = "",
    max_redirects: int = 5,
    extra_headers: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    method_text = str(method or "GET").strip().upper() or "GET"
    target_url = str(url or "").strip()
    headers = _build_http_html_headers(impersonate=_resolve_request_ctx_impersonate(request_ctx))
    if referer_url:
        headers["referer"] = str(referer_url or "").strip()
    if method_text == "POST":
        headers["content-type"] = "application/x-www-form-urlencoded"
        headers["origin"] = "https://auth.openai.com"
        headers["cache-control"] = "max-age=0"
        headers["sec-fetch-dest"] = "document"
        headers["sec-fetch-mode"] = "navigate"
        headers["sec-fetch-site"] = "same-origin"
        headers["upgrade-insecure-requests"] = "1"
    if isinstance(extra_headers, dict):
        for key, value in extra_headers.items():
            if value in (None, ""):
                continue
            headers[str(key)] = str(value)
    trace.write(
        {
            "ts": _iso_now(),
            "stage": stage,
            "method": method_text,
            "url": _sanitize_url_for_log(target_url),
            "requestBody": _compress_debug_text(body_text, limit=320),
        }
    )
    payload, status, text, response_url, response_headers = await _request_with_context(
        request_ctx,
        method=method_text,
        url=target_url,
        headers=headers,
        body_text=body_text,
        timeout_ms=timeout_ms,
        max_redirects=max_redirects,
    )
    trace.write(
        {
            "ts": _iso_now(),
            "stage": stage,
            "status": int(status),
            "responseUrl": _sanitize_url_for_log(response_url),
            "location": _sanitize_url_for_log(str(response_headers.get("location") or "").strip()),
            "bodySnippet": _compress_debug_text(text, limit=400),
        }
    )
    return {
        "status": int(status),
        "text": str(text or ""),
        "payload": payload if isinstance(payload, dict) else {},
        "url": str(response_url or target_url).strip(),
        "headers": dict(response_headers or {}),
    }


async def _load_about_you_form(
    *,
    request_ctx: Any,
    continue_url: str,
    trace: _TraceWriter,
    timeout_ms: int,
) -> dict[str, Any]:
    page_res = await _request_html_page(
        request_ctx=request_ctx,
        stage="http_register_about_you_page",
        url=str(continue_url or "").strip() or "https://auth.openai.com/about-you",
        trace=trace,
        timeout_ms=timeout_ms,
        method="GET",
        referer_url="https://auth.openai.com/about-you",
        max_redirects=6,
    )
    title, body_text, form = _parse_about_you_html(url=str(page_res.get("url") or ""), html_text=str(page_res.get("text") or ""))
    looks_like = _looks_like_about_you_page(
        url=str(page_res.get("url") or ""),
        title=title,
        body_text=body_text,
        form=form,
    )
    trace.write(
        {
            "ts": _iso_now(),
            "stage": "http_register_about_you_page_parsed",
            "responseUrl": _sanitize_url_for_log(str(page_res.get("url") or "")),
            "looksLikeAboutYou": bool(looks_like),
            "formAction": str(form.action or "") if form is not None else "",
            "formMethod": str(form.method or "") if form is not None else "",
            "inputNames": [str(item.name or "") for item in (form.inputs if form is not None else ())][:20],
            "title": _compress_debug_text(title, limit=120),
        }
    )
    return {
        **page_res,
        "title": title,
        "bodyText": body_text,
        "form": form,
        "looksLikeAboutYou": bool(looks_like),
    }


async def _submit_about_you_form_http(
    *,
    request_ctx: Any,
    continue_url: str,
    full_name: str,
    birthdate: str,
    trace: _TraceWriter,
    timeout_ms: int,
) -> dict[str, Any]:
    loaded = await _load_about_you_form(
        request_ctx=request_ctx,
        continue_url=continue_url,
        trace=trace,
        timeout_ms=timeout_ms,
    )
    response_url = str(loaded.get("url") or "").strip()
    response_text = str(loaded.get("text") or "")
    if _response_looks_blocked(
        status=int(loaded.get("status") or 0),
        response_url=response_url,
        text=response_text,
    ):
        return {
            "attempted": False,
            "ok": False,
            "reason": "challenge_blocked",
            "afterUrl": response_url,
            "afterPayload": {},
        }
    if not bool(loaded.get("looksLikeAboutYou")):
        payload = _build_after_page_payload(url=response_url)
        already_advanced = bool(payload) or (response_url and "/about-you" not in response_url.lower())
        return {
            "attempted": False,
            "ok": bool(already_advanced),
            "reason": "already_advanced" if already_advanced else "about_you_page_missing",
            "afterUrl": response_url,
            "afterPayload": payload,
        }
    form = loaded.get("form")
    if not isinstance(form, _HtmlFormSnapshot):
        return {
            "attempted": False,
            "ok": False,
            "reason": "form_missing",
            "afterUrl": response_url,
            "afterPayload": {},
        }
    method_text = str(form.method or "POST").strip().upper() or "POST"
    action_url = str(urljoin(response_url or continue_url, str(form.action or "").strip() or response_url or continue_url)).strip()
    body_text = _build_about_you_form_body(form=form, full_name=full_name, birthdate=birthdate)
    if method_text == "GET":
        separator = "&" if "?" in action_url else "?"
        submit_url = f"{action_url}{separator}{body_text}" if body_text else action_url
        submit_res = await _request_html_page(
            request_ctx=request_ctx,
            stage="http_register_about_you_submit",
            url=submit_url,
            trace=trace,
            timeout_ms=timeout_ms,
            method="GET",
            referer_url=response_url or continue_url,
            max_redirects=8,
        )
    else:
        submit_res = await _request_html_page(
            request_ctx=request_ctx,
            stage="http_register_about_you_submit",
            url=action_url,
            trace=trace,
            timeout_ms=timeout_ms,
            method="POST",
            referer_url=response_url or continue_url,
            body_text=body_text,
            max_redirects=8,
        )
    after_url = str(submit_res.get("url") or action_url).strip()
    after_text = str(submit_res.get("text") or "")
    if _response_looks_blocked(
        status=int(submit_res.get("status") or 0),
        response_url=after_url,
        text=after_text,
    ):
        return {
            "attempted": True,
            "ok": False,
            "reason": "challenge_blocked",
            "afterUrl": after_url,
            "afterPayload": {},
        }
    after_title, after_body, after_form = _parse_about_you_html(url=after_url, html_text=after_text)
    still_about_you = _looks_like_about_you_page(
        url=after_url,
        title=after_title,
        body_text=after_body,
        form=after_form,
    )
    after_payload = _build_after_page_payload(url=after_url)
    result = {
        "attempted": True,
        "ok": bool(int(submit_res.get("status") or 0) in _SUCCESS_STATUS and not still_about_you),
        "reason": "submitted" if int(submit_res.get("status") or 0) in _SUCCESS_STATUS and not still_about_you else "about_you_not_advanced",
        "afterUrl": after_url,
        "afterPayload": after_payload,
    }
    trace.write(
        {
            "ts": _iso_now(),
            "stage": "http_register_about_you_submit_parsed",
            "status": int(submit_res.get("status") or 0),
            "afterUrl": _sanitize_url_for_log(after_url),
            "stillAboutYou": bool(still_about_you),
            "reason": str(result.get("reason") or ""),
            "title": _compress_debug_text(after_title, limit=120),
        }
    )
    return result


async def _request_with_sentinel_candidates(
    *,
    request_ctx: Any,
    stage_prefix: str,
    path: str,
    flow_name: str,
    referer_url: str,
    request_bodies: tuple[dict[str, Any], ...],
    sentinel_candidates: list[tuple[str, dict[str, str]]],
    trace: _TraceWriter,
    timeout_ms: int,
    open_continue_url_on_success: bool = True,
) -> dict[str, Any]:
    candidates = list(sentinel_candidates or [])
    if not candidates:
        candidates = [("default", {})]
    bodies = [dict(item) for item in request_bodies if isinstance(item, dict)]
    if not bodies:
        bodies = [{}]
    last_result: dict[str, Any] = {
        "status": 0,
        "payload": {},
        "text": "",
        "url": "",
        "errorCode": "",
        "errorMessage": "",
        "continueUrl": "",
        "candidateName": "",
        "requestBody": {},
    }
    for body_index, json_body in enumerate(bodies, start=1):
        for candidate_name, candidate_headers in candidates:
            stage_name = f"{stage_prefix}_{body_index}_{candidate_name}"
            response = await _request_auth_api_with_context(
                request_ctx,
                stage=stage_name,
                path=path,
                method="POST",
                timeout_ms=timeout_ms,
                trace=trace,
                referer_url=referer_url,
                json_body=dict(json_body),
                extra_headers=dict(candidate_headers or {}),
            )
            status = int(response.get("status") or 0)
            payload = response.get("payload")
            text = str(response.get("text") or "")
            continue_url = str(_extract_continue_url(payload) or "").strip()
            err_code, err_msg = _extract_error(payload, text)
            last_result = {
                **response,
                "status": status,
                "payload": payload if isinstance(payload, dict) else {},
                "text": text,
                "url": str(response.get("url") or "").strip(),
                "errorCode": str(err_code or "").strip(),
                "errorMessage": str(err_msg or "").strip(),
                "continueUrl": continue_url,
                "candidateName": str(candidate_name or "").strip(),
                "requestBody": dict(json_body),
            }
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": f"{stage_name}_parsed",
                    "status": int(status),
                    "candidateName": str(candidate_name or "").strip(),
                    "continueUrl": _sanitize_url_for_log(continue_url),
                    "errorCode": str(err_code or "").strip(),
                    "errorMessage": str(err_msg or "").strip(),
                    "hints": _collect_auth_step_hints(payload),
                }
            )
            if status not in _SUCCESS_STATUS:
                continue
            if continue_url and open_continue_url_on_success:
                await _open_continue_url(
                    request_ctx=request_ctx,
                    continue_url=continue_url,
                    trace=trace,
                    timeout_ms=timeout_ms,
                    stage_name=f"{stage_name}_continue_page",
                )
            return last_result
    return last_result


async def _submit_register_password_http(
    *,
    request_ctx: Any,
    email: str,
    password: str,
    referer_url: str,
    sentinel_header_candidates: dict[str, list[tuple[str, dict[str, str]]]],
    trace: _TraceWriter,
    timeout_ms: int,
) -> dict[str, Any]:
    password_candidates = list(sentinel_header_candidates.get(_REGISTER_PASSWORD_FLOW) or [])
    response = await _request_with_sentinel_candidates(
        request_ctx=request_ctx,
        stage_prefix="http_register_password",
        path="/user/register",
        flow_name=_REGISTER_PASSWORD_FLOW,
        referer_url=referer_url,
        request_bodies=({"username": email, "password": password},),
        sentinel_candidates=password_candidates,
        trace=trace,
        timeout_ms=timeout_ms,
    )
    if int(response.get("status") or 0) in _SUCCESS_STATUS:
        return response

    err_code = str(response.get("errorCode") or "").strip()
    err_msg = str(response.get("errorMessage") or "").strip()
    response_text = str(response.get("text") or "")
    if _is_unknown_parameter_error(
        err_code=err_code,
        err_msg=err_msg,
        text=response_text,
        parameter_name="password",
    ):
        compat_response = await _request_with_sentinel_candidates(
            request_ctx=request_ctx,
            stage_prefix="http_register_password_compat",
            path="/user/register",
            flow_name=_REGISTER_PASSWORD_FLOW,
            referer_url=referer_url,
            request_bodies=(
                {"username": email, "password": {"kind": "password", "value": password}},
                {"username": email, "credential": {"kind": "password", "value": password}},
            ),
            sentinel_candidates=password_candidates,
            trace=trace,
            timeout_ms=timeout_ms,
        )
        if int(compat_response.get("status") or 0) in _SUCCESS_STATUS:
            return compat_response
        response = compat_response
        err_code = str(response.get("errorCode") or "").strip()
        err_msg = str(response.get("errorMessage") or "").strip()
        response_text = str(response.get("text") or "")

    if _is_invalid_authorization_step(err_code=err_code, err_msg=err_msg, text=response_text):
        authorize_candidates = list(sentinel_header_candidates.get(_REGISTER_AUTHORIZE_FLOW) or [])
        fallback_response = await _request_with_sentinel_candidates(
            request_ctx=request_ctx,
            stage_prefix="http_register_password_fallback",
            path="/authorize/continue",
            flow_name=_REGISTER_AUTHORIZE_FLOW,
            referer_url=referer_url,
            request_bodies=(
                {
                    "username": {"kind": "email", "value": email},
                    "password": str(password),
                },
                {
                    "username": {"kind": "email", "value": email},
                    "password": {"kind": "password", "value": password},
                },
                {"password": {"kind": "password", "value": password}},
            ),
            sentinel_candidates=authorize_candidates,
            trace=trace,
            timeout_ms=timeout_ms,
        )
        if int(fallback_response.get("status") or 0) in _SUCCESS_STATUS:
            return fallback_response
        response = fallback_response

    return response


async def _bootstrap_http_register_session(
    *,
    request_ctx: Any,
    trace: _TraceWriter,
    timeout_ms: int,
) -> dict[str, Any]:
    boot_info = await _bootstrap_http_login_session(
        request_ctx=request_ctx,
        trace=trace,
        timeout_ms=timeout_ms,
    )
    register_entry = await _request_html_page(
        request_ctx=request_ctx,
        stage="http_register_create_account_entry",
        url="https://auth.openai.com/create-account",
        trace=trace,
        timeout_ms=timeout_ms,
        method="GET",
        referer_url=str(boot_info.get("loginUrl") or "https://auth.openai.com/log-in"),
        max_redirects=6,
    )
    register_entry_url = str(register_entry.get("url") or "https://auth.openai.com/create-account").strip()
    register_entry_text = str(register_entry.get("text") or "")
    register_entry_status = int(register_entry.get("status") or 0)
    if _response_looks_blocked(
        status=register_entry_status,
        response_url=register_entry_url,
        text=register_entry_text,
    ):
        raise RuntimeError("http_register_challenge_blocked: 注册入口被 Cloudflare challenge 拦截，纯 HTTP 无法继续。")
    if register_entry_status not in _SUCCESS_STATUS:
        raise RuntimeError(f"http_register_bootstrap_failed: 注册入口返回 HTTP {register_entry_status or 0}。")
    return {
        **boot_info,
        "registerUrl": register_entry_url or "https://auth.openai.com/create-account",
    }


async def _finalize_http_register_storage_state(
    *,
    request_ctx: Any,
    trace: _TraceWriter,
    output_path: str,
    timeout_sec: float,
    proxy_url: str,
    impersonate: str,
) -> dict[str, Any]:
    try:
        await _request_with_context(
            request_ctx,
            method="GET",
            url="https://chatgpt.com/",
            headers=_build_http_html_headers(impersonate=_resolve_request_ctx_impersonate(request_ctx)),
            timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
            max_redirects=3,
        )
    except Exception:
        pass

    try:
        direct_payload, direct_status, direct_text = await _request_json_with_context(
            request_ctx,
            url="https://chatgpt.com/api/auth/session",
            timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
        )
        direct_error = ""
    except Exception as error:
        direct_payload, direct_status, direct_text = {}, 0, ""
        direct_error = str(error or "").strip()
    direct_payload = direct_payload if isinstance(direct_payload, dict) else {}
    direct_token = str(extract_access_token_from_session_payload(direct_payload) or "").strip()
    direct_summary = extract_session_summary_from_payload(
        direct_payload,
        status=int(direct_status or 0),
        error_text=direct_error,
        updated_at=_iso_now(),
    )
    trace.write(
        {
            "ts": _iso_now(),
            "stage": "http_register_session_direct_probe",
            "status": int(direct_status or 0),
            "accessTokenLen": int(len(direct_token)),
            "selectedWorkspaceId": str(direct_summary.get("selectedWorkspaceId") or "").strip(),
            "selectedWorkspaceName": _compress_debug_text(direct_summary.get("selectedWorkspaceName"), limit=120),
            "planType": str(direct_summary.get("accountPlanType") or "").strip(),
            "error": _compress_debug_text(direct_error, limit=220),
            "bodySnippet": _compress_debug_text(direct_text, limit=320),
        }
    )
    if int(direct_status or 0) == 200 and direct_token:
        return await _finalize_http_register_storage_state_fast(
            request_ctx=request_ctx,
            trace=trace,
            output_path=output_path,
            session_payload=direct_payload,
            session_status=int(direct_status or 0),
            session_error=direct_error,
        )

    try:
        storage_state_before_session = await _read_request_context_storage_state(request_ctx)
    except Exception:
        storage_state_before_session = _build_empty_storage_state_payload()
    bridged_storage_state = _build_sanitized_http_login_bootstrap_storage_state(
        storage_state=storage_state_before_session,
        session_payload={},
    )
    trace.write(
        {
            "ts": _iso_now(),
            "stage": "http_register_session_bridge_state_ready",
            "cookieCount": int(len(bridged_storage_state.get("cookies") or [])),
            "originCount": int(len(bridged_storage_state.get("origins") or [])),
        }
    )
    try:
        request_ctx = await _rebuild_request_context_with_storage_state(
            request_ctx=request_ctx,
            storage_state=bridged_storage_state,
            proxy_url=proxy_url,
            impersonate=impersonate,
        )
        await _request_with_context(
            request_ctx,
            method="GET",
            url="https://chatgpt.com/",
            headers=_build_http_html_headers(impersonate=_resolve_request_ctx_impersonate(request_ctx)),
            timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
            max_redirects=3,
        )
    except Exception as error:
        trace.write(
            {
                "ts": _iso_now(),
                "stage": "http_register_session_bridge_context_rebuild_failed",
                "error": _compress_debug_text(str(error or ""), limit=240),
            }
        )

    session_snapshot = await _fetch_session_after_login(
        request_ctx=request_ctx,
        trace=trace,
        timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
    )
    session_payload = session_snapshot.get("payload") if isinstance(session_snapshot.get("payload"), dict) else {}
    session_status = int(session_snapshot.get("status") or 0)
    session_error = str(session_snapshot.get("error") or "").strip()
    storage_state = await _read_request_context_storage_state(request_ctx)
    final_state_payload = _augment_storage_state_payload(
        storage_state=storage_state,
        session_payload=session_payload,
        session_status=session_status,
        session_error=session_error,
    )
    await asyncio.to_thread(_write_json_file, output_path, final_state_payload)
    summary = extract_session_summary_from_payload(
        session_payload,
        status=int(session_status),
        error_text=session_error,
        updated_at=_iso_now(),
    )
    return {
        "requestCtx": request_ctx,
        "sessionPayload": session_payload,
        "sessionStatus": int(session_status),
        "sessionError": session_error,
        "sessionSummary": dict(summary),
    }


async def _finalize_http_register_storage_state_fast(
    *,
    request_ctx: Any,
    trace: _TraceWriter,
    output_path: str,
    session_payload: dict[str, Any],
    session_status: int = 200,
    session_error: str = "",
) -> dict[str, Any]:
    try:
        storage_state = await _read_request_context_storage_state(request_ctx)
    except Exception:
        storage_state = _build_empty_storage_state_payload()
    final_state_payload = _augment_storage_state_payload(
        storage_state=storage_state,
        session_payload=session_payload,
        session_status=session_status,
        session_error=session_error,
    )
    await asyncio.to_thread(_write_json_file, output_path, final_state_payload)
    summary = extract_session_summary_from_payload(
        session_payload,
        status=int(session_status),
        error_text=str(session_error or "").strip(),
        updated_at=_iso_now(),
    )
    trace.write(
        {
            "ts": _iso_now(),
            "stage": "http_register_fast_finalize",
            "sessionStatus": int(session_status or 0),
            "accessTokenLen": int(len(str(extract_access_token_from_session_payload(session_payload) or "").strip())),
            "planType": str(summary.get("accountPlanType") or "").strip(),
            "selectedWorkspaceId": str(summary.get("selectedWorkspaceId") or "").strip(),
        }
    )
    return {
        "requestCtx": request_ctx,
        "sessionPayload": session_payload,
        "sessionStatus": int(session_status),
        "sessionError": str(session_error or "").strip(),
        "sessionSummary": dict(summary),
    }


async def _submit_register_profile_http(
    *,
    request_ctx: Any,
    continue_url: str,
    full_name: str,
    birthdate: str,
    sentinel_header_candidates: dict[str, list[str]],
    trace: _TraceWriter,
    timeout_sec: float,
    log: _LogSink,
) -> dict[str, Any]:
    profile_submit_url = str(continue_url or "").strip() or "https://auth.openai.com/about-you"
    profile_timeout_ms = int(max(15_000, float(timeout_sec) * 1000.0 / 3.0))
    create_account_tried = False
    create_account_result: dict[str, Any] = {}
    about_you_result: dict[str, Any] = {
        "attempted": False,
        "ok": False,
        "reason": "skipped",
        "afterUrl": "",
    }

    if _prefer_direct_create_account():
        create_account_tried = True
        log.info("[ChatGPT HTTP 注册] profile step: trying direct create_account first.")
        create_account_result = await _request_with_sentinel_candidates(
            request_ctx=request_ctx,
            stage_prefix="http_register_profile",
            path="/create_account",
            flow_name=_REGISTER_PROFILE_FLOW,
            referer_url=profile_submit_url,
            request_bodies=(
                {"name": full_name, "birthdate": birthdate},
            ),
            sentinel_candidates=list(sentinel_header_candidates.get(_REGISTER_PROFILE_FLOW) or []),
            trace=trace,
            timeout_ms=profile_timeout_ms,
            open_continue_url_on_success=False,
        )
        if int(create_account_result.get("status") or 0) in _SUCCESS_STATUS:
            return {
                "ok": True,
                "payload": create_account_result.get("payload") if isinstance(create_account_result.get("payload"), dict) else {},
                "continueUrl": str(create_account_result.get("continueUrl") or "").strip(),
                "aboutYou": dict(about_you_result),
            }
        log.warn(
            "[ChatGPT HTTP 注册] profile step: direct create_account did not advance; "
            f"falling back to about-you form (reason={str(create_account_result.get('errorCode') or 'unknown')})."
        )

    about_you_result = await _submit_about_you_form_http(
        request_ctx=request_ctx,
        continue_url=profile_submit_url,
        full_name=full_name,
        birthdate=birthdate,
        trace=trace,
        timeout_ms=profile_timeout_ms,
    )
    if bool(about_you_result.get("ok")):
        payload = about_you_result.get("afterPayload") if isinstance(about_you_result.get("afterPayload"), dict) else {}
        return {
            "ok": True,
            "payload": payload,
            "continueUrl": str(_extract_continue_url(payload) or about_you_result.get("afterUrl") or "").strip(),
            "aboutYou": dict(about_you_result),
        }

    if not create_account_tried:
        log.warn(
            "[ChatGPT HTTP 注册] about-you form did not advance; "
            f"falling back to create_account API (reason={str(about_you_result.get('reason') or 'unknown')})."
        )
        create_account_result = await _request_with_sentinel_candidates(
            request_ctx=request_ctx,
            stage_prefix="http_register_profile",
            path="/create_account",
            flow_name=_REGISTER_PROFILE_FLOW,
            referer_url=profile_submit_url,
            request_bodies=(
                {"name": full_name, "birthdate": birthdate},
            ),
            sentinel_candidates=list(sentinel_header_candidates.get(_REGISTER_PROFILE_FLOW) or []),
            trace=trace,
            timeout_ms=profile_timeout_ms,
            open_continue_url_on_success=False,
        )

    if int(create_account_result.get("status") or 0) in _SUCCESS_STATUS:
        return {
            "ok": True,
            "payload": create_account_result.get("payload") if isinstance(create_account_result.get("payload"), dict) else {},
            "continueUrl": str(create_account_result.get("continueUrl") or "").strip(),
            "aboutYou": dict(about_you_result),
        }

    return {
        "ok": False,
        "status": int(create_account_result.get("status") or 0),
        "errorCode": str(create_account_result.get("errorCode") or "create_account_failed"),
        "errorMessage": str(create_account_result.get("errorMessage") or "").strip(),
        "aboutYou": dict(about_you_result),
    }


async def run_chatgpt_http_register(
    *,
    profile: ChatGptHttpRegisterProfile,
    config: ChatGptHttpRegisterConfig,
    logInfo: Optional[LogFn] = None,
    logWarn: Optional[LogFn] = None,
    logError: Optional[LogFn] = None,
    stageReporter: Optional[Callable[[dict[str, Any]], Any]] = None,
) -> ChatGptHttpRegisterResult:
    email = str(profile.email or "").strip().lower()
    password = str(profile.password or "")
    activate_http_stage_feature_session(email, "chatgpt_http_register")
    if (not email) or ("@" not in email):
        return _build_result(
            success=False,
            stage="validate_profile",
            error_code="invalid_email",
            message="HTTP 注册失败：邮箱格式不正确。",
            trace_path="",
        )
    if not str(password).strip():
        return _build_result(
            success=False,
            stage="validate_profile",
            error_code="missing_password",
            message="HTTP 注册失败：密码不能为空。",
            trace_path="",
        )

    log = _LogSink(
        logInfo=logInfo or _noop_log,
        logWarn=logWarn or logInfo or _noop_log,
        logError=logError or logWarn or logInfo or _noop_log,
    )
    trace = _TraceWriter(
        email=email,
        path=str(config.tracePath or "").strip(),
        enabled=bool(config.traceEnabled),
    )
    safe_email = _mask_email(email)
    output_path = _normalize_state_output_path(str(config.storageStatePath or "").strip(), email)
    timeout_sec = max(60.0, min(float(config.timeoutSeconds or 360.0), 900.0))
    resolved_proxy_url = str(config.proxyUrl or "").strip() or str(
        resolve_proxy_for_url("https://auth.openai.com/create-account") or ""
    ).strip()
    resolved_impersonate = _resolve_http_provider_curl_impersonate()
    request_ctx = None
    last_known_url = ""
    bootstrap_authorize_url = ""

    try:
        log.info(f"【ChatGPT HTTP 注册】开始纯 HTTP 注册：{safe_email}")
        request_ctx = await asyncio.to_thread(
            _build_http_provider_request_context,
            storage_state=_build_empty_storage_state_payload(),
            proxy_url=resolved_proxy_url,
            impersonate=resolved_impersonate,
        )
        trace.write(
            {
                "ts": _iso_now(),
                "stage": "http_register_context_ready",
                "proxy": resolved_proxy_url or "",
                "impersonate": resolved_impersonate or "",
                "storageStatePath": output_path,
                "stageFeature": get_http_stage_feature_summary(),
            }
        )

        sentinel_header_candidates: dict[str, list[tuple[str, dict[str, str]]]] = {}
        email_step_res: dict[str, Any] = {}
        for bootstrap_attempt in range(1, 3):
            boot_info = await _bootstrap_http_register_session(
                request_ctx=request_ctx,
                trace=trace,
                timeout_ms=min(int(timeout_sec * 1000.0), 60_000),
            )
            interactive_url = str(
                boot_info.get("registerUrl")
                or boot_info.get("loginUrl")
                or "https://auth.openai.com/create-account"
            ).strip()
            bootstrap_authorize_url = str(boot_info.get("authorizeUrl") or bootstrap_authorize_url or "").strip()
            last_known_url = interactive_url or last_known_url
            log.info(
                f"【ChatGPT HTTP 注册】初始化注册会话完成（attempt={bootstrap_attempt}/2, "
                f"hasAuthSession={bool(boot_info.get('hasAuthSessionCookie'))}）。"
            )
            await _report_http_stage(
                stageReporter,
                stage="bootstrap_session",
                step_name="初始化注册会话",
                current_url=interactive_url,
                detail=f"attempt={bootstrap_attempt}/2",
            )
            sentinel_header_candidates = await _collect_http_sentinel_header_candidates_for_flows(
                flow_names=(
                    _REGISTER_AUTHORIZE_FLOW,
                    _REGISTER_PASSWORD_FLOW,
                    _REGISTER_PROFILE_FLOW,
                ),
                playwright=None,
                storage_state_path="",
                proxy_opt=None,
                trace=trace,
                timeout_ms=int(max(12_000, float(timeout_sec) * 1000.0 / 3.0)),
            )
            email_step_res = await _request_with_sentinel_candidates(
                request_ctx=request_ctx,
                stage_prefix="http_register_email",
                path="/authorize/continue",
                flow_name=_REGISTER_AUTHORIZE_FLOW,
                referer_url=interactive_url,
                request_bodies=(
                    {
                        "username": {"kind": "email", "value": email},
                        "screen_hint": "signup",
                    },
                    {
                        "username": {"kind": "email", "value": email},
                    },
                ),
                sentinel_candidates=list(sentinel_header_candidates.get(_REGISTER_AUTHORIZE_FLOW) or []),
                trace=trace,
                timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
            )
            error_code = str(email_step_res.get("errorCode") or "").strip()
            if int(email_step_res.get("status") or 0) in _SUCCESS_STATUS:
                break
            if error_code in {"invalid_state", "preauth_cookie_invalid"} and bootstrap_attempt < 2:
                log.warn("【ChatGPT HTTP 注册】注册 client/session 已失效，准备重建后重试。")
                continue
            err_message = str(email_step_res.get("errorMessage") or "").strip()
            email_status = int(email_step_res.get("status") or 0)
            return _build_result(
                success=False,
                stage="submit_email",
                error_code=error_code or "submit_email_failed",
                message=f"HTTP 注册失败：邮箱提交失败：{err_message or ('HTTP ' + str(email_status))}",
                trace_path=trace.path,
                extra={
                    "status": email_status,
                    "storageStatePath": output_path,
                },
            )

        email_payload = email_step_res.get("payload") if isinstance(email_step_res.get("payload"), dict) else {}
        email_continue_url = str(email_step_res.get("continueUrl") or _extract_continue_url(email_payload) or "").strip()
        last_known_url = email_continue_url or last_known_url
        await _report_http_stage(
            stageReporter,
            stage="submit_email",
            step_name="提交邮箱",
            current_url=email_continue_url or last_known_url,
        )
        email_page_type = _extract_auth_page_type(email_payload)
        email_verification_mode = _extract_register_email_verification_mode(email_payload)
        if email_page_type == "email_otp_verification" and email_verification_mode == "passwordless_login":
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_email_passwordless_login_fallback_candidate",
                    "reason": "password_option_may_be_unavailable",
                    "continueUrl": _sanitize_url_for_log(email_continue_url),
                    "pageType": email_page_type,
                    "emailVerificationMode": email_verification_mode,
                    "hints": _collect_auth_step_hints(email_payload),
                }
            )

        if (
            not _prefer_register_password_before_email_otp()
            and (email_page_type == "login_password" or "/log-in/password" in email_continue_url.lower())
        ):
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_otp_only_login_password_redirect",
                    "reason": "otp_only_fallback_should_use_passwordless_login",
                    "continueUrl": _sanitize_url_for_log(email_continue_url),
                    "pageType": email_page_type,
                    "emailVerificationMode": email_verification_mode,
                    "hints": _collect_auth_step_hints(email_payload),
                }
            )
            return _build_result(
                success=False,
                stage="otp_only_login_password_redirect",
                error_code="otp_only_login_password_redirect",
                message="HTTP 注册仅 OTP 回退遇到登录密码页，交由桥接层切换 passwordless OTP 登录。",
                trace_path=trace.path,
                extra={
                    "storageStatePath": output_path,
                    "continueUrl": email_continue_url,
                    "passwordBeforeEmailOtp": False,
                    "otpOnlyFallback": True,
                },
            )

        password_before_email_otp_completed = False
        password_before_email_otp_fallback_reason = ""
        original_email_payload = email_payload if isinstance(email_payload, dict) else {}
        original_email_continue_url = email_continue_url
        password_before_email_otp_enabled = _payload_allows_register_password_before_email_otp(email_payload)
        if password_before_email_otp_enabled:
            password_page_url = _resolve_register_password_before_email_otp_url(email_payload)
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_password_before_otp_selected",
                    "continueUrl": _sanitize_url_for_log(email_continue_url),
                    "passwordPageUrl": password_page_url,
                    "pageType": _extract_auth_page_type(email_payload),
                    "emailVerificationMode": _extract_register_email_verification_mode(email_payload),
                }
            )
            await _report_http_stage(
                stageReporter,
                stage="submit_password",
                step_name="使用密码继续",
                current_url=password_page_url,
                detail="before_email_otp",
            )
            password_page_res = await _request_html_page(
                request_ctx=request_ctx,
                stage="http_register_password_before_otp_page",
                url=password_page_url,
                trace=trace,
                timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                method="GET",
                referer_url=email_continue_url or last_known_url or "https://auth.openai.com/email-verification",
                max_redirects=6,
            )
            loaded_password_page_url = str(password_page_res.get("url") or password_page_url).strip()
            loaded_password_page_text = str(password_page_res.get("text") or "")
            password_page_status = int(password_page_res.get("status") or 0)
            if _response_looks_blocked(
                status=password_page_status,
                response_url=loaded_password_page_url,
                text=loaded_password_page_text,
            ):
                password_before_email_otp_fallback_reason = "password_page_challenge_blocked"
            elif password_page_status not in _SUCCESS_STATUS:
                password_before_email_otp_fallback_reason = f"password_page_http_{password_page_status or 0}"
            else:
                lowered_password_page_text = loaded_password_page_text.lower()
                if "your session has ended" in lowered_password_page_text or "session has ended" in lowered_password_page_text:
                    password_before_email_otp_fallback_reason = "session_ended"
                    trace.write(
                        {
                            "ts": _iso_now(),
                            "stage": "http_register_password_before_otp_page_invalid",
                            "reason": password_before_email_otp_fallback_reason,
                            "passwordPageUrl": _sanitize_url_for_log(loaded_password_page_url),
                        }
                    )
                else:
                    password_res = await _submit_register_password_http(
                        request_ctx=request_ctx,
                        email=email,
                        password=password,
                        referer_url=loaded_password_page_url or password_page_url,
                        sentinel_header_candidates=sentinel_header_candidates,
                        trace=trace,
                        timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                    )
                    if int(password_res.get("status") or 0) not in _SUCCESS_STATUS:
                        password_status = int(password_res.get("status") or 0)
                        password_error_message = str(password_res.get("errorMessage") or "").strip()
                        password_before_email_otp_fallback_reason = str(password_res.get("errorCode") or "submit_password_failed").strip() or "submit_password_failed"
                        trace.write(
                            {
                                "ts": _iso_now(),
                                "stage": "http_register_password_before_otp_submit_failed",
                                "reason": password_before_email_otp_fallback_reason,
                                "status": password_status,
                                "errorMessage": password_error_message,
                                "passwordPageUrl": _sanitize_url_for_log(loaded_password_page_url),
                            }
                        )
                    else:
                        candidate_email_payload = password_res.get("payload") if isinstance(password_res.get("payload"), dict) else {}
                        candidate_email_continue_url = str(password_res.get("continueUrl") or _extract_continue_url(candidate_email_payload) or "").strip()
                        candidate_next_payload = (
                            candidate_email_payload
                            if candidate_email_payload
                            else _build_after_page_payload(url=candidate_email_continue_url)
                        )
                        password_after_page_type = _extract_auth_page_type(candidate_next_payload)
                        password_after_mode = _extract_register_email_verification_mode(candidate_next_payload)
                        if _payload_points_to_password_step(candidate_next_payload):
                            password_before_email_otp_fallback_reason = "still_password_step"
                            trace.write(
                                {
                                    "ts": _iso_now(),
                                    "stage": "http_register_password_before_otp_not_advanced",
                                    "reason": password_before_email_otp_fallback_reason,
                                    "continueUrl": _sanitize_url_for_log(candidate_email_continue_url),
                                    "pageType": password_after_page_type,
                                    "emailVerificationMode": password_after_mode,
                                    "hints": _collect_auth_step_hints(candidate_next_payload),
                                }
                            )
                            if candidate_next_payload:
                                email_payload = candidate_next_payload
                                email_continue_url = candidate_email_continue_url or email_continue_url
                        elif not candidate_next_payload and not candidate_email_continue_url:
                            password_before_email_otp_fallback_reason = "password_submit_no_next_step"
                            trace.write(
                                {
                                    "ts": _iso_now(),
                                    "stage": "http_register_password_before_otp_no_next_step",
                                    "reason": password_before_email_otp_fallback_reason,
                                    "passwordPageUrl": _sanitize_url_for_log(loaded_password_page_url),
                                }
                            )
                        else:
                            # 只有「创建密码」提交后明确进入 email-otp/send 才能证明
                            # 这个随机密码已经写到账号上。passwordless_login 场景下
                            # /log-in/password + /authorize/continue 可能只是回到邮箱 OTP
                            # 登录页；这不是注册设置密码，不能再把后续 OTP/MFA 账号
                            # 归类为“有可验登密码”。
                            password_next_url = candidate_email_continue_url.lower()
                            password_reached_email_otp_send = (
                                "/api/accounts/email-otp/send" in password_next_url
                                or password_after_page_type == "email_otp_send"
                            )
                            password_after_is_login_fallback = (
                                password_after_mode == "passwordless_login"
                                or "/log-in/password" in loaded_password_page_url.lower()
                            )
                            if (not password_reached_email_otp_send) or password_after_is_login_fallback:
                                password_before_email_otp_fallback_reason = (
                                    "passwordless_login_existing_account_password_not_set"
                                    if password_after_is_login_fallback
                                    else "password_before_otp_not_confirmed_by_email_otp_send"
                                )
                                trace.write(
                                    {
                                        "ts": _iso_now(),
                                        "stage": "http_register_password_before_otp_not_applied",
                                        "reason": password_before_email_otp_fallback_reason,
                                        "continueUrl": _sanitize_url_for_log(candidate_email_continue_url),
                                        "passwordPageUrl": _sanitize_url_for_log(loaded_password_page_url),
                                        "pageType": password_after_page_type,
                                        "emailVerificationMode": password_after_mode,
                                        "hints": _collect_auth_step_hints(candidate_next_payload),
                                    }
                                )
                                if candidate_next_payload:
                                    email_payload = candidate_next_payload
                                    email_continue_url = candidate_email_continue_url or email_continue_url
                            else:
                                email_payload = candidate_next_payload
                                email_continue_url = candidate_email_continue_url
                                last_known_url = email_continue_url or loaded_password_page_url or last_known_url
                                password_before_email_otp_completed = True
                                trace.write(
                                    {
                                        "ts": _iso_now(),
                                        "stage": "http_register_password_before_otp_completed",
                                        "continueUrl": _sanitize_url_for_log(email_continue_url),
                                        "pageType": password_after_page_type,
                                        "emailVerificationMode": password_after_mode,
                                        "hints": _collect_auth_step_hints(email_payload),
                                    }
                                )
                                await _report_http_stage(
                                    stageReporter,
                                    stage="password_submitted",
                                    step_name="密码设置完成，等待邮箱 OTP",
                                    current_url=email_continue_url or last_known_url,
                                    detail="before_email_otp",
                                )

        if password_before_email_otp_enabled and (not password_before_email_otp_completed):
            if not password_before_email_otp_fallback_reason:
                password_before_email_otp_fallback_reason = "password_before_email_otp_not_completed"
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_password_before_otp_required_failed",
                    "reason": password_before_email_otp_fallback_reason,
                    "continueUrl": _sanitize_url_for_log(email_continue_url or original_email_continue_url),
                    "pageType": _extract_auth_page_type(email_payload),
                    "emailVerificationMode": _extract_register_email_verification_mode(email_payload),
                    "hints": _collect_auth_step_hints(email_payload),
                }
            )
            return _build_result(
                success=False,
                stage="submit_password_before_email_otp",
                error_code="password_before_email_otp_required",
                message="HTTP 注册失败：必须在邮箱验证码前选择“使用密码继续”并完成密码设置。",
                trace_path=trace.path,
                extra={
                    "storageStatePath": output_path,
                    "continueUrl": email_continue_url or original_email_continue_url,
                    "passwordBeforeEmailOtp": False,
                    "passwordBeforeEmailOtpReason": password_before_email_otp_fallback_reason,
                },
            )

        email_otp_completed_before_password = False
        if not password_before_email_otp_completed:
            email_otp_result = await _submit_http_otp_if_required(
                request_ctx=request_ctx,
                payload=email_payload,
                safe_email=email,
                trace=trace,
                log=log,
                timeout_sec=timeout_sec,
                otp_timeout_sec=float(config.otpTimeoutSeconds or 300.0),
                otp_interval_sec=float(config.otpIntervalSeconds or 3.0),
                normalized_totp_secret="",
                use_managed_mail_otp=bool(config.useManagedMailOtp),
                managed_mail_provider=str(config.managedMailProvider or "").strip(),
                managed_mail_jwt=str(config.managedMailJwt or "").strip(),
                managed_mail_api_base=str(config.managedMailApiBase or "").strip(),
                managed_mail_frontend_base=str(config.managedMailFrontendBase or "").strip(),
                managed_mail_latest_n=int(config.managedMailLatestN or 20),
                use_imap_otp=bool(config.useImapOtp),
                imap_host=str(config.imapHost or "imap.2925.com").strip() or "imap.2925.com",
                imap_port=int(config.imapPort or 993),
                imap_user=str(config.imapUser or "").strip(),
                imap_pass=str(config.imapPass or ""),
                imap_folder=str(config.imapFolder or "Inbox").strip() or "Inbox",
                imap_latest_n=int(config.imapLatestN or 10),
            )
            if bool(email_otp_result.get("handled")):
                resolved_email_payload = email_otp_result.get("payload")
                email_continue_url = str(email_otp_result.get("continue_url") or "").strip()
                if isinstance(resolved_email_payload, dict):
                    email_payload = resolved_email_payload
                elif email_continue_url:
                    email_payload = {"continue_url": email_continue_url}
                else:
                    email_payload = {}
                last_known_url = email_continue_url or last_known_url
                email_otp_completed_before_password = True
                await _report_http_stage(
                    stageReporter,
                    stage="email_otp_completed",
                    step_name="邮箱 OTP 验证完成",
                    current_url=email_continue_url,
                )

        final_payload = email_payload if isinstance(email_payload, dict) else {}
        final_continue_url = str(email_continue_url or _extract_continue_url(final_payload) or "").strip()
        needs_password_step = _payload_points_to_password_step(final_payload)
        if password_before_email_otp_completed:
            needs_password_step = False
        if needs_password_step and email_otp_completed_before_password:
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_password_after_otp_blocked",
                    "reason": "password_must_be_set_before_email_otp",
                    "continueUrl": _sanitize_url_for_log(final_continue_url),
                    "pageType": _extract_auth_page_type(final_payload),
                    "hints": _collect_auth_step_hints(final_payload),
                }
            )
            return _build_result(
                success=False,
                stage="submit_password_after_email_otp",
                error_code="password_after_email_otp_not_allowed",
                message="HTTP 注册失败：当前流程不再支持邮箱验证码注册完成后补设置密码。",
                trace_path=trace.path,
                extra={
                    "storageStatePath": output_path,
                    "continueUrl": final_continue_url,
                    "passwordBeforeEmailOtp": False,
                },
            )
        if _payload_points_to_about_you(final_payload) or (final_continue_url and "/about-you" in final_continue_url.lower()):
            needs_password_step = False
            if not password_before_email_otp_completed:
                trace.write(
                    {
                        "ts": _iso_now(),
                        "stage": "http_register_password_step_skipped",
                        "reason": "about_you_after_email_otp",
                        "continueUrl": _sanitize_url_for_log(final_continue_url),
                        "pageType": _extract_auth_page_type(final_payload),
                    }
                )
        elif not needs_password_step and not password_before_email_otp_completed:
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_password_step_unknown_next_stage",
                    "continueUrl": _sanitize_url_for_log(final_continue_url),
                    "pageType": _extract_auth_page_type(final_payload),
                }
            )

        if not password_before_email_otp_completed:
            await _report_http_stage(
                stageReporter,
                stage="submit_password",
                step_name="设置密码",
                current_url=email_continue_url or last_known_url,
            )
        password_res = (
            await _submit_register_password_http(
                request_ctx=request_ctx,
                email=email,
                password=password,
                referer_url=final_continue_url or "https://auth.openai.com/create-account/password",
                sentinel_header_candidates=sentinel_header_candidates,
                trace=trace,
                timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
            )
            if needs_password_step
            else {
                "status": 200,
                "payload": final_payload,
                "continueUrl": final_continue_url,
                "errorCode": "",
                "errorMessage": "",
            }
        )
        if int(password_res.get("status") or 0) not in _SUCCESS_STATUS:
            password_status = int(password_res.get("status") or 0)
            password_error_message = str(password_res.get("errorMessage") or "").strip()
            return _build_result(
                success=False,
                stage="submit_password",
                error_code=str(password_res.get("errorCode") or "submit_password_failed"),
                message=f"HTTP 注册失败：密码提交失败：{password_error_message or ('HTTP ' + str(password_status))}",
                trace_path=trace.path,
                extra={"storageStatePath": output_path},
            )

        final_payload = password_res.get("payload") if isinstance(password_res.get("payload"), dict) else {}
        final_continue_url = str(password_res.get("continueUrl") or _extract_continue_url(final_payload) or "").strip()
        if (not final_payload) and final_continue_url:
            final_payload = _build_after_page_payload(url=final_continue_url)
        last_known_url = final_continue_url or last_known_url
        if needs_password_step:
            await _report_http_stage(
                stageReporter,
                stage="password_submitted",
                step_name="密码设置完成，等待邮箱 OTP",
                current_url=final_continue_url,
                detail="before_email_otp",
            )
        elif not password_before_email_otp_completed:
            await _report_http_stage(
                stageReporter,
                stage="password_step_skipped",
                step_name="注册阶段未出现密码页",
                current_url=final_continue_url,
                detail="passwordless_signup_about_you",
            )
        final_otp_result = (
            await _submit_http_otp_if_required(
                request_ctx=request_ctx,
                payload=final_payload,
                safe_email=email,
                trace=trace,
                log=log,
                timeout_sec=timeout_sec,
                otp_timeout_sec=float(config.otpTimeoutSeconds or 300.0),
                otp_interval_sec=float(config.otpIntervalSeconds or 3.0),
                normalized_totp_secret="",
                use_managed_mail_otp=bool(config.useManagedMailOtp),
                managed_mail_provider=str(config.managedMailProvider or "").strip(),
                managed_mail_jwt=str(config.managedMailJwt or "").strip(),
                managed_mail_api_base=str(config.managedMailApiBase or "").strip(),
                managed_mail_frontend_base=str(config.managedMailFrontendBase or "").strip(),
                managed_mail_latest_n=int(config.managedMailLatestN or 20),
                use_imap_otp=bool(config.useImapOtp),
                imap_host=str(config.imapHost or "imap.2925.com").strip() or "imap.2925.com",
                imap_port=int(config.imapPort or 993),
                imap_user=str(config.imapUser or "").strip(),
                imap_pass=str(config.imapPass or ""),
                imap_folder=str(config.imapFolder or "Inbox").strip() or "Inbox",
                imap_latest_n=int(config.imapLatestN or 10),
                preferred_send_path="/email-otp/send",
            )
            if (needs_password_step or password_before_email_otp_completed)
            else {"handled": False}
        )
        if bool(final_otp_result.get("handled")):
            resolved_final_payload = final_otp_result.get("payload")
            resolved_final_continue_url = str(final_otp_result.get("continue_url") or "").strip()
            if isinstance(resolved_final_payload, dict):
                final_payload = resolved_final_payload
            elif resolved_final_continue_url:
                final_payload = {"continue_url": resolved_final_continue_url}
            if resolved_final_continue_url:
                final_continue_url = resolved_final_continue_url
            last_known_url = final_continue_url or last_known_url
            await _report_http_stage(
                stageReporter,
                stage="post_password_otp_completed",
                step_name="密码后 OTP 验证完成",
                current_url=final_continue_url,
            )

        stage = "submit_profile"
        full_name, birthdate = _resolve_profile_name_birthday(profile)
        if (not final_continue_url) and _payload_points_to_about_you(final_payload):
            final_continue_url = "https://auth.openai.com/about-you"
        if final_continue_url and ("/about-you" not in final_continue_url.lower()) and (not _payload_points_to_about_you(final_payload)):
            trace.write(
                {
                    "ts": _iso_now(),
                    "stage": "http_register_profile_skip_already_advanced",
                    "continueUrl": _sanitize_url_for_log(final_continue_url),
                    "pageType": _extract_auth_page_type(final_payload),
                }
            )
        else:
            await _report_http_stage(
                stageReporter,
                stage="submit_profile",
                step_name="填写资料",
                current_url=final_continue_url or "https://auth.openai.com/about-you",
            )
            profile_result: dict[str, Any] = {}
            if _prefer_direct_create_account():
                profile_result = await _submit_register_profile_http(
                    request_ctx=request_ctx,
                    continue_url=final_continue_url or "https://auth.openai.com/about-you",
                    full_name=full_name,
                    birthdate=birthdate,
                    sentinel_header_candidates=sentinel_header_candidates,
                    trace=trace,
                    timeout_sec=timeout_sec,
                    log=log,
                )
                if not bool(profile_result.get("ok")):
                    about_you_meta = profile_result.get("aboutYou") if isinstance(profile_result.get("aboutYou"), dict) else {}
                    profile_status = int(profile_result.get("status") or 0)
                    profile_error_message = str(profile_result.get("errorMessage") or "").strip()
                    return _build_result(
                        success=False,
                        stage=stage,
                        error_code=str(profile_result.get("errorCode") or "create_account_failed"),
                        message=f"HTTP ע��ʧ�ܣ������ύʧ�ܣ�{profile_error_message or ('HTTP ' + str(profile_status))}",
                        trace_path=trace.path,
                        extra={
                            "storageStatePath": output_path,
                            "aboutYou": {
                                "attempted": bool(about_you_meta.get("attempted")),
                                "reason": str(about_you_meta.get("reason") or ""),
                                "afterUrl": str(about_you_meta.get("afterUrl") or ""),
                            },
                        },
                    )
            about_you_result = (
                {
                    "ok": True,
                    "afterPayload": profile_result.get("payload") if isinstance(profile_result.get("payload"), dict) else {},
                    "afterUrl": str(profile_result.get("continueUrl") or "").strip(),
                }
                if profile_result
                else await _submit_about_you_form_http(
                    request_ctx=request_ctx,
                    continue_url=final_continue_url or "https://auth.openai.com/about-you",
                    full_name=full_name,
                    birthdate=birthdate,
                    trace=trace,
                    timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                )
            )
            if bool(about_you_result.get("ok")):
                final_payload = (
                    about_you_result.get("afterPayload")
                    if isinstance(about_you_result.get("afterPayload"), dict)
                    else {}
                )
                final_continue_url = str(
                    _extract_continue_url(final_payload)
                    or about_you_result.get("afterUrl")
                    or final_continue_url
                    or ""
                ).strip()
                log.info("【ChatGPT HTTP 注册】about-you 表单已通过纯 HTTP 提交。")
            else:
                log.warn(
                    "【ChatGPT HTTP 注册】about-you 纯 HTTP 表单未推进，准备回退 create_account API。"
                    f"（reason={str(about_you_result.get('reason') or 'unknown')}）"
                )
                profile_res = await _request_with_sentinel_candidates(
                    request_ctx=request_ctx,
                    stage_prefix="http_register_profile",
                    path="/create_account",
                    flow_name=_REGISTER_PROFILE_FLOW,
                    referer_url=final_continue_url or "https://auth.openai.com/about-you",
                    request_bodies=(
                        {"name": full_name, "birthdate": birthdate},
                    ),
                    sentinel_candidates=list(sentinel_header_candidates.get(_REGISTER_PROFILE_FLOW) or []),
                    trace=trace,
                    timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                )
                if int(profile_res.get("status") or 0) not in _SUCCESS_STATUS:
                    profile_status = int(profile_res.get("status") or 0)
                    profile_error_message = str(profile_res.get("errorMessage") or "").strip()
                    return _build_result(
                        success=False,
                        stage=stage,
                        error_code=str(profile_res.get("errorCode") or "create_account_failed"),
                        message=f"HTTP 注册失败：资料提交失败：{profile_error_message or ('HTTP ' + str(profile_status))}",
                        trace_path=trace.path,
                        extra={
                            "storageStatePath": output_path,
                            "aboutYou": {
                                "attempted": bool(about_you_result.get("attempted")),
                                "reason": str(about_you_result.get("reason") or ""),
                                "afterUrl": str(about_you_result.get("afterUrl") or ""),
                            },
                        },
                    )
                final_payload = profile_res.get("payload") if isinstance(profile_res.get("payload"), dict) else {}
                final_continue_url = str(profile_res.get("continueUrl") or _extract_continue_url(final_payload) or "").strip()

        final_page_type = _extract_auth_page_type(final_payload)
        if (
            final_continue_url
            and (
                "verify-your-identity" in final_continue_url.lower()
                or final_page_type == "identity_verification"
            )
        ):
            return _build_result(
                success=False,
                stage="identity_verification",
                error_code="requires_identity_verification",
                message="HTTP 注册已进入身份验证页，未拿到可用于付款的 ChatGPT 登录态",
                trace_path=trace.path,
                extra={
                    "storageStatePath": output_path,
                    "continueUrl": final_continue_url,
                    "pageType": final_page_type,
                },
            )

        if final_continue_url:
            last_known_url = final_continue_url or last_known_url
            direct_token_result: dict[str, Any] = {}
            if _prefer_direct_register_token_exchange() and bootstrap_authorize_url:
                try:
                    direct_token_result = await _try_http_login_direct_token_exchange_from_continue_url(
                        request_ctx=request_ctx,
                        authorize_url=bootstrap_authorize_url,
                        continue_url=final_continue_url,
                        trace=trace,
                        timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                    )
                except Exception as error:
                    trace.write(
                        {
                            "ts": _iso_now(),
                            "stage": "http_register_direct_token_exchange_failed",
                            "continueUrl": _sanitize_url_for_log(final_continue_url),
                            "authorizeUrl": _sanitize_url_for_log(bootstrap_authorize_url),
                            "error": _compress_debug_text(str(error or ""), limit=240),
                        }
                    )
                    direct_token_result = {}
            direct_session_payload = (
                direct_token_result.get("sessionPayload")
                if isinstance(direct_token_result.get("sessionPayload"), dict)
                else {}
            )
            if direct_session_payload and extract_access_token_from_session_payload(direct_session_payload):
                finalize_result = await _finalize_http_register_storage_state_fast(
                    request_ctx=request_ctx,
                    trace=trace,
                    output_path=output_path,
                    session_payload=direct_session_payload,
                    session_status=int(direct_token_result.get("status") or 200),
                    session_error="",
                )
                request_ctx = finalize_result.get("requestCtx")
                session_payload = finalize_result.get("sessionPayload") if isinstance(finalize_result.get("sessionPayload"), dict) else {}
                summary = dict(finalize_result.get("sessionSummary") or {})
                session_status = int(finalize_result.get("sessionStatus") or 0)
                access_token_present = bool(extract_access_token_from_session_payload(session_payload))
                log.success(f"銆怌hatGPT HTTP 娉ㄥ唽銆戞敞鍐屾垚鍔燂紝宸插啓鍏ュ畬鏁寸櫥褰曟€侊細{safe_email}")
                await _report_http_stage(
                    stageReporter,
                    stage="done",
                    step_name="娉ㄥ唽瀹屾垚",
                    current_url=final_continue_url or last_known_url,
                )
                return _build_result(
                    success=True,
                    stage="done",
                    error_code="",
                    message=f"HTTP 娉ㄥ唽鎴愬姛锛氬凡鍐欏叆瀹屾暣鐧诲綍鎬侊紙{safe_email}锛夈€?",
                    trace_path=trace.path,
                    extra={
                        "storageStatePath": output_path,
                        "sessionStatus": session_status,
                        "sessionSummary": summary,
                        "accessTokenPresent": access_token_present,
                    },
                )
            await _report_http_stage(
                stageReporter,
                stage="finalize_continue",
                step_name="进入完成页",
                current_url=final_continue_url,
            )
            try:
                await _open_continue_url(
                    request_ctx=request_ctx,
                    continue_url=final_continue_url,
                    trace=trace,
                    timeout_ms=int(max(15_000, float(timeout_sec) * 1000.0 / 3.0)),
                    stage_name="http_register_finalize_continue_url",
                )
            except Exception as error:
                trace.write(
                    {
                        "ts": _iso_now(),
                        "stage": "http_register_finalize_continue_url_failed",
                        "continueUrl": _sanitize_url_for_log(final_continue_url),
                        "error": _compress_debug_text(str(error or ""), limit=240),
                    }
                )

        finalize_result = await _finalize_http_register_storage_state(
            request_ctx=request_ctx,
            trace=trace,
            output_path=output_path,
            timeout_sec=timeout_sec,
            proxy_url=resolved_proxy_url,
            impersonate=resolved_impersonate,
        )
        request_ctx = finalize_result.get("requestCtx")
        session_payload = finalize_result.get("sessionPayload") if isinstance(finalize_result.get("sessionPayload"), dict) else {}
        summary = dict(finalize_result.get("sessionSummary") or {})
        session_status = int(finalize_result.get("sessionStatus") or 0)
        access_token_present = bool(extract_access_token_from_session_payload(session_payload))
        if not access_token_present:
            return _build_result(
                success=False,
                stage="session_missing_access_token",
                error_code="missing_access_token",
                message="HTTP 注册未拿到 accessToken，不能继续生成付款长链",
                trace_path=trace.path,
                extra={
                    "storageStatePath": output_path,
                    "sessionStatus": session_status,
                    "sessionSummary": summary,
                    "accessTokenPresent": False,
                },
            )
        log.success(f"【ChatGPT HTTP 注册】注册成功，已写入完整登录态：{safe_email}")
        await _report_http_stage(
            stageReporter,
            stage="done",
            step_name="注册完成",
            current_url=final_continue_url or last_known_url,
        )
        return _build_result(
            success=True,
            stage="done",
            error_code="",
            message=f"HTTP 注册成功：已写入完整登录态（{safe_email}）。",
            trace_path=trace.path,
            extra={
                "storageStatePath": output_path,
                "sessionStatus": session_status,
                "sessionSummary": summary,
                "accessTokenPresent": access_token_present,
            },
        )
    except Exception as error:
        error_text = str(error or "").strip()
        error_code = "http_register_failed"
        stage = "exception"
        message_text = error_text or "unknown"
        if ":" in error_text:
            prefix, suffix = error_text.split(":", 1)
            normalized_prefix = str(prefix or "").strip()
            normalized_suffix = str(suffix or "").strip()
            if normalized_prefix:
                error_code = normalized_prefix
            if normalized_suffix:
                message_text = normalized_suffix
        await _report_http_stage(
            stageReporter,
            stage="exception",
            step_name="注册失败",
            current_url=last_known_url,
            error_message=error_text,
        )
        trace.write(
            {
                "ts": _iso_now(),
                "stage": "http_register_exception",
                "error": _compress_debug_text(error_text, limit=320),
            }
        )
        log.error(f"【ChatGPT HTTP 注册】失败：{error_text}")
        return _build_result(
            success=False,
            stage=stage,
            error_code=error_code,
            message=f"HTTP 注册失败：{message_text}",
            trace_path=trace.path,
            extra={"storageStatePath": output_path},
        )
    finally:
        if request_ctx is not None:
            try:
                await request_ctx.dispose()
            except Exception:
                pass
