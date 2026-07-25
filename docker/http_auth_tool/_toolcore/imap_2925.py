"""
模块功能说明：
    - 通过 IMAP 获取 2925 邮箱验证码，并按“收件人邮箱”严格匹配 expectedEmail。
    - 该实现基于用户提供的参考脚本 E:/Code/com/test.py 改造：
        - 去掉硬编码账号密码，改为参数化配置；
        - 不打印邮件正文/标题（避免敏感信息泄露到日志）；
        - 与项目现有提码逻辑对齐：复用 code_utils.extractVerificationCode 的关键词/去重机制。

安全说明（重要）：
    - IMAP 密码与邮件内容属于敏感信息：严禁写入日志/文件/持久化存储。
    - 本模块只返回验证码字符串（例如 6 位数字），不返回邮件内容。
"""

from __future__ import annotations

import asyncio
import dataclasses
import datetime
import html
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from email import message_from_bytes
from email.header import decode_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
from typing import Callable, Optional

import imaplib

from code_utils import extractVerificationCode


LogFn = Callable[[str], None]

_EMAIL_RE = re.compile(r"(?i)([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})")
_DNS_JSON_ENDPOINTS: tuple[str, ...] = (
    "https://dns.google/resolve?name={host}&type=A",
    "https://cloudflare-dns.com/dns-query?name={host}&type=A",
)


@dataclasses.dataclass(frozen=True, slots=True)
class Imap2925Config:
    """
    功能目的：
        描述一次 IMAP 取码所需配置。
    """

    host: str = "imap.2925.com"
    port: int = 993
    username: str = ""
    password: str = ""
    # 说明：2925 IMAP 默认收件箱名为 "Inbox"（而不是 "INBOX"）。
    folder: str = "Inbox"
    latest_n: int = 10
    poll_interval_seconds: float = 3.0
    poll_timeout_seconds: float = 120.0
    # 只匹配“任务开始后”的邮件：邮件到达时间必须严格大于该时间戳（epoch seconds）。
    # 说明：用于避免把历史邮件验证码误回填到当前任务。
    not_before_ts: float = 0.0
    # 说明：当验证码页已处于激活状态且首轮复用当前验证码窗口时，允许使用更短的轮询超时。
    initial_reuse_poll_timeout_seconds: float = 35.0
    # 说明：批量注册场景可优先扫描最新邮件，减少旧邮件干扰。
    scan_newest_first: bool = False
    # 说明：仅在按“最新->最旧”扫描时生效；一旦触达 not_before 时间边界，提前结束本轮旧邮件扫描。
    stop_on_not_before_boundary: bool = False

    def is_configured(self) -> bool:
        return bool(str(self.username or "").strip()) and bool(str(self.password or "").strip())


@dataclasses.dataclass(frozen=True, slots=True)
class ImapMailMetadata:
    """
    功能目的：
        描述一封 IMAP 邮件的最小元数据，仅用于状态识别，不包含正文。
    """

    uid: str
    received_at: str
    subject: str
    recipient_emails: tuple[str, ...]


class _ResolvedIMAP4_SSL(imaplib.IMAP4_SSL):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        resolved_host: str,
        ssl_context: ssl.SSLContext,
        timeout: Optional[float] = None,
    ) -> None:
        self._resolved_host = str(resolved_host or "").strip()
        super().__init__(host, port, ssl_context=ssl_context, timeout=timeout)

    def _create_socket(self, timeout):
        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        address = (self._resolved_host or self.host, self.port)
        if timeout is not None:
            sock = socket.create_connection(address, timeout)
        else:
            sock = socket.create_connection(address)
        return self.ssl_context.wrap_socket(sock, server_hostname=self.host)


def _decode_mime_words(value: str) -> str:
    if not value:
        return ""
    parts = decode_header(value)
    out: list[str] = []
    for text, enc in parts:
        if isinstance(text, bytes):
            out.append(text.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(str(text))
    return "".join(out)


def _html_to_text(value: str) -> str:
    if not value:
        return ""
    text = str(value)
    text = re.sub(r"(?is)<(script|style)\b.*?>.*?</\1>", " ", text)
    text = re.sub(r"(?is)<br\b[^>]*>", "\n", text)
    text = re.sub(r"(?is)</p\s*>", "\n", text)
    text = re.sub(r"(?is)</div\s*>", "\n", text)
    text = re.sub(r"(?is)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*", "\n", text)
    return text.strip()


def _get_text_body(msg: Message) -> str:
    """
    说明：
        优先 text/plain，其次 text/html；忽略附件内容。
    """

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            if ctype == "text/plain" and "attachment" not in disp.lower():
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                return payload.decode(charset, errors="replace")
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            if ctype == "text/html" and "attachment" not in disp.lower():
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                return _html_to_text(payload.decode(charset, errors="replace"))
    else:
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")
        if str(msg.get_content_type() or "").strip().lower() == "text/html":
            return _html_to_text(text)
        return text
    return ""


def _collect_recipient_emails(msg: Message) -> set[str]:
    """
    说明：
        尽量从多种头字段收集收件人邮箱；避免仅依赖 To（有些邮件 To 为空或被改写）。
    """

    def _add_emails_from_text(text: str, out: set[str]) -> None:
        if not text:
            return
        for e in _EMAIL_RE.findall(str(text)):
            if e:
                out.add(str(e).strip().lower())

    # 说明：部分转发/别名邮箱会把原始收件人放到 X-Forwarded-To 等字段里；这里一并纳入以提高匹配成功率。
    # 兼容更多 MTA 头字段（如 Postfix 的 Original/Final-Recipient），不影响严格匹配规则（expected 必须命中集合）。
    headers_to_check = [
        "To",
        "Cc",
        "Delivered-To",
        "Envelope-To",
        "X-Envelope-To",
        "X-Original-To",
        "X-Forwarded-To",
        "X-Real-To",
        "X-Rcpt-To",
        "Original-Recipient",
        "Final-Recipient",
    ]
    emails: set[str] = set()
    for h in headers_to_check:
        v = msg.get(h)
        if not v:
            continue
        v = _decode_mime_words(str(v))
        for _name, addr in getaddresses([v]):
            if addr:
                emails.add(addr.strip().lower())
        # 兜底：部分头字段（如 Final-Recipient: rfc822; user@domain）不一定能被 getaddresses 解析
        _add_emails_from_text(v, emails)

    # 进一步兜底：很多转发/代收场景会把目标地址写入 Received: ... for <user@domain> ...
    try:
        received_headers = msg.get_all("Received", []) or []
    except Exception:
        received_headers = []
    for rh in received_headers:
        rh_text = _decode_mime_words(str(rh or ""))
        _add_emails_from_text(rh_text, emails)
    return emails


_UID_RE = re.compile(rb"UID\s+(\d+)")
_INTERNALDATE_RE = re.compile(rb'INTERNALDATE\s+"([^"]+)"')


def _extract_uid_from_fetch_header(header_bytes: bytes) -> str:
    m = _UID_RE.search(header_bytes or b"")
    return m.group(1).decode("utf-8", errors="ignore") if m else ""

def _extract_internaldate_ts_from_fetch_header(header_bytes: bytes) -> float:
    """
    说明：
        尝试从 IMAP FETCH 响应头中解析 INTERNALDATE（服务器收件时间）。
        返回 epoch seconds；失败返回 0。
    """

    if not header_bytes:
        return 0.0
    try:
        m = _INTERNALDATE_RE.search(header_bytes)
        if not m:
            return 0.0
        raw = m.group(1).decode("utf-8", errors="ignore").strip()
        # 常见格式：2-Feb-2026 05:06:07 +0000（day 可能 1 位）
        date_part, rest = raw.split(" ", 1)
        day, mon, year = date_part.split("-")
        if len(day) == 1:
            day = f"0{day}"
        normalized = f"{day}-{mon}-{year} {rest}"
        dt = datetime.datetime.strptime(normalized, "%d-%b-%Y %H:%M:%S %z")
        return float(dt.timestamp())
    except Exception:
        return 0.0

def _extract_message_date_ts(msg: Message) -> float:
    """
    说明：
        兜底从邮件头 Date 解析时间戳；失败返回 0。
    """

    try:
        raw = str(msg.get("Date", "") or "").strip()
        if not raw:
            return 0.0
        dt = parsedate_to_datetime(raw)
        return float(dt.timestamp())
    except Exception:
        return 0.0


def _resolve_socket_hosts_for_tls_host(host: str) -> list[str]:
    normalized = str(host or "").strip()
    if not normalized:
        return []

    def _dedupe(values: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for value in values:
            item = str(value or "").strip()
            if not item or item in seen:
                continue
            seen.add(item)
            out.append(item)
        return out

    try:
        infos = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
        direct_hits = [str(item[4][0]).strip() for item in infos if item and len(item) >= 5]
        deduped = _dedupe(direct_hits)
        if deduped:
            return deduped
    except socket.gaierror:
        pass

    resolved: list[str] = []
    encoded_host = urllib.parse.quote(normalized, safe="")
    for template in _DNS_JSON_ENDPOINTS:
        try:
            url = template.format(host=encoded_host)
            req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            answers = payload.get("Answer") or []
            for row in answers:
                if not isinstance(row, dict):
                    continue
                if int(row.get("type") or 0) != 1:
                    continue
                data = str(row.get("data") or "").strip()
                if data:
                    resolved.append(data)
            deduped = _dedupe(resolved)
            if deduped:
                return deduped
        except Exception:
            continue
    return _dedupe(resolved)


def _open_imap_ssl_client(config: Imap2925Config) -> imaplib.IMAP4_SSL:
    host = str(config.host or "").strip()
    port = int(config.port or 993)
    ctx = ssl.create_default_context()
    timeout = max(5.0, min(float(config.poll_timeout_seconds or 120.0), 15.0))
    try:
        return imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=timeout)
    except socket.gaierror as error:
        last_error: Exception = error
    except OSError as error:
        if "name resolution" not in str(error).lower():
            raise
        last_error = error

    for resolved_host in _resolve_socket_hosts_for_tls_host(host):
        try:
            return _ResolvedIMAP4_SSL(
                host,
                port,
                resolved_host=resolved_host,
                ssl_context=ctx,
                timeout=timeout,
            )
        except Exception as error:
            last_error = error
            continue
    raise last_error


def _fetch_latest_uid_messages(config: Imap2925Config) -> list[tuple[str, float, Message]]:
    """
    返回：
        [(uid, received_ts, email.message.Message), ...]
        - uid 为字符串数字
        - received_ts 为服务器收件时间（优先 INTERNALDATE，其次 Date 头），单位 epoch seconds；无法解析时为 0
    """

    imap = _open_imap_ssl_client(config)
    try:
        imap._encoding = "utf-8"  # type: ignore[attr-defined]
    except Exception:
        pass
    imap.debug = 0
    try:
        imap.login(str(config.username), str(config.password))
        folder = str(config.folder or "Inbox").strip() or "Inbox"
        typ, data = imap.select(folder)
        if typ != "OK":
            raise RuntimeError(f"SELECT {folder} failed: {typ}")

        # 说明：
        # - 2925 的 IMAP 服务在某些环境下不支持 SEARCH 命令（会返回 BAD: Command 'SEARCH' not recognized）。
        # - 为了兼容该实现，这里不使用 SEARCH，而是用 SELECT 返回的邮件总数，直接按“序号范围”FETCH 最近 N 封。
        # - FETCH 返回的响应里仍会包含 UID，因此去重逻辑仍按 UID 工作。
        try:
            total = int((data[0] if isinstance(data, list) and data else b"0").decode("utf-8", errors="ignore") or "0")
        except Exception:
            total = 0
        if total <= 0:
            return []

        n = max(1, int(config.latest_n or 10))
        start = max(1, total - n + 1)
        seq_set = f"{start}:{total}"

        # 一次性 FETCH（UID + INTERNALDATE + HEADER）
        # 注意：这里使用 FETCH（按序号范围），以兼容“SEARCH 不可用”的 IMAP 服务实现。
        # 主邮箱/大收件箱场景下整封拉取很慢，先只取头部用于收件人/时间筛选。
        typ, msg_data = imap.fetch(seq_set, "(UID INTERNALDATE BODY.PEEK[HEADER])")
        if typ != "OK" or not msg_data:
            return []
        tuples = [x for x in msg_data if isinstance(x, tuple) and len(x) >= 2]
        out: list[tuple[str, float, Message]] = []
        for header, raw_msg in tuples:
            header_bytes = header if isinstance(header, (bytes, bytearray)) else b""
            uid = _extract_uid_from_fetch_header(header_bytes)
            if not uid or not raw_msg:
                continue
            msg = message_from_bytes(raw_msg)
            received_ts = _extract_internaldate_ts_from_fetch_header(header_bytes)
            if not received_ts:
                received_ts = _extract_message_date_ts(msg)
            out.append((uid, float(received_ts or 0.0), msg))
        return out
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def _fetch_uid_full_message(config: Imap2925Config, uid: str) -> Optional[Message]:
    uid_value = str(uid or "").strip()
    if not uid_value:
        return None
    imap = _open_imap_ssl_client(config)
    try:
        imap._encoding = "utf-8"  # type: ignore[attr-defined]
    except Exception:
        pass
    imap.debug = 0
    try:
        imap.login(str(config.username), str(config.password))
        folder = str(config.folder or "Inbox").strip() or "Inbox"
        typ, _data = imap.select(folder)
        if typ != "OK":
            return None
        typ, msg_data = imap.uid("FETCH", uid_value, "(BODY.PEEK[])")
        if typ != "OK" or not msg_data:
            return None
        for _header, raw_msg in [x for x in msg_data if isinstance(x, tuple) and len(x) >= 2]:
            if raw_msg:
                return message_from_bytes(raw_msg)
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    return None


async def poll_imap_for_verification_code(
    *,
    config: Imap2925Config,
    expected_email: str,
    keywords: list[str],
    blocked_codes: set[str],
    logInfo: Optional[LogFn] = None,
    logWarn: Optional[LogFn] = None,
) -> Optional[str]:
    """
    功能目的：
        轮询 IMAP 收件箱，按“收件人邮箱严格匹配 expected_email”提取验证码。

    返回：
        验证码字符串（通常 6 位）或 None（超时/失败）。
    """

    info = logInfo or (lambda _m: None)
    warn = logWarn or (lambda _m: None)

    expected = str(expected_email or "").strip().lower()
    if not expected or "@" not in expected:
        warn("IMAP 取码：expectedEmail 为空或格式不正确，跳过 IMAP。")
        return None
    if not config.is_configured():
        warn("IMAP 取码：IMAP 账号/密码未配置，跳过 IMAP。")
        return None

    def _env_bool(name: str, default: bool) -> bool:
        raw = str(os.getenv(name, "1" if default else "0")).strip().lower()
        return raw not in ("0", "false", "no", "off", "")

    def _env_int(name: str, default: int, min_value: int, max_value: int) -> int:
        try:
            raw = int(str(os.getenv(name, str(default)) or str(default)).strip())
        except Exception:
            raw = int(default)
        return max(int(min_value), min(int(max_value), int(raw)))

    base_latest_n = max(1, int(getattr(config, "latest_n", 10) or 10))
    dynamic_expand_enabled = _env_bool("AIO_IMAP_DYNAMIC_LATEST_N", True)
    latest_n_cap = _env_int(
        "AIO_IMAP_LATEST_N_CAP",
        500,
        min_value=base_latest_n,
        max_value=5000,
    )
    expand_trigger_rounds = _env_int(
        "AIO_IMAP_EXPAND_TRIGGER_ROUNDS",
        2,
        min_value=1,
        max_value=50,
    )
    reset_seen_every_rounds = _env_int(
        "AIO_IMAP_RESET_SEEN_EVERY_ROUNDS",
        3,
        min_value=0,
        max_value=100,
    )
    scan_newest_first = bool(getattr(config, "scan_newest_first", False))
    stop_on_not_before_boundary = bool(getattr(config, "stop_on_not_before_boundary", False))

    deadline = time.time() + float(config.poll_timeout_seconds)
    poll_interval = max(0.5, float(config.poll_interval_seconds))
    seen_uids: set[str] = set()
    warned_missing_ts = False
    current_latest_n = int(base_latest_n)
    consecutive_heavy_seen_miss_rounds = 0
    round_index = 0

    not_before_ts = float(getattr(config, "not_before_ts", 0.0) or 0.0)
    info(
        "IMAP 取码：开始轮询（不会输出邮件内容）。"
        f" host={str(config.host)}:{int(config.port)}, folder={str(config.folder)}, latest_n={int(current_latest_n)}, "
        f"expected={expected}, not_before_ts={not_before_ts if not_before_ts > 0 else 'disabled'}, "
        f"scan_order={'newest_first' if scan_newest_first else 'oldest_first'}, "
        f"stop_on_not_before_boundary={'on' if stop_on_not_before_boundary else 'off'}, "
        f"dynamic_expand={'on' if dynamic_expand_enabled else 'off'}, "
        f"latest_n_cap={latest_n_cap}, expand_trigger_rounds={expand_trigger_rounds}, "
        f"reset_seen_every_rounds={reset_seen_every_rounds if reset_seen_every_rounds > 0 else 'disabled'}"
    )

    while time.time() < deadline:
        round_index += 1
        try:
            if reset_seen_every_rounds > 0 and round_index > 1 and ((round_index - 1) % reset_seen_every_rounds == 0):
                seen_uids.clear()
                info(
                    "IMAP 取码：触发定期重扫，已清空 UID 去重缓存。"
                    f"（轮次={round_index}, reset_every={reset_seen_every_rounds}）"
                )

            fetch_cfg = config if current_latest_n == base_latest_n else dataclasses.replace(config, latest_n=current_latest_n)
            info("IMAP 取码：步骤 1/4 拉取最新邮件（SELECT + FETCH 最近 N 封）...")
            items = await asyncio.to_thread(_fetch_latest_uid_messages, fetch_cfg)
            # 最新优先时按邮件时间排，避免别名/转发邮箱里 UID 顺序和到达时间不一致时误触发时间边界。
            try:
                if scan_newest_first:
                    items.sort(
                        key=lambda x: (
                            float(x[1] or 0.0),
                            int(x[0]),
                        ),
                        reverse=True,
                    )
                else:
                    items.sort(key=lambda x: int(x[0]))
            except Exception:
                pass
            info(f"IMAP 取码：步骤 2/4 本轮获取到 {len(items)} 封（latest_n={current_latest_n}）。")

            stats_total = 0
            stats_seen = 0
            stats_skipped_no_ts = 0
            stats_skipped_time = 0
            stats_skipped_rcpt = 0
            stats_skipped_blocked = 0
            stats_skipped_no_code = 0

            for uid, received_ts, msg in items:
                stats_total += 1
                if uid in seen_uids:
                    stats_seen += 1
                    continue
                seen_uids.add(uid)

                # 仅匹配“任务开始后”的邮件，避免历史验证码误命中
                if not_before_ts > 0:
                    if not received_ts:
                        if not warned_missing_ts:
                            warned_missing_ts = True
                            warn("IMAP 取码：无法解析邮件时间戳（INTERNALDATE/Date），为避免误匹配将跳过该类邮件。")
                        stats_skipped_no_ts += 1
                        continue
                    if float(received_ts) <= not_before_ts:
                        stats_skipped_time += 1
                        if scan_newest_first and stop_on_not_before_boundary:
                            info("IMAP 取码：已触达 not_before 时间边界，提前结束本轮旧邮件扫描。")
                            break
                        continue

                recipients = _collect_recipient_emails(msg)
                if expected not in recipients:
                    stats_skipped_rcpt += 1
                    continue

                info(f"IMAP 取码：步骤 3/4 命中目标收件人（uid={uid}），开始拉取正文并提取验证码...")
                full_msg = await asyncio.to_thread(_fetch_uid_full_message, fetch_cfg, uid)
                if full_msg is not None:
                    msg = full_msg
                subject = _decode_mime_words(str(msg.get("Subject", "")))
                body = _get_text_body(msg).replace("\r", "").strip()
                text = f"{subject}\n{body}".strip()
                code = extractVerificationCode(text, keywords=keywords, blockedCodes=blocked_codes)
                if code:
                    if code in blocked_codes:
                        stats_skipped_blocked += 1
                        continue
                    info(f"IMAP 取码：步骤 4/4 已提取到验证码（uid={uid}）。")
                    return code
                stats_skipped_no_code += 1
            info(
                "IMAP 取码：本轮未命中"
                f"（总={stats_total}, 已读/去重={stats_seen}, 时间戳过滤={stats_skipped_time},"
                f" 无时间戳={stats_skipped_no_ts}, 收件人不匹配={stats_skipped_rcpt},"
                f" 无验证码关键词={stats_skipped_no_code}, 被去重验证码={stats_skipped_blocked}）。"
            )
            heavy_seen = bool(
                (stats_total > 0)
                and (
                    (stats_seen >= stats_total)
                    or ((float(stats_seen) / float(stats_total)) >= 0.8)
                )
            )
            if stats_total > 0 and stats_seen >= stats_total:
                info(
                    "IMAP 取码提示：最近窗口内邮件均已处理；"
                    "若你确认有目标邮件，请增大 IMAP latest_n 或降低并发窗口后重试。"
                )

            if heavy_seen:
                consecutive_heavy_seen_miss_rounds += 1
            else:
                consecutive_heavy_seen_miss_rounds = 0

            if (
                dynamic_expand_enabled
                and heavy_seen
                and (consecutive_heavy_seen_miss_rounds >= expand_trigger_rounds)
                and (current_latest_n < latest_n_cap)
            ):
                next_latest_n = min(latest_n_cap, max(current_latest_n * 2, current_latest_n + 20))
                if next_latest_n > current_latest_n:
                    prev_latest_n = current_latest_n
                    current_latest_n = int(next_latest_n)
                    seen_uids.clear()
                    consecutive_heavy_seen_miss_rounds = 0
                    info(
                        "IMAP 取码：触发动态扩窗，已清空 UID 去重缓存并重扫。"
                        f"（latest_n: {prev_latest_n} -> {current_latest_n}, "
                        f"trigger_rounds={expand_trigger_rounds}）"
                    )
        except Exception as e:
            # 注意：不输出可能包含敏感信息的长堆栈；只输出简短原因
            warn(f"IMAP 取码异常（将重试）：{type(e).__name__}: {e}")

        await asyncio.sleep(poll_interval)

    warn("IMAP 取码：超时未获取到验证码。")
    return None


def scan_imap_message_metadata(
    *,
    config: Imap2925Config,
    subject_predicate: Optional[Callable[[str], bool]] = None,
) -> list[ImapMailMetadata]:
    """
    功能目的：
        扫描最近邮件的元数据，避免返回正文，供业务层做主题/收件人识别。
    """

    if not config.is_configured():
        return []

    items = _fetch_latest_uid_messages(config)
    out: list[ImapMailMetadata] = []
    for uid, received_ts, msg in items:
        subject = _decode_mime_words(str(msg.get("Subject", "") or "")).strip()
        if callable(subject_predicate) and (not subject_predicate(subject)):
            continue
        recipient_emails = tuple(sorted(_collect_recipient_emails(msg)))
        received_at = ""
        if float(received_ts or 0.0) > 0:
            try:
                received_at = datetime.datetime.fromtimestamp(
                    float(received_ts),
                    tz=datetime.timezone.utc,
                ).isoformat()
            except Exception:
                received_at = ""
        out.append(
            ImapMailMetadata(
                uid=str(uid or ""),
                received_at=received_at,
                subject=subject,
                recipient_emails=recipient_emails,
            )
        )
    return out


def scan_imap_access_deactivated_messages(
    *,
    config: Imap2925Config,
    candidate_emails: set[str] | None = None,
) -> dict[str, ImapMailMetadata]:
    """
    功能目的：
        扫描“OpenAI - Access Deactivated[...]”邮件，并按收件人邮箱建立映射。
    """

    normalized_candidates = {
        str(item or "").strip().lower()
        for item in (candidate_emails or set())
        if str(item or "").strip()
    }

    def _subject_matches(subject: str) -> bool:
        text = str(subject or "").strip().lower()
        return text.startswith("openai - access deactivated[")

    hits: dict[str, ImapMailMetadata] = {}
    for item in scan_imap_message_metadata(config=config, subject_predicate=_subject_matches):
        matched_emails = normalized_candidates.intersection(item.recipient_emails) if normalized_candidates else set(item.recipient_emails)
        if not matched_emails:
            continue
        for email in matched_emails:
            current = hits.get(email)
            if current is None or str(item.received_at or "") >= str(current.received_at or ""):
                hits[email] = item
    return hits
