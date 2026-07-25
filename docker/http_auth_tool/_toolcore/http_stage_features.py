from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import random
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional


_CURRENT_CONTEXT: contextvars.ContextVar["HttpStageFeatureContext | None"] = contextvars.ContextVar(
    "http_stage_feature_context",
    default=None,
)


_GPU_POOL_WIN: tuple[tuple[str, str], ...] = (
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1050 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 6GB Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1080 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 2060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 5700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics 530 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
)
_GPU_POOL_MAC: tuple[tuple[str, str], ...] = (
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M1, OpenGL 4.1)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M1 Pro, OpenGL 4.1)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M2, OpenGL 4.1)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M3, OpenGL 4.1)"),
    ("Google Inc. (Apple)", "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris Plus Graphics, OpenGL 4.1)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon Pro 5500M, OpenGL 4.1)"),
)
_GPU_POOL_LINUX: tuple[tuple[str, str], ...] = (
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060, OpenGL 4.5)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080, OpenGL 4.5)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 580, OpenGL 4.5)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT, OpenGL 4.5)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630, OpenGL 4.5)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris Xe Graphics, OpenGL 4.5)"),
)
_GPU_MAP: dict[str, tuple[tuple[str, str], ...]] = {"win": _GPU_POOL_WIN, "mac": _GPU_POOL_MAC, "linux": _GPU_POOL_LINUX}

# 硬件联动约束（参考 X7）：memory↔cores↔screen↔pixel_ratio 保持合理
_HW_PROFILES: tuple[dict, ...] = (
    {"memory": (4,), "cores": (2, 4), "screens": ((1366, 768, 1366, 728), (1280, 720, 1280, 680), (1536, 864, 1536, 824)), "pixel_ratios": (1,)},
    {"memory": (8,), "cores": (4, 6, 8), "screens": ((1920, 1080, 1920, 1040), (1536, 864, 1536, 824), (1440, 900, 1440, 860), (1600, 900, 1600, 860)), "pixel_ratios": (1, 1.25)},
    {"memory": (16,), "cores": (6, 8, 12), "screens": ((1920, 1080, 1920, 1040), (1920, 1200, 1920, 1160), (2560, 1440, 2560, 1400), (1680, 1050, 1680, 1010)), "pixel_ratios": (1, 1.25, 1.5)},
    {"memory": (32,), "cores": (8, 12, 16), "screens": ((2560, 1440, 2560, 1400), (2560, 1600, 2560, 1560), (3840, 2160, 3840, 2120), (1920, 1080, 1920, 1040)), "pixel_ratios": (1, 1.5, 2)},
)

# 时区↔语言关联（只用英语区，避免时区和语言矛盾被检测）
_TZ_LANG_MAP: dict[str, tuple[str, str]] = {
    "America/New_York": ("en-US", "en-US,en;q=0.9"),
    "America/Chicago": ("en-US", "en-US,en;q=0.9"),
    "America/Denver": ("en-US", "en-US,en;q=0.9"),
    "America/Los_Angeles": ("en-US", "en-US,en;q=0.9"),
    "America/Toronto": ("en-CA", "en-CA,en-US;q=0.9,en;q=0.8"),
    "America/Vancouver": ("en-CA", "en-CA,en-US;q=0.9,en;q=0.8"),
    "Europe/London": ("en-GB", "en-GB,en-US;q=0.9,en;q=0.8"),
    "Europe/Dublin": ("en-IE", "en-IE,en-GB;q=0.9,en;q=0.8"),
    "Asia/Singapore": ("en-SG", "en-SG,en-US;q=0.9,en;q=0.8"),
    "Australia/Sydney": ("en-AU", "en-AU,en-US;q=0.9,en;q=0.8"),
    "Australia/Melbourne": ("en-AU", "en-AU,en-US;q=0.9,en;q=0.8"),
    "Pacific/Auckland": ("en-NZ", "en-NZ,en-US;q=0.9,en;q=0.8"),
}
_TIMEZONES: tuple[str, ...] = tuple(_TZ_LANG_MAP.keys())

_SCREEN_POOL: tuple[tuple[int, int, int, int, int], ...] = (
    (1920, 1080, 1920, 1040, 24),
    (1920, 1200, 1920, 1160, 24),
    (1536, 864, 1536, 824, 24),
    (1366, 768, 1366, 728, 24),
    (2560, 1440, 2560, 1400, 24),
    (1440, 900, 1440, 860, 24),
    (1680, 1050, 1680, 1010, 24),
    (2560, 1600, 2560, 1560, 30),
    (1280, 720, 1280, 680, 24),
    (3840, 2160, 3840, 2120, 24),
    (1600, 900, 1600, 860, 24),
    (2880, 1800, 2880, 1760, 30),
)
_CHROME_MAJORS: tuple[str, ...] = ("131", "132", "133", "134", "135", "136", "137", "138", "139", "140", "141", "142", "143", "144", "145", "146")
_LSUBID_PREFIXES: tuple[str, ...] = ("X10", "X19", "X42", "X55", "X73", "X81", "X96")

_FIRST_NAMES: tuple[str, ...] = (
    "James", "Robert", "Michael", "David", "William", "Richard", "Joseph", "Thomas",
    "Daniel", "Matthew", "Andrew", "Joshua", "Christopher", "Anthony", "Kevin",
    "Emily", "Sarah", "Jessica", "Ashley", "Amanda", "Stephanie", "Jennifer", "Elizabeth",
    "Lauren", "Rachel", "Hannah", "Megan", "Samantha", "Katherine", "Nicole",
    "Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Quinn", "Avery",
)

_LAST_NAMES: tuple[str, ...] = (
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
    "Rodriguez", "Martinez", "Anderson", "Taylor", "Thomas", "Moore", "Jackson",
    "Martin", "Lee", "Thompson", "White", "Harris", "Clark", "Lewis", "Robinson",
    "Walker", "Young", "Allen", "King", "Wright", "Scott", "Hill", "Green", "Adams",
    "Baker", "Nelson", "Carter", "Mitchell", "Roberts", "Turner", "Phillips", "Campbell",
)

_NICKNAMES: dict[str, tuple[str, ...]] = {
    "Michael": ("Mike", "Mikey"), "William": ("Will", "Bill"),
    "Robert": ("Rob", "Bob"), "Richard": ("Rick", "Rich"),
    "Joseph": ("Joe", "Joey"), "Thomas": ("Tom", "Tommy"),
    "Christopher": ("Chris",), "Daniel": ("Dan", "Danny"),
    "Matthew": ("Matt",), "Anthony": ("Tony",),
    "Jennifer": ("Jen", "Jenny"), "Elizabeth": ("Liz", "Beth"),
    "Katherine": ("Kate", "Katie"), "Jessica": ("Jess",),
    "Samantha": ("Sam",), "Stephanie": ("Steph",),
    "Nicholas": ("Nick",), "Benjamin": ("Ben",),
    "Alexander": ("Alex",), "Timothy": ("Tim",),
}


def _generate_name(rng: random.Random) -> str:
    """参考 X7：15% 昵称、18% 中间名，让名字分布更自然"""
    first = rng.choice(_FIRST_NAMES)
    last = rng.choice(_LAST_NAMES)
    # 15% 概率用昵称
    if rng.random() < 0.15 and first in _NICKNAMES:
        first = rng.choice(_NICKNAMES[first])
    # 18% 概率加中间名
    if rng.random() < 0.18:
        middle = rng.choice(_FIRST_NAMES)
        while middle == first:
            middle = rng.choice(_FIRST_NAMES)
        return f"{first} {middle} {last}"
    return f"{first} {last}"


def _generate_birthday(rng: random.Random) -> str:
    """参考 X7：年份偏向 1985-1998、月份按统计加权、日期 29-31 权重低"""
    years = list(range(1975, 2005))
    weights = [3 if 1985 <= y <= 1998 else (2 if 1980 <= y <= 2002 else 1) for y in years]
    year = rng.choices(years, weights=weights, k=1)[0]
    month_weights = [87, 80, 87, 85, 88, 90, 95, 97, 100, 95, 88, 87]
    month = rng.choices(range(1, 13), weights=month_weights, k=1)[0]
    max_day = 28 if month == 2 else (30 if month in (4, 6, 9, 11) else 31)
    day_weights = [10] * min(28, max_day) + ([6] * (max_day - 28) if max_day > 28 else [])
    day = rng.choices(range(1, max_day + 1), weights=day_weights, k=1)[0]
    return f"{year:04d}-{month:02d}-{day:02d}"



# 平台模板：(platform_tag, ua_template, sec_ch_ua_platform)
_PLATFORM_POOL: tuple[tuple[str, str, str], ...] = (
    ("win", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"Windows"'),
    ("win", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"Windows"'),
    ("win", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"Windows"'),
    ("mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"macOS"'),
    ("mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"macOS"'),
    ("linux", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36", '"Linux"'),
)


def _repo_root() -> Path:
    try:
        here = Path(__file__).resolve()
        toolcore_dir = here.parent
        if toolcore_dir.name != "_toolcore":
            return toolcore_dir
        direct_parent = toolcore_dir.parent
        # X9 结构：X9/_toolcore
        if (direct_parent / "register_cli.py").is_file():
            return direct_parent
        # protocal 结构：protocal/tools/http_auth_tool/_toolcore
        if direct_parent.name == "http_auth_tool" and len(direct_parent.parents) >= 2:
            return direct_parent.parents[1]
        return direct_parent
    except Exception:
        return Path.cwd()


def _safe_name(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", str(text or "").strip().lower()) or "unknown"


def _profile_path(email: str, flow: str) -> Path:
    root = _repo_root() / "tmp" / "http_stage_features"
    root.mkdir(parents=True, exist_ok=True)
    return root / f"{_safe_name(flow)}_{_safe_name(email)}.json"


def _seeded_rng(email: str, flow: str, salt: str = "") -> random.Random:
    seed_bytes = hashlib.sha256(f"{flow}|{email}|{salt}".encode("utf-8", errors="ignore")).digest()
    return random.Random(int.from_bytes(seed_bytes[:8], "big"))


def _new_lsubid(prefix: str) -> str:
    return f"{prefix}-{secrets.randbelow(10_000_000):07d}-{secrets.randbelow(10_000_000):07d}:{int(time.time())}"


def _new_profile(email: str, flow: str) -> dict[str, Any]:
    rng = _seeded_rng(email, flow, secrets.token_hex(8))
    chrome_major = rng.choice(_CHROME_MAJORS)
    platform_tag, ua_template, sec_ch_ua_platform = rng.choice(_PLATFORM_POOL)
    prefix_signin = rng.choice(_LSUBID_PREFIXES)
    prefix_profile = rng.choice(_LSUBID_PREFIXES)

    # GPU 按平台分池（X7 思路：Win 用 D3D11、Mac 用 OpenGL 4.1、Linux 用 OpenGL 4.5）
    gpu_pool = _GPU_MAP.get(platform_tag, _GPU_POOL_WIN)
    gpu_vendor, gpu_model = rng.choice(gpu_pool)

    # 硬件联动约束（X7 思路：memory↔cores↔screen↔pixel_ratio 保持合理）
    hw = rng.choice(_HW_PROFILES)
    memory = rng.choice(hw["memory"])
    cores = rng.choice(hw["cores"])
    screen_tuple = rng.choice(hw["screens"])  # (w, h, availW, availH)
    pixel_ratio = rng.choice(hw["pixel_ratios"])
    color_depth = rng.choice((24, 24, 24, 30))  # 大多数是 24

    # 时区↔语言关联（X7 思路：只用英语区，避免矛盾）
    timezone = rng.choice(_TIMEZONES)
    primary_lang, accept_language = _TZ_LANG_MAP[timezone]

    # 随机名字和生日（参考 X7 加权分布）
    full_name = _generate_name(rng)
    birth_date = _generate_birthday(rng)

    # 网络参数（X7 思路）
    rtt = rng.choice((50, 75, 100, 150, 200))
    downlink = rng.choice((1.5, 2.5, 5.0, 7.5, 10.0))

    return {
        "emailKey": str(email or "").strip().lower(),
        "flow": str(flow or "http").strip().lower() or "http",
        "createdAt": time.time(),
        "deviceId": str(uuid.uuid4()),
        "chromeMajor": chrome_major,
        "userAgent": ua_template.format(major=chrome_major),
        "secChUa": f'"Chromium";v="{chrome_major}", "Not-A.Brand";v="24", "Google Chrome";v="{chrome_major}"',
        "secChUaMobile": "?0",
        "secChUaPlatform": sec_ch_ua_platform,
        "acceptLanguage": accept_language,
        "fullName": full_name,
        "birthDate": birth_date,
        "timezone": timezone,
        "primaryLang": primary_lang,
        "gpuVendor": gpu_vendor,
        "gpuModel": gpu_model,
        "screen": {
            "width": screen_tuple[0],
            "height": screen_tuple[1],
            "availWidth": screen_tuple[2],
            "availHeight": screen_tuple[3],
            "colorDepth": color_depth,
        },
        "deviceMemory": memory,
        "hardwareConcurrency": cores,
        "devicePixelRatio": pixel_ratio,
        "networkRtt": rtt,
        "networkDownlink": downlink,
        "canvasHash": rng.randint(-2_147_000_000, 2_147_000_000),
        "math": {
            "tan": "-1.4214488238747245",
            "sin": "0.8178819121159085",
            "cos": rng.choice(("-0.5753861119575491", "-0.5765775004286854", "-0.5741861119575491")),
        },
        "lsubidSignin": _new_lsubid(prefix_signin),
        "lsubidProfile": _new_lsubid(prefix_profile),
    }


def _load_or_create_profile(email: str, flow: str) -> dict[str, Any]:
    path = _profile_path(email, flow)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        payload = {}
    if isinstance(payload, dict) and payload.get("deviceId") and payload.get("userAgent"):
        return payload
    payload = _new_profile(email, flow)
    try:
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    return payload


@dataclass
class HttpStageFeatureContext:
    email: str
    flow: str
    profile: dict[str, Any]
    stage: str = "init"
    stage_started_at: float = field(default_factory=time.monotonic)

    @property
    def device_id(self) -> str:
        return str(self.profile.get("deviceId") or "").strip()

    def set_stage(self, stage: str) -> None:
        normalized = str(stage or "").strip() or "request"
        if normalized != self.stage:
            self.stage = normalized
            self.stage_started_at = time.monotonic()

    def browser_headers(self, *, impersonate: str = "") -> dict[str, str]:
        major = str(self.profile.get("chromeMajor") or "").strip()
        matched = re.search(r"chrome(\d+)", str(impersonate or "").strip().lower())
        if matched:
            major = str(matched.group(1) or major).strip()
        ua = str(self.profile.get("userAgent") or "").strip()
        sec_ch_ua = str(self.profile.get("secChUa") or "").strip()
        if major and matched:
            ua = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{major}.0.0.0 Safari/537.36"
            )
            sec_ch_ua = f'"Chromium";v="{major}", "Not-A.Brand";v="24", "Google Chrome";v="{major}"'
        headers = {
            "user-agent": ua,
            "sec-ch-ua": sec_ch_ua,
            "sec-ch-ua-mobile": str(self.profile.get("secChUaMobile") or "?0"),
            "sec-ch-ua-platform": str(self.profile.get("secChUaPlatform") or '"Windows"'),
        }
        # accept-language 从 profile 取（每邮箱独立）
        al = str(self.profile.get("acceptLanguage") or "").strip()
        if al:
            headers["accept-language"] = al
        return headers

    def stage_summary(self) -> dict[str, Any]:
        return {
            "flow": self.flow,
            "stage": self.stage,
            "deviceIdPresent": bool(self.device_id),
            "chromeMajor": str(self.profile.get("chromeMajor") or ""),
            "canvasHash": self.profile.get("canvasHash"),
            "gpuVendor": self.profile.get("gpuVendor"),
            "screen": self.profile.get("screen") if isinstance(self.profile.get("screen"), dict) else {},
            "stageElapsedMs": int(max(0.0, time.monotonic() - self.stage_started_at) * 1000.0),
        }


@contextlib.contextmanager
def http_stage_feature_session(email: str, flow: str) -> Iterator[HttpStageFeatureContext]:
    ctx = HttpStageFeatureContext(
        email=str(email or "").strip().lower(),
        flow=str(flow or "http").strip().lower() or "http",
        profile=_load_or_create_profile(email, flow),
    )
    token = _CURRENT_CONTEXT.set(ctx)
    try:
        yield ctx
    finally:
        _CURRENT_CONTEXT.reset(token)


def current_http_stage_feature_context() -> Optional[HttpStageFeatureContext]:
    return _CURRENT_CONTEXT.get()


def activate_http_stage_feature_session(email: str, flow: str) -> HttpStageFeatureContext:
    ctx = HttpStageFeatureContext(
        email=str(email or "").strip().lower(),
        flow=str(flow or "http").strip().lower() or "http",
        profile=_load_or_create_profile(email, flow),
    )
    _CURRENT_CONTEXT.set(ctx)
    return ctx


def set_http_stage_feature_stage(stage: str) -> None:
    ctx = current_http_stage_feature_context()
    if ctx is not None:
        ctx.set_stage(stage)


def get_http_stage_browser_headers(*, impersonate: str = "") -> dict[str, str]:
    ctx = current_http_stage_feature_context()
    return ctx.browser_headers(impersonate=impersonate) if ctx is not None else {}


def get_http_stage_device_id() -> str:
    ctx = current_http_stage_feature_context()
    return ctx.device_id if ctx is not None else ""


def get_http_stage_feature_summary() -> dict[str, Any]:
    ctx = current_http_stage_feature_context()
    return ctx.stage_summary() if ctx is not None else {}
