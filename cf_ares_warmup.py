#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

CF_COOKIE_NAMES = {"cf_clearance", "__cf_bm", "__cflb", "_cfuvid"}
DIRECT_SELENIUMBASE_ENGINES = {
    "seleniumbase",
    "seleniumbase_direct",
    "seleniumbase_uc",
    "sb",
    "sb_uc",
}
BLOCK_MARKERS = (
    "just a moment",
    "enable javascript and cookies to continue",
    "challenge-error-text",
    "cf-challenge",
    "cf-browser-verification",
    "checking if the site connection is secure",
)


def mask_proxy(value: str) -> str:
    return re.sub(r"((?:https?|socks5h?|socks)://)[^:\s/@]+:[^@\s/]+@", r"\1[AUTH]@", str(value or ""), flags=re.I)


def mask_email(value: str) -> str:
    return re.sub(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+",
        lambda m: (m.group(0).split("@", 1)[0][:2] + "***@" + m.group(0).split("@", 1)[1]),
        str(value or ""),
    )


def redact(value: Any) -> str:
    return mask_email(mask_proxy(str(value or "")))


def read_json(path: str | Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}


def write_json(path: str | Path, payload: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def find_chrome() -> str:
    for raw in [
        os.getenv("CHROME_BIN"),
        "/ms-playwright/chromium-1228/chrome-linux64/chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]:
        if raw and Path(raw).exists():
            return str(raw)
    for path in Path("/ms-playwright").glob("chromium-*/chrome-linux*/chrome"):
        if path.exists():
            return str(path)
    return ""


def chrome_major_version(chrome_path: str) -> int:
    if not chrome_path:
        return 0
    try:
        proc = subprocess.run(
            [chrome_path, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8,
        )
        text = f"{proc.stdout or ''} {proc.stderr or ''}"
        match = re.search(r"\b(\d{2,3})\.", text)
        return int(match.group(1)) if match else 0
    except Exception:
        return 0


def probe_ip(proxy: str) -> tuple[str, str]:
    proxy = str(proxy or "").strip()
    args = ["curl", "-fsS", "--max-time", "15"]
    if proxy:
        args += ["-x", proxy]
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            proc = subprocess.run(args + [url], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            out = (proc.stdout or "").strip()
            if proc.returncode == 0 and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", out):
                return out, url
            err = (proc.stderr or out or f"curl_rc={proc.returncode}").strip().replace("\n", " ")[:200]
        except Exception as error:
            err = str(error)[:200]
    return "", err or "probe_failed"


def domain_matches(cookie_domain: str, host: str) -> bool:
    cd = str(cookie_domain or "").lstrip(".").lower()
    host = str(host or "").lower()
    return bool(cd and (host == cd or host.endswith("." + cd)))


def playwright_cookie_to_selenium(row: dict[str, Any]) -> dict[str, Any] | None:
    name = str(row.get("name") or "").strip()
    value = str(row.get("value") or "")
    if not name:
        return None
    out: dict[str, Any] = {
        "name": name,
        "value": value,
        "path": str(row.get("path") or "/") or "/",
        "secure": bool(row.get("secure", True)),
        "httpOnly": bool(row.get("httpOnly", False)),
    }
    domain = str(row.get("domain") or "").strip()
    if domain:
        out["domain"] = domain
    try:
        expires = float(row.get("expires") or 0)
        if expires and expires > 0:
            out["expiry"] = int(expires)
    except Exception:
        pass
    same_site = str(row.get("sameSite") or "").strip()
    if same_site in {"Strict", "Lax", "None"}:
        out["sameSite"] = same_site
    return out


def inject_storage_cookies(driver: Any, storage_state_path: str, host: str) -> int:
    state = read_json(storage_state_path)
    rows = state.get("cookies") if isinstance(state, dict) else []
    if not isinstance(rows, list):
        return 0
    count = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        if not domain_matches(str(row.get("domain") or ""), host):
            continue
        cookie = playwright_cookie_to_selenium(row)
        if not cookie:
            continue
        try:
            driver.add_cookie(cookie)
            count += 1
        except Exception:
            # Selenium 对 SameSite/expiry/domain 较挑剔，失败时删减字段再试一次。
            fallback = {k: v for k, v in cookie.items() if k in {"name", "value", "path", "secure", "httpOnly"}}
            try:
                driver.add_cookie(fallback)
                count += 1
            except Exception:
                pass
    return count


def selenium_cookie_to_playwright(row: dict[str, Any], fallback_domain: str = ".chatgpt.com") -> dict[str, Any] | None:
    name = str(row.get("name") or "").strip()
    value = str(row.get("value") or "")
    if not name:
        return None
    domain = str(row.get("domain") or fallback_domain or ".chatgpt.com").strip() or ".chatgpt.com"
    if domain == "chatgpt.com":
        domain = ".chatgpt.com"
    try:
        expires = int(row.get("expiry") or row.get("expires") or -1)
    except Exception:
        expires = -1
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "path": str(row.get("path") or "/") or "/",
        "expires": expires if expires > 0 else -1,
        "httpOnly": bool(row.get("httpOnly", False)),
        "secure": bool(row.get("secure", True)),
        "sameSite": str(row.get("sameSite") or "Lax") if str(row.get("sameSite") or "") in {"Strict", "Lax", "None"} else "Lax",
    }


def merge_cf_cookies_into_storage(input_path: str, output_path: str, cookies: list[dict[str, Any]]) -> dict[str, Any]:
    state = read_json(input_path)
    if not isinstance(state, dict):
        state = {"cookies": [], "origins": []}
    rows = [dict(row) for row in (state.get("cookies") or []) if isinstance(row, dict)]
    index = {
        (str(row.get("name") or ""), str(row.get("domain") or ""), str(row.get("path") or "/")): i
        for i, row in enumerate(rows)
    }
    merged_names: list[str] = []
    for raw in cookies:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "")
        if name not in CF_COOKIE_NAMES:
            continue
        converted = selenium_cookie_to_playwright(raw)
        if not converted:
            continue
        key = (converted["name"], converted["domain"], converted["path"])
        if key in index:
            rows[index[key]] = converted
        else:
            index[key] = len(rows)
            rows.append(converted)
        merged_names.append(name)
    state["cookies"] = rows
    state.setdefault("origins", state.get("origins") or [])
    state["_pplus_cf_ares_warmup"] = {
        "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mergedCookieNames": sorted(set(merged_names)),
    }
    write_json(output_path, state)
    return {"mergedCookieNames": sorted(set(merged_names)), "cookieCount": len(rows)}


def load_cf_ares(extra_path: str = ""):
    if extra_path:
        sys.path.insert(0, extra_path)
    env_path = os.getenv("PPLUS_CF_ARES_PATH", "").strip()
    if env_path:
        sys.path.insert(0, env_path)
    from cf_ares import AresClient  # type: ignore
    return AresClient


def page_looks_blocked(text: str) -> bool:
    low = str(text or "").lower()
    return any(marker in low for marker in BLOCK_MARKERS)


def wait_for_cloudflare_direct(driver: Any, timeout: int) -> bool:
    deadline = time.time() + max(10, int(timeout or 30))
    while time.time() < deadline:
        title = ""
        page_source = ""
        try:
            title = str(driver.title or "")
        except Exception:
            pass
        try:
            page_source = str(driver.page_source or "")
        except Exception:
            pass
        if title and "just a moment" not in title.lower() and not page_looks_blocked(page_source):
            return True
        if page_source and not page_looks_blocked(page_source):
            return True
        time.sleep(1)
    return False


def start_seleniumbase_driver(args: argparse.Namespace, *, chrome_path: str, headless: bool):
    """兼容 CF-Ares 当前依赖栈的 SeleniumBase 后备引擎。

    CF-Ares v0.1.2 的 PyPI wheel 漏打包 subpackages；GitHub 源码版又会向
    SeleniumBase.Driver 传已废弃的 user_agent 参数。这里仍然复用它的依赖栈，
    但用当前 SeleniumBase 的 Driver(...) 参数启动浏览器，保证 POC 能落地。
    """
    from seleniumbase import Driver  # type: ignore

    engine = str(args.engine or "").strip().lower()
    use_uc = engine in {"seleniumbase_uc", "sb_uc"}
    major = chrome_major_version(chrome_path)
    base_kwargs: dict[str, Any] = {
        "browser": "chrome",
        "headless": bool(headless),
        "no_sandbox": True,
        "disable_gpu": True,
        "block_images": False,
        "do_not_track": True,
    }
    if args.proxy:
        base_kwargs["proxy"] = args.proxy
    if chrome_path:
        base_kwargs["binary_location"] = chrome_path
    if use_uc:
        base_kwargs["uc"] = True
        base_kwargs["uc_subprocess"] = True
    if major:
        base_kwargs["driver_version"] = str(major)

    try:
        return Driver(**base_kwargs)
    except Exception:
        # 有些 SeleniumBase 版本不接受 driver_version，删掉后再试。
        if "driver_version" in base_kwargs:
            fallback = dict(base_kwargs)
            fallback.pop("driver_version", None)
            return Driver(**fallback)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="https://chatgpt.com/")
    parser.add_argument("--proxy", default="")
    parser.add_argument("--input-storage-state", default="")
    parser.add_argument("--output-storage-state", default="")
    parser.add_argument("--result-path", required=True)
    parser.add_argument("--engine", default=os.getenv("PPLUS_CF_ARES_ENGINE", "seleniumbase_uc"))
    parser.add_argument("--timeout", type=int, default=int(os.getenv("PPLUS_CF_ARES_TIMEOUT", "75") or "75"))
    parser.add_argument("--dwell-seconds", type=float, default=float(os.getenv("PPLUS_CF_ARES_DWELL_SECONDS", "8") or "8"))
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--cf-ares-path", default="")
    args = parser.parse_args()

    result: dict[str, Any] = {
        "success": False,
        "url": args.url,
        "proxyEnabled": bool(args.proxy),
        "proxy": mask_proxy(args.proxy),
        "engine": args.engine,
        "inputStorageStatePath": args.input_storage_state,
        "outputStorageStatePath": args.output_storage_state,
        "chromePath": "",
        "exitIp": "",
        "exitIpSource": "",
        "cookieNames": [],
        "cfCookieNames": [],
        "mergedCookieNames": [],
        "challengeStillVisible": False,
        "currentUrl": "",
        "title": "",
        "userAgent": "",
        "error": "",
        "savedAt": "",
    }
    client = None
    direct_driver = None
    try:
        ip, ip_src = probe_ip(args.proxy)
        result["exitIp"] = ip
        result["exitIpSource"] = ip_src
        print(f"[CF-Ares] proxy exit_ip={ip or 'UNKNOWN'} src={redact(ip_src)}", flush=True)

        chrome_path = find_chrome()
        result["chromePath"] = chrome_path
        if args.headful:
            headless = False
        elif args.headless:
            headless = True
        else:
            # 有 Xvfb/GUI 时优先 headful；否则自动 headless。
            if not os.getenv("DISPLAY") and os.getenv("BROWSER_VIEW_DISPLAY"):
                os.environ["DISPLAY"] = os.getenv("BROWSER_VIEW_DISPLAY", "")
            headless = not bool(os.getenv("DISPLAY"))
        print(f"[CF-Ares] starting engine={args.engine} headless={headless} chrome={chrome_path or 'auto'}", flush=True)

        engine_name = str(args.engine or "").strip().lower()
        if engine_name in DIRECT_SELENIUMBASE_ENGINES:
            print("[CF-Ares] using SeleniumBase compatibility path", flush=True)
            driver = start_seleniumbase_driver(args, chrome_path=chrome_path, headless=headless)
            direct_driver = driver
        else:
            AresClient = load_cf_ares(args.cf_ares_path)
            client = AresClient(
                browser_engine=args.engine,
                headless=headless,
                proxy=args.proxy or None,
                timeout=max(30, int(args.timeout or 75)),
                max_retries=1,
                debug=True,
                chrome_path=chrome_path or None,
            )
            client._initialize()  # noqa: SLF001 - POC：需要先拿 browser engine 以便注入 Playwright cookies。
            client._init_browser_engine()  # noqa: SLF001
            engine = client._browser_engine  # noqa: SLF001
            if not engine or not getattr(engine, "driver", None):
                raise RuntimeError("cf_ares_browser_engine_not_ready")
            driver = engine.driver
        host = "chatgpt.com"
        try:
            from urllib.parse import urlsplit
            host = urlsplit(args.url).hostname or host
        except Exception:
            pass

        injected = 0
        inject_before_open = str(os.getenv("PPLUS_CF_ARES_INJECT_STORAGE_BEFORE_OPEN", "0") or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if inject_before_open and args.input_storage_state and Path(args.input_storage_state).exists():
            print("[CF-Ares] opening origin before cookie injection", flush=True)
            driver.get(f"https://{host}/")
            time.sleep(2)
            injected = inject_storage_cookies(driver, args.input_storage_state, host)
            print(f"[CF-Ares] injected_playwright_cookies={injected}", flush=True)
        elif args.input_storage_state and Path(args.input_storage_state).exists():
            print("[CF-Ares] using clean browser profile for CF clearance warmup; login storage will only receive merged CF cookies", flush=True)
        result["injectedCookieCount"] = injected

        driver.get(args.url)
        try:
            if engine_name in DIRECT_SELENIUMBASE_ENGINES:
                if not wait_for_cloudflare_direct(driver, int(args.timeout or 75)):
                    result["waitError"] = "direct_wait_timeout"
            else:
                engine.wait_for_cloudflare()
        except Exception as wait_error:
            print(f"[CF-Ares] wait_for_cloudflare: {redact(wait_error)}", flush=True)
            result["waitError"] = str(wait_error)[:300]
        if args.dwell_seconds > 0:
            time.sleep(float(args.dwell_seconds))

        page_source = ""
        try:
            page_source = str(driver.page_source or "")
        except Exception:
            pass
        result["challengeStillVisible"] = page_looks_blocked(page_source)
        result["currentUrl"] = str(getattr(driver, "current_url", "") or "")
        try:
            result["title"] = str(driver.title or "")
        except Exception:
            result["title"] = ""
        try:
            result["userAgent"] = str(driver.execute_script("return navigator.userAgent") or "")
        except Exception:
            result["userAgent"] = ""
        try:
            cookies = list(driver.get_cookies() or [])
        except Exception:
            cookies = []
        names = sorted({str(row.get("name") or "") for row in cookies if isinstance(row, dict) and row.get("name")})
        cf_names = sorted({name for name in names if name in CF_COOKIE_NAMES})
        result["cookieNames"] = names
        result["cfCookieNames"] = cf_names
        print(
            f"[CF-Ares] current_url={redact(result['currentUrl'])} title={redact(result['title'])} "
            f"cf_cookies={','.join(cf_names) or '-'} blocked={result['challengeStillVisible']}",
            flush=True,
        )

        if args.input_storage_state and args.output_storage_state:
            merge = merge_cf_cookies_into_storage(args.input_storage_state, args.output_storage_state, cookies)
            result.update(merge)
            print(f"[CF-Ares] merged_cf_cookies={','.join(result.get('mergedCookieNames') or []) or '-'}", flush=True)

        require_clearance = str(os.getenv("PPLUS_CF_ARES_REQUIRE_CLEARANCE", "1") or "").strip().lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        clearance_ok = (not require_clearance) or ("cf_clearance" in cf_names)
        result["success"] = bool(cf_names) and clearance_ok and not bool(result["challengeStillVisible"])
        if not cf_names:
            result["error"] = "cf_cookies_not_observed"
        elif not clearance_ok:
            result["error"] = "cf_clearance_not_observed"
        elif result["challengeStillVisible"]:
            result["error"] = "challenge_still_visible"
    except Exception as error:
        result["error"] = str(error)
        print(f"[CF-Ares] ERROR={redact(error)}", flush=True)
    finally:
        result["savedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_json(args.result_path, result)
        try:
            if client is not None:
                client.close()
        except Exception:
            pass
        try:
            if direct_driver is not None:
                direct_driver.quit()
        except Exception:
            pass
        public = dict(result)
        public.pop("proxy", None)
        print("__CF_ARES_WARMUP_RESULT__" + json.dumps(public, ensure_ascii=False), flush=True)
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
