"""代理池 - 从数据库读取代理，支持轮询和按区域选取"""

from typing import Optional
from sqlmodel import Session, select
from .db import ProxyModel, engine
from .proxy_utils import build_requests_proxy_config
import time, threading, random
from datetime import datetime, timezone


class ProxyPool:
    def __init__(self):
        self._index = 0
        self._lock = threading.Lock()
        self.last_check_result = None

    def get_next(self, region: str = "") -> Optional[str]:
        """加权轮询取一个可用代理，在高成功率代理间轮换"""
        with Session(engine) as s:
            q = select(ProxyModel).where(ProxyModel.is_active == True)
            if region:
                q = q.where(ProxyModel.region == region)
            proxies = s.exec(q).all()
            if not proxies:
                return None
            proxies.sort(
                key=lambda p: p.success_count / max(p.success_count + p.fail_count, 1),
                reverse=True,
            )
            with self._lock:
                idx = self._index % len(proxies)
                self._index += 1
            return proxies[idx].url

    def report_success(self, url: str) -> None:
        with Session(engine) as s:
            p = s.exec(select(ProxyModel).where(ProxyModel.url == url)).first()
            if p:
                p.success_count += 1
                p.last_checked = datetime.now(timezone.utc)
                s.add(p)
                s.commit()

    def report_fail(self, url: str) -> None:
        with Session(engine) as s:
            p = s.exec(select(ProxyModel).where(ProxyModel.url == url)).first()
            if p:
                p.fail_count += 1
                p.last_checked = datetime.now(timezone.utc)
                # 连续失败超过10次自动禁用
                if p.fail_count > 0 and p.success_count == 0 and p.fail_count >= 5:
                    p.is_active = False
                s.add(p)
                s.commit()

    def check_all(self, test_chatgpt: bool = False) -> dict:
        """检测所有代理可用性（并发，10线程）"""
        import requests
        import re
        from concurrent.futures import ThreadPoolExecutor, as_completed

        with Session(engine) as s:
            proxies = s.exec(select(ProxyModel)).all()
        results = {"ok": 0, "fail": 0, "chatgpt_ok": 0, "chatgpt_fail": 0, "regions_updated": 0}

        def _check_one(proxy_model):
            proxy_cfg = build_requests_proxy_config(proxy_model.url)
            region = ""
            alive = False
            chatgpt_ok = False
            try:
                r = requests.get("https://cloudflare.com/cdn-cgi/trace", proxies=proxy_cfg, timeout=8)
                if r.status_code == 200:
                    alive = True
                    m = re.search(r"loc=([A-Z]+)", r.text)
                    if m:
                        region = m.group(1)
            except Exception:
                pass
            if test_chatgpt:
                try:
                    r = requests.get("https://chatgpt.com", proxies=proxy_cfg, timeout=12)
                    chatgpt_ok = r.status_code == 200
                except Exception:
                    pass
            return proxy_model, alive, region, chatgpt_ok

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(_check_one, p): p for p in proxies}
            for future in as_completed(futures):
                try:
                    pm, alive, region, chatgpt_ok = future.result()
                    if alive:
                        self.report_success(pm.url)
                        results["ok"] += 1
                    else:
                        self.report_fail(pm.url)
                        results["fail"] += 1
                    if region and region != pm.region:
                        with Session(engine) as s2:
                            obj = s2.get(ProxyModel, pm.id)
                            if obj:
                                obj.region = region
                                s2.add(obj)
                                s2.commit()
                        results["regions_updated"] += 1
                    if test_chatgpt:
                        if chatgpt_ok:
                            results["chatgpt_ok"] += 1
                        else:
                            results["chatgpt_fail"] += 1
                except Exception:
                    results["fail"] += 1

        self.last_check_result = results
        return results


proxy_pool = ProxyPool()
