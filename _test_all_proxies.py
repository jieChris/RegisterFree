import sys, requests, time, re
sys.path.insert(0, r'C:\Users\58499\auto_reg')
from sqlmodel import Session, select
from core.db import ProxyModel, engine
from core.proxy_utils import build_requests_proxy_config

with Session(engine) as s:
    proxies = s.exec(select(ProxyModel).where(ProxyModel.is_active == True)).all()

print("Testing %d active proxies..." % len(proxies))
print()

ok_count = 0
bad_count = 0

for p in proxies:
    url_short = p.url.split('@')[-1] if '@' in p.url else p.url
    proxy_cfg = build_requests_proxy_config(p.url)

    chatgpt_ok = False
    try:
        r = requests.get("https://chatgpt.com", proxies=proxy_cfg, timeout=10)
        chatgpt_ok = r.status_code == 200
    except:
        pass

    auth_ok = False
    try:
        r = requests.get("https://auth.openai.com", proxies=proxy_cfg, timeout=10)
        auth_ok = r.status_code in (200, 302, 404)
    except:
        pass

    loc = "??"
    try:
        r = requests.get("https://cloudflare.com/cdn-cgi/trace", proxies=proxy_cfg, timeout=8)
        m = re.search(r"loc=([A-Z]+)", r.text)
        if m:
            loc = m.group(1)
    except:
        pass

    if chatgpt_ok:
        status = "OK"
        ok_count += 1
    else:
        status = "BLOCKED"
        bad_count += 1

    line = "  %-28s [%s] chatgpt=%s  auth=%s  => %s" % (url_short, loc, chatgpt_ok, auth_ok, status)
    print(line)

print()
print("Result: %d OK, %d BLOCKED" % (ok_count, bad_count))
