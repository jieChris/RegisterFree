import base64, sys
from pathlib import Path

proxies_file = Path(r"C:\Users\58499\auto_reg\api\proxies.py")
text = proxies_file.read_text(encoding="utf-8")

if "/bulk-toggle" in text:
    print("Already present")
    sys.exit(0)

marker = '@router.post("/check")'
new_block = '''@router.post("/bulk-toggle")
def bulk_toggle_proxies(enable: bool = True, session: Session = Depends(get_session)):
    proxies = session.exec(select(ProxyModel)).all()
    for p in proxies:
        p.is_active = enable
        session.add(p)
    session.commit()
    return {"updated": len(proxies), "is_active": enable}


'''
text = text.replace(marker, new_block + marker)
proxies_file.write_text(text, encoding="utf-8")
print("Done")
