import sys
sys.stdout.reconfigure(encoding='utf-8')
from pathlib import Path

# 查找路由配置
p = Path(r'C:\Users\58499\auto_reg\frontend\src\App.tsx')
text = p.read_text(encoding='utf-8')
lines = text.splitlines()

# 查找 contribution 路由
for i, line in enumerate(lines, 1):
    if 'contribution' in line.lower():
        print(f'{i}: {line}')
