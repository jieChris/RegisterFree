import sys
sys.stdout.reconfigure(encoding='utf-8')
from pathlib import Path

p = Path(r'C:\Users\58499\auto_reg\platforms\chatgpt\access_token_only_registration_engine.py')
text = p.read_text(encoding='utf-8')
lines = text.splitlines()

# 查找注册成功的位置
for i, line in enumerate(lines, 1):
    if '注册流程成功结束' in line:
        print(f'找到注册成功位置: 第{i}行')
        # 打印后续代码
        for j in range(i, min(i+50, len(lines))):
            print(f'{j+1}: {lines[j]}')
        break
