import subprocess
from pathlib import Path

auto_reg = Path(r'C:\Users\58499\auto_reg')

# 检查当前 Git 状态
print('=== Git 状态 ===')
result = subprocess.run(['git', 'status'], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout[:500])

print('\n=== 最近的提交 ===')
result = subprocess.run(['git', 'log', '--oneline', '-5'], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout)

print('\n=== 远程仓库 ===')
result = subprocess.run(['git', 'remote', '-v'], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout)
