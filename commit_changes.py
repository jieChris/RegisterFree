import subprocess
from pathlib import Path

auto_reg = Path(r'C:\Users\58499\auto_reg')

# 添加所有更改
print('=== 添加更改 ===')
result = subprocess.run(['git', 'add', '.'], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout)
if result.returncode != 0:
    print(f'错误: {result.stderr}')

# 提交更改
print('\n=== 提交更改 ===')
commit_message = '''feat: 优化注册机功能

- 修复邮箱重复使用问题
- 添加邮箱列表显示和删除功能
- 删除贡献功能
- 优化代理管理（一键启用/禁用）
- 改进验证码获取逻辑'''

result = subprocess.run(['git', 'commit', '-m', commit_message], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout)
if result.returncode != 0:
    print(f'错误: {result.stderr}')

# 推送到远程
print('\n=== 推送到远程 ===')
result = subprocess.run(['git', 'push', 'origin', 'main'], cwd=auto_reg, capture_output=True, text=True)
print(result.stdout)
if result.returncode != 0:
    print(f'错误: {result.stderr}')
