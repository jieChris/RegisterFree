import os
from pathlib import Path

auto_reg = Path(r'C:\Users\58499\auto_reg')

# 检查是否已经有 .git 目录
git_dir = auto_reg / '.git'
if git_dir.exists():
    print('Git 仓库已存在')
else:
    print('需要初始化 Git 仓库')

# 检查 .gitignore 文件
gitignore = auto_reg / '.gitignore'
if gitignore.exists():
    print('.gitignore 文件已存在')
    print('内容:')
    print(gitignore.read_text(encoding='utf-8')[:500])
else:
    print('需要创建 .gitignore 文件')
