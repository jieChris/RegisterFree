import requests
import json

# 测试删除邮箱 API
base_url = 'http://localhost:8000'

# 1. 获取当前邮箱列表
config = requests.get(f'{base_url}/api/config').json()
email_list = config.get('purchased_email_token_list', '')
emails = [e.split('----')[0] for e in email_list.split('\n') if '----' in e]

print('=== 当前邮箱列表 ===')
for i, email in enumerate(emails, 1):
    print(f'{i}. {email}')
print(f'\n总数: {len(emails)}')

# 2. 测试删除 API
if emails:
    test_email = emails[0]
    print(f'\n测试删除邮箱: {test_email}')
    
    response = requests.post(f'{base_url}/api/config/delete-email', 
                           json={'email': test_email})
    print(f'响应: {response.status_code} - {response.json()}')
    
    # 验证删除
    config2 = requests.get(f'{base_url}/api/config').json()
    email_list2 = config2.get('purchased_email_token_list', '')
    emails2 = [e.split('----')[0] for e in email_list2.split('\n') if '----' in e]
    
    print(f'\n删除后邮箱列表:')
    for i, email in enumerate(emails2, 1):
        print(f'{i}. {email}')
    print(f'\n总数: {len(emails2)}')
