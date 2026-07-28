import React, { useState, useEffect } from 'react';
import { List, Button, message, Typography, Space, Popconfirm } from 'antd';
import { DeleteOutlined, ReloadOutlined } from '@ant-design/icons';
import { apiFetch } from '@/lib/utils';

interface EmailListProps {
  configKey: string;
}

const EmailList: React.FC<EmailListProps> = ({ configKey }) => {
  const [emails, setEmails] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);

  const loadEmails = async () => {
    setLoading(true);
    try {
      const config = await apiFetch('/config');
      const emailList = config[configKey] || '';
      const parsed = emailList.split('\n').filter((e: string) => e.includes('----')).map((e: string) => e.split('----')[0]);
      setEmails(parsed);
    } catch (error) {
      message.error('加载邮箱列表失败');
    } finally {
      setLoading(false);
    }
  };

  const deleteEmail = async (email: string) => {
    try {
      await apiFetch('/config/delete-email', {
        method: 'POST',
        body: JSON.stringify({ email, config_key: configKey }),
      });
      
      message.success('已删除邮箱: ' + email);
      loadEmails();
    } catch (error) {
      message.error('删除邮箱失败');
    }
  };

  useEffect(() => {
    loadEmails();
  }, [configKey]);

  return (
    <div>
      <Space style={{ marginBottom: 16 }}>
        <Button icon={<ReloadOutlined />} onClick={loadEmails} loading={loading}>
          刷新
        </Button>
        <Typography.Text type="secondary">
          共 {emails.length} 个邮箱
        </Typography.Text>
      </Space>
      
      <List
        dataSource={emails}
        loading={loading}
        renderItem={(email: string) => (
          <List.Item
            actions={[
              <Popconfirm
                title="确定删除这个邮箱？"
                description="删除后无法恢复"
                onConfirm={() => deleteEmail(email)}
                okText="确定"
                cancelText="取消"
              >
                <Button 
                  type="link" 
                  danger 
                  icon={<DeleteOutlined />}
                >
                  删除
                </Button>
              </Popconfirm>
            ]}
          >
            <Typography.Text copyable>{email}</Typography.Text>
          </List.Item>
        )}
        locale={{ emptyText: '暂无邮箱' }}
      />
    </div>
  );
};

export default EmailList;
