import { theme } from 'antd'

const darkTheme = {
  token: {
    colorPrimary: '#6366f1',
    colorBgBase: '#1c1f2e',
    colorTextBase: '#f1f5f9',
    colorBgContainer: '#1c1f2e',
    colorBgElevated: '#252836',
    colorBorder: 'rgba(255,255,255,0.15)',
    borderRadius: 8,
    colorText: '#f1f5f9',
    colorTextSecondary: '#b0bcd4',
    colorTextTertiary: '#7a8ba3',
    colorBgLayout: '#13151e',
    colorBgSpotlight: 'rgba(99,102,241,0.2)',
  },
  components: {
    Layout: {
      siderBg: '#1c1f2e',
      triggerBg: '#1c1f2e',
      triggerColor: '#f1f5f9',
    },
  },
  algorithm: theme.darkAlgorithm,
}

const lightTheme = {
  token: {
    colorPrimary: '#d97706',
    colorBgBase: '#f5f0e8',
    colorTextBase: '#3d3832',
    colorBgContainer: '#ebe5d9',
    colorBgElevated: '#ebe5d9',
    colorBorder: 'rgba(0,0,0,0.12)',
    borderRadius: 10,
    colorText: '#3d3832',
    colorTextSecondary: '#5c5650',
    colorTextTertiary: '#8a847e',
    colorBgLayout: '#ede7db',
    colorBgSpotlight: 'rgba(217,119,6,0.12)',
    colorSuccess: '#5a9a5e',
    colorWarning: '#d97706',
    colorError: '#b9554a',
    colorInfo: '#2563eb',
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif",
    fontWeightStrong: 600,
  },
  components: {
    Layout: {
      siderBg: '#e4dcd0',
      triggerBg: '#e4dcd0',
      triggerColor: '#3d3832',
    },
    Card: {
      colorBgContainer: '#ebe5d9',
    },
    Input: {
      colorBgContainer: '#e2dbd0',
      colorBorder: 'rgba(0,0,0,0.15)',
      activeBorderColor: '#d97706',
      hoverBorderColor: '#b8860b',
    },
    Select: {
      colorBgContainer: '#e2dbd0',
      colorBorder: 'rgba(0,0,0,0.15)',
      optionSelectedBg: 'rgba(217,119,6,0.15)',
    },
    Table: {
      colorBgContainer: '#ebe5d9',
      headerBg: '#e0d9cc',
      rowHoverBg: 'rgba(217,119,6,0.06)',
    },
    Button: {
      primaryShadow: '0 2px 4px rgba(217,119,6,0.2)',
      fontWeight: 600,
    },
    Menu: {
      itemBg: '#e4dcd0',
      subMenuItemBg: '#e0d9cc',
      itemSelectedBg: 'rgba(217,119,6,0.15)',
      itemHoverBg: 'rgba(217,119,6,0.08)',
    },
  },
  algorithm: theme.defaultAlgorithm,
}

export { darkTheme, lightTheme }
