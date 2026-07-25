from __future__ import annotations

import re
from typing import Any, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from playwright.async_api import Page
else:
    Page = Any


# 6 位数字验证码（常见格式）；这里只做解析，不做任何绕过/规避。
sixDigitCodeRegex = re.compile(r"\b(\d{6})\b")

# 与扩展一致的关键词（用于提高命中率）；你也可以按实际邮件模板调整。
defaultCodeKeywords = [
    "ChatGPT",
    "OpenAI",
    "验证码",
    "verification",
    "verify",
    "code",
    "安全代码",
]


def extractVerificationCode(
    pageText: str,
    *,
    keywords: list[str],
    blockedCodes: Optional[set[str]] = None,
) -> Optional[str]:
    """
    功能目的：
        从页面文本中提取 6 位验证码。

    参数说明：
        pageText:
            页面正文文本（通常来自页面的 innerText / inner_text）。
        keywords:
            关键词列表；优先在关键词附近寻找验证码，提高准确率。
        blockedCodes:
            已经判定为无效/已使用的验证码集合，用于去重（可选）。

    返回值：
        str | None：
            找到则返回验证码字符串（6 位），找不到返回 None。

    可能抛出的异常：
        不抛出异常（解析失败直接返回 None）。

    重要副作用或注意事项：
        - 本函数只做“文本解析”，不涉及登录、取码、规避检测等动作。
        - 页面文本可能包含多个 6 位数字，这里使用“关键词邻近策略 + 去重”降低误判。
    """

    normalizedText = "" if pageText is None else str(pageText)
    blockedCodeSet = blockedCodes or set()

    # 1) 先尝试在关键词附近找：命中率更高，误判更低。
    lowerText = normalizedText.lower()
    for keyword in keywords:
        safeKeyword = str(keyword or "").strip()
        if not safeKeyword:
            continue
        keywordLower = safeKeyword.lower()
        index = lowerText.find(keywordLower)
        if index < 0:
            continue

        # 设计意图：与扩展逻辑对齐，优先扫描关键词后 200 字符，同时兼容前 50 字符的“倒序模板”。
        scanStart = max(0, index - 50)
        scanEnd = min(len(normalizedText), index + 200)
        windowText = normalizedText[scanStart:scanEnd]

        for match in sixDigitCodeRegex.finditer(windowText):
            codeValue = match.group(1)
            if codeValue and codeValue not in blockedCodeSet:
                return codeValue

    # 2) 兜底：全局扫描页面文本
    for match in sixDigitCodeRegex.finditer(normalizedText):
        codeValue = match.group(1)
        if codeValue and codeValue not in blockedCodeSet:
            return codeValue

    return None


async def collectAllFrameTexts(page: Page) -> str:
    """
    功能目的：
        收集 Page 内“主文档 + 所有 iframe”的可见文本，用于验证码解析兜底。

    参数说明：
        page:
            Playwright Page 对象。

    返回值：
        str：
            拼接后的文本（可能为空字符串）。

    可能抛出的异常：
        不抛出异常；单个 frame 读取失败会被忽略。

    重要副作用或注意事项：
        - 设计意图：2925 邮件正文有时会渲染在 iframe 中，只读主页面会漏掉验证码。
        - 这里优先用 frame.evaluate 直接读 innerText，避免依赖具体 DOM 结构。
    """

    frameTexts: list[str] = []

    for frame in page.frames:
        try:
            textValue = await frame.evaluate("() => (document.body ? document.body.innerText : '')")
        except Exception:
            # 兼容：跨域 iframe 或 frame 尚未就绪时可能报错，这里直接忽略。
            continue

        safeText = "" if textValue is None else str(textValue).strip()
        if safeText:
            frameTexts.append(safeText)

    return "\n".join(frameTexts)


def maskEmail(email: str) -> str:
    """
    功能目的：
        对邮箱做简单脱敏显示，避免在控制台日志里泄露完整账号。

    参数说明：
        email:
            原始邮箱字符串。

    返回值：
        str：
            脱敏后的邮箱（示例：ab***yz@domain.com）；若无法解析则返回 "***"。

    可能抛出的异常：
        不抛出异常。

    重要副作用或注意事项：
        - 这是“显示层”脱敏，不影响真实业务逻辑。
    """

    emailValue = (email or "").strip()
    if "@" not in emailValue:
        return "***"

    localPart, domainPart = emailValue.split("@", 1)
    localPart = localPart.strip()
    domainPart = domainPart.strip()
    if not localPart or not domainPart:
        return "***"

    if len(localPart) <= 2:
        maskedLocal = f"{localPart[0]}***" if localPart else "***"
    else:
        maskedLocal = f"{localPart[:2]}***{localPart[-2:]}"

    return f"{maskedLocal}@{domainPart}"

