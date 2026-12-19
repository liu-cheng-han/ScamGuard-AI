
"""
LINE Flex Message 警報卡片組裝與回覆
ScamGuard AI - 高對比防詐警報介面
"""
import logging
import os

logger = logging.getLogger(__name__)

LINE_CHANNEL_ACCESS_TOKEN = os.getenv("LINE_CHANNEL_ACCESS_TOKEN")

LIGHT_LABEL = {
    "RED": "高風險警報",
    "YELLOW": "可疑提醒",
    "GREEN": "暫無異常",
}

LIGHT_COLOR = {
    "RED": "#D93025",
    "YELLOW": "#E69B00",
    "GREEN": "#188038",
}


def _safe_text(value, limit=180):
    """清理文字並限制長度，避免 Flex Message 過長。"""
    text = str(value or "").strip()

    if len(text) > limit:
        text = text[:limit] + "..."

    return text


def build_flex_card(result: dict, reasons: list[str]) -> dict:
    """建立高對比 LINE 防詐警報卡片。"""

    light = result.get("light", "GREEN")

    if light not in LIGHT_LABEL:
        light = "YELLOW"

    score = result.get("score", 0)

    try:
        score = max(0, min(100, int(score)))
    except (TypeError, ValueError):
        score = 0

    color = LIGHT_COLOR[light]
    label = LIGHT_LABEL[light]

    official_hit = bool(result.get("official_165_hit"))

    # 整理分析理由
    safe_reasons = []

    for reason in reasons or []:
        reason = _safe_text(reason)

        if reason and reason not in safe_reasons:
            safe_reasons.append(reason)

        if len(safe_reasons) >= 6:
            break

    if official_hit:
        warning_text = (
            "此網址已命中警政署 165 官方涉詐網站黑名單。"
            "請勿點擊、登入、輸入個資或進行轉帳。"
        )
    elif light == "RED":
        warning_text = "系統偵測到高度可疑特徵，請立即停止操作。"
    elif light == "YELLOW":
        warning_text = "發現可疑特徵，請先查證來源，不要急著操作。"
    else:
        warning_text = "目前未發現明確異常，但不代表絕對安全。"

    body_contents = [
        {
            "type": "text",
            "text": warning_text,
            "wrap": True,
            "weight": "bold",
            "color": color,
            "size": "sm",
        },
        {
            "type": "separator",
            "margin": "lg",
        },
        {
            "type": "text",
            "text": "風險分析結果",
            "weight": "bold",
            "size": "md",
            "margin": "lg",
        },
    ]

    if safe_reasons:
        for index, reason in enumerate(safe_reasons, start=1):
            body_contents.append({
                "type": "text",
                "text": f"{index}. {reason}",
                "wrap": True,
                "size": "sm",
                "margin": "md",
                "color": "#333333",
            })
    else:
        body_contents.append({
            "type": "text",
            "text": "暫無其他具體異常項目。",
            "wrap": True,
            "size": "sm",
            "margin": "md",
        })

    body_contents.append({
        "type": "separator",
        "margin": "lg",
    })

    body_contents.append({
        "type": "text",
        "text": "風險分數僅供參考，請勿向陌生人提供驗證碼或匯款。",
        "wrap": True,
        "size": "xs",
        "color": "#888888",
        "margin": "md",
    })

    contents = {
        "type": "bubble",
        "size": "mega",
        "header": {
            "type": "box",
            "layout": "vertical",
            "backgroundColor": color,
            "paddingAll": "20px",
            "contents": [
                {
                    "type": "text",
                    "text": "SCAMGUARD AI",
                    "color": "#FFFFFF",
                    "size": "xs",
                    "weight": "bold",
                },
                {
                    "type": "text",
                    "text": label,
                    "color": "#FFFFFF",
                    "size": "xl",
                    "weight": "bold",
                    "margin": "md",
                    "wrap": True,
                },
                {
                    "type": "text",
                    "text": f"風險分數：{score} / 100",
                    "color": "#FFFFFF",
                    "size": "lg",
                    "weight": "bold",
                    "margin": "md",
                },
            ],
        },
        "body": {
            "type": "box",
            "layout": "vertical",
            "paddingAll": "20px",
            "contents": body_contents,
        },
        "footer": {
            "type": "box",
            "layout": "vertical",
            "spacing": "md",
            "paddingAll": "15px",
            "contents": [
                {
                    "type": "button",
                    "style": "primary",
                    "color": "#D93025",
                    "height": "md",
                    "action": {
                        "type": "uri",
                        "label": "一鍵撥打 165 反詐騙專線",
                        "uri": "tel:165",
                    },
                },
                {
                    "type": "text",
                    "text": "如有疑問，請撥打 165 查證。",
                    "size": "xs",
                    "color": "#888888",
                    "align": "center",
                    "wrap": True,
                },
            ],
        },
    }

    return {
        "type": "flex",
        "altText": f"ScamGuard AI：{label}（{score} 分）",
        "contents": contents,
    }


def reply_line(reply_token: str, flex_message: dict) -> None:
    """透過 LINE Messaging API 回覆 Flex Message。"""

    token = os.getenv("LINE_CHANNEL_ACCESS_TOKEN") or LINE_CHANNEL_ACCESS_TOKEN

    if not token:
        logger.error(
            "未設定 LINE_CHANNEL_ACCESS_TOKEN，無法回覆 LINE"
        )
        return

    if not reply_token:
        logger.error("LINE replyToken 為空，取消回覆")
        return

    import requests

    try:
        response = requests.post(
            "https://api.line.me/v2/bot/message/reply",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={
                "replyToken": reply_token,
                "messages": [flex_message],
            },
            timeout=10,
        )

        if not response.ok:
            logger.error(
                "LINE Reply API 失敗，HTTP %s：%s",
                response.status_code,
                response.text[:1000],
            )
            response.raise_for_status()

        logger.info(
            "LINE Reply API 成功，HTTP %s",
            response.status_code,
        )

    except requests.RequestException:
        logger.exception(
            "呼叫 LINE Reply API 時發生網路或 HTTP 錯誤"
        )
        raise
