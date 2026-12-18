"""
LINE Flex Message 警報卡片組裝與回覆
對應簡報第 6 頁：高對比警報卡片
"""
import os

LINE_CHANNEL_ACCESS_TOKEN = os.getenv("LINE_CHANNEL_ACCESS_TOKEN")

LIGHT_LABEL = {"RED": "高風險警報", "YELLOW": "可疑提醒", "GREEN": "暫無異常"}


def build_flex_card(result: dict, reasons: list[str]) -> dict:
    light = result["light"]
    bullets = "\n".join(f"{i+1}. {r}" for i, r in enumerate(reasons)) or "暫無具體破綻項目"

    return {
        "type": "flex",
        "altText": f"ScamGuard AI：{LIGHT_LABEL[light]}（{result['score']} 分）",
        "contents": {
            "type": "bubble",
            "header": {
                "type": "box",
                "layout": "vertical",
                "contents": [
                    {
                        "type": "text",
                        "text": f"{LIGHT_LABEL[light]}（{result['score']} 分）",
                        "weight": "bold",
                        "size": "lg",
                    }
                ],
            },
            "body": {
                "type": "box",
                "layout": "vertical",
                "contents": [{"type": "text", "text": bullets, "wrap": True}],
            },
            "footer": {
                "type": "box",
                "layout": "vertical",
                "contents": [
                    {
                        "type": "button",
                        "action": {
                            "type": "uri",
                            "label": "一鍵撥打 165 反詐騙專線",
                            "uri": "tel:165",
                        },
                    }
                ],
            },
        },
    }


def reply_line(reply_token: str, flex_message: dict) -> None:
    """正式環境串接 LINE Messaging API；未設定 token 時僅記錄，方便本機測試。"""
    if not LINE_CHANNEL_ACCESS_TOKEN:
        print(f"[LINE 模擬回覆] reply_token={reply_token} message={flex_message['altText']}")
        return

    import requests

    requests.post(
        "https://api.line.me/v2/bot/message/reply",
        headers={
            "Authorization": f"Bearer {LINE_CHANNEL_ACCESS_TOKEN}",
            "Content-Type": "application/json",
        },
        json={"replyToken": reply_token, "messages": [flex_message]},
        timeout=5,
    )
