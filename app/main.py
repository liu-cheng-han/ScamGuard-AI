"""
ScamGuard AI - 防詐守門員
LINE 官方 Webhook 接入、簽章驗證與非同步分析管線。
"""
import base64
import logging
import hashlib
import hmac
import json
import os

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from app.blacklist import check_165_blacklist
from app.url_utils import safe_expand_url, extract_domain_age_days
from app.privacy_mask import mask_pii
from app.gemini_client import call_gemini
from app.risk_engine import evaluate_scam_risk
from app.line_reply import build_flex_card, reply_line
from app.dashboard_feed import push_alert_to_family, get_recent_alerts

logger = logging.getLogger(__name__)

app = FastAPI(title="ScamGuard AI", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def verify_line_signature(body: bytes, signature: str | None) -> bool:
    """使用 LINE Channel Secret 驗證原始 request body 的 HMAC-SHA256 簽章。"""
    channel_secret = os.getenv("LINE_CHANNEL_SECRET", "")
    if not channel_secret or not signature:
        return False

    digest = hmac.new(
        channel_secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).digest()
    expected = base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(expected, signature)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "ScamGuard AI"}


@app.post("/webhook")
async def line_webhook(request: Request, bg: BackgroundTasks):
    """
    驗證 LINE 簽章後，逐筆排入背景工作。
    LINE 可能送來多筆 events 或空 events（連線確認）。
    """
    body = await request.body()
    signature = request.headers.get("x-line-signature")
    if not verify_line_signature(body, signature):
        raise HTTPException(status_code=401, detail="Invalid LINE signature")

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    events = payload.get("events", [])
    if not isinstance(events, list):
        raise HTTPException(status_code=400, detail="'events' must be an array")

    queued = 0
    for event in events:
        if not isinstance(event, dict) or event.get("type") != "message":
            continue

        message = event.get("message") or {}
        if message.get("type") != "text" or not message.get("text"):
            continue
        if not event.get("replyToken"):
            continue

        bg.add_task(process_scam_pipeline, event)
        queued += 1

    return {"status": "accepted", "queued": queued}


async def process_scam_pipeline(event: dict):
    """處理一筆 LINE message event；目前分析文字訊息。"""
    reply_token = event.get("replyToken", "")
    message = event.get("message") or {}
    raw_text = message.get("text", "")
    source = event.get("source") or {}
    family_group_id = source.get("groupId") or source.get("roomId")
    url = event.get("url")

    logger.info("收到 LINE 文字訊息，開始分析")
    try:
        masked_text = mask_pii(raw_text)
        expanded_url = safe_expand_url(url) if url else None
        check_target = expanded_url or url or masked_text

        in_165 = check_165_blacklist(check_target)
        age_days = extract_domain_age_days(expanded_url) if expanded_url else None
        logger.info("開始呼叫 Gemini 分析")
        ai_res = call_gemini(masked_text)
        logger.info("Gemini 分析流程結束，原因數：%s", len(ai_res.get("reasons", [])))

        result = evaluate_scam_risk(masked_text, in_165, age_days, ai_res)
        reasons = ai_res.get("reasons", [])
        logger.info("風險評估完成，分數：%s，燈號：%s", result.get("score"), result.get("light"))

        flex_card = build_flex_card(result, reasons)
        logger.info("準備呼叫 LINE Reply API")
        reply_line(reply_token, flex_card)
        logger.info("LINE Reply API 呼叫完成")

        if result["light"] == "RED":
            push_alert_to_family(family_group_id, result, masked_text)

        return result
    except Exception:
        logger.exception("LINE 訊息分析／回覆流程發生未處理錯誤")
        raise


@app.get("/dashboard/alerts")
def dashboard_alerts():
    """供家屬端 React 儀表板輪詢／呼叫的紅燈警報清單。"""
    return get_recent_alerts()
