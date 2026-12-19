"""
ScamGuard AI - 防詐守門員
LINE 官方 Webhook 接入、簽章驗證與非阻塞分析管線。
"""
import base64
import hashlib
import hmac
import json
import logging
import os

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from app.blacklist import check_165_blacklist
from app.url_utils import safe_expand_url, extract_domain_age_days, extract_urls
from app.privacy_mask import mask_pii
from app.gemini_client import call_gemini
from app.risk_engine import evaluate_scam_risk
from app.line_reply import build_flex_card, reply_line
from app.dashboard_feed import push_alert_to_family, get_recent_alerts

logger = logging.getLogger(__name__)

app = FastAPI(title="ScamGuard AI", version="1.2.0")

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

    digest = hmac.new(channel_secret.encode("utf-8"), body, hashlib.sha256).digest()
    expected = base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(expected, signature)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "ScamGuard AI", "version": app.version}


@app.get("/health/ready")
def readiness_check():
    """輕量就緒檢查；不對外暴露金鑰或資料庫連線資訊。"""
    return {"status": "ready"}


@app.post("/webhook")
async def line_webhook(request: Request, bg: BackgroundTasks):
    """
    驗證 LINE 簽章後逐筆排入背景工作。
    此處只做快速驗簽與排程，避免在 Webhook request 中執行外部 I/O。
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
        if message.get("type") not in {"text", "image"}:
            continue
        if message.get("type") == "text" and not message.get("text"):
            continue
        if not event.get("replyToken"):
            continue
        bg.add_task(process_scam_pipeline, event)
        queued += 1

    return {"status": "accepted", "queued": queued}


async def process_scam_pipeline(event: dict):
    """處理 LINE 文字訊息；同步外部 I/O 全部移至 threadpool，避免阻塞 event loop。"""
    reply_token = event.get("replyToken", "")
    message = event.get("message") or {}
    raw_text = message.get("text", "") if message.get("type") == "text" else ""
    source = event.get("source") or {}
    family_group_id = source.get("groupId") or source.get("roomId")

    logger.info("收到 LINE %s 訊息，開始分析", message.get("type", "unknown"))
    try:
        masked_text = mask_pii(raw_text)
        urls = extract_urls(raw_text)
        original_url = urls[0] if urls else None

        expanded_url = None
        age_days = None
        if original_url:
            expanded_url = await run_in_threadpool(safe_expand_url, original_url)
            domain_url = expanded_url or original_url
            age_days = await run_in_threadpool(extract_domain_age_days, domain_url)

        check_target = expanded_url or original_url or masked_text
        in_165 = await run_in_threadpool(check_165_blacklist, check_target)

        logger.info("開始呼叫 Gemini 分析")
        ai_res = await run_in_threadpool(call_gemini, masked_text)
        logger.info("Gemini 分析流程結束，原因數：%s", len(ai_res.get("reasons", [])))

        result = evaluate_scam_risk(masked_text, in_165, age_days, ai_res)
        reasons = ai_res.get("reasons", [])
        if original_url and age_days is None:
            reasons = list(reasons) + ["網址註冊資料目前無法確認，請勿因此視為安全"]
        logger.info("風險評估完成，分數：%s，燈號：%s", result.get("score"), result.get("light"))

        flex_card = build_flex_card(result, reasons)
        await run_in_threadpool(reply_line, reply_token, flex_card)
        logger.info("LINE Reply API 呼叫完成")

        if result["light"] == "RED":
            push_alert_to_family(family_group_id, result, masked_text)

        return result
    except Exception:
        logger.exception("LINE 訊息分析／回覆流程發生未處理錯誤")
        raise


@app.get("/dashboard/alerts")
def dashboard_alerts():
    """供家屬端儀表板讀取的紅燈警報清單；目前為單一 instance MVP 佇列。"""
    return get_recent_alerts()
