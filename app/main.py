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

import requests

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request\nfrom fastapi.responses import FileResponse
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from app.blacklist import check_165_blacklist
from app.url_utils import safe_expand_url, extract_domain_age_days, extract_urls
from app.privacy_mask import mask_pii
from app.gemini_client import call_gemini
from app.risk_engine import evaluate_scam_risk
from app.line_reply import build_flex_card, reply_line
from app.family_guard import (\n    activate_group, deactivate_group, get_alerts, is_group_enabled,\n    push_alert_to_family,\n)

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
    """驗簽後快速排程；避免在 Webhook request 中執行外部 I/O。"""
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
        message_type = message.get("type")
        if message_type == "text" and message.get("text"):
            pass
        elif message_type == "image" and message.get("id"):
            pass
        else:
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
    raw_text = message.get("text", "")
    message_type = message.get("type", "text")
    source = event.get("source") or {}
    family_group_id = source.get("groupId") or source.get("roomId")

    logger.info("收到 LINE 文字訊息，開始分析")
    try:
        masked_text = mask_pii(raw_text)
        image_bytes = None
        image_mime_type = "image/jpeg"
        if message_type == "image":
            image_bytes, image_mime_type = await run_in_threadpool(
                download_line_image, message.get("id", "")
            )
        urls = extract_urls(raw_text)
        original_url = urls[0] if urls else None

        expanded_url = None
        age_days = None
        if original_url:
            expanded_url = await run_in_threadpool(safe_expand_url, original_url)
            age_days = await run_in_threadpool(
                extract_domain_age_days, expanded_url or original_url
            )

        check_target = expanded_url or original_url or masked_text
        in_165 = await run_in_threadpool(check_165_blacklist, check_target)

        logger.info("開始呼叫 Gemini 分析")
        ai_res = await run_in_threadpool(
            call_gemini, masked_text, image_bytes, image_mime_type
        )
        logger.info("Gemini 分析流程結束，原因數：%s", len(ai_res.get("reasons", [])))

        result = evaluate_scam_risk(masked_text, in_165, age_days, ai_res)
        reasons = list(ai_res.get("reasons", []))
        if message_type == "image":
            reasons.insert(0, "已將圖片內容交由 AI 多模態模型分析；請勿僅憑單次判讀認定安全")
        if original_url and age_days is None:
            reasons.append("網址註冊資料目前無法確認，請勿因此視為安全")
        logger.info("風險評估完成，分數：%s，燈號：%s", result.get("score"), result.get("light"))

        flex_card = build_flex_card(result, reasons)
        await run_in_threadpool(reply_line, reply_token, flex_card)
        if result["light"] == "RED":
            await run_in_threadpool(\n                push_alert_to_family, family_group_id, result, masked_text\n            )
        return result
    except Exception:
        logger.exception("LINE 訊息分析／回覆流程發生未處理錯誤")
        raise


async def process_group_join(event: dict):\n    source = event.get("source") or {}\n    group_id = source.get("groupId") or source.get("roomId")\n    reply_token = event.get("replyToken", "")\n    if group_id and reply_token:\n        text = (\n            "👋 ScamGuard AI 家庭守護圈已加入本群組。\\n"\n            "為避免未經同意通知全體成員，目前預設未啟用。\\n"\n            "群組成員確認同意接收高風險警報後，請在群組輸入「啟用守護圈」。\\n"\n            "停用請輸入「關閉守護圈」。"\n        )\n        await run_in_threadpool(reply_line, reply_token, {"type": "text", "text": text})\n\n\nasync def process_group_activation(event: dict):\n    source = event.get("source") or {}\n    group_id = source.get("groupId") or source.get("roomId")\n    if group_id:\n        await run_in_threadpool(activate_group, group_id)\n    await run_in_threadpool(\n        reply_line, event.get("replyToken", ""),\n        {"type": "text", "text": "✅ 家庭守護圈已啟用。本群組成員將收到系統判定為高風險的警報；請勿在群組分享身分證、帳號或驗證碼。"},\n    )\n\n\nasync def process_group_deactivation(event: dict):\n    source = event.get("source") or {}\n    group_id = source.get("groupId") or source.get("roomId")\n    if group_id:\n        await run_in_threadpool(deactivate_group, group_id)\n    await run_in_threadpool(\n        reply_line, event.get("replyToken", ""),\n        {"type": "text", "text": "家庭守護圈已停用，本群組不再接收高風險警報。"},\n    )\n\n\ndef download_line_image(message_id: str) -> tuple[bytes, str]:
    """透過 LINE Content API 下載圖片，限制大小並只接受常見安全圖片格式。"""
    token = os.getenv("LINE_CHANNEL_ACCESS_TOKEN", "")
    if not token:
        raise RuntimeError("LINE_CHANNEL_ACCESS_TOKEN 未設定")
    response = requests.get(
        f"https://api-data.line.me/v2/bot/message/{message_id}/content",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
        stream=True,
    )
    response.raise_for_status()
    mime_type = response.headers.get("Content-Type", "").split(";")[0].lower()
    allowed_types = {"image/jpeg", "image/png", "image/webp"}
    if mime_type not in allowed_types:
        response.close()
        raise ValueError("LINE 圖片格式不受支援")
    chunks = []
    total = 0
    try:
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > 10 * 1024 * 1024:
                raise ValueError("圖片超過 10 MB 上限")
            chunks.append(chunk)
    finally:
        response.close()
    if not chunks:
        raise ValueError("LINE 圖片內容為空")
    return b"".join(chunks), mime_type


@app.get("/dashboard")\ndef dashboard_page():\n    """React 家庭守護圈儀表板頁面。"""\n    page = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"\n    return FileResponse(page)\n\n\n@app.get("/dashboard/alerts")
def dashboard_alerts():
    """目前提供單一 instance MVP 警報佇列；正式家庭授權仍待建置。"""
    return get_recent_alerts()
