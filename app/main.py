
"""
ScamGuard AI - LINE Webhook 與詐騙分析管線。
"""
import base64
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path

import requests
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.blacklist import check_165_blacklist
from app.family_guard import (
    activate_group,
    deactivate_group,
    get_alerts,
    get_group_for_dashboard_token,
    push_alert_to_family,
)
from app.gemini_client import call_gemini
from app.line_reply import build_flex_card, reply_line
from app.privacy_mask import mask_pii
from app.risk_engine import evaluate_scam_risk
from app.url_utils import extract_domain_age_days, extract_urls, safe_expand_url

logger = logging.getLogger(__name__)

app = FastAPI(title="ScamGuard AI", version="1.3.0")

# 正式網站儀表板網址
DASHBOARD_URL = "https://scamguard-ai-6nwe.onrender.com/dashboard"

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def verify_line_signature(body: bytes, signature: str | None) -> bool:
    """驗證 LINE Webhook 原始 body 的 HMAC-SHA256 簽章。"""
    secret = os.getenv("LINE_CHANNEL_SECRET", "")
    if not secret or not signature:
        return False

    digest = hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256
    ).digest()

    expected = base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(expected, signature)


@app.get("/")
def health_check():
    """API 健康檢查。"""
    return {
        "status": "ok",
        "service": "ScamGuard AI",
        "version": app.version
    }


@app.get("/health/ready")
def readiness_check():
    return {"status": "ready"}


@app.post("/webhook")
async def line_webhook(request: Request, bg: BackgroundTasks):
    """驗簽後快速排程，支援文字、圖片、群組加入與離開事件。"""

    body = await request.body()

    if not verify_line_signature(
        body,
        request.headers.get("x-line-signature")
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid LINE signature"
        )

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON payload"
        )

    events = payload.get("events", [])

    if not isinstance(events, list):
        raise HTTPException(
            status_code=400,
            detail="'events' must be an array"
        )

    queued = 0

    for event in events:
        if not isinstance(event, dict):
            continue

        event_type = event.get("type")
        source = event.get("source") or {}

        group_id = (
            source.get("groupId")
            or source.get("roomId")
        )

        if event_type == "join":
            if group_id and event.get("replyToken"):
                bg.add_task(process_group_join, event)
                queued += 1
            continue

        if event_type == "leave":
            if group_id:
                bg.add_task(deactivate_group, group_id)
            continue

        if event_type != "message":
            continue

        message = event.get("message") or {}
        message_type = message.get("type")
        text = (message.get("text") or "").strip()

        if group_id and event.get("replyToken") and text in (
            "啟用守護圈",
            "開啟守護圈"
        ):
            bg.add_task(process_group_activation, event)
            queued += 1
            continue

        if group_id and event.get("replyToken") and text in (
            "關閉守護圈",
            "停用守護圈"
        ):
            bg.add_task(process_group_deactivation, event)
            queued += 1
            continue

        supported = (
            message_type == "text" and bool(text)
        ) or (
            message_type == "image" and bool(message.get("id"))
        )

        if supported and event.get("replyToken"):
            bg.add_task(process_scam_pipeline, event)
            queued += 1

    return {
        "status": "accepted",
        "queued": queued
    }


async def process_group_join(event: dict):
    """加入群組時先告知用途，守護圈預設保持關閉。"""

    text = (
        "👋 ScamGuard AI 家庭守護圈已加入本群組。\n"
        "為避免未經同意通知全體成員，目前預設未啟用。\n"
        "群組成員確認同意接收高風險警報後，"
        "請在群組輸入「啟用守護圈」。\n"
        "停用請輸入「關閉守護圈」。"
    )

    await run_in_threadpool(
        reply_line,
        event.get("replyToken", ""),
        {"type": "text", "text": text},
    )


async def process_group_activation(event: dict):
    """啟用家庭守護圈並提供正式儀表板網址及專屬存取碼。"""

    source = event.get("source") or {}

    group_id = (
        source.get("groupId")
        or source.get("roomId")
    )

    token = (
        await run_in_threadpool(activate_group, group_id)
        if group_id else ""
    )

    message = (
        "✅ ScamGuard AI｜家庭守護圈已啟用\n\n"
        "本群組成員將收到系統判定為高風險的詐騙警報。\n\n"
        "🌐 家庭守護圈監控網站：\n"
        f"{DASHBOARD_URL}\n\n"
        "🔐 本群組專屬儀表板存取碼：\n"
        f"{token}\n\n"
        "請勿將存取碼轉傳群組外。\n"
        "重新啟用會輪替存取碼；"
        "關閉守護圈會撤銷目前存取權。"
    )

    await run_in_threadpool(
        reply_line,
        event.get("replyToken", ""),
        {"type": "text", "text": message},
    )


async def process_group_deactivation(event: dict):
    """停用家庭守護圈並撤銷目前存取權。"""

    source = event.get("source") or {}

    group_id = (
        source.get("groupId")
        or source.get("roomId")
    )

    if group_id:
        await run_in_threadpool(
            deactivate_group,
            group_id
        )

    await run_in_threadpool(
        reply_line,
        event.get("replyToken", ""),
        {
            "type": "text",
            "text": (
                "🔒 家庭守護圈已停用。\n"
                "本群組不再接收高風險警報。\n"
                "原群組專屬儀表板存取權已撤銷。"
            )
        },
    )


async def process_scam_pipeline(event: dict):
    """處理文字或圖片；同步外部 I/O 移至 threadpool。"""

    reply_token = event.get("replyToken", "")

    message = event.get("message") or {}

    raw_text = message.get("text", "")
    message_type = message.get("type", "text")

    source = event.get("source") or {}

    family_group_id = (
        source.get("groupId")
        or source.get("roomId")
    )

    try:
        masked_text = mask_pii(raw_text)

        image_bytes = None
        image_mime_type = "image/jpeg"

        if message_type == "image":
            image_bytes, image_mime_type = await run_in_threadpool(
                download_line_image,
                message.get("id", "")
            )

        urls = extract_urls(raw_text)

        original_url = urls[0] if urls else None

        expanded_url = None
        age_days = None

        if original_url:
            expanded_url = await run_in_threadpool(
                safe_expand_url,
                original_url
            )

            age_days = await run_in_threadpool(
                extract_domain_age_days,
                expanded_url or original_url
            )

        check_target = (
            expanded_url
            or original_url
            or masked_text
        )

        in_165 = await run_in_threadpool(
            check_165_blacklist,
            check_target
        )

        ai_res = await run_in_threadpool(
            call_gemini,
            masked_text,
            image_bytes,
            image_mime_type
        )

        result = evaluate_scam_risk(
            masked_text,
            in_165,
            age_days,
            ai_res
        )

        reasons = list(ai_res.get("reasons", []))

        if message_type == "image":
            reasons.insert(
                0,
                "已將圖片內容交由 AI 多模態模型分析；"
                "請勿僅憑單次判讀認定安全"
            )

        if original_url and age_days is None:
            reasons.append(
                "網址註冊資料目前無法確認，請勿因此視為安全"
            )

        flex_card = build_flex_card(
            result,
            reasons
        )

        await run_in_threadpool(
            reply_line,
            reply_token,
            flex_card
        )

        if result["light"] == "RED" and family_group_id:
            await run_in_threadpool(
                push_alert_to_family,
                family_group_id,
                result,
                masked_text
            )

        return result

    except Exception:
        logger.exception(
            "LINE 訊息分析／回覆流程發生未處理錯誤"
        )
        raise


def download_line_image(message_id: str) -> tuple[bytes, str]:
    """透過 LINE Content API 下載圖片，限制 10 MB 與圖片 MIME 類型。"""

    token = os.getenv("LINE_CHANNEL_ACCESS_TOKEN", "")

    if not token:
        raise RuntimeError(
            "LINE_CHANNEL_ACCESS_TOKEN 未設定"
        )

    response = requests.get(
        f"https://api-data.line.me/v2/bot/message/{message_id}/content",
        headers={
            "Authorization": f"Bearer {token}"
        },
        timeout=10,
        stream=True,
    )

    response.raise_for_status()

    mime_type = (
        response.headers
        .get("Content-Type", "")
        .split(";")[0]
        .lower()
    )

    if mime_type not in {
        "image/jpeg",
        "image/png",
        "image/webp"
    }:
        response.close()
        raise ValueError(
            "LINE 圖片格式不受支援"
        )

    chunks = []
    total = 0

    try:
        for chunk in response.iter_content(
            chunk_size=65536
        ):
            if not chunk:
                continue

            total += len(chunk)

            if total > 10 * 1024 * 1024:
                raise ValueError(
                    "圖片超過 10 MB 上限"
                )

            chunks.append(chunk)

    finally:
        response.close()

    if not chunks:
        raise ValueError(
            "LINE 圖片內容為空"
        )

    return b"".join(chunks), mime_type


@app.get("/dashboard")
def dashboard_page():
    """提供 ScamGuard AI 網站儀表板。"""

    page = (
        Path(__file__).resolve().parent.parent
        / "dashboard"
        / "index.html"
    )

    if not page.is_file():
        raise HTTPException(
            status_code=404,
            detail="Dashboard not found"
        )

    return FileResponse(page)


@app.get("/dashboard/alerts")
def dashboard_alerts(
    request: Request,
    limit: int = 50
):
    """以每個家庭群組專屬的 Bearer token 保護警報 API。"""

    supplied = request.headers.get(
        "authorization",
        ""
    )

    if not supplied.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    group_id = get_group_for_dashboard_token(
        supplied[7:]
    )

    if not group_id:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    return get_alerts(
        max(1, min(limit, 100)),
        group_id=group_id
    )
