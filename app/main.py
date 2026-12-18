"""
ScamGuard AI - 防詐守門員
2027 Coding 101 全國軟體創作競賽｜Securify 團隊

三層微服務架構（對應簡報第 7 頁）：
  第一層：LINE Bot Webhook 接入層
  第二層：FastAPI 非同步安全層（個資遮罩 + 安全轉址）
  第三層：三軌平行查核與評分（165黑名單 / WHOIS / Gemini）
"""
from fastapi import FastAPI, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware

from app.blacklist import check_165_blacklist
from app.url_utils import safe_expand_url, extract_domain_age_days
from app.privacy_mask import mask_pii
from app.gemini_client import call_gemini
from app.risk_engine import evaluate_scam_risk
from app.line_reply import build_flex_card, reply_line
from app.dashboard_feed import push_alert_to_family, get_recent_alerts

app = FastAPI(title="ScamGuard AI", version="1.0.0")

# 家屬端 React 儀表板開發時可直接跨來源呼叫
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "ScamGuard AI"}


@app.post("/webhook")
async def line_webhook(payload: dict, bg: BackgroundTasks):
    """
    步驟 1｜0.1 秒：立即回覆 accepted，避開 LINE 3 秒斷線限制。
    實際分析交由 BackgroundTasks 非同步處理。
    """
    bg.add_task(process_scam_pipeline, payload)
    return {"status": "accepted"}


async def process_scam_pipeline(payload: dict):
    """
    步驟 2｜0.3 秒：個資去識別化遮罩
    步驟 3｜1.5 秒：三軌平行查核（165黑名單 / WHOIS / Gemini）
    步驟 4｜0.5 秒：燈號與儀表板同步
    """
    reply_token = payload.get("replyToken", "")
    raw_text = payload.get("text", "")
    url = payload.get("url")

    # 步驟 2：個資遮罩
    masked_text = mask_pii(raw_text)

    # 安全展開短網址 / 轉址（timeout=3s, verify=True, 協定白名單）
    expanded_url = safe_expand_url(url) if url else None
    check_target = expanded_url or url or masked_text

    # 步驟 3：三軌平行查核
    in_165 = check_165_blacklist(check_target)
    age_days = extract_domain_age_days(expanded_url) if expanded_url else None
    ai_res = call_gemini(masked_text)

    result = evaluate_scam_risk(masked_text, in_165, age_days, ai_res)
    reasons = ai_res.get("reasons", [])

    # 步驟 4：回傳 Flex 卡片並同步推播家屬端
    flex_card = build_flex_card(result, reasons)
    reply_line(reply_token, flex_card)

    if result["light"] == "RED":
        push_alert_to_family(payload.get("family_group_id"), result, masked_text)

    return result


@app.get("/dashboard/alerts")
def dashboard_alerts():
    """供家屬端 React 儀表板輪詢／呼叫的紅燈警報清單。"""
    return get_recent_alerts()
