"""
Gemini API 心理話術拆解。
使用官方 Google Gen AI SDK，並在 API 失敗時保留規則引擎降級能力。
"""
import json
import logging
import math
import os
import re

logger = logging.getLogger(__name__)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")


def _parse_response_text(response_text: str) -> dict:
    """解析 Gemini JSON 回覆，兼容 Markdown code fence。"""
    if not response_text or not response_text.strip():
        raise ValueError("Gemini 回傳空白內容")

    cleaned = response_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^\`\`\`(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*\`\`\`$", "", cleaned)

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            raise ValueError("Gemini 回覆不是有效 JSON")
        data = json.loads(match.group(0))

    if not isinstance(data, dict):
        raise ValueError("Gemini JSON 格式必須是物件")

    try:
        confidence = float(data.get("scam_confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    if not math.isfinite(confidence):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))

    reasons = data.get("reasons", [])
    if isinstance(reasons, str):
        reasons = [reasons]
    if not isinstance(reasons, list):
        reasons = []
    reasons = [str(reason) for reason in reasons if reason]

    return {"scam_confidence": confidence, "reasons": reasons}


def call_gemini(text: str) -> dict:
    """
    回傳格式: {"scam_confidence": 0.0~1.0, "reasons": [str, ...]}。
    任何 SDK、權限、額度或模型錯誤都會記錄在 Render Logs，並安全降級。
    """
    api_key = os.getenv("GEMINI_API_KEY") or GEMINI_API_KEY
    if not api_key:
        logger.warning("未設定 GEMINI_API_KEY，使用純規則降級評估")
        return {
            "scam_confidence": 0.0,
            "reasons": ["未設定 GEMINI_API_KEY，採純規則降級評估"],
        }

    try:
        from google import genai

        client = genai.Client(api_key=api_key)
        model_name = os.getenv("GEMINI_MODEL", GEMINI_MODEL)
        prompt = (
            "你是反詐騙分析助手。請用繁體中文、白話文條列拆解下列訊息中的心理操弄手法，"
            "並以 0~1 的信心值評估此訊息為詐騙的機率。"
            "請只回傳 JSON，不要加 Markdown："
            '{"scam_confidence": 0.0, "reasons": ["原因一"]}\n\n'
            f"訊息內容：{text}"
        )
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
        )
        return _parse_response_text(response.text)
    except Exception as exc:
        logger.error(
            "Gemini API 呼叫失敗（%s）：%s",
            type(exc).__name__,
            str(exc)[:500],
        )
        return {
            "scam_confidence": 0.0,
            "reasons": ["Gemini 呼叫失敗，已降級為純規則評估"],
        }
