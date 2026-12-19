"""
Gemini API 心理話術拆解。
使用官方 Google Gen AI SDK，遇到暫時性錯誤時自動重試並切換備援模型。
"""
import json
import logging
import math
import os
import re
import time

logger = logging.getLogger(__name__)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
GEMINI_FALLBACK_MODEL = os.getenv(
    "GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite"
)
MAX_PRIMARY_ATTEMPTS = 3
GEMINI_TIMEOUT_MS = 10000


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


def _is_retryable_error(exc: Exception) -> bool:
    """辨識 Gemini 暫時性服務錯誤及流量限制。"""
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    message = str(exc).upper()
    return (
        status in (429, 500, 502, 503, 504)
        or any(
            marker in message
            for marker in (
                "429", "500", "502", "503", "504",
                "UNAVAILABLE", "RESOURCE_EXHAUSTED",
                "INTERNAL", "DEADLINE_EXCEEDED",
            )
        )
    )


def _generate_with_fallback(client, primary_model: str, prompt) -> dict:
    """主要模型最多呼叫三次；失敗後改用備援模型一次。"""
    last_error = None

    for attempt in range(MAX_PRIMARY_ATTEMPTS):
        logger.info(
            "Gemini 主要模型 %s 開始第 %s/%s 次呼叫",
            primary_model,
            attempt + 1,
            MAX_PRIMARY_ATTEMPTS,
        )
        try:
            response = client.models.generate_content(
                model=primary_model,
                contents=prompt,
            )
            result = _parse_response_text(response.text)
            logger.info("Gemini 主要模型 %s 第 %s 次呼叫成功", primary_model, attempt + 1)
            return result
        except Exception as exc:
            last_error = exc
            if not _is_retryable_error(exc):
                logger.warning(
                    "Gemini 主要模型 %s 發生非暫時性錯誤，改用備援模型：%s",
                    primary_model,
                    str(exc)[:300],
                )
                break

            if attempt < MAX_PRIMARY_ATTEMPTS - 1:
                delay = 2 ** attempt
                logger.warning(
                    "Gemini 主要模型 %s 暫時失敗（第 %s/%s 次），%s 秒後重試：%s",
                    primary_model,
                    attempt + 1,
                    MAX_PRIMARY_ATTEMPTS,
                    delay,
                    str(exc)[:300],
                )
                time.sleep(delay)

    fallback_model = os.getenv(
        "GEMINI_FALLBACK_MODEL", GEMINI_FALLBACK_MODEL
    )
    if fallback_model == primary_model:
        logger.warning("備援模型與主要模型相同，略過備援呼叫")
        raise last_error

    logger.warning("主要模型連續失敗，改用 Gemini 備援模型：%s", fallback_model)
    try:
        response = client.models.generate_content(
            model=fallback_model,
            contents=prompt,
        )
        result = _parse_response_text(response.text)
        logger.info("Gemini 備援模型 %s 呼叫成功", fallback_model)
        return result
    except Exception:
        logger.exception("Gemini 備援模型 %s 呼叫失敗", fallback_model)
        raise


def call_gemini(text: str, image_bytes: bytes | None = None, mime_type: str = "image/jpeg") -> dict:
    """
    回傳格式: {"scam_confidence": 0.0~1.0, "reasons": [str, ...]}。
    Gemini 服務暫時異常時自動重試及切換模型，最後才安全降級。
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
        from google.genai import types

        # 單次 Gemini HTTP 請求最多等待 10 秒，避免服務過載時長時間卡住。
        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(timeout=GEMINI_TIMEOUT_MS),
        )
        model_name = os.getenv("GEMINI_MODEL", GEMINI_MODEL)
        prompt = (
            "你是反詐騙分析助手。請用繁體中文、白話文條列拆解下列訊息中的心理操弄手法，"
            "並以 0~1 的信心值評估此訊息為詐騙的機率。"
            "請只回傳 JSON，不要加 Markdown："
            '{"scam_confidence": 0.0, "reasons": ["原因一"]}\n\n'
            f"訊息內容：{text}"
        )
        contents = prompt
        if image_bytes:
            contents = [prompt, types.Part.from_bytes(data=image_bytes, mime_type=mime_type)]
        return _generate_with_fallback(client, model_name, contents)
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
