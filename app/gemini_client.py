"""
Gemini API 心理話術拆解
未設定 GEMINI_API_KEY 時回傳保守預設值（純規則降級模式），確保服務不因外部 API 中斷而掛掉。
"""
import os

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")


def call_gemini(text: str) -> dict:
    """
    回傳格式: {"scam_confidence": 0.0~1.0, "reasons": [str, ...]}
    """
    if not GEMINI_API_KEY:
        return {"scam_confidence": 0.0, "reasons": ["未設定 GEMINI_API_KEY，採純規則降級評估"]}

    try:
        import google.generativeai as genai

        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel("gemini-1.5-flash")
        prompt = (
            "你是反詐騙分析助手，請用白話文條列拆解下列訊息中的心理操弄手法，"
            "並以 0~1 的信心值評估此訊息為詐騙的機率。"
            "請僅回傳 JSON：{\"scam_confidence\": float, \"reasons\": [string]}\n\n"
            f"訊息內容：{text}"
        )
        response = model.generate_content(prompt)
        import json

        return json.loads(response.text)
    except Exception:
        return {"scam_confidence": 0.0, "reasons": ["Gemini 呼叫失敗，降級為純規則評估"]}
