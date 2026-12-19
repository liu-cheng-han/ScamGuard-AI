"""
ScamGuard AI - 雙軌混合式風險評分引擎
對應簡報第 8 頁：核心程式解析
"""
import re

SCAM_KEYWORDS = r"(驗證碼|OTP|解除分期|飆股)"


def evaluate_scam_risk(text: str, in_165: bool, age_days: int | None, ai_res: dict) -> dict:
    """
    text     : 待檢測訊息內容
    in_165   : 是否命中 165 反詐騙黑名單
    age_days : 網域註冊天數 (None 代表無網域資訊)
    ai_res   : Gemini 心理話術拆解結果, 需含 scam_confidence (0.0~1.0)
    """
    if in_165:
        return {"light": "RED", "level": "HIGH", "score": 100}

    score = 0

    if age_days is not None and 0 <= age_days < 30:
        score += 45

    if re.search(SCAM_KEYWORDS, text):
        score += 35

    score += int(ai_res.get("scam_confidence", 0.0) * 50)

    final = min(score, 100)
    light = "RED" if final >= 70 else ("YELLOW" if final >= 40 else "GREEN")

    return {"light": light, "level": _level_for(light), "score": final}


def _level_for(light: str) -> str:
    return {"RED": "HIGH", "YELLOW": "MEDIUM", "GREEN": "LOW"}[light]
