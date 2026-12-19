
"""
ScamGuard AI - 雙軌混合式風險評分引擎
官方 165 黑名單 + AI 心理話術分析 + 網域年齡分析
"""
import math
import re

SCAM_KEYWORDS = re.compile(
    r"(驗證碼|OTP|解除分期|飆股|保證獲利|帳戶凍結|"
    r"解除警示|立即轉帳|匯款|點擊連結|提供密碼|"
    r"安全帳戶|網銀驗證|解除設定)"
)


def _safe_confidence(ai_res: dict) -> float:
    """安全取得 Gemini 信心值，限制在 0～1。"""
    try:
        value = float(ai_res.get("scam_confidence", 0.0))

        if not math.isfinite(value):
            return 0.0

        return max(0.0, min(value, 1.0))

    except (TypeError, ValueError, AttributeError):
        return 0.0


def _level_for(light: str) -> str:
    return {
        "RED": "HIGH",
        "YELLOW": "MEDIUM",
        "GREEN": "LOW",
    }[light]


def evaluate_scam_risk(
    text: str,
    in_165: bool,
    age_days: int | None,
    ai_res: dict,
) -> dict:
    """
    text     : 待檢測訊息內容
    in_165   : 是否命中 165 官方黑名單
    age_days : 網域註冊天數
    ai_res   : Gemini 分析結果

    官方黑名單命中時，直接判定 100 分紅燈。
    """

    reasons = []
    breakdown = {
        "official_165": 0,
        "domain_age": 0,
        "keywords": 0,
        "ai_analysis": 0,
    }

    # 第一優先：165 官方黑名單
    if in_165:
        reasons.append(
            "🚨 命中警政署 165 官方涉詐網站黑名單，"
            "請勿點擊、登入或輸入任何個人資料。"
        )

        breakdown["official_165"] = 100

        return {
            "light": "RED",
            "level": "HIGH",
            "score": 100,
            "reasons": reasons,
            "score_breakdown": breakdown,
            "official_165_hit": True,
        }

    score = 0
    text = text or ""

    # 第二軌：網域年齡
    if age_days is not None:
        try:
            age = int(age_days)
        except (TypeError, ValueError):
            age = None

        if age is not None and 0 <= age < 30:
            score += 45
            breakdown["domain_age"] = 45

            reasons.append(
                f"網址網域註冊時間僅 {age} 天，"
                "新成立網域需要提高警覺。"
            )

    # 第三軌：詐騙關鍵字
    if SCAM_KEYWORDS.search(text):
        score += 35
        breakdown["keywords"] = 35

        reasons.append(
            "訊息包含疑似詐騙關鍵字或高風險金融操作用語。"
        )

    # 第四軌：Gemini AI 心理話術分析
    confidence = _safe_confidence(ai_res)

    ai_score = int(confidence * 50)

    score += ai_score
    breakdown["ai_analysis"] = ai_score

    if confidence >= 0.7:
        reasons.append(
            "AI 分析發現較高程度的疑似詐騙話術。"
        )
    elif confidence >= 0.4:
        reasons.append(
            "AI 分析發現部分可疑話術，建議進一步確認。"
        )

    # 最終評分
    final = min(score, 100)

    light = (
        "RED" if final >= 70
        else "YELLOW" if final >= 40
        else "GREEN"
    )

    if not reasons:
        reasons.append(
            "目前未發現明確的高風險特徵，"
            "但不代表訊息或網址一定安全。"
        )

    return {
        "light": light,
        "level": _level_for(light),
        "score": final,
        "reasons": reasons,
        "score_breakdown": breakdown,
        "official_165_hit": False,
    }
