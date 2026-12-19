from app.risk_engine import evaluate_scam_risk


def test_165_blacklist_always_red():
    result = evaluate_scam_risk("任何內容", in_165=True, age_days=999, ai_res={})
    assert result["light"] == "RED"
    assert result["score"] == 100


def test_new_domain_plus_keyword_is_red():
    result = evaluate_scam_risk(
        "請提供您的 OTP 驗證碼",
        in_165=False,
        age_days=10,
        ai_res={"scam_confidence": 0.5},
    )
    # 45 (新網域) + 35 (關鍵字) + 25 (AI信心0.5*50) = 105，封頂 100
    assert result["score"] == 100
    assert result["light"] == "RED"


def test_normal_message_is_green():
    result = evaluate_scam_risk(
        "提醒您本月帳單已出爐",
        in_165=False,
        age_days=400,
        ai_res={"scam_confidence": 0.05},
    )
    assert result["light"] == "GREEN"


def test_false_positive_rate_guard():
    """正常催繳訊息即使命中部分關鍵字情境，分數也不應誤判為紅燈。"""
    result = evaluate_scam_risk(
        "本期帳單提醒",
        in_165=False,
        age_days=None,
        ai_res={"scam_confidence": 0.1},
    )
    assert result["light"] != "RED"


def test_high_ai_confidence_flags_subtle_scam_as_yellow():
    result = evaluate_scam_risk(
        "陌生人以一般問候開場，接著要求私下聯絡",
        in_165=False,
        age_days=None,
        ai_res={"scam_confidence": 0.9},
    )
    assert result["score"] == 45
    assert result["light"] == "YELLOW"
