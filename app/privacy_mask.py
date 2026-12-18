"""
個資去識別化遮罩：手機號碼等個資以 [REDACTED] 取代
對應簡報第 7 頁：第二層 FastAPI 非同步與安全層
"""
import re

PHONE_PATTERN = re.compile(r"09\d{2}[-\s]?\d{3}[-\s]?\d{3}")


def mask_pii(text: str) -> str:
    return PHONE_PATTERN.sub("[REDACTED]", text)
