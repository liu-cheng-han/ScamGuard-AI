"""
個資去識別化遮罩：手機、電子郵件、台灣身分證及疑似長帳號數字。
遮罩是風險降低措施，不保證辨識所有格式或所有個資。
"""
import re

PHONE_PATTERN = re.compile(r"(?<!\d)09\d{2}[-\s]?\d{3}[-\s]?\d{3}(?!\d)")
EMAIL_PATTERN = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
TW_ID_PATTERN = re.compile(r"(?<![A-Z0-9])[A-Z][12]\d{8}(?!\d)", re.IGNORECASE)
LONG_NUMBER_PATTERN = re.compile(r"(?<!\d)\d{12,16}(?!\d)")


def mask_pii(text: str) -> str:
    if not text:
        return ""
    masked = PHONE_PATTERN.sub("[電話已遮罩]", text)
    masked = EMAIL_PATTERN.sub("[電子郵件已遮罩]", masked)
    masked = TW_ID_PATTERN.sub("[身分證字號已遮罩]", masked)
    return LONG_NUMBER_PATTERN.sub("[疑似帳號已遮罩]", masked)
