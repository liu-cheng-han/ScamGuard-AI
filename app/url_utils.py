"""
安全轉址展開：timeout=3s / verify=True / 協定白名單
對應簡報第 11 頁：團隊修正採納版
"""
from urllib.parse import urlparse
import requests


def safe_expand_url(url: str) -> str | None:
    if urlparse(url).scheme not in {"http", "https"}:
        return None
    try:
        with requests.get(url, timeout=3, stream=True, verify=True) as res:
            return res.url
    except (requests.exceptions.SSLError, requests.RequestException):
        return None


def extract_domain_age_days(url: str) -> int | None:
    """以 python-whois 查詢網域註冊天數，查無資料回傳 None。"""
    try:
        import whois
        from datetime import datetime

        domain = urlparse(url).netloc
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            return None
        return (datetime.now() - created).days
    except Exception:
        return None
