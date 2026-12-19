"""
165 反詐騙黑名單查詢。
資料表由受信任的官方情資匯入流程維護；本模組不自行捏造黑名單資料。
"""
import os
import re
import sqlite3
from urllib.parse import urlparse

DATABASE_URL = os.getenv("DATABASE_URL")
SQLITE_PATH = os.getenv("SQLITE_PATH", "blacklist.db")
DOMAIN_PATTERN = re.compile(r"(?i)(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:/|$)")


def extract_domain(value: str) -> str | None:
    """從 URL 或文字擷取標準化 hostname，避免以 port/userinfo 作為查詢值。"""
    value = (value or "").strip()
    if not value:
        return None
    match = DOMAIN_PATTERN.search(value)
    if match:
        hostname = match.group(1).lower().rstrip(".")
    else:
        parsed = urlparse(value if "://" in value else "//" + value)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or len(hostname) > 253 or ".." in hostname:
        return None
    return hostname


def _domain_candidates(hostname: str) -> list[str]:
    """同時比對完整主機與其父網域，支援黑名單以根網域儲存。"""
    labels = hostname.split(".")
    return [".".join(labels[index:]) for index in range(max(1, len(labels) - 1))]


def _get_sqlite_conn():
    conn = sqlite3.connect(SQLITE_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS blacklist_165 (domain TEXT PRIMARY KEY)")
    return conn


def check_165_blacklist(url_or_text: str) -> bool:
    """比對完整 hostname 及父網域；查無官方資料不代表網址安全。"""
    domain = extract_domain(url_or_text)
    if not domain:
        return False
    candidates = _domain_candidates(domain)
    placeholders = ",".join(["%s"] * len(candidates))
    if DATABASE_URL:
        import psycopg2

        with psycopg2.connect(DATABASE_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS blacklist_165 (domain TEXT PRIMARY KEY)"
                )
                cur.execute(
                    f"SELECT 1 FROM blacklist_165 WHERE lower(domain) IN ({placeholders}) LIMIT 1",
                    tuple(candidates),
                )
                return cur.fetchone() is not None
    conn = _get_sqlite_conn()
    try:
        placeholders = ",".join(["?"] * len(candidates))
        cur = conn.execute(
            f"SELECT 1 FROM blacklist_165 WHERE lower(domain) IN ({placeholders}) LIMIT 1",
            tuple(candidates),
        )
        return cur.fetchone() is not None
    finally:
        conn.close()


def add_to_blacklist(domain: str) -> None:
    """新增經人工／官方來源驗證的網域；預設 SQLite 僅供本機開發。"""
    normalized = extract_domain(domain)
    if not normalized:
        raise ValueError("無效的網域")
    conn = _get_sqlite_conn()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO blacklist_165 (domain) VALUES (?)", (normalized,)
        )
        conn.commit()
    finally:
        conn.close()
