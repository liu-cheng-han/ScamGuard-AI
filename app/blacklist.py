"""
165 反詐騙黑名單查詢
正式環境使用 PostgreSQL 16.4；未設定 DATABASE_URL 時以本機 SQLite 運作，方便開發與 GitHub Actions 測試。
"""
import os
import sqlite3
from urllib.parse import urlparse

DATABASE_URL = os.getenv("DATABASE_URL")
SQLITE_PATH = os.getenv("SQLITE_PATH", "blacklist.db")


def _get_sqlite_conn():
    conn = sqlite3.connect(SQLITE_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS blacklist_165 (domain TEXT PRIMARY KEY)"
    )
    return conn


def check_165_blacklist(url_or_text: str) -> bool:
    """回傳是否命中 165 黑名單（優先 PostgreSQL，無設定時退回本機 SQLite）。"""
    domain = urlparse(url_or_text).netloc or url_or_text

    if DATABASE_URL:
        import psycopg2  # 延後匯入，避免未安裝 psycopg2 時整包匯入失敗

        with psycopg2.connect(DATABASE_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM blacklist_165 WHERE domain = %s", (domain,)
                )
                return cur.fetchone() is not None

    conn = _get_sqlite_conn()
    try:
        cur = conn.execute(
            "SELECT 1 FROM blacklist_165 WHERE domain = ?", (domain,)
        )
        return cur.fetchone() is not None
    finally:
        conn.close()


def add_to_blacklist(domain: str) -> None:
    conn = _get_sqlite_conn()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO blacklist_165 (domain) VALUES (?)", (domain,)
        )
        conn.commit()
    finally:
        conn.close()
