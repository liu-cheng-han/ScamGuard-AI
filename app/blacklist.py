
"""
165 反詐騙黑名單查詢。
正式環境使用 PostgreSQL，資料由官方情資同步流程維護。
本模組不自行捏造黑名單資料。
"""
import os
import re
import sqlite3
from urllib.parse import urlparse

DATABASE_URL = os.getenv("DATABASE_URL")
SQLITE_PATH = os.getenv("SQLITE_PATH", "blacklist.db")

DOMAIN_PATTERN = re.compile(
    r"(?i)(?<![@a-z0-9_-])"
    r"(?:https?://)?"
    r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)"
    r"(?::\d{1,5})?"
    r"(?=[/?#\s),;.!]|$)"
)


def extract_domain(value: str) -> str | None:
    """從 URL 或文字擷取標準化 hostname。"""

    value = (value or "").strip()

    if not value:
        return None

    match = DOMAIN_PATTERN.search(value)

    if match:
        hostname = match.group(1).lower().rstrip(".")
    else:
        try:
            parsed = urlparse(
                value if "://" in value else "//" + value
            )
            hostname = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return None

    if not hostname or len(hostname) > 253:
        return None

    labels = hostname.split(".")

    if len(labels) < 2:
        return None

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
        ):
            return None

    return hostname


def _domain_candidates(hostname: str) -> list[str]:
    """
    同時比對完整主機與父網域。

    例如：
    login.example.com
    -> login.example.com
    -> example.com
    """

    labels = hostname.split(".")

    return [
        ".".join(labels[index:])
        for index in range(max(1, len(labels) - 1))
    ]


def _get_sqlite_conn():
    conn = sqlite3.connect(SQLITE_PATH)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS blacklist_165 (
            domain TEXT PRIMARY KEY
        )
    """)

    return conn


def check_165_blacklist(url_or_text: str) -> bool:
    """
    查詢 165 官方黑名單。

    True  = 命中官方黑名單
    False = 未命中或沒有有效網址

    查無黑名單不代表網址安全。
    """

    domain = extract_domain(url_or_text)

    if not domain:
        return False

    candidates = _domain_candidates(domain)

    if DATABASE_URL:
        import psycopg2

        placeholders = ",".join(
            ["%s"] * len(candidates)
        )

        with psycopg2.connect(
            DATABASE_URL,
            connect_timeout=5,
        ) as conn:

            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT 1
                    FROM blacklist_165
                    WHERE lower(domain) IN ({placeholders})
                    LIMIT 1
                    """,
                    tuple(candidates),
                )

                return cur.fetchone() is not None

    conn = _get_sqlite_conn()

    try:
        placeholders = ",".join(
            ["?"] * len(candidates)
        )

        cur = conn.execute(
            f"""
            SELECT 1
            FROM blacklist_165
            WHERE lower(domain) IN ({placeholders})
            LIMIT 1
            """,
            tuple(candidates),
        )

        return cur.fetchone() is not None

    finally:
        conn.close()


def add_to_blacklist(domain: str) -> None:
    """
    新增經人工或官方來源驗證的網域。
    正式環境寫入 PostgreSQL。
    本機開發使用 SQLite。
    """

    normalized = extract_domain(domain)

    if not normalized:
        raise ValueError("無效的網域")

    if DATABASE_URL:
        import psycopg2

        with psycopg2.connect(
            DATABASE_URL,
            connect_timeout=5,
        ) as conn:

            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO blacklist_165 (domain)
                    VALUES (%s)
                    ON CONFLICT (domain) DO NOTHING
                    """,
                    (normalized,),
                )

        return

    conn = _get_sqlite_conn()

    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO blacklist_165 (domain)
            VALUES (?)
            """,
            (normalized,),
        )

        conn.commit()

    finally:
        conn.close()
