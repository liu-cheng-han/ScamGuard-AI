"""
家庭守護圈：LINE 群組明確啟用、群組專屬儀表板及持久化警報。
正式環境建議設定 PostgreSQL DATABASE_URL；SQLite 僅供本機開發。
"""
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
from datetime import datetime, timezone

import requests

logger = logging.getLogger(__name__)
DATABASE_URL = os.getenv("DATABASE_URL")
SQLITE_PATH = os.getenv("SQLITE_PATH", "scamguard.db")


def _connect():
    if DATABASE_URL:
        import psycopg2
        return psycopg2.connect(DATABASE_URL)
    return sqlite3.connect(SQLITE_PATH)


def _init_db():
    conn = _connect()
    try:
        cur = conn.cursor()
        if DATABASE_URL:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS family_groups (
                    group_id TEXT PRIMARY KEY,
                    enabled BOOLEAN NOT NULL DEFAULT FALSE,
                    enabled_at TEXT,
                    dashboard_token_hash TEXT
                )
            """)
            cur.execute("""
                ALTER TABLE family_groups ADD COLUMN IF NOT EXISTS dashboard_token_hash TEXT
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS family_alerts (
                    id BIGSERIAL PRIMARY KEY,
                    group_id TEXT NOT NULL,
                    light TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    preview TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
        else:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS family_groups (
                    group_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    enabled_at TEXT,
                    dashboard_token_hash TEXT
                )
            """)
            columns = {
                row[1] for row in cur.execute("PRAGMA table_info(family_groups)")
            }
            if "dashboard_token_hash" not in columns:
                cur.execute(
                    "ALTER TABLE family_groups ADD COLUMN dashboard_token_hash TEXT"
                )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS family_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id TEXT NOT NULL,
                    light TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    preview TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
        conn.commit()
    finally:
        conn.close()


def _sql(query: str) -> str:
    return query if DATABASE_URL else query.replace("%s", "?")


def activate_group(group_id: str) -> str:
    """啟用群組並輪替該群組專屬儀表板存取碼。"""
    _init_db()
    conn = _connect()
    now = datetime.now(timezone.utc).isoformat()
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        cur = conn.cursor()
        if DATABASE_URL:
            cur.execute(
                """INSERT INTO family_groups
                   (group_id, enabled, enabled_at, dashboard_token_hash)
                   VALUES (%s, TRUE, %s, %s)
                   ON CONFLICT(group_id) DO UPDATE SET enabled=TRUE,
                   enabled_at=EXCLUDED.enabled_at,
                   dashboard_token_hash=EXCLUDED.dashboard_token_hash""",
                (group_id, now, token_hash),
            )
        else:
            cur.execute(
                """INSERT INTO family_groups
                   (group_id, enabled, enabled_at, dashboard_token_hash)
                   VALUES (?, 1, ?, ?)
                   ON CONFLICT(group_id) DO UPDATE SET enabled=1,
                   enabled_at=excluded.enabled_at,
                   dashboard_token_hash=excluded.dashboard_token_hash""",
                (group_id, now, token_hash),
            )
        conn.commit()
        return token
    finally:
        conn.close()


def deactivate_group(group_id: str) -> None:
    _init_db()
    conn = _connect()
    try:
        conn.cursor().execute(
            _sql("UPDATE family_groups SET enabled=FALSE WHERE group_id=%s"),
            (group_id,),
        )
        conn.commit()
    finally:
        conn.close()


def is_group_enabled(group_id: str | None) -> bool:
    if not group_id:
        return False
    _init_db()
    conn = _connect()
    try:
        cur = conn.cursor()
        cur.execute(
            _sql("SELECT enabled FROM family_groups WHERE group_id=%s"),
            (group_id,),
        )
        row = cur.fetchone()
        return bool(row and row[0])
    finally:
        conn.close()


def get_group_for_dashboard_token(token: str) -> str | None:
    """驗證群組專屬儀表板存取碼，僅回傳對應群組警報。"""
    if not token:
        return None
    _init_db()
    candidate = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = _connect()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT group_id, dashboard_token_hash FROM family_groups WHERE enabled=TRUE"
        )
        for group_id, stored_hash in cur.fetchall():
            if stored_hash and hmac.compare_digest(candidate, stored_hash):
                return group_id
        return None
    finally:
        conn.close()


def save_alert(group_id: str, result: dict, masked_text: str) -> dict:
    _init_db()
    created_at = datetime.now(timezone.utc).isoformat()
    preview = (masked_text or "[圖片訊息]")[:120]
    conn = _connect()
    try:
        cur = conn.cursor()
        cur.execute(
            _sql(
                """INSERT INTO family_alerts(group_id, light, score, preview, created_at)
                   VALUES (%s, %s, %s, %s, %s)"""
            ),
            (group_id, result["light"], int(result["score"]), preview, created_at),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "family_group_id": group_id,
        "light": result["light"],
        "score": int(result["score"]),
        "preview": preview,
        "timestamp": created_at,
    }


def get_alerts(limit: int = 50, group_id: str | None = None) -> list[dict]:
    _init_db()
    conn = _connect()
    try:
        cur = conn.cursor()
        if group_id:
            cur.execute(
                _sql(
                    """SELECT group_id, light, score, preview, created_at
                       FROM family_alerts WHERE group_id=%s
                       ORDER BY id DESC LIMIT %s"""
                ),
                (group_id, limit),
            )
        else:
            cur.execute(
                _sql(
                    """SELECT group_id, light, score, preview, created_at
                       FROM family_alerts ORDER BY id DESC LIMIT %s"""
                ),
                (limit,),
            )
        return [
            {
                "family_group_id": row[0],
                "light": row[1],
                "score": row[2],
                "preview": row[3],
                "timestamp": row[4],
            }
            for row in cur.fetchall()
        ]
    finally:
        conn.close()


def push_alert_to_family(group_id: str | None, result: dict, masked_text: str) -> bool:
    """只對已明確啟用守護圈的 LINE 群組發送紅燈警報。"""
    if result.get("light") != "RED" or not is_group_enabled(group_id):
        return False
    alert = save_alert(group_id, result, masked_text)
    token = os.getenv("LINE_CHANNEL_ACCESS_TOKEN", "")
    if not token:
        logger.error("缺少 LINE_CHANNEL_ACCESS_TOKEN，警報已保存但無法推播")
        return False
    message = (
        "🚨 ScamGuard AI 家庭守護圈｜高風險警報\n"
        f"風險分數：{alert['score']} / 100\n"
        f"訊息摘要：{alert['preview']}\n"
        "請先停止轉帳、不要提供驗證碼，並由家人協助撥打 165 查證。"
    )
    try:
        response = requests.post(
            "https://api.line.me/v2/bot/message/push",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={"to": group_id, "messages": [{"type": "text", "text": message}]},
            timeout=10,
        )
        response.raise_for_status()
        return True
    except requests.RequestException:
        logger.exception("家庭群組警報推播失敗；警報已保存在資料庫")
        return False
