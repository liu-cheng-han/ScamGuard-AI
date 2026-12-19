
"""
從政府資料開放平台警政署資料集同步「遭停止解析涉詐網站」網域。
資料集 ID 176455；下載資源 URL 由資料集 metadata 動態取得。
執行：python -m app.sync_165
"""
import csv
import io
import json
import logging
import os
from urllib.parse import urlparse

import requests

from app.blacklist import extract_domain

logger = logging.getLogger(__name__)

DATASET_ID = "176455"

METADATA_URL = os.getenv(
    "165_DATASET_METADATA_URL",
    f"https://data.gov.tw/api/v2/rest/dataset/{DATASET_ID}",
)

ALLOWED_HOST_SUFFIXES = (".gov.tw",)


def _find_download_urls(value) -> list[str]:
    found = []

    if isinstance(value, dict):
        for key, item in value.items():
            normalized = key.lower().replace("_", "")

            if normalized in {
                "resourcedownloadurl",
                "downloadurl",
                "resourceurl",
                "url",
            } and isinstance(item, str):
                found.append(item)
            else:
                found.extend(_find_download_urls(item))

    elif isinstance(value, list):
        for item in value:
            found.extend(_find_download_urls(item))

    return found


def _is_trusted_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    return (
        parsed.scheme == "https"
        and any(host.endswith(suffix) for suffix in ALLOWED_HOST_SUFFIXES)
    )


def _resolve_resource_url(session: requests.Session) -> str:
    override = os.getenv("165_BLACKLIST_SOURCE_URL", "").strip()

    if override:
        if not _is_trusted_url(override):
            raise ValueError("165_BLACKLIST_SOURCE_URL 必須是 HTTPS 政府網域")
        return override

    logger.info("正在取得 165 官方資料集 metadata：%s", METADATA_URL)

    response = session.get(METADATA_URL, timeout=(5, 20))
    response.raise_for_status()

    metadata = response.json()
    candidates = _find_download_urls(metadata)

    for candidate in candidates:
        if _is_trusted_url(candidate):
            return candidate

    raise ValueError("官方資料集 metadata 未提供可辨識的 HTTPS 政府下載網址")


def _parse_csv_domains(payload: bytes) -> set[str]:
    text = None

    for encoding in ("utf-8-sig", "cp950", "big5"):
        try:
            text = payload.decode(encoding)
            break
        except UnicodeDecodeError:
            continue

    if text is None:
        raise ValueError("官方 CSV 編碼無法辨識")

    reader = csv.DictReader(io.StringIO(text))

    if not reader.fieldnames:
        raise ValueError("官方 CSV 缺少欄位標題")

    domain_keys = [
        key for key in reader.fieldnames
        if key and (
            "網域" in key
            or "domain" in key.lower()
            or "網址" in key
        )
    ]

    if not domain_keys:
        raise ValueError("官方 CSV 找不到網域／網址欄位")

    domains = set()

    for row in reader:
        for key in domain_keys:
            domain = extract_domain(row.get(key, ""))

            if domain:
                domains.add(domain)

    if not domains:
        raise ValueError(
            "官方 CSV 沒有可用網域；為避免清空資料庫，取消同步"
        )

    return domains


def _replace_domains(domains: set[str]) -> int:
    """使用 PostgreSQL COPY 批次匯入，避免大量逐筆 INSERT。"""

    if not domains:
        raise ValueError("網域清單為空，取消更新")

    database_url = os.getenv("DATABASE_URL")

    if database_url:
        import psycopg2

        logger.info(
            "正在以 PostgreSQL COPY 批次匯入 %s 個網域",
            len(domains),
        )

        with psycopg2.connect(
            database_url,
            connect_timeout=15,
            options="-c statement_timeout=120000",
        ) as conn:

            with conn.cursor() as cur:

                # 正式資料表保留 PRIMARY KEY
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS blacklist_165 (
                        domain TEXT PRIMARY KEY
                    )
                """)

                # 暫存表不建立索引，避免大量索引寫入問題
                cur.execute("""
                    CREATE TEMP TABLE blacklist_165_staging (
                        domain TEXT NOT NULL
                    ) ON COMMIT DROP
                """)

                # 關鍵修正：使用真正的換行符號 \n
                payload = io.StringIO(
                    "".join(
                        f"{domain}\n"
                        for domain in sorted(domains)
                    )
                )

                logger.info("開始 COPY 匯入暫存表")

                cur.copy_from(
                    payload,
                    "blacklist_165_staging",
                    columns=("domain",),
                )

                logger.info("COPY 完成，開始更新正式清單")

                # 在同一個交易中替換，失敗時自動回滾
                cur.execute("DELETE FROM blacklist_165")

                cur.execute("""
                    INSERT INTO blacklist_165 (domain)
                    SELECT DISTINCT domain
                    FROM blacklist_165_staging
                """)

                logger.info("正式清單更新完成")

        return len(domains)

    # SQLite 備援
    import sqlite3

    path = os.getenv("SQLITE_PATH", "blacklist.db")

    with sqlite3.connect(path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blacklist_165 (
                domain TEXT PRIMARY KEY
            )
        """)

        conn.execute("DELETE FROM blacklist_165")

        conn.executemany(
            "INSERT OR IGNORE INTO blacklist_165(domain) VALUES (?)",
            [(domain,) for domain in sorted(domains)],
        )

    return len(domains)


def sync_official_dataset() -> dict:
    """下載官方資料集，驗證格式後原子性替換網域清單。"""

    with requests.Session() as session:

        session.headers.update({
            "User-Agent": "ScamGuardAI/1.0"
        })

        resource_url = _resolve_resource_url(session)

        logger.info("正在下載 165 官方 CSV：%s", resource_url)

        response = session.get(
            resource_url,
            timeout=(5, 30),
        )

        response.raise_for_status()

        domains = _parse_csv_domains(response.content)

        logger.info(
            "官方 CSV 解析完成，共 %s 個網域",
            len(domains),
        )

    count = _replace_domains(domains)

    logger.info(
        "165 官方涉詐網域清單同步完成，共 %s 筆",
        count,
    )

    return {
        "dataset_id": DATASET_ID,
        "count": count,
        "source": resource_url,
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    print(
        json.dumps(
            sync_official_dataset(),
            ensure_ascii=False,
        )
    )
