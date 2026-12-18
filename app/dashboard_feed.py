"""
家屬端雙向授權推播：紅燈警報同步至 React 儀表板
MVP 以記憶體佇列實作；正式環境可替換為 Redis pub/sub 或 WebSocket。
"""
from datetime import datetime, timezone
from collections import deque

_ALERTS = deque(maxlen=200)


def push_alert_to_family(family_group_id: str | None, result: dict, masked_text: str) -> None:
    _ALERTS.appendleft(
        {
            "family_group_id": family_group_id,
            "light": result["light"],
            "score": result["score"],
            "preview": masked_text[:60],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )


def get_recent_alerts(limit: int = 20) -> list[dict]:
    return list(_ALERTS)[:limit]
