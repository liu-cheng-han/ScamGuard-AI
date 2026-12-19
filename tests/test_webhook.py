import base64
import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from app import main


def _signature(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def test_webhook_rejects_invalid_signature(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_SECRET", "test-secret")
    client = TestClient(main.app)

    response = client.post(
        "/webhook",
        content=b'{"events":[]}',
        headers={"X-Line-Signature": "not-valid"},
    )

    assert response.status_code == 401


def test_webhook_accepts_empty_events(monkeypatch):
    secret = "test-secret"
    monkeypatch.setenv("LINE_CHANNEL_SECRET", secret)
    body = b'{"destination":"U123","events":[]}'
    client = TestClient(main.app)

    response = client.post(
        "/webhook",
        content=body,
        headers={"X-Line-Signature": _signature(body, secret)},
    )

    assert response.status_code == 200
    assert response.json() == {"status": "accepted", "queued": 0}


def test_webhook_queues_line_text_event(monkeypatch):
    secret = "test-secret"
    monkeypatch.setenv("LINE_CHANNEL_SECRET", secret)
    queued = []

    async def fake_pipeline(event):
        queued.append(event)

    monkeypatch.setattr(main, "process_scam_pipeline", fake_pipeline)
    payload = {
        "destination": "U123",
        "events": [
            {
                "type": "message",
                "replyToken": "reply-token",
                "message": {"type": "text", "id": "1", "text": "可疑訊息"},
                "source": {"type": "group", "groupId": "group-123"},
            },
            {
                "type": "message",
                "replyToken": "ignored",
                "message": {"type": "image", "id": "2"},
            },
            {"type": "follow", "replyToken": "ignored"},
        ],
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    client = TestClient(main.app)

    response = client.post(
        "/webhook",
        content=body,
        headers={"X-Line-Signature": _signature(body, secret)},
    )

    assert response.status_code == 200
    assert response.json() == {"status": "accepted", "queued": 2}
    assert len(queued) == 2
    assert queued[0]["message"]["text"] == "可疑訊息"
    assert queued[1]["message"]["type"] == "image"


def test_webhook_queues_group_join_and_leave(monkeypatch):
    secret = "test-secret"
    monkeypatch.setenv("LINE_CHANNEL_SECRET", secret)
    queued = []

    async def fake_join(event):
        queued.append(event)

    monkeypatch.setattr(main, "process_group_join", fake_join)
    payload = {
        "events": [
            {
                "type": "join",
                "replyToken": "join-token",
                "source": {"type": "group", "groupId": "C-family"},
            },
            {
                "type": "leave",
                "source": {"type": "group", "groupId": "C-family"},
            },
        ]
    }
    body = json.dumps(payload).encode()
    response = TestClient(main.app).post(
        "/webhook",
        content=body,
        headers={"X-Line-Signature": _signature(body, secret)},
    )
    assert response.status_code == 200
    assert response.json()["queued"] == 1
    assert queued[0]["type"] == "join"


def test_dashboard_requires_group_bearer_token(monkeypatch):
    monkeypatch.setattr(
        main, "get_group_for_dashboard_token",
        lambda token: "C-family" if token == "group-secret" else None,
    )
    monkeypatch.setattr(main, "get_alerts", lambda limit, group_id=None: [])
    client = TestClient(main.app)
    assert client.get("/dashboard/alerts").status_code == 401
    assert client.get(
        "/dashboard/alerts",
        headers={"Authorization": "Bearer wrong-secret"},
    ).status_code == 401
    response = client.get(
        "/dashboard/alerts",
        headers={"Authorization": "Bearer group-secret"},
    )
    assert response.status_code == 200


def test_dashboard_page_is_served():
    response = TestClient(main.app).get("/dashboard")
    assert response.status_code == 200
    assert "家庭守護圈" in response.text
