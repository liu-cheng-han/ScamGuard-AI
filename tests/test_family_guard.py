import app.family_guard as guard


def test_family_group_requires_explicit_activation(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "SQLITE_PATH", str(tmp_path / "family.db"))
    monkeypatch.setattr(guard, "DATABASE_URL", None)
    assert guard.is_group_enabled("C-group") is False
    token = guard.activate_group("C-group")
    assert guard.is_group_enabled("C-group") is True
    assert guard.get_group_for_dashboard_token(token) == "C-group"
    assert guard.get_group_for_dashboard_token("wrong-token") is None
    guard.deactivate_group("C-group")
    assert guard.is_group_enabled("C-group") is False
    assert guard.get_group_for_dashboard_token(token) is None


def test_alerts_are_persisted_and_group_scoped(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "SQLITE_PATH", str(tmp_path / "family.db"))
    monkeypatch.setattr(guard, "DATABASE_URL", None)
    guard.activate_group("C-family")
    saved = guard.save_alert(
        "C-family",
        {"light": "RED", "score": 95},
        "請勿提供 OTP 123456",
    )
    assert saved["score"] == 95
    assert guard.get_alerts(group_id="C-family")[0]["preview"] == "請勿提供 OTP 123456"
    assert guard.get_alerts(group_id="C-other") == []


def test_only_enabled_group_receives_red_alert(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "SQLITE_PATH", str(tmp_path / "family.db"))
    monkeypatch.setattr(guard, "DATABASE_URL", None)
    monkeypatch.setattr(guard, "requests", type("FakeRequests", (), {})())
    assert guard.push_alert_to_family(
        "C-no-consent", {"light": "RED", "score": 90}, "test"
    ) is False


def test_enabled_group_persists_and_pushes_red_alert(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "SQLITE_PATH", str(tmp_path / "family.db"))
    monkeypatch.setattr(guard, "DATABASE_URL", None)
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "test-line-token")
    guard.activate_group("C-family")

    class FakeResponse:
        def raise_for_status(self):
            return None

    calls = []
    monkeypatch.setattr(
        guard.requests,
        "post",
        lambda *args, **kwargs: (calls.append(kwargs) or FakeResponse()),
    )
    assert guard.push_alert_to_family(
        "C-family", {"light": "RED", "score": 99}, "可疑訊息"
    ) is True
    assert calls[0]["json"]["to"] == "C-family"
    assert guard.get_alerts(group_id="C-family")[0]["score"] == 99
