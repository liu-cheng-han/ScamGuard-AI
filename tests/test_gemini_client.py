import pytest

from app.gemini_client import (
    _generate_with_fallback,
    _is_retryable_error,
    _parse_response_text,
)


def test_parse_gemini_json_response():
    result = _parse_response_text(
        '{"scam_confidence": 0.85, "reasons": ["要求提供驗證碼"]}'
    )

    assert result == {
        "scam_confidence": 0.85,
        "reasons": ["要求提供驗證碼"],
    }


def test_parse_gemini_markdown_json_response():
    result = _parse_response_text(
        '```json\n{"scam_confidence": 0.6, "reasons": ["製造急迫感"]}\n```'
    )

    assert result["scam_confidence"] == 0.6
    assert result["reasons"] == ["製造急迫感"]


def test_parse_gemini_clamps_confidence_and_handles_reason_string():
    result = _parse_response_text(
        '{"scam_confidence": 2, "reasons": "要求匯款"}'
    )

    assert result["scam_confidence"] == 1.0
    assert result["reasons"] == ["要求匯款"]


def test_parse_gemini_rejects_invalid_json():
    with pytest.raises(ValueError):
        _parse_response_text("not json")


def test_detects_503_as_retryable():
    assert _is_retryable_error(
        RuntimeError("503 UNAVAILABLE: temporarily overloaded")
    )


def test_non_transient_error_is_not_retryable():
    assert not _is_retryable_error(RuntimeError("400 INVALID_ARGUMENT"))


def test_uses_fallback_after_three_primary_503_errors(monkeypatch):
    class FakeModels:
        def __init__(self):
            self.calls = []

        def generate_content(self, model, contents):
            self.calls.append(model)
            if model == "primary":
                raise RuntimeError("503 UNAVAILABLE")
            return type(
                "Response",
                (),
                {"text": '{"scam_confidence": 0.9, "reasons": ["測試"]}'},
            )()

    class FakeClient:
        def __init__(self):
            self.models = FakeModels()

    monkeypatch.setattr("app.gemini_client.time.sleep", lambda _seconds: None)
    monkeypatch.setenv("GEMINI_FALLBACK_MODEL", "backup")
    client = FakeClient()

    result = _generate_with_fallback(client, "primary", "test prompt")

    assert client.models.calls == ["primary", "primary", "primary", "backup"]
    assert result["scam_confidence"] == 0.9
    assert result["reasons"] == ["測試"]
