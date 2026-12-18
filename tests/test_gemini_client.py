import pytest

from app.gemini_client import _parse_response_text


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
