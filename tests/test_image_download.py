import pytest

from app import main


class FakeResponse:
    def __init__(self, mime_type="image/png", chunks=None):
        self.headers = {"Content-Type": mime_type}
        self.chunks = chunks or [b"image-bytes"]

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size):
        return iter(self.chunks)

    def close(self):
        return None


def test_download_line_image_accepts_supported_image(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "line-token")
    monkeypatch.setattr(
        main.requests,
        "get",
        lambda *args, **kwargs: FakeResponse("image/png", [b"abc", b"def"]),
    )
    content, mime_type = main.download_line_image("message-123")
    assert content == b"abcdef"
    assert mime_type == "image/png"


def test_download_line_image_rejects_unsupported_mime(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "line-token")
    monkeypatch.setattr(
        main.requests,
        "get",
        lambda *args, **kwargs: FakeResponse("text/html"),
    )
    with pytest.raises(ValueError):
        main.download_line_image("message-123")


def test_download_line_image_enforces_size_limit(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "line-token")
    oversized = b"x" * (10 * 1024 * 1024 + 1)
    monkeypatch.setattr(
        main.requests,
        "get",
        lambda *args, **kwargs: FakeResponse("image/jpeg", [oversized]),
    )
    with pytest.raises(ValueError):
        main.download_line_image("message-123")
