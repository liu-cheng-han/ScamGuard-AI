from app.url_utils import extract_urls


def test_extract_urls_from_chinese_message():
    text = "請立即登入：https://example.com/login，否則帳戶停用。"
    assert extract_urls(text) == ["https://example.com/login"]


def test_extract_urls_deduplicates_and_strips_punctuation():
    text = "https://example.com/a. 再看 https://example.com/a."
    assert extract_urls(text) == ["https://example.com/a"]


def test_extract_urls_ignores_non_http_schemes():
    assert extract_urls("ftp://example.com and javascript:alert(1)") == []
