from app.blacklist import add_to_blacklist, check_165_blacklist, extract_domain


def test_extract_domain_from_url_with_port_and_path():
    assert extract_domain("https://Sub.Example.com:8443/login") == "sub.example.com"


def test_extract_domain_from_text():
    assert extract_domain("請注意 https://bad.example.tw/pay") == "bad.example.tw"


def test_blacklist_matches_parent_domain(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLITE_PATH", str(tmp_path / "blacklist.db"))
    monkeypatch.setattr("app.blacklist.SQLITE_PATH", str(tmp_path / "blacklist.db"))
    monkeypatch.setattr("app.blacklist.DATABASE_URL", None)
    add_to_blacklist("example.com")
    assert check_165_blacklist("https://login.example.com/verify") is True


def test_blacklist_unknown_domain_is_not_match(tmp_path, monkeypatch):
    monkeypatch.setattr("app.blacklist.SQLITE_PATH", str(tmp_path / "blacklist.db"))
    monkeypatch.setattr("app.blacklist.DATABASE_URL", None)
    assert check_165_blacklist("https://safe-example.org") is False
