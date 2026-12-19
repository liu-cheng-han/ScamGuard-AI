import pytest

from app.sync_165 import _parse_csv_domains, _resolve_resource_url


class FakeResponse:
    def __init__(self, data=None, content=b""):
        self._data = data
        self.content = content

    def raise_for_status(self):
        return None

    def json(self):
        return self._data


class FakeSession:
    def get(self, url, timeout):
        return FakeResponse(
            {"distribution": [{"resourceDownloadURL": "https://opdadm.moi.gov.tw/data.csv"}]}
        )


def test_resolves_dynamic_official_resource_url():
    assert _resolve_resource_url(FakeSession()) == "https://opdadm.moi.gov.tw/data.csv"


def test_rejects_non_government_resource():
    class BadSession:
        def get(self, url, timeout):
            return FakeResponse(
                {"distribution": [{"resourceDownloadURL": "https://example.com/data.csv"}]}
            )

    with pytest.raises(ValueError):
        _resolve_resource_url(BadSession())


def test_parses_official_csv_domain_field():
    csv_data = "民國年月,網域,網站性質\n115年12月,https://bad.example.tw/login,釣魚網站\n"
    assert _parse_csv_domains(csv_data.encode("utf-8")) == {"bad.example.tw"}


def test_refuses_empty_or_unknown_csv():
    with pytest.raises(ValueError):
        _parse_csv_domains("網域,網站性質\n".encode("utf-8"))
