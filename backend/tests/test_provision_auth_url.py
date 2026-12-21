"""초기 소유자 생성: Supabase Auth 주소 허용 규칙(https, 온프레미스 내부망 http)."""

import io
import json
import urllib.request

import pytest

from scripts.provision_owner import supabase_auth_creator


class _FakeResponse(io.BytesIO):
    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _capture(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    urls: list[str] = []

    def fake_urlopen(request: urllib.request.Request, timeout: float) -> _FakeResponse:
        urls.append(request.full_url)
        return _FakeResponse(json.dumps({"id": "user-1"}).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return urls


def test_http_rejected_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _capture(monkeypatch)
    create = supabase_auth_creator("http://proxy:8000", "key")
    with pytest.raises(RuntimeError, match="https"):
        create("o@example.com", "pw")
    assert urls == []


def test_internal_http_allowed_with_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _capture(monkeypatch)
    create = supabase_auth_creator("http://proxy:8000/", "key", allow_internal_http=True)
    assert create("o@example.com", "pw") == "user-1"
    assert urls == ["http://proxy:8000/auth/v1/admin/users"]


def test_other_schemes_rejected_even_with_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _capture(monkeypatch)
    create = supabase_auth_creator("file:///etc", "key", allow_internal_http=True)
    with pytest.raises(RuntimeError):
        create("o@example.com", "pw")
    assert urls == []


def test_https_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _capture(monkeypatch)
    create = supabase_auth_creator("https://x.supabase.co", "key")
    assert create("o@example.com", "pw") == "user-1"
    assert urls == ["https://x.supabase.co/auth/v1/admin/users"]
