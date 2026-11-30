"""워커 시작 시 저장소 접근 점검."""

import httpx
import pytest

from modules.worker.storage import BUCKET, REPORT_BUCKET, StorageAccessError, SupabaseStorageSource

KEY = "sb_secret_test_value_never_printed_0000"


def _source(handler: httpx.MockTransport) -> SupabaseStorageSource:
    return SupabaseStorageSource("https://example.supabase.co/", KEY, transport=handler)


def test_passes_when_both_buckets_readable() -> None:
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        assert request.headers["apikey"] == KEY
        return httpx.Response(200, json={"id": request.url.path.rsplit("/", 1)[-1]})

    _source(httpx.MockTransport(handle)).check_access()
    assert seen == [f"/storage/v1/bucket/{BUCKET}", f"/storage/v1/bucket/{REPORT_BUCKET}"]


def test_wrong_key_fails_without_leaking_it() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "Bucket not found"})

    with pytest.raises(StorageAccessError) as raised:
        _source(httpx.MockTransport(handle)).check_access()
    message = str(raised.value)
    assert "SUPABASE_SERVICE_ROLE_KEY" in message and BUCKET in message
    assert KEY not in message


def test_network_error_points_to_url() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    with pytest.raises(StorageAccessError, match="SUPABASE_URL"):
        _source(httpx.MockTransport(handle)).check_access()
