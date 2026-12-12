"""점검용 PC 스캔 실행기(scripts/web_scan_runner.py)의 순수 로직 검사 — 네트워크·도커 없이"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from scripts import web_scan_runner as r

JOB_ID = "11111111-2222-3333-4444-555555555555"

ZAP_A = """<?xml version="1.0"?>
<OWASPZAPReport version="2.16.0" generated="x">
<site name="https://a.example.com" host="a.example.com" port="443" ssl="true">
<alerts><alertitem><pluginid>10038</pluginid></alertitem></alerts></site>
</OWASPZAPReport>"""
ZAP_B = """<?xml version="1.0"?>
<OWASPZAPReport version="2.17.0" generated="y">
<site name="http://b.example.com" host="b.example.com" port="80" ssl="false"><alerts></alerts>
</site><site name="http://c.example.com"/>
</OWASPZAPReport>"""


def test_merge_reports_keeps_all_sites_and_first_version() -> None:
    merged = r.merge_reports([ZAP_A, ZAP_B])
    assert merged.count("<OWASPZAPReport ") == 1
    assert 'version="2.16.0"' in merged
    assert merged.count("<site ") == 3
    assert "<pluginid>10038</pluginid>" in merged
    assert merged.rstrip().endswith("</OWASPZAPReport>")


def test_merge_reports_rejects_non_zap() -> None:
    with pytest.raises(r.RunnerError):
        r.merge_reports(["<issues><issue/></issues>"])


def test_candidate_and_choose_url() -> None:
    assert r.candidate_urls(" https://a.example.com/x ") == ["https://a.example.com/x"]
    assert r.candidate_urls("a.example.com") == ["https://a.example.com", "http://a.example.com"]
    assert r.choose_url("a.example.com", lambda u: u.startswith("http://")) == (
        "http://a.example.com"
    )
    assert r.choose_url("a.example.com", lambda u: True) == "https://a.example.com"
    assert r.choose_url("a.example.com", lambda u: False) is None


def test_window_and_timeout() -> None:
    now = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)
    assert r.seconds_left(now + timedelta(minutes=10), now) == 600 - r.END_MARGIN_SECONDS
    assert r.seconds_left(now + timedelta(minutes=1), now) < 0
    assert r.scan_timeout(10_000, 20) == 20 * 60 + 300
    assert r.scan_timeout(400, 20) == 400
    assert r.scan_timeout(-5, 20) == 0


def test_parse_job() -> None:
    assert r.parse_job({"job": None}) is None
    job = r.parse_job(
        {
            "job": {
                "id": JOB_ID,
                "window_end": "2026-12-12T09:00:00+00:00",
                "urls": ["a.example.com"],
            }
        }
    )
    assert job is not None
    assert job.window_end == datetime(2026, 12, 12, 9, 0, tzinfo=UTC)
    assert job.urls == ["a.example.com"]
    with pytest.raises(r.RunnerError):
        r.parse_job({"job": {"id": "../x", "window_end": "2026-12-12T09:00:00Z", "urls": []}})
    with pytest.raises(r.RunnerError):
        r.parse_job({"job": {"id": JOB_ID, "window_end": "2026-12-12T09:00:00Z", "urls": [1]}})


def test_zap_command_is_baseline_only() -> None:
    opts = r.Options(interval=60, spider_minutes=3, max_minutes=20)
    cmd = r.zap_command("n", Path("wrk"), "https://a.example.com", "r0.xml", opts)
    assert "zap-baseline.py" in cmd
    assert not any("full-scan" in c or "api-scan" in c for c in cmd)
    assert cmd[cmd.index("-t") + 1] == "https://a.example.com"


def test_load_config_validates_without_echoing_token() -> None:
    token = "hmsr_" + "A" * 43
    assert r.load_config({"HMS_URL": "https://hms.example.com", "HMS_RUNNER_TOKEN": token}) == (
        "https://hms.example.com",
        token,
    )
    with pytest.raises(SystemExit) as exc:
        r.load_config({"HMS_URL": "https://hms.example.com", "HMS_RUNNER_TOKEN": "hmsr_bad"})
    assert "hmsr_bad" not in str(exc.value)
    with pytest.raises(SystemExit):
        r.load_config({"HMS_URL": "http://hms.example.com", "HMS_RUNNER_TOKEN": token})


class FakeHms(r.Hms):
    def __init__(self, status: str = "running") -> None:
        super().__init__("https://hms.example.com", "hmsr_" + "A" * 43)
        self._status = status
        self.failed: list[str] = []
        self.submitted: list[str] = []

    def status(self, job_id: str) -> str:
        return self._status

    def submit(self, job_id: str, xml: str) -> dict[str, object]:
        self.submitted.append(xml)
        return {"status": "succeeded"}

    def fail(self, job_id: str, message: str) -> None:
        self.failed.append(message)


OPTS = r.Options(interval=60, spider_minutes=1, max_minutes=5)


def _job(minutes: int, urls: list[str]) -> r.Job:
    return r.Job(id=JOB_ID, window_end=datetime.now(UTC) + timedelta(minutes=minutes), urls=urls)


def test_process_submits_partial_and_reports_expired_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(r, "check_docker", lambda: None)
    monkeypatch.setattr(r, "choose_url", lambda t: None if t == "down" else f"https://{t}")
    monkeypatch.setattr(r, "run_zap", lambda *a: ZAP_A)
    hms = FakeHms()
    r.process(hms, _job(60, ["a.example.com", "down"]), OPTS)
    assert len(hms.submitted) == 1 and hms.failed == []

    hms = FakeHms()
    r.process(hms, _job(1, ["a.example.com"]), OPTS)
    assert hms.submitted == [] and "허용 시간 종료" in hms.failed[0]


def test_process_stops_when_cancelled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(r, "check_docker", lambda: None)

    def never(*a: object) -> str:
        raise AssertionError("취소된 작업은 스캔하지 않는다")

    monkeypatch.setattr(r, "run_zap", never)
    hms = FakeHms(status="cancelled")
    r.process(hms, _job(60, ["a.example.com"]), OPTS)
    assert hms.submitted == [] and hms.failed == []
