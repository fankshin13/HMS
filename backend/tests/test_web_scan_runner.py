"""점검용 PC 스캔 실행기(scripts/web_scan_runner.py)의 순수 로직 검사 — 네트워크·도커 없이"""

import re
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from email.message import Message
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


def test_docker_command_is_baseline_only() -> None:
    opts = r.Options(interval=60, spider_minutes=3, max_minutes=20)
    cmd = r.docker_command("n", Path("wrk"), "https://a.example.com", "r0.xml", opts)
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
    monkeypatch.setattr(r, "resolve_engine", lambda c, e: None)
    monkeypatch.setattr(r, "choose_url", lambda t: None if t == "down" else f"https://{t}")
    monkeypatch.setattr(r, "run_zap", lambda *a: ZAP_A)
    hms = FakeHms()
    r.process(hms, _job(60, ["a.example.com", "down"]), OPTS)
    assert len(hms.submitted) == 1 and hms.failed == []

    hms = FakeHms()
    r.process(hms, _job(1, ["a.example.com"]), OPTS)
    assert hms.submitted == [] and "허용 시간 종료" in hms.failed[0]


def test_process_stops_when_cancelled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(r, "resolve_engine", lambda c, e: None)

    def never(*a: object) -> str:
        raise AssertionError("취소된 작업은 스캔하지 않는다")

    monkeypatch.setattr(r, "run_zap", never)
    hms = FakeHms(status="cancelled")
    r.process(hms, _job(60, ["a.example.com"]), OPTS)
    assert hms.submitted == [] and hms.failed == []


def test_baseline_plan_is_passive_only() -> None:
    opts = r.Options(interval=60, spider_minutes=3, max_minutes=20)
    plan = r.baseline_plan("https://a.example.com/app/x", Path("wrk"), "r0.xml", opts)
    jobs = plan["jobs"]
    assert isinstance(jobs, list)
    types = [j["type"] for j in jobs]
    assert types == ["passiveScan-config", "spider", "passiveScan-wait", "report"]
    assert not any("ascan" in t.lower() or "activescan" in t.lower() for t in types)
    assert jobs[1]["parameters"] == {"url": "https://a.example.com/", "maxDuration": 3}
    assert jobs[3]["parameters"]["template"] == "traditional-xml"
    env = plan["env"]
    assert isinstance(env, dict)
    assert env["contexts"][0]["urls"] == ["https://a.example.com/app/x", "https://a.example.com/"]
    assert r.site_root("http://b.example.com:8080?q=1") == "http://b.example.com:8080/"


def _fake_zap(home: Path, versions: list[str]) -> None:
    home.mkdir(parents=True)
    for v in versions:
        (home / f"zap-{v}.jar").write_text("")
    (home / "zap-extensions.jar").write_text("")


def test_find_local_zap_picks_newest_jar_and_bundled_java(tmp_path: Path) -> None:
    home = tmp_path / "ZAP" / "Zed Attack Proxy"
    _fake_zap(home, ["2.9.0", "2.16.1"])
    java = home / "jre" / "bin" / "java"
    java.parent.mkdir(parents=True)
    java.write_text("")
    zap = r.find_local_zap({"ProgramFiles": str(tmp_path)})
    assert zap is not None
    assert zap.jar.name == "zap-2.16.1.jar"
    assert zap.java == str(java)
    assert r.jar_version("zap-extensions.jar") is None
    cmd = r.local_command(zap, tmp_path / "h", tmp_path / "plan.yaml", 51234)
    assert cmd[:4] == [str(java), "-Xmx1g", "-jar", str(zap.jar)]
    assert {"-cmd", "-silent", "-autorun"} <= set(cmd)
    assert cmd[cmd.index("-port") + 1] == "51234"
    assert cmd[cmd.index("-host") + 1] == "127.0.0.1"


def test_find_local_zap_in_tools_folder_without_zap_home(tmp_path: Path) -> None:
    # C:\\Tools\\ZAP 처럼 설치 파일 기본 위치가 아닌 곳(jar 가 폴더 바로 아래)
    home = tmp_path / "Tools" / "ZAP"
    _fake_zap(home, ["2.17.1"])
    java = home / "jre" / "bin" / "java"
    java.parent.mkdir(parents=True)
    java.write_text("")
    zap = r.find_local_zap({"SystemDrive": str(tmp_path)})
    assert zap is not None
    assert zap.jar == home / "zap-2.17.1.jar"


def test_zap_home_may_point_to_parent_folder(tmp_path: Path) -> None:
    home = tmp_path / "ZAP" / "Zed Attack Proxy"
    _fake_zap(home, ["2.16.1"])
    (home / "jre" / "bin").mkdir(parents=True)
    (home / "jre" / "bin" / "java").write_text("")
    zap = r.find_local_zap({"ZAP_HOME": str(tmp_path / "ZAP")})
    assert zap is not None and zap.home == home


def test_missing_zap_hint_explains_zap_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(r, "default_zap_dirs", lambda env: [tmp_path / "none"])
    with pytest.raises(r.RunnerError) as caught:
        r.resolve_engine("local", {})
    assert "setx ZAP_HOME" in str(caught.value)
    assert "zap-*.jar" in str(caught.value)
    with pytest.raises(r.RunnerError, match=re.escape("에 zap-<버전>.jar 가 없습니다")) as caught:
        r.resolve_engine("local", {"ZAP_HOME": str(tmp_path / "wrong")})
    assert str(tmp_path / "wrong") in str(caught.value)


def test_free_port_skips_busy_port() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        taken = busy.getsockname()[1]
        port = r.free_port()
        assert 0 < port < 65536 and port != taken
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))  # 실제로 비어 있어야 한다


def test_resolve_engine_local_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(r, "default_zap_dirs", lambda env: [tmp_path / "none"])
    with pytest.raises(r.RunnerError, match="ZAP 을 찾지 못했습니다"):
        r.resolve_engine("local", {})

    def no_docker() -> None:
        raise r.RunnerError("x")

    monkeypatch.setattr(r, "check_docker", no_docker)
    with pytest.raises(r.RunnerError, match="ZAP\\(Windows 설치 파일\\)을 설치"):
        r.resolve_engine("auto", {})


FAKE_JAVA = """#!{python}
import json, sys
args = sys.argv[1:]
plan = json.load(open(args[args.index("-autorun") + 1], encoding="utf-8"))
report = plan["jobs"][-1]["parameters"]
assert "-cmd" in args and "-silent" in args
with open(report["reportDir"] + "/" + report["reportFile"], "w", encoding="utf-8") as f:
    f.write('<OWASPZAPReport version="2.16.1"><site name="x"></site></OWASPZAPReport>')
print("done")
"""


def test_run_zap_local_reads_report(tmp_path: Path) -> None:
    import sys

    home = tmp_path / "zap"
    _fake_zap(home, ["2.16.1"])
    java = tmp_path / "java"
    java.write_text(FAKE_JAVA.format(python=sys.executable))
    java.chmod(0o755)
    engine = r.LocalZap(home=home, jar=home / "zap-2.16.1.jar", java=str(java))
    work = tmp_path / "work"
    work.mkdir()
    out = r.run_zap(engine, JOB_ID, 0, "https://a.example.com", work, OPTS, 60)
    assert '<site name="x">' in out


def test_parse_job_mode() -> None:
    base = {"id": JOB_ID, "window_end": "2026-12-14T21:00:00+00:00", "urls": ["t.example.com"]}
    job = r.parse_job({"job": {**base, "mode": "active"}})
    assert job is not None and job.mode == "active"
    job = r.parse_job({"job": base})
    assert job is not None and job.mode == "passive"
    with pytest.raises(r.RunnerError):
        r.parse_job({"job": {**base, "mode": "attack"}})


def test_active_plan_is_rate_limited() -> None:
    opts = r.Options(interval=60, spider_minutes=3, max_minutes=20, delay_ms=300)
    plan = r.baseline_plan("https://t.example.com/", Path("wrk"), "r0.xml", opts, "active")
    jobs = plan["jobs"]
    assert isinstance(jobs, list)
    assert [j["type"] for j in jobs] == [
        "passiveScan-config",
        "spider",
        "passiveScan-wait",
        "activeScan",
        "passiveScan-wait",
        "report",
    ]
    assert jobs[1]["parameters"]["threadCount"] == 1
    active = jobs[3]["parameters"]
    assert active["threadPerHost"] == 1
    assert active["delayInMs"] == 300
    assert active["maxScanDurationInMins"] == 20
    assert r.scan_minutes(opts, "active") == 63
    assert r.scan_minutes(opts, "passive") == 20


def test_active_scan_needs_local_zap(tmp_path: Path) -> None:
    with pytest.raises(r.RunnerError, match="설치한 ZAP"):
        r.run_zap(None, JOB_ID, 0, "https://t.example.com", tmp_path, OPTS, 60, "active")


def test_process_passes_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_run(*args: object) -> str:
        seen.append(str(args[-1]))
        return ZAP_A

    monkeypatch.setattr(r, "resolve_engine", lambda c, e: None)
    monkeypatch.setattr(r, "choose_url", lambda t: f"https://{t}")
    monkeypatch.setattr(r, "run_zap", fake_run)
    hms = FakeHms()
    job = r.Job(
        id=JOB_ID,
        window_end=datetime.now(UTC) + timedelta(minutes=60),
        urls=["t.example.com"],
        mode="active",
    )
    r.process(hms, job, OPTS)
    assert seen == ["active"] and len(hms.submitted) == 1


class _Response:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://hms.example.com/x", code, "err", Message(), None)


def _client(sleeps: list[float]) -> r.Hms:
    return r.Hms("https://hms.example.com", "hmsr_" + "A" * 43, (5, 20, 60), sleeps.append)


def test_post_retries_transient_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    errors: list[Exception] = [
        urllib.error.URLError(OSError(11001, "getaddrinfo failed")),
        _http_error(503),
    ]

    def fake_urlopen(request: object, timeout: float) -> _Response:
        if errors:
            raise errors.pop(0)
        return _Response(b'{"status": "succeeded"}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    sleeps: list[float] = []
    assert _client(sleeps).post_json("/x", {}) == {"status": "succeeded"}
    assert sleeps == [5, 20]


def test_post_gives_up_after_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    def down(request: object, timeout: float) -> _Response:
        raise urllib.error.URLError(OSError(11001, "getaddrinfo failed"))

    monkeypatch.setattr(urllib.request, "urlopen", down)
    sleeps: list[float] = []
    with pytest.raises(r.RunnerError, match="연결하지 못했습니다"):
        _client(sleeps).post_json("/x", {})
    assert sleeps == [5, 20, 60]


@pytest.mark.parametrize(("code", "error"), [(401, r.AuthError), (400, r.RunnerError)])
def test_post_does_not_retry_client_errors(
    monkeypatch: pytest.MonkeyPatch, code: int, error: type[Exception]
) -> None:
    def reject(request: object, timeout: float) -> _Response:
        raise _http_error(code)

    monkeypatch.setattr(urllib.request, "urlopen", reject)
    sleeps: list[float] = []
    with pytest.raises(error):
        _client(sleeps).post_json("/x", {})
    assert sleeps == []


def test_process_saves_unsent_result(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Offline(FakeHms):
        def submit(self, job_id: str, xml: str) -> dict[str, object]:
            raise r.RunnerError("HMS 에 연결하지 못했습니다")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(r, "resolve_engine", lambda c, e: None)
    monkeypatch.setattr(r, "choose_url", lambda t: f"https://{t}")
    monkeypatch.setattr(r, "run_zap", lambda *a: ZAP_A)
    hms = Offline()
    r.process(hms, _job(30, ["a.example.com"]), OPTS)
    saved = tmp_path / f"hms-unsent-{JOB_ID[:8]}.xml"
    assert saved.exists() and "10038" in saved.read_text(encoding="utf-8")
    assert hms.failed == ["HMS 에 연결하지 못했습니다"]
