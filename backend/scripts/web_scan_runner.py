"""HMS 웹 자동 스캔 실행기 — 점검용 PC에서 돌린다(Python 3.11+ 표준 라이브러리만 사용).

HMS 에서 승인 문서 번호·승인자·허용 시간대를 넣어 요청한 스캔 작업을 받아 OWASP ZAP 으로 돌리고
결과 XML 을 HMS 로 올린다.
  - 관찰 스캔: zap-baseline 과 같음(사이트를 둘러보며 응답만 살피고 공격 요청은 보내지 않음).
    PC 에 설치한 ZAP 또는 도커.
  - 능동 스캔: 공격 값을 실제로 보낸다. 테스트 서버 확인을 받은 작업만 HMS 가 한국 시간 야간
    22~06시에만 넘겨주고, 실행기는 호스트당 1 연결·요청 간 지연(--delay-ms)으로 속도를 제한한다.
    설치한 ZAP 으로만 실행한다.
HMS 는 결과를 "도구 초안 — 확인 필요"로만 넣는다.

필요한 것: ZAP 설치(Windows 설치 파일, Java 17 이상) 또는 도커,
이 PC 에서 점검 대상 사이트로의 접속.
ZAP 은 기본 설치 위치와 C:\\Tools\\ZAP, C:\\ZAP 에서 찾는다. 다른 곳에 두었다면 ZAP_HOME 에
설치 폴더(zap-<버전>.jar 가 있는 곳)를 넣는다(예: setx ZAP_HOME "D:\\ZAP" — 새 창부터 적용).
환경 변수:
    HMS_URL           예: https://hms.example.com
    HMS_RUNNER_TOKEN  설정 > 스캔 실행기에서 만든 토큰(hmsr_…). 화면·로그에 출력하지 않는다.

사용법:
    python web_scan_runner.py            # 60초마다 작업 확인
    python web_scan_runner.py --once     # 작업 하나만 처리하고 끝
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
TOKEN_RE = re.compile(r"^hmsr_[A-Za-z0-9_-]{43}$")
JOB_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# 시간대 끝 직전에는 새 URL 을 시작하지 않는다(결과 올리기 여유)
END_MARGIN_SECONDS = 120
USER_AGENT = "hms-scan-runner/1"


class RunnerError(Exception):
    """작업 실패로 HMS 에 알릴 오류(메시지는 500자 이내로 잘라 보낸다)"""


class _TransientError(Exception):
    """잠깐 기다렸다 다시 시도할 HMS 연결 오류"""


class AuthError(Exception):
    """토큰이 틀렸거나 폐기됨 — 실행기를 멈춘다"""


@dataclass(frozen=True)
class Job:
    id: str
    window_end: datetime
    urls: list[str]
    mode: str = "passive"  # passive: 관찰만, active: 능동(공격 값 전송, 테스트 서버·야간만)


@dataclass(frozen=True)
class Options:
    interval: int
    spider_minutes: int
    max_minutes: int
    engine: str = "auto"
    delay_ms: int = 200  # 능동 스캔 요청 간 지연(호스트당 1 연결이므로 초당 약 1000/delay_ms 건)


# ---------- HMS API ----------


# HMS 연결이 잠깐 끊기면(DNS·네트워크·서버 재시작) 이 간격(초)으로 다시 시도한 뒤 포기한다
RETRY_DELAYS = (5, 20, 60)
RETRY_HTTP_CODES = frozenset({502, 503, 504})


class Hms:
    def __init__(
        self,
        base_url: str,
        token: str,
        retry_delays: tuple[int, ...] = RETRY_DELAYS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._retry_delays = retry_delays
        self._sleep = sleep

    def post(self, path: str, body: bytes, content_type: str) -> dict[str, object]:
        """일시적 연결 오류(DNS·네트워크·502~504)는 RETRY_DELAYS 간격으로 다시 시도한다.
        같은 요청을 다시 보내도 HMS 가 작업 상태로 중복을 막는다(끝난 작업이면 상태만 돌려줌)."""
        for attempt in range(len(self._retry_delays) + 1):
            try:
                return self._post_once(path, body, content_type)
            except _TransientError as exc:
                if attempt >= len(self._retry_delays):
                    raise RunnerError(str(exc)) from None
                delay = self._retry_delays[attempt]
                print(
                    f"HMS 연결 재시도 {attempt + 1}/{len(self._retry_delays)}: {delay}초 후 ({exc})"
                )
                self._sleep(delay)
        raise RunnerError("HMS 에 연결하지 못했습니다.")  # 도달하지 않음

    def _post_once(self, path: str, body: bytes, content_type: str) -> dict[str, object]:
        request = urllib.request.Request(  # noqa: S310 - load_config 가 http(s) 만 허용
            self.base_url + path,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": content_type,
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=300) as response:  # noqa: S310
                data = json.loads(response.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise AuthError("HMS 가 실행기 토큰을 거부했습니다(틀렸거나 폐기됨).") from None
            if exc.code in RETRY_HTTP_CODES:
                raise _TransientError(f"HMS 응답 오류 {exc.code}") from None
            raise RunnerError(f"HMS 응답 오류 {exc.code}: {_error_message(exc)}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            raise _TransientError(f"HMS 에 연결하지 못했습니다: {exc}") from None
        return data if isinstance(data, dict) else {}

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        return self.post(path, json.dumps(payload).encode("utf-8"), "application/json")

    def claim(self) -> Job | None:
        return parse_job(self.post_json("/api/scan-runner/claim", {}))

    def status(self, job_id: str) -> str:
        data = self.post_json(f"/api/scan-runner/jobs/{job_id}/status", {})
        return str(data.get("status", ""))

    def submit(self, job_id: str, xml: str) -> dict[str, object]:
        return self.post(
            f"/api/scan-runner/jobs/{job_id}/result", xml.encode("utf-8"), "application/xml"
        )

    def fail(self, job_id: str, message: str) -> None:
        text = message.strip()[:500] or "알 수 없는 오류"
        self.post_json(f"/api/scan-runner/jobs/{job_id}/fail", {"error": text})


def _error_message(exc: urllib.error.HTTPError) -> str:
    try:
        data = json.loads(exc.read().decode("utf-8"))
    except (ValueError, OSError):
        return str(exc.reason)
    if isinstance(data, dict):
        error = data.get("error")
        if isinstance(error, dict):
            return str(error.get("message", exc.reason))
    return str(exc.reason)


def parse_job(data: dict[str, object]) -> Job | None:
    """claim 응답 {"job": {...}} → Job. 작업이 없으면 None"""
    raw = data.get("job")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise RunnerError("작업 정보 형식이 올바르지 않습니다.")
    job_id = raw.get("id")
    window_end = raw.get("window_end")
    urls = raw.get("urls")
    raw_mode = raw.get("mode", "passive")
    if (
        raw_mode not in ("passive", "active")
        or not isinstance(job_id, str)
        or not JOB_ID_RE.match(job_id)
        or not isinstance(window_end, str)
        or not isinstance(urls, list)
        or not all(isinstance(u, str) for u in urls)
    ):
        raise RunnerError("작업 정보 형식이 올바르지 않습니다.")
    mode = "active" if raw_mode == "active" else "passive"
    end = datetime.fromisoformat(window_end)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return Job(id=job_id, window_end=end, urls=[str(u) for u in urls], mode=mode)


# ---------- 시간대·대상 ----------


def seconds_left(window_end: datetime, now: datetime) -> float:
    """새 URL 을 시작할 수 있는 남은 시간(초). 0 이하이면 시작하지 않는다"""
    return (window_end - now).total_seconds() - END_MARGIN_SECONDS


def scan_timeout(left: float, max_minutes: int) -> int:
    """한 URL 의 최대 실행 시간(초): 남은 시간과 (ZAP 최대 시간 + 5분) 중 작은 값"""
    return int(max(0.0, min(left, max_minutes * 60 + 300)))


def scan_minutes(opts: Options, mode: str) -> int:
    """한 URL 에 ZAP 이 쓸 수 있는 최대 시간(분). 능동은 둘러보기 + 능동 + 관찰 대기 2회"""
    if mode == "active":
        return opts.spider_minutes + 3 * opts.max_minutes
    return opts.max_minutes


def candidate_urls(target: str) -> list[str]:
    """대상 → 시도할 URL. 주소에 http(s):// 가 없으면 https 먼저, 그다음 http"""
    value = target.strip()
    if re.match(r"^https?://", value, re.I):
        return [value]
    return [f"https://{value}", f"http://{value}"]


def reachable(url: str, timeout: float = 10.0) -> bool:
    """응답이 오면(4xx·5xx·인증서 오류 포함) 접속 가능으로 본다. 내용은 읽지 않는다"""
    if not re.match(r"^https?://", url, re.I):
        return False
    request = urllib.request.Request(  # noqa: S310 - 위에서 http(s) 만 허용
        url, method="HEAD", headers={"User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout):  # noqa: S310
            return True
    except urllib.error.HTTPError:
        return True
    except urllib.error.URLError as exc:
        return isinstance(exc.reason, ssl.SSLError)
    except (TimeoutError, OSError):
        return False


def choose_url(target: str, probe: Callable[[str], bool] = reachable) -> str | None:
    for url in candidate_urls(target):
        if probe(url):
            return url
    return None


# ---------- ZAP ----------

_REPORT_OPEN_RE = re.compile(r"<OWASPZAPReport\b[^>]*>", re.I)
_SITE_RE = re.compile(r"<site\b[^>]*/>|<site\b.*?</site>", re.I | re.S)
_VERSION_RE = re.compile(r'\bversion\s*=\s*"([^"]{0,50})"', re.I)


def merge_reports(reports: list[str]) -> str:
    """URL 별 ZAP XML 보고서의 <site> 를 하나의 <OWASPZAPReport> 로 합친다(내용은 고치지 않음)"""
    version = ""
    sites: list[str] = []
    for text in reports:
        head = _REPORT_OPEN_RE.search(text)
        if head is None:
            raise RunnerError("ZAP XML 보고서 형식이 아닙니다.")
        if not version:
            found = _VERSION_RE.search(head.group(0))
            version = found.group(1) if found else ""
        sites.extend(_SITE_RE.findall(text[head.end() :]))
    generated = datetime.now(UTC).strftime("%a, %d %b %Y %H:%M:%S")
    body = "\n".join(sites)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<OWASPZAPReport version="{version}" generated="{generated}">\n{body}\n'
        "</OWASPZAPReport>\n"
    )


def baseline_plan(
    url: str, workdir: Path, report: str, opts: Options, mode: str = "passive"
) -> dict[str, object]:
    """ZAP 자동화 플랜.
    관찰(passive): zap-baseline 과 같은 순서 — 관찰 규칙 설정 → 둘러보기 → 관찰 대기 → XML 보고서.
    능동(active): 둘러보기 뒤 능동 스캔(호스트당 1 연결·요청 간 지연·최대 시간)과
    관찰 대기를 더한다."""
    urls = [url]
    root = site_root(url)
    if root != url:
        urls.append(root)
    spider: dict[str, object] = {"url": root, "maxDuration": opts.spider_minutes}
    jobs: list[dict[str, object]] = [
        {
            "type": "passiveScan-config",
            "parameters": {"enableTags": False, "maxAlertsPerRule": 10},
        },
    ]
    if mode == "active":
        spider["threadCount"] = 1  # 둘러보기도 천천히
    jobs.append({"type": "spider", "parameters": spider})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": opts.max_minutes}})
    if mode == "active":
        jobs.append(active_scan_job(opts))
        jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": opts.max_minutes}})
    jobs.append(
        {
            "type": "report",
            "parameters": {
                "template": "traditional-xml",
                "reportDir": str(workdir),
                "reportFile": report,
                "reportTitle": "ZAP Scanning Report",
            },
        }
    )
    return {
        "env": {
            "contexts": [{"name": "baseline", "urls": urls}],
            "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True},
        },
        "jobs": jobs,
    }


def active_scan_job(opts: Options) -> dict[str, object]:
    """능동 스캔: 기본 규칙(강도·기준 Medium), 호스트당 1 연결, 요청 사이 지연,
    전체·규칙별 최대 시간"""
    return {
        "type": "activeScan",
        "parameters": {
            "threadPerHost": 1,
            "delayInMs": opts.delay_ms,
            "maxScanDurationInMins": opts.max_minutes,
            "maxRuleDurationInMins": min(5, opts.max_minutes),
            "maxAlertsPerRule": 10,
        },
        "policyDefinition": {"defaultStrength": "Medium", "defaultThreshold": "Medium"},
    }


def site_root(url: str) -> str:
    """https://a.example.com/x/y → https://a.example.com/ (zap-baseline 처럼 사이트 전체)"""
    match = re.match(r"^(https?://[^/?#]+)", url, re.I)
    return f"{match.group(1)}/" if match else url


def docker_command(name: str, workdir: Path, url: str, report: str, opts: Options) -> list[str]:
    """도커의 zap-baseline: 둘러보기 뒤 관찰 규칙만 적용. 능동 공격 규칙은 쓰지 않는다"""
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "-v",
        f"{workdir}:/zap/wrk/:rw",
        ZAP_IMAGE,
        "zap-baseline.py",
        "-t",
        url,
        "-x",
        report,
        "-m",
        str(opts.spider_minutes),
        "-T",
        str(opts.max_minutes),
        "-I",
    ]


@dataclass(frozen=True)
class LocalZap:
    """PC 에 설치한 ZAP: 설치 폴더, zap-<버전>.jar, java 실행 파일"""

    home: Path
    jar: Path
    java: str


def default_zap_dirs(env: dict[str, str]) -> list[Path]:
    dirs: list[Path] = []
    if env.get("ZAP_HOME"):
        home = Path(env["ZAP_HOME"])
        dirs += [home, home / "Zed Attack Proxy"]
    for key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        if env.get(key):
            dirs.append(Path(env[key]) / "ZAP" / "Zed Attack Proxy")
            if key == "LOCALAPPDATA":
                dirs.append(Path(env[key]) / "Programs" / "ZAP" / "Zed Attack Proxy")
    # 설치 파일 대신 압축본을 풀거나 설치 위치를 바꾼 경우가 흔한 곳(C:\Tools\ZAP, C:\ZAP)
    if env.get("SystemDrive"):
        drive = Path(env["SystemDrive"] + os.sep)
        for base in (drive / "Tools" / "ZAP", drive / "ZAP"):
            dirs += [base, base / "Zed Attack Proxy"]
    dirs += [
        Path("/Applications/ZAP.app/Contents/Java"),
        Path("/opt/zaproxy"),
        Path("/usr/share/zaproxy"),
    ]
    return dirs


_ZAP_JAR_RE = re.compile(r"^zap-(\d+(?:\.\d+)*)\.jar$")


def jar_version(name: str) -> tuple[int, ...] | None:
    """zap-2.16.1.jar → (2, 16, 1). ZAP 본체 jar 가 아니면 None"""
    match = _ZAP_JAR_RE.match(name)
    return tuple(int(x) for x in match.group(1).split(".")) if match else None


def find_local_zap(env: dict[str, str]) -> LocalZap | None:
    """설치 폴더의 zap-<버전>.jar 와 java(함께 설치된 jre → JAVA_HOME → PATH)를 찾는다"""
    for home in default_zap_dirs(env):
        if not home.is_dir():
            continue
        versions = [(jar_version(p.name), p) for p in home.iterdir()]
        jars = sorted((v, p) for v, p in versions if v is not None)
        if not jars:
            continue
        java = find_java(home, env)
        if java is None:
            raise RunnerError(
                f"ZAP 은 있지만 Java 를 찾지 못했습니다({home}). Java 17 이상을 설치해 주세요."
            )
        return LocalZap(home=home, jar=jars[-1][1], java=java)
    return None


def find_java(zap_home: Path, env: dict[str, str]) -> str | None:
    exe = "java.exe" if os.name == "nt" else "java"
    candidates = [zap_home / "jre" / "bin" / exe]
    if env.get("JAVA_HOME"):
        candidates.append(Path(env["JAVA_HOME"]) / "bin" / exe)
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return shutil.which("java")


def free_port() -> int:
    """이 PC 에서 비어 있는 TCP 포트(127.0.0.1). ZAP 기본 8080 을 다른 프로그램
    (열어 둔 ZAP 화면·사내 프록시·개발 서버 등)이 쓰고 있어도 스캔할 수 있게 한다"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def local_command(zap: LocalZap, zap_dir: Path, plan: Path, port: int) -> list[str]:
    """설치한 ZAP 을 화면 없이(-cmd) 실행. -silent: 업데이트 확인 등 다른 곳으로 요청하지 않음.
    -dir: 작업마다 새 설정 폴더(평소 쓰는 ZAP 설정·세션과 섞이지 않게).
    -host/-port: 내부 프록시를 이 PC 안(127.0.0.1)의 빈 포트에만 연다"""
    return [
        zap.java,
        "-Xmx1g",
        "-jar",
        str(zap.jar),
        "-cmd",
        "-silent",
        "-host",
        "127.0.0.1",
        "-port",
        str(port),
        "-dir",
        str(zap_dir),
        "-autorun",
        str(plan),
    ]


def run_zap(
    engine: LocalZap | None,
    job_id: str,
    index: int,
    url: str,
    workdir: Path,
    opts: Options,
    timeout: int,
    mode: str = "passive",
) -> str:
    """URL 하나를 스캔하고 XML 보고서 내용을 돌려준다. engine 이 None 이면 도커(관찰만)"""
    report = f"r{index}.xml"
    if engine is None and mode == "active":
        raise RunnerError("능동 스캔은 설치한 ZAP 으로만 실행합니다(--engine local).")
    if engine is None:
        name = f"hms-zap-{job_id[:8]}-{index}"
        command = docker_command(name, workdir, url, report, opts)
        cwd: Path | None = None
    else:
        plan = workdir / f"plan{index}.yaml"
        # JSON 은 YAML 로도 읽힌다(표준 라이브러리만 쓰기 위해)
        plan.write_text(
            json.dumps(baseline_plan(url, workdir, report, opts, mode)), encoding="utf-8"
        )
        command = local_command(engine, workdir / f"home{index}", plan, free_port())
        cwd = engine.home
    try:
        process = subprocess.Popen(  # noqa: S603 - 고정 인자 목록(셸 미사용)
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
    except OSError as exc:
        raise RunnerError(f"ZAP 을 실행하지 못했습니다: {exc}") from None
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        if engine is None:
            subprocess.run(  # noqa: S603
                ["docker", "rm", "-f", f"hms-zap-{job_id[:8]}-{index}"],  # noqa: S607 - PATH 의 도커
                capture_output=True,
                check=False,
            )
        raise RunnerError(f"{url}: 허용 시간 안에 끝나지 않아 중단했습니다.") from None
    path = workdir / report
    # 0 통과, 1 실패 항목·오류, 2 경고 — 보고서가 있으면 정상
    if process.returncode not in (0, 1, 2) or not path.is_file():
        tail = output.strip().splitlines()[-1:] or ["출력 없음"]
        raise RunnerError(f"{url}: ZAP 실행 실패(코드 {process.returncode}) {tail[0][:200]}")
    return path.read_text(encoding="utf-8", errors="replace")


def check_docker() -> None:
    if shutil.which("docker") is None:
        raise RunnerError("이 PC 에 도커가 없습니다.")
    done = subprocess.run(["docker", "info"], capture_output=True, check=False)  # noqa: S607
    if done.returncode != 0:
        raise RunnerError("도커가 실행 중이 아닙니다.")


def resolve_engine(choice: str, env: dict[str, str]) -> LocalZap | None:
    """--engine auto: 설치한 ZAP 이 있으면 그것, 없으면 도커. 반환값 None 은 도커"""
    if choice in ("auto", "local"):
        local = find_local_zap(env)
        if local is not None:
            return local
        if choice == "local":
            raise RunnerError("설치한 ZAP 을 찾지 못했습니다. " + zap_missing_hint(env))
    try:
        check_docker()
    except RunnerError:
        raise RunnerError(
            "ZAP 을 찾지 못했고 도커도 없습니다. "
            "ZAP 이 없으면 ZAP(Windows 설치 파일)을 설치해 주세요. " + zap_missing_hint(env)
        ) from None
    return None


def zap_missing_hint(env: dict[str, str]) -> str:
    """ZAP 을 못 찾았을 때: ZAP_HOME 이 틀렸는지, 아니면 등록하는 방법을 알려 준다"""
    if env.get("ZAP_HOME"):
        return (
            f"ZAP_HOME({env['ZAP_HOME']}) 에 zap-<버전>.jar 가 없습니다. "
            "zap-<버전>.jar 가 있는 폴더로 다시 등록해 주세요."
        )
    return (
        "이미 설치했다면 zap-<버전>.jar 가 있는 폴더를 한 번 등록해 주세요"
        '(예: setx ZAP_HOME "C:\\Tools\\ZAP", 새 PowerShell 창부터 적용). '
        "폴더 찾기: Get-ChildItem C:\\ -Filter zap-*.jar -Recurse -ErrorAction SilentlyContinue"
    )


# ---------- 작업 처리 ----------


def process(hms: Hms, job: Job, opts: Options) -> None:
    print(f"[작업 {job.id[:8]}] 대상 {len(job.urls)}개, 허용 종료 {job.window_end.isoformat()}")
    try:
        engine = resolve_engine(opts.engine, dict(os.environ))
        how = "도커" if engine is None else f"설치한 ZAP ({engine.jar.name})"
        print(f"[작업 {job.id[:8]}] 실행 방식: {how}")
        if job.mode == "active":
            print(
                f"[작업 {job.id[:8]}] 능동 스캔(테스트 서버): 호스트당 1 연결, "
                f"요청 간 {opts.delay_ms}ms, 이번 야간 종료 {job.window_end.isoformat()}"
            )
        else:
            print(f"[작업 {job.id[:8]}] 관찰 스캔(공격 값 없음)")
        reports: list[str] = []
        problems: list[str] = []
        with tempfile.TemporaryDirectory(prefix="hms-zap-", ignore_cleanup_errors=True) as tmp:
            workdir = Path(tmp)
            if engine is None:
                workdir.chmod(0o777)  # ZAP 컨테이너 사용자가 보고서를 쓸 수 있게
            for index, target in enumerate(job.urls):
                left = seconds_left(job.window_end, datetime.now(UTC))
                if left <= 0:
                    problems.append(f"허용 시간 종료로 {len(job.urls) - index}개 미점검")
                    break
                if hms.status(job.id) != "running":
                    print(f"[작업 {job.id[:8]}] 취소·종료되어 멈춥니다.")
                    return
                url = choose_url(target)
                if url is None:
                    problems.append(f"{target}: 접속 불가")
                    continue
                print(f"[작업 {job.id[:8]}] {index + 1}/{len(job.urls)} 스캔: {url}")
                try:
                    reports.append(
                        run_zap(
                            engine,
                            job.id,
                            index,
                            url,
                            workdir,
                            opts,
                            scan_timeout(left, scan_minutes(opts, job.mode)),
                            job.mode,
                        )
                    )
                except RunnerError as exc:
                    problems.append(str(exc))
        for problem in problems:
            print(f"[작업 {job.id[:8]}] 주의: {problem}")
        if not reports:
            raise RunnerError("; ".join(problems) or "스캔 결과가 없습니다.")
        merged = merge_reports(reports)
        try:
            result = hms.submit(job.id, merged)
        except RunnerError:
            saved = save_unsent_report(job.id, merged)
            print(
                f"[작업 {job.id[:8]}] 결과를 보내지 못해 {saved} 에 저장했습니다. "
                "HMS 차수 화면의 '도구 결과 가져오기'로 올릴 수 있습니다.",
                file=sys.stderr,
            )
            raise
        print(f"[작업 {job.id[:8]}] 결과 반영: {json.dumps(result, ensure_ascii=False)}")
    except RunnerError as exc:
        print(f"[작업 {job.id[:8]}] 실패: {exc}", file=sys.stderr)
        hms.fail(job.id, str(exc))


def save_unsent_report(job_id: str, xml: str, folder: Path | None = None) -> Path:
    """보내지 못한 결과를 실행 폴더에 남긴다(임시 폴더는 작업 뒤 지워지므로)"""
    path = (folder or Path.cwd()) / f"hms-unsent-{job_id[:8]}.xml"
    path.write_text(xml, encoding="utf-8")
    return path


def load_config(env: dict[str, str]) -> tuple[str, str]:
    url = env.get("HMS_URL", "").strip()
    token = env.get("HMS_RUNNER_TOKEN", "").strip()
    if not re.match(r"^https://", url) and not re.match(r"^http://(localhost|127\.0\.0\.1)", url):
        raise SystemExit("HMS_URL 은 https:// 주소여야 합니다.")
    if not TOKEN_RE.match(token):
        raise SystemExit("HMS_RUNNER_TOKEN 이 없거나 형식이 올바르지 않습니다(hmsr_…).")
    return url, token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HMS 웹 자동 스캔 실행기(ZAP 관찰 스캔)")
    parser.add_argument("--interval", type=int, default=60, help="작업 확인 간격(초, 기본 60)")
    parser.add_argument("--spider-minutes", type=int, default=3, help="둘러보기 시간(분, 기본 3)")
    parser.add_argument("--max-minutes", type=int, default=20, help="URL 당 최대 시간(분, 기본 20)")
    parser.add_argument(
        "--engine",
        choices=("auto", "local", "docker"),
        default="auto",
        help="auto: 설치한 ZAP 우선, 없으면 도커(기본) / local: 설치한 ZAP 만 / docker: 도커만",
    )
    parser.add_argument(
        "--delay-ms",
        type=int,
        default=200,
        help="능동 스캔 요청 간 지연(밀리초, 기본 200 = 초당 약 5건, 50~5000)",
    )
    parser.add_argument("--once", action="store_true", help="작업 하나만 처리하고 끝내기")
    args = parser.parse_args(argv)
    opts = Options(
        interval=max(30, args.interval),
        spider_minutes=min(max(1, args.spider_minutes), 30),
        max_minutes=min(max(5, args.max_minutes), 120),
        engine=args.engine,
        delay_ms=min(max(50, args.delay_ms), 5000),
    )
    url, token = load_config(dict(os.environ))
    hms = Hms(url, token)
    print(f"HMS 스캔 실행기 시작: {hms.base_url} (확인 간격 {opts.interval}초)")
    while True:
        try:
            job = hms.claim()
            if job is not None:
                process(hms, job, opts)
            elif args.once:
                print("받을 작업이 없습니다.")
        except AuthError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        except RunnerError as exc:
            print(f"오류: {exc}", file=sys.stderr)
            if not args.once:
                print(f"실행기는 계속 동작합니다. {opts.interval}초 후 다시 확인합니다.")
        if args.once:
            return 0
        time.sleep(opts.interval)


if __name__ == "__main__":
    sys.exit(main())
