"""클라우드(AWS·Azure·NCP·OCI) 판정 규칙 공통 도우미.

수집 스크립트가 남긴 'KEY=값' 줄을 행으로 읽는다.
조회 실패(ERROR=) 줄이 있으면 양호로 확정하지 않는다.
UNAVAILABLE= 줄은 보조 조회 실패라 판정에 쓰지 않고 근거로만 남는다.
"""

from collections.abc import Callable

from modules.compliance.judgement import Judgement, kv, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

Judge = Callable[[Section, ParsedLog], Judgement]

# 인터넷 전체에 열려 있으면 안 되는 원격 관리·파일 공유·DB·캐시 포트
SENSITIVE_PORTS = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    69: "TFTP",
    135: "RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    161: "SNMP",
    389: "LDAP",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

# 인터넷 전체에 이보다 많은 포트를 한 규칙으로 열면 불필요한 포트 개방으로 본다
WIDE_PORT_RANGE = 100

Rows = list[dict[str, str]]


def exposed_ports(low: int, high: int) -> list[str]:
    """인터넷 전체에 열린 포트 구간에서 문제가 되는 것: 관리·DB 포트 이름과 넓은 범위."""
    found = sorted({name for port, name in SENSITIVE_PORTS.items() if low <= port <= high})
    if high - low + 1 > WIDE_PORT_RANGE:
        found.append(f"넓은 범위 {high - low + 1}개 포트")
    return found


def rows(section: Section, first_key: str) -> Rows:
    return [kv(line) for line in section.lines if line.startswith(f"{first_key}=")]


def int_value(value: str | None) -> int | None:
    try:
        return int(value or "")
    except ValueError:
        return None


def is_true(value: str | None) -> bool:
    return (value or "").lower() == "true"


def names(items: list[str], limit: int = 5) -> str:
    shown = ", ".join(items[:limit])
    return shown if len(items) <= limit else f"{shown} 외 {len(items) - limit}개"


def query_errors(section: Section) -> list[str]:
    found: list[str] = []
    for line in section.lines:
        if line.startswith("ERROR="):
            fields = kv(line)
            found.append(f"{fields.get('OP') or fields['ERROR']}({fields.get('CODE', '?')})")
    return found


def checked(judge: Judge, permission: str) -> Judge:
    """조회 오류가 있으면 근거가 모자라므로 양호·해당없음으로 확정하지 않는다."""

    def wrapped(section: Section, log: ParsedLog) -> Judgement:
        result = judge(section, log)
        errors = query_errors(section)
        if not errors:
            return result
        note = f"일부 조회 실패: {names(sorted(set(errors)))} — {permission} 권한 확인 후 다시 점검"
        if result.status == "vulnerable":
            return vulnerable(f"{result.reason} ({note})")
        return vulnerable(f"{note}. 수집된 범위의 결과: {result.reason} {MANUAL}")

    return wrapped
