"""Db2(D-01~D-26) 판정 규칙: 기본 설치·보안 설정 완료 결과와 예외 상황.

결과 파일은 kisa_check_db2.sh 를 가짜 db2 CLP(db2set·db2audit·db2level 포함)로 실행해 만든 것이다
(실서버 결과 아님).
"""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_db2.sh"
# 비밀번호는 OS·LDAP 이 관리(D-03·05·08·09)하고 Oracle·MSSQL 전용 항목은 해당없음
NA = [f"D-{n:02d}" for n in (3, 5, 8, 9, 12, 13, 15, 16, 22, 23, 24)]
MANUAL = ["D-01", "D-06", "D-10", "D-20", "D-25"]


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _replace(name: str, section: str, body: str) -> str:
    text = _fixture(name)
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_asset_name() -> None:
    log = parse_log(_fixture("db2_hardened.txt"))
    assert (log.os_type, log.hostname, log.script_version) == ("db2", "SAMPLE@db-db201", (1, 0, 0))
    assert log.info["DB_VERSION"] == ["11.5.9.0"]


def test_default_install_findings() -> None:
    s = _statuses(_fixture("db2_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == NA
    assert all(st == "vulnerable" for c, (st, _) in s.items() if c not in NA)
    assert "db2inst1(INSTANCE_OWNER)" in s["D-01"][1]
    assert "APP_TEST" in s["D-02"][1] and "APP_USER" not in s["D-02"][1]
    assert "APP_USER(DBADM,DATAACCESS)" in s["D-04"][1]
    assert "root" in s["D-07"][1]
    assert "DB2COMM=TCPIP" in s["D-10"][1]
    assert "412개" in s["D-11"][1] and "RESTRICTIVE" in s["D-11"][1]
    assert "db2cli.ini" in s["D-14"][1]
    assert "drwxrwxrwx" in s["D-17"][1]
    assert "CREATETAB" in s["D-18"][1] and "CONNECT," not in s["D-18"][1]
    assert "AUTHENTICATION=CLIENT" in s["D-19"][1]
    assert "지원 종료" in s["D-25"][1]
    assert "db2audit start" in s["D-26"][1]


def test_hardened_install_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("db2_hardened.txt"))
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    # OS 계정 비밀번호·공용 계정·접속 IP(방화벽)·객체 소유자·패치는 Db2 안에서 확인할 수 없어 수동
    assert vulnerable == MANUAL
    assert all("수동 확인" in s[c][1] for c in MANUAL)
    assert "CONNECT 만" in s["D-18"][1]
    assert "SERVER_ENCRYPT" in s["D-19"][1]
    assert "DB 감사 정책 2개" in s["D-26"][1]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=1", "vulnerable"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=0", "good"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N", "vulnerable"),
        ("D-10", "COMM_PROTOCOLS=NONE", "good"),
        ("D-11", "CATALOG_PUBLIC_SELECT=0\nGRANTEE=APP OBJECT=SYSCAT.TABLES", "vulnerable"),
        ("D-17", "", "vulnerable"),
        ("D-18", "", "good"),
        ("D-19", "DBM_CFG=AUTHENTICATION VALUE=SERVER\nDBM_CFG=SRVCON_AUTH VALUE=CLIENT",
                 "vulnerable"),
        ("D-19", "", "vulnerable"),
        ("D-26", "AUDIT_POLICIES=0\nAUDIT_ACTIVE=TRUE\nAUDIT_CATEGORY=AUDIT VALUE=NONE",
                 "vulnerable"),
        ("D-26", "AUDIT_POLICIES=0\nAUDIT_ACTIVE=TRUE\nAUDIT_CATEGORY=VALIDATE VALUE=FAILURE",
                 "good"),
        ("D-26", "AUDIT_ACTIVE=UNKNOWN", "vulnerable"),
        ("D-25", "SERVICE_LEVEL=DB2_v12.1.2.0 FIXPACK=0", "vulnerable"),
        ("D-04", "SQL0551N  \"DB2INST1\" does not have the required authorization.  "
                 "SQLSTATE=42501", "error"),
    ],
)  # fmt: skip
def test_edge_cases(section: str, body: str, expected: str) -> None:
    status, reason = _statuses(_replace("db2_hardened.txt", section, body))[section]
    if expected == "error":
        assert status == "vulnerable" and "조회 오류" in reason
    else:
        assert status == expected


def test_supported_version_needs_manual_patch_check() -> None:
    text = _replace("db2_hardened.txt", "D-25", "SERVICE_LEVEL=DB2_v12.1.2.0 FIXPACK=0")
    status, reason = _statuses(text)["D-25"]
    assert status == "vulnerable" and "12.1.2.0" in reason and "수동 확인" in reason


def test_no_row_warning_is_not_an_error() -> None:
    text = _replace("db2_hardened.txt", "D-21", "SQL0100W  No row was found for FETCH.")
    assert _statuses(text)["D-21"][0] == "good"


def test_script_is_read_only_and_asks_no_password() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert (
        "read -r -s" not in script
        and "PASSWORD" not in script.upper().replace("비밀번호", "").split("SCRIPT_VERSION")[1]
    )
    for word in ("REVOKE ", "GRANT ", "UPDATE DBM CFG", "UPDATE DB CFG", "DB2AUDIT START"):
        assert word not in script.upper().split("SCRIPT_VERSION")[1]
