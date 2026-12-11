"""Altibase(D-01~D-26) 판정 규칙: 기본 설치·보안 설정 완료 결과와 예외 상황.

결과 파일은 kisa_check_altibase.sh 를 가짜 isql(프롬프트·SQL 되울림 포함)로 실행해 만든 것이다
(실서버 결과 아님).
"""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_altibase.sh"
NA = [f"D-{n:02d}" for n in (12, 13, 15, 16, 19, 22, 23, 24)]
MANUAL = ["D-01", "D-06", "D-08", "D-20", "D-25"]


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
    log = parse_log(_fixture("altibase_default.txt"))
    assert (log.os_type, log.hostname, log.script_version) == (
        "altibase",
        "mydb@db-alt01",
        (1, 0, 0),
    )
    assert log.info["DB_VERSION"] == ["7.1.0.8.2"]


def test_isql_prompts_and_echoed_sql_are_filtered_out() -> None:
    text = _fixture("altibase_default.txt")
    assert "iSQL>" not in text
    assert not [line for line in text.splitlines() if line.startswith(("SELECT", "FROM", "SET "))]


def test_default_install_findings() -> None:
    s = _statuses(_fixture("altibase_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == NA
    assert all(st == "vulnerable" for c, (st, _) in s.items() if c not in NA)
    assert "MANAGER" in s["D-01"][1] and "REMOTE_SYSDBA_ENABLE=1" in s["D-01"][1]
    assert "APP_TEST" in s["D-02"][1] and "APP_USER" not in s["D-02"][1]
    assert "정책 미적용" in s["D-03"][1]
    assert "DROP_ANY_TABLE" in s["D-04"][1]
    assert "root" in s["D-07"][1]
    assert "ACCESS_LIST" in s["D-10"][1]
    assert "altibase.properties" in s["D-14"][1]
    assert "drwxrwxrwx" in s["D-17"][1]
    assert "APP_USER.ORDERS" in s["D-18"][1]
    assert "APP_TEST" in s["D-21"][1]
    assert "시작되지 않았습니다" in s["D-26"][1]


def test_hardened_install_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("altibase_hardened.txt"))
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    # SYS 초기 비밀번호·공용 계정·해시 방식·객체 소유자·패치는 조회 수단이 없어 수동 확인
    assert vulnerable == MANUAL
    assert all("수동 확인" in s[c][1] for c in MANUAL)
    assert "10.10.20.0/255.255.255.0" in s["D-10"][1]
    assert "5회" in s["D-09"][1]
    assert "4개" in s["D-26"][1]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=1", "vulnerable"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=0", "good"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N", "vulnerable"),
        ("D-03", "USER=APP LIMIT_FLAG=T LIFE_TIME=180 VERIFY=PW_VERIFY", "vulnerable"),
        ("D-03", "USER=APP LIMIT_FLAG=T LIFE_TIME=60 VERIFY=NULL", "vulnerable"),
        ("D-03", "", "good"),
        ("D-05", "USER=APP LIMIT_FLAG=T REUSE_TIME=0 REUSE_MAX=3", "good"),
        ("D-05", "USER=APP LIMIT_FLAG=F REUSE_TIME=365 REUSE_MAX=10", "vulnerable"),
        ("D-09", "USER=APP LIMIT_FLAG=T FAILED_LOGIN_ATTEMPTS=0", "vulnerable"),
        ("D-10", "PROPERTIES_FILE=FOUND\nACCESS_LIST=permit,10.0.0.0,255.0.0.0", "vulnerable"),
        ("D-10", "PROPERTIES_FILE=FOUND\nACCESS_LIST=deny,10.0.0.5,255.255.255.255", "vulnerable"),
        ("D-10", "PROPERTIES_FILE=FOUND\nACCESS_LIST_FILE=/opt/altibase/conf/acl.txt\n"
                 "ACCESS_LIST_ENTRY=permit,10.1.1.0,255.255.255.0\n"
                 "ACCESS_LIST_ENTRY=deny,0.0.0.0,0.0.0.0", "good"),
        ("D-10", "PROPERTIES_FILE=FOUND\nACCESS_LIST_FILE=/opt/altibase/conf/acl.txt\n"
                 "ACCESS_LIST_FILE_READ=FAIL", "vulnerable"),
        ("D-10", "PROPERTIES_FILE=NOT_FOUND", "vulnerable"),
        ("D-17", "FILE_PERM=drwxr-xr-x OWNER=altibase GROUP=dba PATH=/opt/altibase/audit",
                 "vulnerable"),
        ("D-17", "", "vulnerable"),
        ("D-26", "AUDIT_STARTED=1\nAUDIT_OPTIONS=0", "vulnerable"),
        ("D-25", "PRODUCT_VERSION=6.5.1.5.7 PRODUCT_TIME=2019-01-01", "vulnerable"),
        ("D-11", "[ERR-31031 : Table or view was not found]", "error"),
    ],
)  # fmt: skip
def test_edge_cases(section: str, body: str, expected: str) -> None:
    status, reason = _statuses(_replace("altibase_hardened.txt", section, body))[section]
    if expected == "error":
        assert status == "vulnerable" and "조회 오류" in reason
    else:
        assert status == expected


def test_old_version_is_unsupported() -> None:
    text = _replace("altibase_hardened.txt", "D-25", "PRODUCT_VERSION=6.5.1.5.7")
    status, reason = _statuses(text)["D-25"]
    assert status == "vulnerable" and "지원 버전이 아닙니다" in reason


def test_script_never_puts_the_password_on_the_command_line() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert '"$ISQL" -s localhost -silent /NOLOG 2>&1' in script
    assert "-P " not in script and '-p "$' not in script
    assert "read -r -s" in script and "unset DBPASS" in script
