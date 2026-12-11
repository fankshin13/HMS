"""CUBRID(D-01~D-26) 판정 규칙: 기본 설치·보안 설정 완료 결과와 예외 상황.

결과 파일은 kisa_check_cubrid.sh 를 가짜 csql·cubrid_rel 로 실행해 만든 것이다(실서버 결과 아님).
"""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_cubrid.sh"
NA = [f"D-{n:02d}" for n in (12, 13, 15, 16, 19, 22, 23, 24)]
# 제품에 기능이 없는 비밀번호 정책(D-03·05·09)과 조회 수단이 없는 항목은 수동 확인
MANUAL = ["D-03", "D-05", "D-06", "D-08", "D-09", "D-20", "D-25"]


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
    log = parse_log(_fixture("cubrid_hardened.txt"))
    assert (log.os_type, log.hostname, log.script_version) == (
        "cubrid",
        "demodb@db-cub01",
        (1, 0, 0),
    )
    assert log.info["DB_VERSION"] == ["11.2.3.0628"]


def test_default_install_findings() -> None:
    s = _statuses(_fixture("cubrid_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == NA
    assert all(st == "vulnerable" for c, (st, _) in s.items() if c not in NA)
    assert "비밀번호 없이" in s["D-01"][1]
    assert "APP_TEST" in s["D-02"][1] and "APP_USER" not in s["D-02"][1]
    assert "APP_USER" in s["D-04"][1]
    assert "root" in s["D-07"][1]
    assert "access_ip_control" in s["D-10"][1]
    assert "_db_class" in s["D-11"][1]
    assert "cubrid.conf" in s["D-14"][1]
    assert "drwxrwxrwx" in s["D-17"][1]
    assert "APP_USER.orders" in s["D-18"][1]
    assert "APP_TEST" in s["D-21"][1]
    assert "지원 종료" in s["D-25"][1]
    assert "BROKER1" in s["D-26"][1] and "query_editor" in s["D-26"][1]


def test_hardened_install_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("cubrid_hardened.txt"))
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    assert vulnerable == MANUAL
    assert all("수동 확인" in s[c][1] for c in MANUAL)
    assert "10.10.40.21" in s["D-10"][1]
    assert "비밀번호가 설정" in s["D-01"][1]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=1", "vulnerable"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=0", "good"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N", "vulnerable"),
        ("D-01", "", "vulnerable"),
        ("D-10", "SERVER_PARAM=access_ip_control VALUE=yes\n"
                 "SERVER_PARAM=access_ip_control_file VALUE=/opt/cubrid/conf/db.access\n"
                 "SERVER_ALLOW_IP=*", "vulnerable"),
        ("D-10", "SERVER_PARAM=access_ip_control VALUE=yes", "good"),
        ("D-10", "SERVER_PARAM=access_ip_control VALUE=yes\n"
                 "SERVER_PARAM=access_ip_control_file VALUE=/opt/cubrid/conf/db.access\n"
                 "SERVER_ACL_FILE_READ=FAIL", "vulnerable"),
        ("D-10", "SERVER_PARAM=access_ip_control VALUE=no\n"
                 "BROKER_PARAM=ACCESS_CONTROL VALUE=ON", "good"),
        ("D-10", "CONF_FILE=NOT_FOUND", "vulnerable"),
        ("D-17", "", "vulnerable"),
        ("D-26", "BROKER_SQL_LOG=BROKER1 VALUE=ON", "good"),
        ("D-26", "BROKER_CONF=NOT_FOUND", "vulnerable"),
        ("D-25", "DB_VERSION=10.2.15.8978", "vulnerable"),
        ("D-04", "ERROR: Unknown class \"db_user\".", "error"),
    ],
)  # fmt: skip
def test_edge_cases(section: str, body: str, expected: str) -> None:
    status, reason = _statuses(_replace("cubrid_hardened.txt", section, body))[section]
    if expected == "error":
        assert status == "vulnerable" and "조회 오류" in reason
    else:
        assert status == expected


def test_supported_version_needs_manual_patch_check() -> None:
    text = _replace("cubrid_hardened.txt", "D-25", "DB_VERSION=10.2.15.8978")
    status, reason = _statuses(text)["D-25"]
    assert status == "vulnerable" and "10.2.15.8978" in reason and "수동 확인" in reason


def test_script_tests_dba_empty_password_and_clears_the_password() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert '-u dba -p ""' in script and "read -r -s" in script and "unset DBPASS" in script
    body = script.split("SCRIPT_VERSION=1.0.0", 1)[1].upper()
    for word in (
        "CREATE ",
        "ALTER ",
        "DROP ",
        "GRANT ",
        "REVOKE ",
        "INSERT ",
        "UPDATE ",
        "DELETE ",
    ):
        assert word not in body
