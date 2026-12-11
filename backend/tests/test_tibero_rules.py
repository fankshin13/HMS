"""Tibero(D-01~D-26) 판정 규칙: 기본 설치·보안 설정 완료 결과와 예외 상황.

결과 파일은 kisa_check_tibero.sh 를 가짜 tbsql 로 실행해 만든 것이다(실서버 결과 아님).
"""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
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
    log = parse_log(_fixture("tibero_default.txt"))
    assert (log.os_type, log.hostname, log.script_version) == (
        "tibero",
        "tibero@db-tb01",
        (1, 0, 0),
    )
    assert log.info["DB_VERSION"] == ["7"]


def test_default_install_findings() -> None:
    s = _statuses(_fixture("tibero_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == NA
    assert all(st == "vulnerable" for c, (st, _) in s.items() if c not in NA)
    assert "TIBERO, TIBERO1" in s["D-01"][1]
    assert "APP_TEST" in s["D-02"][1]
    assert "NULL_VERIFY_FUNCTION" in s["D-03"][1]
    assert "APP_USER" in s["D-04"][1] and "SYS," not in s["D-04"][1]
    assert "tbsvr" in s["D-07"][1]
    assert "LSNR_INVITED_IP" in s["D-10"][1]
    assert "tibero.tip" in s["D-14"][1]
    assert "NONE" in s["D-26"][1]


def test_hardened_install_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("tibero_hardened.txt"))
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    # 기본 계정 비밀번호·공용 계정·해시 방식·객체 소유자·패치는 조회 수단이 없어 수동 확인
    assert vulnerable == MANUAL
    assert all("수동 확인" in s[c][1] for c in MANUAL)
    assert "10.10.1.0/24" in s["D-10"][1]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=1", "vulnerable"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N TESTLIKE=0", "good"),
        ("D-02", "USER=MASKED_USER_001 STATUS=OPEN SYSTEM=N", "vulnerable"),
        ("D-03", "PROFILE=DEFAULT RESOURCE=PASSWORD_LIFE_TIME LIMIT=60\n"
                 "PROFILE=DEFAULT RESOURCE=PASSWORD_VERIFY_FUNCTION LIMIT=NULL", "vulnerable"),
        ("D-10", "TIP_FILE=FOUND\nTIP_PARAM=LSNR_DENIED_IP VALUE=10.0.0.5", "vulnerable"),
        ("D-10", "TIP_FILE=FOUND\nTIP_PARAM=LSNR_INVITED_IP_FILE VALUE=/home/tibero/ip.list\n"
                 "INVITED_IP_ENTRY=10.10.1.0/24", "good"),
        ("D-10", "TIP_FILE=NOT_FOUND", "vulnerable"),
        ("D-26", "TIP_PARAM=AUDIT_TRAIL VALUE=DB", "vulnerable"),
        ("D-26", "TIP_PARAM=AUDIT_TRAIL VALUE=OS\nSTMT_AUDIT=CREATE_USER", "good"),
        ("D-25", "VERSION_ROW=PRODUCT_MAJOR VALUE=5", "vulnerable"),
        ("D-11", "TBR-8033: Specified schema object was not found.", "error"),
    ],
)  # fmt: skip
def test_edge_cases(section: str, body: str, expected: str) -> None:
    status, reason = _statuses(_replace("tibero_hardened.txt", section, body))[section]
    if expected == "error":
        assert status == "vulnerable" and "조회 오류" in reason
    else:
        assert status == expected


def test_old_major_version_is_unsupported() -> None:
    text = _replace("tibero_hardened.txt", "D-25", "VERSION_ROW=PRODUCT_MAJOR VALUE=5")
    status, reason = _statuses(text)["D-25"]
    assert status == "vulnerable" and "지원 종료" in reason
