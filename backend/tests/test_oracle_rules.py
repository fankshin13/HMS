"""Oracle(D-01~D-26) 판정 규칙: 기본 설치(취약 다수)·보안 설정 완료 결과와 예외 상황."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"


def _statuses(name: str) -> dict[str, tuple[str, str]]:
    log = parse_log((FIXTURES / name).read_text(encoding="utf-8"))
    mapped = map_log(log)
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def test_header_and_asset_name() -> None:
    log = parse_log((FIXTURES / "oracle_19c_default.txt").read_text(encoding="utf-8"))
    assert (log.os_type, log.hostname, log.script_version) == ("oracle", "ORCL@db-01", (1, 0, 0))
    assert log.info["DB_VERSION"] == ["19.0.0.0.0"] and log.info["DATE"] == ["2026-12-02"]


def test_default_install_findings() -> None:
    s = _statuses("oracle_19c_default.txt")
    assert len(s) == 26
    expected = {
        "D-01": "vulnerable",  # SCOTT 초기 비밀번호 OPEN
        "D-02": "vulnerable",  # OUTLN·SCOTT
        "D-03": "vulnerable",  # 180일, 복잡도 함수 없음
        "D-04": "vulnerable",  # APP_USER 에 DBA
        "D-05": "vulnerable",
        "D-06": "vulnerable",  # 수동 확인
        "D-07": "good",
        "D-08": "vulnerable",  # 11G 해시
        "D-09": "good",
        "D-10": "vulnerable",
        "D-11": "vulnerable",
        "D-12": "na",  # 19c
        "D-13": "na",
        "D-14": "vulnerable",
        "D-15": "vulnerable",
        "D-16": "na",
        "D-17": "good",
        "D-18": "good",
        "D-19": "good",
        "D-20": "vulnerable",  # 수동 확인
        "D-21": "vulnerable",
        "D-22": "good",
        "D-23": "na",
        "D-24": "na",
        "D-25": "vulnerable",  # 2025-01 이후 패치 없음
        "D-26": "vulnerable",
    }
    assert {code: status for code, (status, _) in s.items()} == expected
    assert "SCOTT" in s["D-01"][1]
    assert "OUTLN" in s["D-02"][1] and "SCOTT" in s["D-02"][1]
    assert "DEFAULT: 사용 기간 180" in s["D-03"][1] and "복잡도 검증 함수 없음" in s["D-03"][1]
    assert "APP_USER" in s["D-04"][1]
    assert "수동 확인 필요" in s["D-06"][1]
    assert "orapwORCL" in s["D-14"][1] and "listener.ora" in s["D-14"][1]
    assert "ADMIN_RESTRICTIONS" in s["D-15"][1]
    assert "2025-01-20" in s["D-25"][1]


def test_hardened_install_is_good_except_manual_items() -> None:
    s = _statuses("oracle_19c_hardened.txt")
    vulnerable = sorted(code for code, (status, _) in s.items() if status == "vulnerable")
    # 공용 계정(D-06)·객체 소유자(D-20)는 자동 판정할 수 없어 담당자 확인으로 남는다
    assert vulnerable == ["D-06", "D-20"]
    assert s["D-03"][0] == "good"  # APP_PROFILE 의 DEFAULT 값은 DEFAULT 프로파일 90일로 해석
    assert s["D-25"][1].startswith("Oracle 19.0, 최근 패치 2026-10-25")


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-07", "PROCESS_USER=root CMD=ora_pmon_ORCL", "vulnerable"),
        ("D-07", "", "vulnerable"),
        ("D-19", "PARAM=REMOTE_OS_AUTHENT VALUE=TRUE", "vulnerable"),
        ("D-22", "ORA-00942: table or view does not exist", "vulnerable"),
        ("D-10", "SQLNET_FILE=NOT_FOUND", "vulnerable"),
    ],
)
def test_edge_cases(section: str, body: str, expected: str) -> None:
    text = (FIXTURES / "oracle_19c_hardened.txt").read_text(encoding="utf-8")
    start = text.index(f"==== {section} BEGIN ====\n") + len(f"==== {section} BEGIN ====\n")
    end = text.index(f"==== {section} END ====")
    mapped = map_log(parse_log(text[:start] + body + "\n" + text[end:]))
    result = next(r for r in mapped.results if r.item_code == section)
    assert result.status == expected
    if body.startswith("ORA-"):
        assert "조회 오류" in result.reason


def test_old_oracle_version_requires_listener_password_and_upgrade() -> None:
    text = (FIXTURES / "oracle_19c_hardened.txt").read_text(encoding="utf-8")
    text = text.replace("[INFO] DB_VERSION=19.0.0.0.0", "[INFO] DB_VERSION=12.1.0.2.0")
    s = {r.item_code: r for r in map_log(parse_log(text)).results}
    assert s["D-12"].status == "vulnerable"
    assert s["D-25"].status == "vulnerable" and "지원 종료" in s["D-25"].reason
