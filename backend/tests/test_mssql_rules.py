"""MSSQL(D-01~D-26) 판정 규칙: 기본 설치(취약 다수)·보안 설정 완료 결과와 예외 상황."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
NA = [f"D-{n:02d}" for n in (5, 7, 9, 12, 14, 15, 17, 18, 19, 20, 21, 22)]


def _statuses(name: str) -> dict[str, tuple[str, str]]:
    log = parse_log((FIXTURES / name).read_text(encoding="utf-8"))
    mapped = map_log(log)
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _replace(name: str, section: str, body: str) -> str:
    text = (FIXTURES / name).read_text(encoding="utf-8")
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_asset_name() -> None:
    log = parse_log((FIXTURES / "mssql_2019_default.txt").read_text(encoding="utf-8"))
    assert (log.os_type, log.hostname, log.script_version) == (
        "mssql",
        "MSSQLSERVER@DBWIN-01",
        (1, 0, 0),
    )
    assert log.info["DB_VERSION"] == ["15.0.4153.1"] and log.info["DATE"] == ["2026-12-02"]


def test_default_install_findings() -> None:
    s = _statuses("mssql_2019_default.txt")
    assert len(s) == 26
    assert sorted(code for code, (status, _) in s.items() if status == "na") == NA
    vulnerable = sorted(code for code, (status, _) in s.items() if status == "vulnerable")
    assert vulnerable == [
        "D-01", "D-02", "D-03", "D-04", "D-06", "D-10", "D-11",
        "D-13", "D-16", "D-23", "D-24", "D-25", "D-26",
    ]  # fmt: skip
    assert s["D-08"][0] == "good"
    assert "비밀번호 정책" in s["D-01"][1]
    assert "test_load" in s["D-02"][1]
    assert "app_user" in s["D-03"][1] and "sa" in s["D-03"][1]
    assert "app_user" in s["D-04"][1] and "MSSQLSERVER" not in s["D-04"][1]
    assert "10.10.1.25" in s["D-10"][1]
    assert "report_user" in s["D-11"][1]
    assert "public" in s["D-23"][1]
    assert "xp_regread" in s["D-24"][1]
    assert "2021-07-20" in s["D-25"][1]
    assert "failure" in s["D-26"][1]


def test_hardened_install_is_good_except_manual_items() -> None:
    s = _statuses("mssql_2019_hardened.txt")
    vulnerable = sorted(code for code, (status, _) in s.items() if status == "vulnerable")
    # 공용 계정(D-06)·방화벽 허용 IP(D-10)·ODBC(D-13)는 Windows·담당자 확인으로 남는다
    assert vulnerable == ["D-06", "D-10", "D-13"]
    assert s["D-25"][1].startswith("빌드 2026-09-12")
    assert "서버 감사 1개" in s["D-26"][1]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("D-01", "SA_LOGIN=sa DISABLED=0 POLICY=1 BLANK_PASSWORD=1 NAME_IS_SA=1", "vulnerable"),
        ("D-01", "SA_LOGIN=sa DISABLED=0 POLICY=1 BLANK_PASSWORD=0 NAME_IS_SA=1", "good"),
        ("D-01", "", "vulnerable"),
        ("D-02", "LOGIN=MASKED_USER_001 TYPE=S DISABLED=0 CREATED=2024-03-02", "vulnerable"),
        ("D-02", "LOGIN=app_user TYPE=S DISABLED=0 CREATED=2024-03-02", "good"),
        ("D-08", "DB_VERSION=10.50.6000.34", "good"),  # 판정은 [INFO] 버전 기준
        ("D-16", "INTEGRATED_ONLY=0\nSA_DISABLED=0 SA_POLICY=1", "good"),
        ("D-23", "XP_CMDSHELL=1\nSYSADMIN=sa", "good"),
        ("D-23", "", "vulnerable"),
        ("D-25", "DB_VERSION=15.0.2000.5 LEVEL=RTM UPDATE=NONE KB=NONE", "vulnerable"),
        ("D-25", "DB_VERSION=15.0.4405.4 LEVEL=RTM UPDATE=CU29 KB=KB5046365", "good"),
        ("D-26", "LOGIN_AUDIT=all", "good"),
        ("D-26", "Msg 15281, Level 16, State 1, Server DBWIN-02", "error"),
    ],
)
def test_edge_cases(section: str, body: str, expected: str) -> None:
    log = parse_log(_replace("mssql_2019_hardened.txt", section, body))
    mapped = map_log(log)
    result = {r.item_code: r for r in mapped.results}
    if expected == "error":
        assert result[section].status == "vulnerable"
        assert "조회 오류" in result[section].reason
    else:
        assert result[section].status == expected


def test_unsupported_version_is_vulnerable() -> None:
    text = (FIXTURES / "mssql_2019_hardened.txt").read_text(encoding="utf-8")
    log = parse_log(text.replace("[INFO] DB_VERSION=15.0.4405.4", "[INFO] DB_VERSION=12.0.6024.0"))
    result = {r.item_code: r for r in map_log(log).results}
    assert result["D-25"].status == "vulnerable" and "지원 종료" in result["D-25"].reason


def test_windows_bom_and_crlf_are_accepted() -> None:
    text = (FIXTURES / "mssql_2019_hardened.txt").read_text(encoding="utf-8")
    log = parse_log("﻿" + text.replace("\n", "\r\n"))
    assert (log.os_type, log.hostname) == ("mssql", "ERP@DBWIN-02")
    assert len(map_log(log).results) == 26
