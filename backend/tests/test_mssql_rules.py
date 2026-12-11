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


# --- kisa_check_mssql.ps1(DB 서버 실행)로 모은 Windows 설정: D-10 방화벽·D-13 ODBC ---------------
FW_ON = (
    "SQL_TCP=1 PORTS=1433\n"
    "FW_PROFILE=Domain ENABLED=1 DEFAULT_INBOUND=Block\n"
    "FW_PROFILE=Private ENABLED=1 DEFAULT_INBOUND=Block\n"
    "FW_PROFILE=Public ENABLED=1 DEFAULT_INBOUND=Block"
)


@pytest.mark.parametrize(
    ("body", "expected", "phrase"),
    [
        (
            FW_ON + "\nFW_RULE=1 PROFILE=Domain PROTOCOL=TCP PORTS=1433 PROGRAM=Any "
            "REMOTE=10.10.1.0/255.255.255.0,10.10.2.5 NAME=SQL_1433",
            "good",
            "10.10.1.0/255.255.255.0",
        ),
        (FW_ON, "good", "허용 규칙이 없습니다"),
        ("SQL_TCP=0 PORTS=1433", "good", "TCP/IP"),
        (
            FW_ON + "\nFW_RULE=1 PROFILE=Any PROTOCOL=TCP PORTS=1433 PROGRAM=Any REMOTE=Any "
            "NAME=SQL_open",
            "vulnerable",
            "SQL_open",
        ),
        (
            FW_ON.replace("Public ENABLED=1", "Public ENABLED=0"),
            "vulnerable",
            "꺼진 프로필: Public",
        ),
        (
            FW_ON.replace(
                "Domain ENABLED=1 DEFAULT_INBOUND=Block", "Domain ENABLED=1 DEFAULT_INBOUND=Allow"
            ),
            "vulnerable",
            "기본 인바운드",
        ),
        ("SQL_TCP=1 PORTS=1433\nFW_ERROR=Access_denied", "vulnerable", "수동 확인"),
    ],
)
def test_d10_windows_firewall(body: str, expected: str, phrase: str) -> None:
    log = parse_log(_replace("mssql_2019_hardened.txt", "D-10", f"CLIENT_IP=10.10.1.25\n{body}"))
    result = {r.item_code: r for r in map_log(log).results}["D-10"]
    assert result.status == expected and phrase in result.reason
    if expected == "good":
        assert "수동 확인" not in result.reason


@pytest.mark.parametrize(
    ("body", "expected", "phrase"),
    [
        ("ODBC_CHECKED=1", "good", "없습니다"),
        (
            "ODBC_CHECKED=1\nDSN=Excel_Files DRIVER=Microsoft_Excel_Driver_(*.xls) BITS=32",
            "vulnerable",
            "Excel_Files",
        ),
        (
            "ODBC_CHECKED=1\nDSN=ERP_LINK DRIVER=ODBC_Driver_17_for_SQL_Server BITS=64",
            "vulnerable",
            "수동 확인",
        ),
        ("MANUAL=ODBC", "vulnerable", "kisa_check_mssql.ps1"),
    ],
)
def test_d13_odbc_data_sources(body: str, expected: str, phrase: str) -> None:
    log = parse_log(_replace("mssql_2019_hardened.txt", "D-13", body))
    result = {r.item_code: r for r in map_log(log).results}["D-13"]
    assert result.status == expected and phrase in result.reason


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # 스크립트 1.1.0 은 이름을 가리기 전에 테스트·임시 이름 여부를 TESTLIKE 로 남긴다
        ("LOGIN=MASKED_USER_001 TYPE=S DISABLED=0 CREATED=2024-03-02 TESTLIKE=1", "vulnerable"),
        ("LOGIN=MASKED_USER_001 TYPE=S DISABLED=0 CREATED=2024-03-02 TESTLIKE=0", "good"),
        ("LOGIN=CORP\\MASKED_USER_002 TYPE=U DISABLED=0 CREATED=2024-03-02 TESTLIKE=0", "good"),
    ],
)
def test_d02_testlike_flag_survives_masking(body: str, expected: str) -> None:
    log = parse_log(_replace("mssql_2019_hardened.txt", "D-02", body))
    result = {r.item_code: r for r in map_log(log).results}["D-02"]
    assert result.status == expected and "수동 확인" not in result.reason


def test_wrapper_embeds_the_same_sql() -> None:
    scripts = Path(__file__).parents[2] / "frontend" / "public" / "scripts"
    ps1 = (scripts / "kisa_check_mssql.ps1").read_text(encoding="utf-8-sig")
    sql = (scripts / "kisa_check_mssql.sql").read_text(encoding="utf-8")
    embedded = ps1.split("$Sql = @'\n", 1)[1].split("\n'@", 1)[0]
    assert embedded == sql.rstrip("\n"), (
        "kisa_check_mssql.ps1 안의 SQL 을 .sql 파일과 같게 맞추세요"
    )
    version = sql.split("SCRIPT_VERSION=", 1)[1].split()[0]
    assert f"SCRIPT_VERSION={version}" in ps1
    assert (scripts / "kisa_check_mssql.ps1").read_bytes().startswith(b"\xef\xbb\xbf")
