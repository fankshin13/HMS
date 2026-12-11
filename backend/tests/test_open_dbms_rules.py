"""MySQL·MariaDB·PostgreSQL(D-01~D-26) 판정 규칙: 실제 MariaDB 10.11·PostgreSQL 16 수집 결과."""

import re
from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
MYSQL_TARGETS = [
    "D-01",
    "D-02",
    "D-03",
    "D-04",
    "D-06",
    "D-07",
    "D-08",
    "D-10",
    "D-11",
    "D-14",
    "D-21",
    "D-25",
]
PG_TARGETS = [
    "D-01",
    "D-02",
    "D-03",
    "D-04",
    "D-06",
    "D-08",
    "D-10",
    "D-11",
    "D-14",
    "D-20",
    "D-25",
    "D-26",
]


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


def _vulnerable(s: dict[str, tuple[str, str]]) -> list[str]:
    return sorted(c for c, (st, _) in s.items() if st == "vulnerable")


def test_mariadb_header_and_no_hashes() -> None:
    text = _fixture("mariadb_default.txt")
    log = parse_log(text)
    assert (log.os_type, log.hostname) == ("mariadb", "mariadb@db-31")
    # 비밀번호 해시(MySQL *40자리 16진, SCRAM·MD5 값)는 결과 파일에 남지 않는다
    assert not re.search(r"\*[0-9A-F]{40}|SCRAM-SHA-256\$\d|md5[0-9a-f]{32}", text)


def test_mariadb_loose_app_account() -> None:
    s = _statuses(_fixture("mariadb_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st != "na") == MYSQL_TARGETS
    assert _vulnerable(s) == ["D-02", "D-03", "D-04", "D-06", "D-08", "D-10", "D-14", "D-21"]
    assert "erp_app@%" in s["D-10"][1] and "erp_app@%" in s["D-21"][1]
    assert "mariadb.sys" not in s["D-01"][1]  # 시스템 계정은 빈 비밀번호 판정에서 제외


def test_mariadb_hardened_leaves_shared_account_review() -> None:
    s = _statuses(_fixture("mariadb_hardened.txt"))
    assert _vulnerable(s) == ["D-06"]
    assert s["D-08"][0] == "good" and s["D-10"][0] == "good"


def test_postgresql_default_and_hardened() -> None:
    log = parse_log(_fixture("postgresql_default.txt"))
    assert (log.os_type, log.hostname) == ("postgresql", "postgresql@db-41")
    s = _statuses(_fixture("postgresql_default.txt"))
    assert sorted(c for c, (st, _) in s.items() if st != "na") == PG_TARGETS
    assert _vulnerable(s) == [
        "D-02",
        "D-03",
        "D-04",
        "D-06",
        "D-08",
        "D-10",
        "D-14",
        "D-20",
        "D-26",
    ]
    assert "16.15 " in s["D-25"][1]
    hardened = _statuses(_fixture("postgresql_hardened.txt"))
    assert _vulnerable(hardened) == ["D-06"]


@pytest.mark.parametrize(
    ("name", "section", "body", "expected"),
    [
        (
            "mariadb_hardened.txt",
            "D-01",
            "ACCOUNT=app@localhost PLUGIN=mysql_native_password SOCKET_AUTH=0 "
            "EMPTY_PASSWORD=1 LOCKED=N",
            "vulnerable",
        ),
        (
            "mariadb_hardened.txt",
            "D-02",
            "ACCOUNT=(anonymous)@localhost PLUGIN= SOCKET_AUTH=0 EMPTY_PASSWORD=1 LOCKED=N",
            "vulnerable",
        ),
        ("mariadb_hardened.txt", "D-07", "PROCESS_USER=root PID=1 NAME=mysqld", "vulnerable"),
        (
            "mariadb_hardened.txt",
            "D-07",
            "PROCESS_USER=mysql PID=1 NAME=mysqld\nCONF_USER=user = root FILE=/etc/my.cnf",
            "vulnerable",
        ),
        (
            "mariadb_hardened.txt",
            "D-11",
            "GRANTEE=report@10.0.0.% SCOPE=mysql PRIV=SELECT",
            "vulnerable",
        ),
        (
            "mariadb_hardened.txt",
            "D-03",
            "ERROR 1142 (42000) at line 1: SELECT command denied",
            "vulnerable",
        ),
        (
            "postgresql_hardened.txt",
            "D-01",
            "HBA=host DB=all USER=all ADDR=10.0.0.0/8 METHOD=trust",
            "vulnerable",
        ),
        # 업로드 전 비식별화로 이름이 가려지면 테스트 계정 여부는 수동 확인
        (
            "postgresql_hardened.txt",
            "D-02",
            "LOGIN_ROLE=MASKED_USER_001 VALID_UNTIL=NONE",
            "vulnerable",
        ),
        (
            "mariadb_hardened.txt",
            "D-02",
            "ACCOUNT=MASKED_USER_001@10.20.% PLUGIN=ed25519 SOCKET_AUTH=0 "
            "EMPTY_PASSWORD=0 LOCKED=N",
            "vulnerable",
        ),
        # 스크립트가 이름을 가리기 전에 남긴 TESTLIKE 표시로는 자동 판정한다
        (
            "postgresql_hardened.txt",
            "D-02",
            "LOGIN_ROLE=MASKED_USER_001 VALID_UNTIL=NONE TESTLIKE=1",
            "vulnerable",
        ),
        (
            "postgresql_hardened.txt",
            "D-02",
            "LOGIN_ROLE=MASKED_USER_001 VALID_UNTIL=NONE TESTLIKE=0",
            "good",
        ),
        (
            "mariadb_hardened.txt",
            "D-02",
            "ACCOUNT=MASKED_USER_001@10.20.% PLUGIN=ed25519 SOCKET_AUTH=0 "
            "EMPTY_PASSWORD=0 LOCKED=N TESTLIKE=0",
            "good",
        ),
        (
            "mariadb_hardened.txt",
            "D-02",
            "ACCOUNT=MASKED_USER_001@10.20.% PLUGIN=ed25519 SOCKET_AUTH=0 "
            "EMPTY_PASSWORD=0 LOCKED=N TESTLIKE=1",
            "vulnerable",
        ),
        (
            "postgresql_hardened.txt",
            "D-11",
            "GRANTEE=report OBJECT=pg_catalog.pg_authid PRIV=SELECT",
            "vulnerable",
        ),
        (
            "postgresql_hardened.txt",
            "D-14",
            "FILE=/var/lib/postgresql/.psql_history OWNER=postgres GROUP=postgres MODE=644",
            "vulnerable",
        ),
    ],
)
def test_edge_cases(name: str, section: str, body: str, expected: str) -> None:
    assert _statuses(_replace(name, section, body))[section][0] == expected


@pytest.mark.parametrize(
    ("product_version", "expected", "manual"),
    [
        ("MySQL 8.0.39", "vulnerable", False),  # 8.0 지원 종료(2026-04)
        ("MySQL 8.4.7", "good", False),
        ("MySQL 9.5.0", "good", False),
        ("MariaDB 10.6.21-MariaDB", "vulnerable", False),  # 10.6 지원 종료(2026-07)
        ("MariaDB 11.4.5-MariaDB", "vulnerable", False),
    ],
)
def test_mysql_family_versions(product_version: str, expected: str, manual: bool) -> None:
    name = "mariadb_hardened.txt"
    text = _replace(name, "D-25", f"VERSION={product_version}")
    text = text.replace(
        "[INFO] PRODUCT_VERSION=MariaDB 10.11.14-MariaDB-0ubuntu0.24.04.1",
        f"[INFO] PRODUCT_VERSION={product_version}",
    )
    if product_version.startswith("MySQL"):
        text = text.replace("OS=MariaDB HOSTNAME=mariadb@", "OS=MySQL HOSTNAME=mysql@")
    status, reason = _statuses(text)["D-25"]
    assert status == expected and ("수동 확인" in reason) == manual


def test_postgresql_eol_and_package_backport() -> None:
    text = _replace("postgresql_hardened.txt", "D-25", "VERSION=PostgreSQL 13.16")
    text = text.replace(
        "[INFO] PRODUCT_VERSION=PostgreSQL 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)",
        "[INFO] PRODUCT_VERSION=PostgreSQL 13.16",
    )
    assert _statuses(text)["D-25"][0] == "vulnerable"
    old = _replace(
        "postgresql_hardened.txt", "D-25", "VERSION=PostgreSQL 16.4\nPACKAGE=postgresql-16 16.4-1"
    )
    old = old.replace(
        "[INFO] PRODUCT_VERSION=PostgreSQL 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)",
        "[INFO] PRODUCT_VERSION=PostgreSQL 16.4",
    )
    status, reason = _statuses(old)["D-25"]
    assert status == "vulnerable" and "수동 확인" in reason


def test_mariadb_public_role_is_not_an_account() -> None:
    # MariaDB 10.11+ 기본 역할 PUBLIC(호스트 빈칸)은 로그인할 수 없으므로 계정 판정에서 뺀다
    role = "ACCOUNT=PUBLIC@ PLUGIN=mysql_native_password SOCKET_AUTH=0 EMPTY_PASSWORD=1 LOCKED=N"
    text = _fixture("mariadb_hardened.txt")
    for section in ("D-01", "D-08"):
        text = _replace_append(text, section, role)
    text = _replace_append(text, "D-10", "ANY_HOST=PUBLIC@")
    text = _replace_append(text, "D-06", "USER=PUBLIC@")
    s = _statuses(text)
    assert s["D-01"][0] == "good" and s["D-08"][0] == "good" and s["D-10"][0] == "good"
    assert "PUBLIC" not in s["D-06"][1]


def _replace_append(text: str, section: str, line: str) -> str:
    begin = f"==== {section} BEGIN ====\n"
    head, rest = text.split(begin, 1)
    body, tail = rest.split(f"==== {section} END ====", 1)
    return f"{head}{begin}{body.rstrip()}\n{line}\n==== {section} END ===={tail}"
