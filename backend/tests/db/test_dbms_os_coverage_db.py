"""DBMS 자산의 OS 진단 누락 경고: 같은 서버 판정(IP·호스트명), 상태, 권한, DB 종류 목록 일치."""

import json
import uuid

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, _one

COVERAGE = (
    "select hostname, os_type, os_hostname, os_type_matched, coverage_status "
    "from public.get_dbms_os_coverage(%s)"
)


def _call(
    db: psycopg.Connection, user: uuid.UUID, query: str, params: tuple[object, ...] = ()
) -> list[tuple[object, ...]]:
    claims = json.dumps({"sub": str(user), "role": "authenticated", "aal": "aal2"})
    try:
        with db.transaction():
            db.execute("select set_config('request.jwt.claims', %s, true)", (claims,))
            db.execute("set local role authenticated")
            return db.execute(query, params).fetchall()
    finally:
        db.execute("reset role")


def _asset(
    db: psycopg.Connection,
    tenant: uuid.UUID,
    host: str,
    os_type: str,
    ip: str | None = None,
    assessed: bool = False,
) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assets (tenant_id, hostname, ip_address, os_type, last_assessed_at) "
        "values (%s, %s, %s, %s, case when %s then now() end) returning id",
        (tenant, host, ip, os_type, assessed),
    )


@pytest.fixture
def ws(db: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    ids = {
        "tenant": tenant,
        "viewer": _member(db, tenant, "viewer"),
        "outsider": _member(db, other, "owner"),
    }
    # 서버 이름 일치(@ 뒤, 대소문자·도메인 무시) + OS 진단 있음
    _asset(db, tenant, "ORCL@ERP-DB", "oracle", "10.0.0.1")
    _asset(db, tenant, "erp-db.corp.example", "linux", "10.0.0.99", assessed=True)
    # IP 일치 + OS 자산은 있으나 진단 이력 없음
    _asset(db, tenant, "MSSQLSERVER@mes01", "mssql", "10.0.0.2")
    _asset(db, tenant, "mes-win", "windows", "10.0.0.2")
    # 같은 서버의 OS 자산이 없음(PC·웹서버는 서버 OS 가 아님, 다른 회사 자산은 보지 않음)
    _asset(db, tenant, "HRDB@hr-db2", "db2", "10.0.0.3")
    _asset(db, tenant, "hr-db2", "windows_pc", "10.0.0.3", assessed=True)
    _asset(db, tenant, "tomcat@hr-db2", "tomcat", "10.0.0.3", assessed=True)
    _asset(db, other, "hr-db2", "aix", "10.0.0.3", assessed=True)
    # IP 가 비어 있으면 IP 로 묶지 않는다
    _asset(db, tenant, "lab@lab-pg", "postgresql", "")
    _asset(db, tenant, "lab-os", "linux", "", assessed=True)
    # @ 없는 이름도 서버 이름으로 본다 + 일치하는 OS 자산이 둘이면 진단한 쪽을 쓴다
    _asset(db, tenant, "pay01", "cubrid", "10.0.0.5")
    _asset(db, tenant, "pay01.corp.example", "solaris")
    _asset(db, tenant, "pay-new", "aix", "10.0.0.5", assessed=True)
    return ids


def test_coverage_status(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> None:
    rows = _call(db, ws["viewer"], COVERAGE, (ws["tenant"],))
    assert rows == [
        ("HRDB@hr-db2", "db2", None, None, "no_os_asset"),
        ("lab@lab-pg", "postgresql", None, None, "no_os_asset"),
        ("MSSQLSERVER@mes01", "mssql", "mes-win", "windows", "os_never_assessed"),
        ("ORCL@ERP-DB", "oracle", "erp-db.corp.example", "linux", "ok"),
        ("pay01", "cubrid", "pay-new", "aix", "ok"),
    ]


def test_other_tenant_sees_nothing(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> None:
    assert _call(db, ws["outsider"], COVERAGE, (ws["tenant"],)) == []


def test_dbms_list_matches_private_list(db: psycopg.Connection) -> None:
    body = str(_one(db, "select prosrc from pg_proc where proname = 'get_dbms_os_coverage'"))
    types = _one(db, "select private.dbms_os_types()")
    assert isinstance(types, list)
    expected = "array[" + ", ".join(f"'{t}'" for t in types) + "]"
    assert expected in " ".join(body.split()).replace("[ ", "[")
