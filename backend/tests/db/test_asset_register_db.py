"""자산 대장 가져오기: 권한, 미리보기 되돌림, 추가·변경·건너뜀, 담당자 열람 제한, 이력."""

import json
import uuid
from typing import Any

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role

Team = tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]


@pytest.fixture
def team(db: psycopg.Connection) -> Team:
    tenant = _new_id(db, "insert into tenants (name) values ('HMS R&D센터') returning id")
    owner = _member(db, tenant, "owner")
    operator = _member(db, tenant, "operator")
    viewer = _member(db, tenant, "viewer")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, other, "owner")
    return tenant, owner, operator, viewer, outsider


ROWS: list[dict[str, Any]] = [
    {
        "row": 5,
        "hostname": "desktop-a01",
        "ip": "10.0.0.5",
        "asset_no": "PC-0001",
        "department": "정보보호팀",
        "user_name": "홍길동",
        "user_title": "과장",
        "c": "3",
        "i": 3,
        "a": 3,
        "security_grade": "가",
    },
    {"row": 6, "hostname": "", "department": "영업팀"},
    {"row": 7, "hostname": "DESKTOP-A01", "department": "중복"},
    {"row": 8, "hostname": "bad host!", "department": "인사팀"},
    {"row": 9, "hostname": "desktop-b02", "ip": "999.1.1.1", "c": 7, "department": "재무팀"},
]


def _import(
    db: psycopg.Connection,
    tenant: uuid.UUID,
    rows: list[dict[str, Any]],
    apply: bool,
    kind: str = "pc",
) -> dict[str, Any]:
    row = db.execute(
        "select public.import_asset_register(%s, %s, %s::jsonb, %s, 'list.xlsx', '7.PC')",
        (tenant, kind, json.dumps(rows), apply),
    ).fetchone()
    assert row is not None
    result: dict[str, Any] = row[0]
    return result


def test_preview_changes_nothing_and_apply_registers(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    with as_role(db, "authenticated", owner):
        preview = _import(db, tenant, ROWS, False)
        assert db.execute("select count(*) from assets").fetchone() == (0,)
        assert db.execute("select count(*) from asset_register_imports").fetchone() == (0,)
        result = _import(db, tenant, ROWS, True)
    for r in (preview, result):
        assert (r["inserted"], r["updated"], r["unchanged"]) == (2, 0, 0)
        assert [s["reason"] for s in r["skipped"]] == [
            "호스트명 없음",
            "파일 안에서 호스트명 중복",
            "호스트명 형식 오류",
        ]
        assert len(r["warnings"]) == 2
    assert result["applied"] is True and preview["applied"] is False
    rows = db.execute(
        "select hostname, ip_address, os_type::text, department, asset_no, confidentiality_score, "
        "security_grade from assets order by hostname"
    ).fetchall()
    assert rows == [
        ("DESKTOP-A01", "10.0.0.5", "windows_pc", "정보보호팀", "PC-0001", 3, "가"),
        ("DESKTOP-B02", None, "windows_pc", "재무팀", None, 2, None),
    ]
    log = db.execute(
        "select inserted, updated, unchanged, skipped, imported_by is not null "
        "from asset_register_imports"
    ).fetchone()
    assert log == (2, 0, 0, 3, True)


def test_reimport_matches_case_insensitively_and_reports_changes(
    db: psycopg.Connection, team: Team
) -> None:
    tenant, owner, *_ = team
    # 결과 업로드로 먼저 생긴 자산(대문자)과 대장(소문자)을 연결한다
    db.execute(
        "insert into assets (tenant_id, hostname, os_type, label) "
        "values (%s, 'DESKTOP-A01', 'windows_pc', '라벨')",
        (tenant,),
    )
    with as_role(db, "authenticated", owner):
        first = _import(db, tenant, ROWS[:1], True)
        same = _import(db, tenant, ROWS[:1], True)
        changed = _import(db, tenant, [{**ROWS[0], "user_name": "김철수", "c": None}], True)
    assert (first["inserted"], first["updated"]) == (0, 1)
    assert (same["updated"], same["unchanged"]) == (0, 1)
    assert (changed["updated"], changed["unchanged"]) == (1, 0)
    row = db.execute(
        "select count(*), max(label), max(confidentiality_score) from assets"
    ).fetchone()
    # 라벨은 그대로, 비어 있는 중요도는 기존 값 유지
    assert row == (1, "라벨", 3)
    assert db.execute("select user_name from asset_contacts").fetchone() == ("김철수",)


def test_other_os_type_with_same_hostname_is_skipped(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    # 클라우드 진단으로 먼저 생긴 자산이 PC 대장의 호스트명과 같은 경우
    db.execute(
        "insert into assets (tenant_id, hostname, os_type, os_version) "
        "values (%s, 'DESKTOP-A01', 'aws', 'AWS account')",
        (tenant,),
    )
    with as_role(db, "authenticated", owner):
        result = _import(db, tenant, ROWS[:1], True)
    assert (result["inserted"], result["updated"]) == (0, 0)
    assert [s["reason"] for s in result["skipped"]] == ["다른 종류(aws) 자산과 호스트명 중복"]
    row = db.execute(
        "select os_type::text, department, ip_address, registered_at from assets"
    ).fetchone()
    assert row == ("aws", None, None, None)
    assert db.execute("select count(*) from asset_contacts").fetchone() == (0,)


def test_hangul_hostnames_only_for_windows(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    with as_role(db, "authenticated", owner):
        pc = _import(db, tenant, [{"row": 5, "hostname": "홍길동-pc1"}], True)
        server = _import(
            db,
            tenant,
            [
                {"row": 6, "hostname": "웹서버", "os_version": "Rocky Linux 9"},
                {"row": 7, "hostname": "파일서버", "os_version": "Windows Server 2019"},
            ],
            True,
            kind="server",
        )
    assert pc["inserted"] == 1 and pc["skipped"] == []
    assert server["inserted"] == 1
    assert [s["reason"] for s in server["skipped"]] == ["호스트명 형식 오류(한글은 Windows만)"]
    hosts = db.execute(
        "select hostname, os_type::text from assets where tenant_id = %s order by hostname",
        (tenant,),
    ).fetchall()
    assert hosts == [("파일서버", "windows"), ("홍길동-PC1", "windows_pc")]


def test_server_sheet_picks_os_per_row(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    db.execute(
        "insert into assets (tenant_id, hostname, os_type) values "
        "(%s, 'web-01', 'linux'), (%s, 'SHARED-01', 'windows_pc')",
        (tenant, tenant),
    )
    rows: list[dict[str, Any]] = [
        {"row": 6, "hostname": "web-01", "os_version": "Rocky Linux 9.6", "department": "IT"},
        {"row": 7, "hostname": "erp-db", "os_version": "Windows Server 2019", "c": 3},
        {"row": 8, "hostname": "k8s-node", "os_version": "Kubernetes 1.28"},
        {"row": 9, "hostname": "unix-01", "os_version": "AIX 7.2"},
        {"row": 10, "hostname": "shared-01", "os_version": "Windows Server 2016"},
    ]
    with as_role(db, "authenticated", owner):
        result = _import(db, tenant, rows, True, "server")
    assert (result["inserted"], result["updated"]) == (3, 1)
    assert [s["reason"] for s in result["skipped"]] == [
        "다른 종류(windows_pc) 자산과 호스트명 중복"
    ]
    got = db.execute(
        "select hostname, os_type::text, department from assets "
        "where registered_at is not null order by hostname"
    ).fetchall()
    assert got == [
        ("ERP-DB", "windows", None),
        ("k8s-node", "linux", None),
        ("unix-01", "aix", None),
        ("web-01", "linux", "IT"),
    ]
    # 담당자가 없는 대장 행은 빈 담당자 행을 만들지 않는다
    assert db.execute("select count(*) from asset_contacts").fetchone() == (0,)
    log = db.execute("select kind, os_type from asset_register_imports").fetchone()
    assert log == ("server", None)


def test_server_sheet_links_fqdn_and_short_names(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    db.execute(
        "insert into assets (tenant_id, hostname, os_type) values "
        "(%s, 'app-01.corp.local', 'linux'), "
        "(%s, 'web-01.a.local', 'linux'), (%s, 'web-01.b.local', 'linux')",
        (tenant, tenant, tenant),
    )
    rows: list[dict[str, Any]] = [
        {"row": 6, "hostname": "app-01", "os_version": "Rocky 9", "department": "IT"},
        {"row": 7, "hostname": "web-01", "os_version": "Rocky 9", "department": "IT"},
    ]
    with as_role(db, "authenticated", owner):
        result = _import(db, tenant, rows, True, "server")
    # 후보가 1대면 연결하고, 2대 이상이면 새로 만든다
    assert (result["inserted"], result["updated"]) == (1, 1)
    assert [w["message"] for w in result["warnings"]] == [
        "이름이 다른 기존 서버(app-01.corp.local)와 연결"
    ]
    got = db.execute(
        "select hostname, department from assets where registered_at is not null order by hostname"
    ).fetchall()
    assert got == [("app-01.corp.local", "IT"), ("web-01", "IT")]


def test_server_sheet_links_by_ip_when_name_differs(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    db.execute(
        "insert into assets (tenant_id, hostname, os_type, ip_address) values "
        "(%s, 'newfnbweb', 'linux', '10.0.0.10'), "
        "(%s, 'vip-a', 'linux', '10.0.0.20'), (%s, 'vip-b', 'linux', '10.0.0.20')",
        (tenant, tenant, tenant),
    )
    rows: list[dict[str, Any]] = [
        {"row": 6, "hostname": "new_fnb_web", "ip": "10.0.0.10", "department": "IT"},
        {"row": 7, "hostname": "fnb-web-alias", "ip": "10.0.0.10", "department": "IT"},
        {"row": 8, "hostname": "shared-vip", "ip": "10.0.0.20", "department": "IT"},
    ]
    with as_role(db, "authenticated", owner):
        result = _import(db, tenant, rows, True, "server")
    # IP 가 같은 서버가 1대면 연결, 같은 서버가 두 번 나오면 뒤 행은 건너뜀, 후보가 2대면 새로 만듦
    assert (result["inserted"], result["updated"]) == (1, 1)
    assert [w["message"] for w in result["warnings"]] == ["IP가 같은 기존 서버(newfnbweb)와 연결"]
    assert [s["reason"] for s in result["skipped"]] == ["앞 행과 같은 서버(newfnbweb)"]
    got = db.execute(
        "select hostname from assets where registered_at is not null order by hostname"
    ).fetchall()
    assert got == [("newfnbweb",), ("shared-vip",)]


def test_dbms_sheet_updates_existing_instances_only(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    db.execute(
        "insert into assets (tenant_id, hostname, os_type, os_version) values "
        "(%s, 'prod@db-01.corp.local', 'mariadb', 'MariaDB 10.11'), "
        "(%s, 'stage@db-01', 'mysql', 'MySQL 8.0'), "
        "(%s, 'tibero@db-01', 'tibero', 'Tibero 7'), "
        "(%s, 'mydb@db-01', 'altibase', 'Altibase 7.3'), "
        "(%s, 'SAMPLE@db-01', 'db2', 'Db2 11.5'), "
        "(%s, 'demodb@db-01', 'cubrid', 'CUBRID 11.2'), "
        "(%s, 'db-01', 'linux', 'Rocky 9')",
        (tenant, tenant, tenant, tenant, tenant, tenant, tenant),
    )
    rows: list[dict[str, Any]] = [
        {"row": 6, "hostname": "db-01", "os_version": "Rocky 9", "department": "IT", "c": 3},
        {"row": 7, "hostname": "db-99", "department": "IT"},
    ]
    with as_role(db, "authenticated", owner):
        preview = _import(db, tenant, rows, False, "dbms")
        result = _import(db, tenant, rows, True, "dbms")
    for r in (preview, result):
        assert (r["inserted"], r["updated"]) == (0, 6)
        assert [s["reason"] for s in r["skipped"]] == ["점검 결과로 등록된 DBMS 자산 없음"]
    got = db.execute(
        "select hostname, os_version, department, confidentiality_score from assets "
        "order by hostname"
    ).fetchall()
    assert got == [
        ("SAMPLE@db-01", "Db2 11.5", "IT", 3),
        ("db-01", "Rocky 9", None, 2),
        ("demodb@db-01", "CUBRID 11.2", "IT", 3),
        ("mydb@db-01", "Altibase 7.3", "IT", 3),
        ("prod@db-01.corp.local", "MariaDB 10.11", "IT", 3),
        ("stage@db-01", "MySQL 8.0", "IT", 3),
        ("tibero@db-01", "Tibero 7", "IT", 3),
    ]
    assert db.execute("select kind from asset_register_imports").fetchone() == ("dbms",)


def test_unknown_kind_is_rejected(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    with as_role(db, "authenticated", owner):
        db.execute("savepoint s")
        with pytest.raises(psycopg.errors.InvalidParameterValue):
            _import(db, tenant, ROWS[:1], False, "network")
        db.execute("rollback to savepoint s")


def test_permissions_and_contact_visibility(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, operator, viewer, outsider = team
    with as_role(db, "authenticated", owner):
        _import(db, tenant, ROWS[:1], True)
    for actor in (operator, viewer, outsider):
        with as_role(db, "authenticated", actor):
            db.execute("savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                _import(db, tenant, ROWS[:1], True)
            db.execute("rollback to savepoint s")
    with as_role(db, "authenticated", operator):
        assert db.execute("select user_name from asset_contacts").fetchall() == [("홍길동",)]
        assert db.execute("select count(*) from asset_register_imports").fetchone() == (0,)
    with as_role(db, "authenticated", viewer):
        # 열람자는 부서는 보지만 담당자 이름은 못 본다
        assert db.execute("select department from assets").fetchall() == [("정보보호팀",)]
        assert db.execute("select count(*) from asset_contacts").fetchone() == (0,)
    with as_role(db, "authenticated", outsider):
        assert db.execute("select count(*) from assets").fetchone() == (0,)
    with as_role(db, "authenticated", owner):
        assert db.execute("select count(*) from asset_register_imports").fetchone() == (1,)
        db.execute("savepoint s")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("update asset_register_imports set inserted = 0")
        db.execute("rollback to savepoint s")


def test_importance_change_rescores_results(db: psycopg.Connection, team: Team) -> None:
    tenant, owner, *_ = team
    with as_role(db, "authenticated", owner):
        _import(db, tenant, [{**ROWS[0], "c": 1, "i": 1, "a": 1}], True)
    asset = db.execute("select id from assets").fetchone()
    assert asset is not None
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '진단', 'completed') "
        "returning id",
        (tenant,),
    )
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, "
        "auto_status, final_status) values (%s, %s, %s, 'PC-01', 'vulnerable', 'vulnerable')",
        (tenant, run, asset[0]),
    )
    db.execute("select private.recalculate_risk_scores(%s, %s)", (tenant, asset[0]))
    before = db.execute("select calculated_risk_score from inspection_item_results").fetchone()
    with as_role(db, "authenticated", owner):
        _import(db, tenant, [{**ROWS[0], "c": 3, "i": 3, "a": 3}], True)
    after = db.execute("select calculated_risk_score from inspection_item_results").fetchone()
    assert before is not None and after is not None and after[0] > before[0]
