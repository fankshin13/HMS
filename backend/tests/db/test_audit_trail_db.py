"""접속·작업 기록: 로그인·보고서 다운로드·기록 내려받기 저장과 소유자 전용 통합 조회."""

import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _new_id, _one, as_role, expect_error

RECORD = "select public.record_access_event(%s, %s, %s, %s, %s, %s)"
TRAIL = (
    "select occurred_at, category, actor_name, target, detail, ip_address, total "
    "from public.get_audit_trail(%s, now() - interval '1 year', now() + interval '1 day', "
    "%s, %s, %s)"
)


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    run: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    outsider: uuid.UUID


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '정기 진단', "
        "'completed') returning id",
        (tenant,),
    )
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    return Ws(
        tenant=tenant,
        run=run,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        outsider=_member(db, other, "owner"),
    )


def _trail(
    db: psycopg.Connection, ws: Ws, category: str | None = None, limit: int = 50, offset: int = 0
) -> list[tuple[object, ...]]:
    with as_role(db, "authenticated", ws.owner):
        return db.execute(TRAIL, (ws.tenant, category, limit, offset)).fetchall()


def test_login_and_download_are_recorded(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.viewer):
        assert _one(db, RECORD, ("login", None, None, None, "10.0.0.7", "Mozilla/5.0")) == 1
        assert (
            _one(db, RECORD, ("report_download", None, ws.run, "보고서 3종 ZIP", "bad-ip", "UA"))
            == 1
        )
    rows = _trail(db, ws)
    assert [(r[1], r[3], r[4], r[5]) for r in rows] == [
        ("report_download", "정기 진단", "보고서 3종 ZIP", None),  # 잘못된 IP 는 비움
        ("login", "", "매직 링크 로그인", "10.0.0.7"),
    ]


def test_outsider_cannot_record_download_of_others_run(db: psycopg.Connection, ws: Ws) -> None:
    with (
        as_role(db, "authenticated", ws.outsider),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _one(db, RECORD, ("report_download", None, ws.run, "x", None, None))


def test_only_owner_records_audit_export(db: psycopg.Connection, ws: Ws) -> None:
    with (
        as_role(db, "authenticated", ws.operator),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _one(db, RECORD, ("audit_export", ws.tenant, None, "CSV", None, None))
    with as_role(db, "authenticated", ws.owner):
        assert _one(db, RECORD, ("audit_export", ws.tenant, None, "CSV 30건", None, None)) == 1


def test_trail_merges_existing_audit_sources(db: psycopg.Connection, ws: Ws) -> None:
    owner_user = _one(db, "select id from users where auth_user_id = %s", (ws.owner,))
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'db-01', 'linux') "
        "returning id",
        (ws.tenant,),
    )
    result = _new_id(
        db,
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, "
        "auto_status, final_status) values (%s, %s, %s, 'U-01', 'vulnerable', 'vulnerable') "
        "returning id",
        (ws.tenant, ws.run, asset),
    )
    db.execute(
        "insert into override_audit_logs (inspection_item_result_id, tenant_id, actor_user_id, "
        "previous_status, new_status, override_reason) "
        "values (%s, %s, %s, 'vulnerable', 'good', '방화벽으로 차단됨')",
        (result, ws.tenant, owner_user),
    )
    db.execute(
        "insert into purge_audit_logs (tenant_id, assessment_run_id, trigger, purged_log_count) "
        "values (%s, %s, 'expiry', 3)",
        (ws.tenant, ws.run),
    )
    categories = {r[1]: (r[2], r[3], r[4]) for r in _trail(db, ws)}
    assert categories["item_override"] == (
        "owner 사용자",
        "db-01 U-01",
        "취약 → 양호 / 사유: 방화벽으로 차단됨",
    )
    assert categories["raw_purge"] == (
        "시스템(보존 기한 자동 파기)",
        "정기 진단",
        "원본 로그 3개 파기",
    )


def test_filter_and_paging(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.owner):
        for _ in range(3):
            _one(db, RECORD, ("login", None, None, None, None, None))
        _one(db, RECORD, ("report_download", None, ws.run, "PDF", None, None))
    page = _trail(db, ws, "login", 2, 0)
    assert len(page) == 2 and all(r[1] == "login" for r in page) and page[0][6] == 3
    assert len(_trail(db, ws, "login", 2, 2)) == 1


@pytest.mark.parametrize("actor", ["operator", "viewer", "outsider"])
def test_only_owner_reads_trail(db: psycopg.Connection, ws: Ws, actor: str) -> None:
    with (
        as_role(db, "authenticated", getattr(ws, actor)),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(TRAIL, (ws.tenant, None, 50, 0))


def test_access_logs_are_append_only(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.owner):
        _one(db, RECORD, ("login", None, None, None, None, None))
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from access_logs")
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(
            "insert into access_logs (tenant_id, user_id, event) "
            "select tenant_id, id, 'login' from users limit 1"
        )
    with as_role(db, "authenticated", ws.operator):
        assert _one(db, "select count(*) from access_logs") == 0  # 소유자만 조회
