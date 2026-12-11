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


def test_trail_includes_run_delete_merge_append_and_import(db: psycopg.Connection, ws: Ws) -> None:
    op_user = _one(db, "select id from users where auth_user_id = %s", (ws.operator,))
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'web-02', 'linux') "
        "returning id",
        (ws.tenant,),
    )
    db.execute(
        "insert into assessment_run_deletions (tenant_id, assessment_run_id, actor_user_id, "
        "reason, result_count, log_count, repointed_task_count, removed_bundle_count) "
        "values (%s, %s, %s, '중복 업로드', 18, 1, 7, 0)",
        (ws.tenant, ws.run, op_user),
    )
    db.execute(
        "insert into asset_merges (tenant_id, merged_by, source_hostname, source_os_type, "
        "target_asset_id, target_hostname, results_moved, logs_moved, tasks_moved, tasks_merged) "
        "values (%s, %s, 'WEB-02', 'linux', %s, 'web-02', 5, 1, 2, 1)",
        (ws.tenant, op_user, asset),
    )
    db.execute(
        "insert into assessment_run_appends (tenant_id, assessment_run_id, uploaded_by, "
        "file_sha256, log_count, asset_count) values (%s, %s, %s, %s, 3, 2)",
        (ws.tenant, ws.run, op_user, "a" * 64),
    )
    db.execute(
        "insert into asset_register_imports (tenant_id, imported_by, file_name, sheet_name, kind, "
        "inserted, updated, unchanged, skipped) values (%s, %s, '대장.xlsx', '서버', 'server', "
        "4, 3, 2, 1)",
        (ws.tenant, op_user),
    )
    categories = {r[1]: (r[2], r[3], r[4]) for r in _trail(db, ws)}
    assert categories["run_delete"] == (
        "operator 사용자",
        "정기 진단",
        "판정 18건·결과 파일 1개 제외, 조치 과제 7건 재반영, 묶음 0개에서 빠짐 / 사유: 중복 업로드",
    )
    assert categories["asset_merge"] == (
        "operator 사용자",
        "WEB-02 → web-02",
        "판정 5건·결과 파일 1개 이동, 조치 과제 2건 이동·1건 합침",
    )
    assert categories["run_append"] == (
        "operator 사용자",
        "정기 진단",
        "결과 파일 3개(자산 2대) 추가",
    )
    assert categories["asset_import"] == (
        "operator 사용자",
        "대장.xlsx [서버]",
        "서버 대장: 새로 4건, 변경 3건, 그대로 2건, 건너뜀 1건",
    )
    only = _trail(db, ws, "run_delete")
    assert len(only) == 1 and only[0][6] == 1


DELETED = (
    "select title, deleted_by_name, reason, result_count, repointed_task_count, total "
    "from public.list_deleted_runs(%s)"
)


@pytest.mark.parametrize("actor", ["owner", "operator", "viewer"])
def test_members_list_deleted_runs(db: psycopg.Connection, ws: Ws, actor: str) -> None:
    op_user = _one(db, "select id from users where auth_user_id = %s", (ws.operator,))
    db.execute(
        "insert into assessment_run_deletions (tenant_id, assessment_run_id, actor_user_id, "
        "reason, result_count, log_count, repointed_task_count, removed_bundle_count) "
        "values (%s, %s, %s, '잘못 올림', 4, 1, 0, 0)",
        (ws.tenant, ws.run, op_user),
    )
    db.execute(
        "update assessment_runs set deleted_at = now(), deleted_by = %s where id = %s",
        (op_user, ws.run),
    )
    with as_role(db, "authenticated", getattr(ws, actor)):
        assert db.execute("select count(*) from assessment_runs").fetchone() == (0,)
        rows = db.execute(DELETED, (ws.tenant,)).fetchall()
    assert rows == [("정기 진단", "operator 사용자", "잘못 올림", 4, 0, 1)]


def test_outsider_cannot_list_deleted_runs(db: psycopg.Connection, ws: Ws) -> None:
    with (
        as_role(db, "authenticated", ws.outsider),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(DELETED, (ws.tenant,))
