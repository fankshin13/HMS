"""진단 차수 삭제(삭제 표시): 권한, 연결 작업 거부, 조치 과제 재반영, 화면·비교·묶음 제외."""

import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    other_owner: uuid.UUID
    asset: uuid.UUID


def _run(
    db: psycopg.Connection, ws: Ws, created: str, items: dict[str, str], logs: bool = True
) -> uuid.UUID:
    """완료된 차수 하나(자산 1대)를 만들고 조치 과제를 동기화한다."""
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at, completed_at) "
        "values (%s, 'PC 진단', 'completed', %s, %s) returning id",
        (ws.tenant, created, created),
    )
    if logs:
        db.execute(
            "insert into diagnostic_logs (tenant_id, assessment_run_id, asset_id, file_name, "
            "file_size_bytes, storage_path, processed_at) "
            "values (%s, %s, %s, 'pc-01.txt', 10, %s, %s)",
            (ws.tenant, run, ws.asset, f"{ws.tenant}/{run}/pc-01.txt", created),
        )
    for code, status in items.items():
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, %s, %s, %s)",
            (ws.tenant, run, ws.asset, code, status, status, 18 if status == "vulnerable" else 0),
        )
    db.execute("select private.sync_remediation(%s)", (run,))
    return run


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'pc-01', 'linux') "
        "returning id",
        (tenant,),
    )
    return Ws(
        tenant=tenant,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        other_owner=_member(db, other, "owner"),
        asset=asset,
    )


def _delete(db: psycopg.Connection, run: uuid.UUID, reason: str = "같은 PC 중복 업로드") -> object:
    return _one(db, "select public.delete_assessment_run(%s, %s)", (run, reason))


def _task(db: psycopg.Connection, code: str) -> tuple[object, ...]:
    row = db.execute(
        "select status::text, first_run_id, latest_run_id, verified_run_id "
        "from remediation_tasks where item_code = %s",
        (code,),
    ).fetchone()
    assert row is not None
    return tuple(row)


def test_operator_deletes_duplicate_run(db: psycopg.Connection, ws: Ws) -> None:
    first = _run(db, ws, "2026-12-11 09:38+09", {"U-01": "vulnerable", "U-02": "good"})
    second = _run(db, ws, "2026-12-11 09:39+09", {"U-01": "vulnerable", "U-02": "good"})
    assert _task(db, "U-01") == ("open", first, second, None)

    with as_role(db, "authenticated", ws.operator):
        check = _one(db, "select public.get_run_delete_check(%s)", (first,))
        result = _delete(db, first)
        visible = _count(db, "select count(*) from assessment_runs where id = %s", (first,))
        visible_results = _count(
            db,
            "select count(*) from inspection_item_results where assessment_run_id = %s",
            (first,),
        )
        visible_logs = _count(
            db, "select count(*) from diagnostic_logs where assessment_run_id = %s", (first,)
        )
        history = _count(db, "select count(*) from assessment_run_deletions")
    assert isinstance(check, dict) and check["blocker"] is None and check["result_count"] == 2
    assert isinstance(result, dict) and result["result_count"] == 2 and result["log_count"] == 1
    assert (visible, visible_results, visible_logs, history) == (0, 0, 0, 1)
    # 처음 발견 차수는 남은 차수로 바뀌고 상태는 그대로
    assert _task(db, "U-01") == ("open", second, second, None)
    row = db.execute(
        "select deleted_at is not null, raw_logs_purged_at is not null from assessment_runs "
        "where id = %s",
        (first,),
    ).fetchone()
    assert row == (True, True)
    assert (
        _count(db, "select count(*) from purge_audit_logs where assessment_run_id = %s", (first,))
        == 1
    )
    assert (
        _count(
            db,
            "select count(*) from diagnostic_logs where assessment_run_id = %s "
            "and storage_path is not null",
            (first,),
        )
        == 0
    )


def test_deleting_newer_run_restores_previous_judgement(db: psycopg.Connection, ws: Ws) -> None:
    older = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "vulnerable", "U-02": "good"})
    newer = _run(db, ws, "2026-12-05 10:00+09", {"U-01": "good", "U-02": "vulnerable"})
    assert _task(db, "U-01")[0] == "verified"
    with as_role(db, "authenticated", ws.owner):
        _delete(db, newer, "잘못 올린 파일")
    assert _task(db, "U-01") == ("open", older, older, None)
    events = db.execute(
        "select e.event, e.from_status::text, e.to_status::text from remediation_events e "
        "join remediation_tasks t on t.id = e.task_id where t.item_code = 'U-01' "
        "order by e.created_at"
    ).fetchall()
    assert events[-1] == ("updated", "verified", "open")
    # 비교 기준 차수에서도 빠진다
    third = _run(db, ws, "2026-12-09 10:00+09", {"U-01": "good"})
    assert _one(db, "select public.default_compare_base(%s)", (third,)) == older


def test_blocks_when_remediation_is_in_use(db: psycopg.Connection, ws: Ws) -> None:
    first = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "vulnerable"})
    _run(db, ws, "2026-12-02 10:00+09", {"U-01": "vulnerable"})
    db.execute("update remediation_tasks set note = '담당자 확인 중' where item_code = 'U-01'")
    with as_role(db, "authenticated", ws.operator):
        check = _one(db, "select public.get_run_delete_check(%s)", (first,))
        with expect_error(db, errors.ObjectNotInPrerequisiteState):
            _delete(db, first)
    assert isinstance(check, dict) and check["blocker"] == "remediation_in_use"
    assert _count(db, "select count(*) from assessment_runs where deleted_at is not null") == 0


def test_blocks_when_task_exists_only_in_this_run(db: psycopg.Connection, ws: Ws) -> None:
    only = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "vulnerable"})
    with as_role(db, "authenticated", ws.operator):
        check = _one(db, "select public.get_run_delete_check(%s)", (only,))
        with expect_error(db, errors.ObjectNotInPrerequisiteState):
            _delete(db, only)
    assert isinstance(check, dict) and check["blocker"] == "remediation_only_here"


def test_run_without_tasks_can_be_deleted(db: psycopg.Connection, ws: Ws) -> None:
    run = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "good"}, logs=False)
    with as_role(db, "authenticated", ws.operator):
        result = _delete(db, run)
    assert isinstance(result, dict) and result["task_count"] == 0
    assert (
        _count(db, "select count(*) from purge_audit_logs where assessment_run_id = %s", (run,))
        == 0
    )


def test_permissions_and_reason(db: psycopg.Connection, ws: Ws) -> None:
    run = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "good"})
    with as_role(db, "authenticated", ws.viewer):
        with expect_error(db, errors.InsufficientPrivilege):
            _delete(db, run)
        with expect_error(db, errors.InsufficientPrivilege):
            _one(db, "select public.get_run_delete_check(%s)", (run,))
    with (
        as_role(db, "authenticated", ws.other_owner),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _delete(db, run)
    with as_role(db, "authenticated", ws.operator):
        with expect_error(db, errors.InvalidParameterValue):
            _delete(db, run, "   ")
        _delete(db, run)
        # 두 번 지울 수 없다
        with expect_error(db, errors.InsufficientPrivilege):
            _delete(db, run)
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        _delete(db, run)


def test_deleted_run_is_frozen_and_leaves_bundles(db: psycopg.Connection, ws: Ws) -> None:
    keep = _run(db, ws, "2026-12-01 10:00+09", {"U-01": "good"})
    drop = _run(db, ws, "2026-12-02 10:00+09", {"U-01": "good"})
    with as_role(db, "authenticated", ws.operator):
        bundle = _one(
            db,
            "select public.save_assessment_bundle(%s, null, '12월 정기 진단', "
            "'2026-12-01', '2026-12-31', %s)",
            (ws.tenant, [keep, drop]),
        )
        result = _delete(db, drop)
        runs = _count(
            db, "select count(*) from assessment_bundle_runs where bundle_id = %s", (bundle,)
        )
        with expect_error(db, errors.NoDataFound):
            db.execute(
                "select public.save_assessment_bundle(%s, %s, '12월 정기 진단', "
                "'2026-12-01', '2026-12-31', %s)",
                (ws.tenant, bundle, [keep, drop]),
            )
    assert isinstance(result, dict) and result["bundle_count"] == 1
    assert runs == 1
    # 관리자 권한 경로(워커·추가 업로드)도 삭제된 차수에는 쓰지 못한다
    with expect_error(db, errors.NoDataFound):
        db.execute("update assessment_runs set status = 'queued' where id = %s", (drop,))
    with expect_error(db, errors.NoDataFound):
        db.execute("update assessment_runs set deleted_at = null where id = %s", (drop,))
    with expect_error(db, errors.NoDataFound):
        db.execute(
            "insert into diagnostic_logs (tenant_id, assessment_run_id, file_name, "
            "file_size_bytes) values (%s, %s, 'x.txt', 1)",
            (ws.tenant, drop),
        )
    with expect_error(db, errors.NoDataFound):
        db.execute(
            "update inspection_item_results set final_status = 'vulnerable' "
            "where assessment_run_id = %s",
            (drop,),
        )
    # 삭제 이력은 고칠 수 없다
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from assessment_run_deletions")
