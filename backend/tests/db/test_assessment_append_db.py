"""기존 진단 차수에 결과 파일 추가 업로드(append_assessment_upload)."""

import hashlib
import json
import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error

SHA = hashlib.sha256(b"append").hexdigest()


@dataclass(frozen=True)
class Workspace:
    tenant: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    other_owner: uuid.UUID
    run: uuid.UUID
    existing: uuid.UUID


def _completed_run(
    db: psycopg.Connection, tenant: uuid.UUID, hostname: str, created: str
) -> tuple[uuid.UUID, uuid.UUID]:
    """분석이 끝난 차수 하나(서버 1대, 결과 1건)를 만든다."""
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, total_assets, created_at, "
        "completed_at) values (%s, '담당자 진단', 'completed', 1, %s, %s) returning id",
        (tenant, created, created),
    )
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, %s, 'linux') "
        "on conflict (tenant_id, hostname) where os_type <> 'webapp' "
        "do update set os_type = excluded.os_type returning id",
        (tenant, hostname),
    )
    db.execute(
        "insert into diagnostic_logs (tenant_id, assessment_run_id, asset_id, file_name, "
        "file_size_bytes, storage_path, parse_status, processed_at) "
        "values (%s, %s, %s, 'old.txt', 10, %s, 'success', null)",
        (tenant, run, asset, f"{tenant}/{run}/001_old.txt"),
    )
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
        "item_code, auto_status, final_status, calculated_risk_score) "
        "values (%s, %s, %s, 'U-01', 'vulnerable', 'vulnerable', 9)",
        (tenant, run, asset),
    )
    return run, asset


@pytest.fixture
def ws(db: psycopg.Connection) -> Workspace:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    run, asset = _completed_run(db, tenant, "web-01", "2026-12-01 09:00+09")
    return Workspace(
        tenant=tenant,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        other_owner=_member(db, other, "owner"),
        run=run,
        existing=asset,
    )


def _log(ws: Workspace, name: str, hostname: str | None, **extra: object) -> dict[str, object]:
    base: dict[str, object] = {
        "file_name": name,
        "file_size_bytes": 512,
        "storage_path": f"{ws.tenant}/{ws.run}/add-1/{name}",
        "parse_status": "success" if hostname else "partial_error",
        "quarantined_error_lines": 0,
    }
    if hostname:
        base.update(hostname=hostname, os_type="linux")
    base.update(extra)
    return base


def _append(
    db: psycopg.Connection,
    ws: Workspace,
    logs: list[dict[str, object]],
    run: uuid.UUID | None = None,
) -> dict[str, object]:
    result = _one(
        db,
        "select public.append_assessment_upload(%s, %s, %s, %s::jsonb)",
        (run or ws.run, ws.tenant, SHA, json.dumps(logs)),
    )
    assert isinstance(result, dict)
    return result


def test_operator_appends_new_server_and_run_is_requeued(
    db: psycopg.Connection, ws: Workspace
) -> None:
    with as_role(db, "authenticated", ws.operator):
        result = _append(db, ws, [_log(ws, "db-01.txt", "db-01"), _log(ws, "broken.txt", None)])

    assert result["status"] == "queued"
    assert result["total_assets"] == 2
    assert result["quarantined_files"] == 1
    row = db.execute(
        "select status::text, total_assets, raw_logs_purged_at from assessment_runs where id = %s",
        (ws.run,),
    ).fetchone()
    assert row == ("queued", 2, None)
    # 기존 로그는 처리 완료, 새 로그만 처리 대기
    pending = db.execute(
        "select file_name from diagnostic_logs where assessment_run_id = %s "
        "and processed_at is null order by file_name",
        (ws.run,),
    ).fetchall()
    assert [r[0] for r in pending] == ["broken.txt", "db-01.txt"]
    # 기존 결과는 그대로
    assert (
        _count(
            db,
            "select count(*) from inspection_item_results where assessment_run_id = %s",
            (ws.run,),
        )
        == 1
    )
    history = db.execute(
        "select log_count, asset_count, file_sha256 from assessment_run_appends "
        "where assessment_run_id = %s",
        (ws.run,),
    ).fetchall()
    assert history == [(2, 1, SHA)]


def test_server_already_in_run_is_rejected(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InvalidParameterValue):
        _append(db, ws, [_log(ws, "web-01.txt", "web-01")])
    assert (
        _one(db, "select status::text from assessment_runs where id = %s", (ws.run,)) == "completed"
    )


def test_server_with_later_run_is_rejected(db: psycopg.Connection, ws: Workspace) -> None:
    _completed_run(db, ws.tenant, "app-01", "2026-12-05 09:00+09")
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InvalidParameterValue):
        _append(db, ws, [_log(ws, "app-01.txt", "app-01")])


def test_server_with_earlier_run_is_accepted(db: psycopg.Connection, ws: Workspace) -> None:
    _completed_run(db, ws.tenant, "app-01", "2026-11-20 09:00+09")
    with as_role(db, "authenticated", ws.owner):
        result = _append(db, ws, [_log(ws, "app-01.txt", "app-01")])
    assert result["total_assets"] == 2


@pytest.mark.parametrize("status", ["queued", "parsing", "failed"])
def test_only_completed_runs_accept_files(
    db: psycopg.Connection, ws: Workspace, status: str
) -> None:
    db.execute("update assessment_runs set status = %s where id = %s", (status, ws.run))
    with (
        as_role(db, "authenticated", ws.operator),
        expect_error(db, errors.ObjectNotInPrerequisiteState),
    ):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])


def test_report_in_progress_blocks_append(db: psycopg.Connection, ws: Workspace) -> None:
    db.execute(
        "insert into report_jobs (assessment_run_id, tenant_id, status) "
        "values (%s, %s, 'rendering')",
        (ws.run, ws.tenant),
    )
    with (
        as_role(db, "authenticated", ws.operator),
        expect_error(db, errors.ObjectNotInPrerequisiteState),
    ):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])


def test_existing_reports_expire_and_purge_flag_resets(
    db: psycopg.Connection, ws: Workspace
) -> None:
    db.execute(
        "insert into report_jobs (assessment_run_id, tenant_id, status, completed_at) "
        "values (%s, %s, 'completed', now())",
        (ws.run, ws.tenant),
    )
    db.execute(
        "insert into generated_reports (tenant_id, assessment_run_id, report_type, format, "
        "storage_path, file_size_bytes, expires_at) "
        "values (%s, %s, 'detailed', 'pdf', %s, 100, now() + interval '1 day')",
        (ws.tenant, ws.run, f"{ws.tenant}/{ws.run}/detailed.pdf"),
    )
    db.execute("update assessment_runs set raw_logs_purged_at = now() where id = %s", (ws.run,))
    with as_role(db, "authenticated", ws.operator):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])

    assert (
        _count(db, "select count(*) from report_jobs where assessment_run_id = %s", (ws.run,)) == 0
    )
    assert (
        _count(
            db,
            "select count(*) from generated_reports where assessment_run_id = %s "
            "and expires_at > now()",
            (ws.run,),
        )
        == 0
    )
    assert (
        _one(db, "select raw_logs_purged_at is null from assessment_runs where id = %s", (ws.run,))
        is True
    )


def test_storage_path_must_stay_in_run_folder(db: psycopg.Connection, ws: Workspace) -> None:
    other_run = uuid.uuid4()
    bad = _log(ws, "db-01.txt", "db-01", storage_path=f"{ws.tenant}/{other_run}/db-01.txt")
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InvalidParameterValue):
        _append(db, ws, [bad])


@pytest.mark.parametrize("actor", ["viewer", "other_owner"])
def test_viewers_and_outsiders_cannot_append(
    db: psycopg.Connection, ws: Workspace, actor: str
) -> None:
    with (
        as_role(db, "authenticated", getattr(ws, actor)),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])


def test_anon_cannot_execute(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])


def test_append_history_is_read_only(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        _append(db, ws, [_log(ws, "db-01.txt", "db-01")])
        assert (
            _count(
                db,
                "select count(*) from assessment_run_appends where assessment_run_id = %s",
                (ws.run,),
            )
            == 1
        )
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute("delete from assessment_run_appends")
    # 관리자 연결에서도 추가만 가능(트리거가 막는다)
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from assessment_run_appends where assessment_run_id = %s", (ws.run,))


def test_remediation_syncs_new_server_after_requeue(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        result = _append(db, ws, [_log(ws, "db-01.txt", "db-01")])
    preview = result["assets_preview"]
    assert isinstance(preview, list)
    new_asset = preview[0]["asset_id"]
    # 워커가 새 로그를 판정한 뒤 차수를 완료로 바꾸는 것과 같다
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
        "item_code, auto_status, final_status, calculated_risk_score) "
        "values (%s, %s, %s, 'U-01', 'vulnerable', 'vulnerable', 9)",
        (ws.tenant, ws.run, new_asset),
    )
    db.execute(
        "update assessment_runs set status = 'completed', completed_at = now() where id = %s",
        (ws.run,),
    )
    assert (
        _count(
            db,
            "select count(*) from remediation_tasks where asset_id = %s and status = 'open'",
            (new_asset,),
        )
        == 1
    )
