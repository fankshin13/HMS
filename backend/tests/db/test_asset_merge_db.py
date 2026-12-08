"""자산 합치기: 결과·로그·과제 이관, 겹치는 과제 '통합됨', 소유자 전용, 같은 차수 거부."""

import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error

MERGE = "select public.merge_assets(%s, %s, %s, %s)"


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    source = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, ip_address, purpose, tags) "
        "values (%s, 'backup', 'linux', '10.0.0.7', '백업', '{a}') returning id",
        (tenant,),
    )
    target = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, department, tags) "
        "values (%s, 'backup2', 'linux', '정보팀', '{b}') returning id",
        (tenant,),
    )
    return Ws(
        tenant=tenant,
        source=source,
        target=target,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
    )


def _run(
    db: psycopg.Connection, ws: Ws, asset: uuid.UUID, results: dict[str, str], minutes_ago: int
) -> uuid.UUID:
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at) "
        "values (%s, '진단', 'scoring', now() - make_interval(mins => %s)) returning id",
        (ws.tenant, minutes_ago),
    )
    for code, status in results.items():
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, %s, %s, 5)",
            (ws.tenant, run, asset, code, status, status),
        )
    db.execute(
        "insert into diagnostic_logs (tenant_id, assessment_run_id, asset_id, file_name, "
        "file_size_bytes, storage_path, parse_status) "
        "values (%s, %s, %s, 'a.txt', 1, %s, 'success')",
        (ws.tenant, run, asset, f"{ws.tenant}/{run}/a.txt"),
    )
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    return run


def _merge(db: psycopg.Connection, ws: Ws, apply: bool) -> dict[str, object]:
    with as_role(db, "authenticated", ws.owner):
        value = _one(db, MERGE, (ws.tenant, ws.source, ws.target, apply))
    assert isinstance(value, dict)
    return value


def _tasks(db: psycopg.Connection, ws: Ws) -> list[tuple[str, str, bool]]:
    rows = db.execute(
        "select item_code, status::text, merged_into_task_id is not null from remediation_tasks "
        "where tenant_id = %s and asset_id = %s order by item_code, status::text",
        (ws.tenant, ws.target),
    ).fetchall()
    return [(r[0], r[1], r[2]) for r in rows]


def test_merge_moves_everything_and_marks_overlap(db: psycopg.Connection, ws: Ws) -> None:
    _run(db, ws, ws.source, {"U-01": "vulnerable", "U-02": "vulnerable"}, minutes_ago=30)
    _run(db, ws, ws.target, {"U-01": "vulnerable", "U-03": "vulnerable"}, minutes_ago=10)

    preview = _merge(db, ws, apply=False)
    assert preview["applied"] is False
    assert preview["results_moved"] == 2
    assert preview["logs_moved"] == 1
    assert preview["tasks_moved"] == 1
    assert preview["tasks_merged"] == 1
    assert _count(db, "select count(*) from assets where id = %s", (ws.source,)) == 1
    assert _count(db, "select count(*) from asset_merges where tenant_id = %s", (ws.tenant,)) == 0

    result = _merge(db, ws, apply=True)
    assert result["applied"] is True
    assert _count(db, "select count(*) from assets where id = %s", (ws.source,)) == 0
    assert (
        _count(db, "select count(*) from inspection_item_results where asset_id = %s", (ws.target,))
        == 4
    )
    assert _count(db, "select count(*) from diagnostic_logs where asset_id = %s", (ws.target,)) == 2
    assert _tasks(db, ws) == [
        ("U-01", "merged", True),
        ("U-01", "open", False),
        ("U-02", "open", False),
        ("U-03", "open", False),
    ]
    merged = _one(
        db,
        "select id from remediation_tasks where tenant_id = %s and status = 'merged'",
        (ws.tenant,),
    )
    events = db.execute(
        "select event from remediation_events where task_id = %s order by created_at", (merged,)
    ).fetchall()
    assert [e[0] for e in events] == ["created", "merged"]

    row = db.execute(
        "select ip_address, purpose, department, tags from assets where id = %s", (ws.target,)
    ).fetchone()
    assert row == ("10.0.0.7", "백업", "정보팀", ["a", "b"])
    log = db.execute(
        "select source_hostname, target_hostname, results_moved, tasks_merged from asset_merges "
        "where tenant_id = %s",
        (ws.tenant,),
    ).fetchall()
    assert log == [("backup", "backup2", 2, 1)]
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("update asset_merges set tasks_merged = 0 where tenant_id = %s", (ws.tenant,))


def test_status_merged_cannot_be_set_directly(db: psycopg.Connection, ws: Ws) -> None:
    _run(db, ws, ws.target, {"U-01": "vulnerable"}, minutes_ago=10)
    task = _one(db, "select id from remediation_tasks where tenant_id = %s", (ws.tenant,))
    with as_role(db, "authenticated", ws.owner), expect_error(db, errors.InvalidParameterValue):
        db.execute(
            "select public.update_remediation_task(p_task_id => %s, p_status => 'merged')", (task,)
        )


def test_later_runs_skip_merged_tasks(db: psycopg.Connection, ws: Ws) -> None:
    _run(db, ws, ws.source, {"U-01": "vulnerable"}, minutes_ago=30)
    _run(db, ws, ws.target, {"U-01": "vulnerable"}, minutes_ago=10)
    _merge(db, ws, apply=True)
    _run(db, ws, ws.target, {"U-01": "good"}, minutes_ago=0)
    assert _tasks(db, ws) == [("U-01", "merged", True), ("U-01", "verified", False)]

    merged = _one(
        db,
        "select id from remediation_tasks where tenant_id = %s and status = 'merged'",
        (ws.tenant,),
    )
    with expect_error(db, errors.ObjectNotInPrerequisiteState):
        db.execute("update remediation_tasks set note = 'x' where id = %s", (merged,))
    with expect_error(db, errors.ObjectNotInPrerequisiteState):
        db.execute(
            "insert into remediation_evidence (tenant_id, task_id, uploaded_by, note) "
            "select tenant_id, id, (select id from users where auth_user_id = %s), '조치 내용' "
            "from remediation_tasks where id = %s",
            (ws.owner, merged),
        )
    update = "select public.update_remediation_task(p_task_id => %s, p_status => %s)"
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.ObjectNotInPrerequisiteState),
    ):
        db.execute(update, (merged, "open"))


def test_newer_source_result_updates_target_task(db: psycopg.Connection, ws: Ws) -> None:
    # 남길 자산이 먼저, 없어질 자산이 나중에 진단된 경우: 최신 결과(양호)로 과제가 완료돼야 한다
    _run(db, ws, ws.target, {"U-01": "vulnerable"}, minutes_ago=30)
    _run(db, ws, ws.source, {"U-01": "good"}, minutes_ago=10)
    _merge(db, ws, apply=True)
    assert _tasks(db, ws) == [("U-01", "verified", False)]


def test_moved_task_verified_by_newer_target_run(db: psycopg.Connection, ws: Ws) -> None:
    # 없어질 자산이 먼저 취약, 남길 자산의 더 최근 차수에서 양호: 옮겨 온 과제는 완료돼야 한다
    _run(db, ws, ws.source, {"U-05": "vulnerable"}, minutes_ago=30)
    _run(db, ws, ws.target, {"U-05": "good"}, minutes_ago=10)
    _merge(db, ws, apply=True)
    assert _tasks(db, ws) == [("U-05", "verified", False)]


def test_same_run_and_kind_guards(db: psycopg.Connection, ws: Ws) -> None:
    run = _run(db, ws, ws.source, {"U-01": "vulnerable"}, minutes_ago=30)
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, "
        "auto_status, final_status, calculated_risk_score) "
        "values (%s, %s, %s, 'U-01', 'good', 'good', 0)",
        (ws.tenant, run, ws.target),
    )
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.ObjectNotInPrerequisiteState),
    ):
        db.execute(MERGE, (ws.tenant, ws.source, ws.target, True))

    db.execute("update assets set os_type = 'windows' where id = %s", (ws.target,))
    with as_role(db, "authenticated", ws.owner), expect_error(db, errors.InvalidParameterValue):
        db.execute(MERGE, (ws.tenant, ws.source, ws.target, True))


def test_only_owner_can_merge(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InsufficientPrivilege):
        db.execute(MERGE, (ws.tenant, ws.source, ws.target, False))
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        db.execute(MERGE, (ws.tenant, ws.source, ws.target, False))
    with as_role(db, "authenticated", ws.operator):
        assert _count(db, "select count(*) from asset_merges") == 0
