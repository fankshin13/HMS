"""조치 이행 관리: 진단 결과에 따른 과제 생성·완료 확인·재오픈, 담당자·기한·위험 수용 규칙."""

import uuid
from dataclasses import dataclass
from datetime import date, timedelta

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _new_id, _one, as_role, expect_error

UPDATE = (
    "select public.update_remediation_task(p_task_id => %s, p_status => %s, "
    "p_assignee_user_id => %s, p_clear_assignee => %s, p_due_date => %s, p_note => %s, "
    "p_reason => %s)"
)


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    asset: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    outsider: uuid.UUID


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'db-01', 'linux') "
        "returning id",
        (tenant,),
    )
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    return Ws(
        tenant=tenant,
        asset=asset,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        outsider=_member(db, other, "owner"),
    )


def _complete_run(
    db: psycopg.Connection, ws: Ws, results: dict[str, tuple[str, float]], minutes_ago: int = 0
) -> uuid.UUID:
    """판정을 넣은 뒤 completed 로 바꿔 트리거로 동기화한다."""
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at) "
        "values (%s, '진단', 'scoring', now() - make_interval(mins => %s)) returning id",
        (ws.tenant, minutes_ago),
    )
    for code, (status, score) in results.items():
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, %s, %s, %s)",
            (ws.tenant, run, ws.asset, code, status, status, score),
        )
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    return run


def _tasks(db: psycopg.Connection, ws: Ws) -> dict[str, tuple[str, str, date]]:
    rows = db.execute(
        "select item_code, status, risk_category, due_date from remediation_tasks "
        "where tenant_id = %s",
        (ws.tenant,),
    ).fetchall()
    return {code: (status, category, due) for code, status, category, due in rows}


def _task_id(db: psycopg.Connection, ws: Ws, code: str) -> uuid.UUID:
    value = _one(
        db,
        "select id from remediation_tasks where tenant_id = %s and item_code = %s",
        (ws.tenant, code),
    )
    assert isinstance(value, uuid.UUID)
    return value


def _today(db: psycopg.Connection) -> date:
    value = _one(db, "select (now() at time zone 'Asia/Seoul')::date")
    assert isinstance(value, date)
    return value


def _events(db: psycopg.Connection, task: uuid.UUID) -> list[str]:
    rows = db.execute(
        "select event from remediation_events where task_id = %s order by created_at",
        (task,),
    ).fetchall()
    return [r[0] for r in rows]


def test_completed_run_creates_tasks_with_default_due(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(
        db,
        ws,
        {
            "U-01": ("vulnerable", 18),
            "U-02": ("vulnerable", 9),
            "U-03": ("vulnerable", 3),
            "U-04": ("good", 0),
            "U-05": ("na", 0),
        },
    )
    today = _today(db)
    assert _tasks(db, ws) == {
        "U-01": ("open", "critical", today + timedelta(days=7)),
        "U-02": ("open", "warning", today + timedelta(days=30)),
        "U-03": ("open", "caution", today + timedelta(days=90)),
    }
    assert _events(db, _task_id(db, ws, "U-01")) == ["created"]


def test_next_run_good_verifies_and_vulnerable_keeps_progress(
    db: psycopg.Connection, ws: Ws
) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18), "U-02": ("vulnerable", 9)}, 60)
    u02 = _task_id(db, ws, "U-02")
    with as_role(db, "authenticated", ws.operator):
        _one(db, UPDATE, (u02, "in_progress", None, False, None, "패치 일정 협의", None))
    due_before = _tasks(db, ws)["U-02"][2]

    run2 = _complete_run(db, ws, {"U-01": ("good", 0), "U-02": ("vulnerable", 12)})
    tasks = _tasks(db, ws)
    assert tasks["U-01"][0] == "verified"
    assert tasks["U-02"] == ("in_progress", "warning", due_before)  # 상태·기한 유지
    assert _events(db, _task_id(db, ws, "U-01")) == ["created", "verified"]
    verified_run = _one(
        db, "select verified_run_id from remediation_tasks where item_code = 'U-01'"
    )
    assert verified_run == run2


def test_verified_item_reopens_when_vulnerable_again(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)}, 120)
    _complete_run(db, ws, {"U-01": ("good", 0)}, 60)
    _complete_run(db, ws, {"U-01": ("vulnerable", 6)})
    task = _task_id(db, ws, "U-01")
    status, category, due = _tasks(db, ws)["U-01"]
    assert (status, category, due) == ("open", "caution", _today(db) + timedelta(days=90))
    assert _events(db, task) == ["created", "verified", "reopened"]


def test_older_run_does_not_revert_newer_result(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("good", 0), "U-02": ("vulnerable", 9)})  # 최신
    _complete_run(
        db, ws, {"U-01": ("vulnerable", 18), "U-02": ("good", 0)}, 600
    )  # 늦게 끝난 옛 차수
    tasks = _tasks(db, ws)
    assert tasks["U-02"][0] == "open"  # 옛 차수의 '양호'로 완료되지 않음
    assert tasks["U-01"][0] == "open"  # 옛 차수에서 처음 발견된 과제는 생긴다


def test_sync_is_idempotent(db: psycopg.Connection, ws: Ws) -> None:
    run = _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    db.execute("select private.sync_remediation(%s)", (run,))
    db.execute("select private.sync_remediation(%s)", (run,))
    assert len(_tasks(db, ws)) == 1
    assert _events(db, _task_id(db, ws, "U-01")) == ["created"]


def test_override_to_good_verifies(db: psycopg.Connection, ws: Ws) -> None:
    run = _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    db.execute(
        "update inspection_item_results set final_status = 'good', calculated_risk_score = 0 "
        "where assessment_run_id = %s",
        (run,),
    )
    assert _tasks(db, ws)["U-01"][0] == "verified"


def test_operator_assigns_and_changes_due(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    operator_user = _one(db, "select id from users where auth_user_id = %s", (ws.operator,))
    new_due = _today(db) + timedelta(days=14)
    with as_role(db, "authenticated", ws.operator):
        result = _one(
            db, UPDATE, (task, "fixed_pending", operator_user, False, new_due, "조치함", None)
        )
    assert isinstance(result, dict) and result["changes"] == 4
    row = db.execute(
        "select status, assignee_user_id, due_date, note from remediation_tasks where id = %s",
        (task,),
    ).fetchone()
    assert row == ("fixed_pending", operator_user, new_due, "조치함")
    detail = _one(
        db,
        "select detail from remediation_events where task_id = %s and event = 'updated'",
        (task,),
    )
    assert (
        isinstance(detail, str) and "미조치 → 조치 완료(확인 대기)" in detail and "기한" in detail
    )
    with as_role(db, "authenticated", ws.operator):
        _one(db, UPDATE, (task, None, None, True, None, None, None))
    assert _one(db, "select assignee_user_id from remediation_tasks where id = %s", (task,)) is None


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (("verified", None, False, None, None, None), errors.InvalidParameterValue),
        (
            ("risk_accepted", None, False, None, None, "충분히 긴 사유입니다요"),
            errors.InsufficientPrivilege,
        ),
        ((None, None, False, date(2000, 1, 1), None, None), errors.InvalidParameterValue),
    ],
)
def test_operator_limits(
    db: psycopg.Connection, ws: Ws, args: tuple[object, ...], error: type[Exception]
) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    with as_role(db, "authenticated", ws.operator), expect_error(db, error):
        _one(db, UPDATE, (task, *args))


def test_assignee_must_be_active_owner_or_operator(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    viewer_user = _one(db, "select id from users where auth_user_id = %s", (ws.viewer,))
    outsider_user = _one(db, "select id from users where auth_user_id = %s", (ws.outsider,))
    for candidate in (viewer_user, outsider_user):
        with (
            as_role(db, "authenticated", ws.owner),
            expect_error(db, errors.InvalidParameterValue),
        ):
            _one(db, UPDATE, (task, None, candidate, False, None, None, None))


def test_owner_accepts_risk_with_reason(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.InvalidParameterValue),
    ):
        _one(db, UPDATE, (task, "risk_accepted", None, False, None, None, "짧음"))
    reason = "업무 시스템 호환성 때문에 다음 분기 교체 시 조치"
    with as_role(db, "authenticated", ws.owner):
        _one(db, UPDATE, (task, "risk_accepted", None, False, None, None, reason))
    row = db.execute(
        "select status, accepted_reason, accepted_by is not null, accepted_at is not null "
        "from remediation_tasks where id = %s",
        (task,),
    ).fetchone()
    assert row == ("risk_accepted", reason, True, True)
    assert _events(db, task)[-1] == "risk_accepted"
    # 위험 수용 후에도 다음 진단에서 양호면 완료
    _complete_run(db, ws, {"U-01": ("good", 0)})
    assert _tasks(db, ws)["U-01"][0] == "verified"


def test_verified_task_is_read_only(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)}, 60)
    _complete_run(db, ws, {"U-01": ("good", 0)})
    task = _task_id(db, ws, "U-01")
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.ObjectNotInPrerequisiteState),
    ):
        _one(db, UPDATE, (task, "open", None, False, None, None, None))


@pytest.mark.parametrize("actor", ["viewer", "outsider"])
def test_viewer_and_outsider_cannot_update(db: psycopg.Connection, ws: Ws, actor: str) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    with (
        as_role(db, "authenticated", getattr(ws, actor)),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _one(db, UPDATE, (task, "in_progress", None, False, None, None, None))


def test_visibility_and_direct_writes(db: psycopg.Connection, ws: Ws) -> None:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    task = _task_id(db, ws, "U-01")
    with as_role(db, "authenticated", ws.viewer):
        assert _one(db, "select count(*) from remediation_tasks") == 1
        assert _one(db, "select count(*) from remediation_events") == 1
    with as_role(db, "authenticated", ws.outsider):
        assert _one(db, "select count(*) from remediation_tasks") == 0
    with (
        as_role(db, "authenticated", ws.owner),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute("update remediation_tasks set status = 'verified' where id = %s", (task,))
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from remediation_events where task_id = %s", (task,))
