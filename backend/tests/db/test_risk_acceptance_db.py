"""위험 수용 승인 절차: 요청·승인·반려·취소, 자기 승인 금지, 기간 상한, 만료 알림·자동 재개."""

import json
import uuid
from datetime import date, timedelta

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member
from tests.db.test_remediation_db import Ws, _complete_run, _task_id
from tests.db.test_remediation_db import ws as ws

REQUEST = "select public.request_risk_acceptance(%s, %s, %s, %s)"
DECIDE = "select public.decide_risk_acceptance(%s, %s, %s)"
CANCEL = "select public.cancel_risk_request(%s)"
REASON = "레거시 장비로 패치 불가, 교체 예정"
CONTROL = "방화벽으로 관리망에서만 접근 허용, 접근 기록 주간 검토"


def _call(
    db: psycopg.Connection, user: uuid.UUID, query: str, params: tuple[object, ...] = ()
) -> list[tuple[object, ...]]:
    claims = json.dumps({"sub": str(user), "role": "authenticated", "aal": "aal2"})
    try:
        with db.transaction():
            db.execute("select set_config('request.jwt.claims', %s, true)", (claims,))
            db.execute("set local role authenticated")
            cur = db.execute(query, params)
            return cur.fetchall() if cur.description else []
    finally:
        db.execute("reset role")


def _today(db: psycopg.Connection) -> date:
    row = db.execute("select (now() at time zone 'Asia/Seoul')::date").fetchone()
    assert row and isinstance(row[0], date)
    return row[0]


@pytest.fixture
def task(db: psycopg.Connection, ws: Ws) -> uuid.UUID:
    # 18점 = 긴급(최대 3개월)
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    return _task_id(db, ws, "U-01")


def _request(db: psycopg.Connection, user: uuid.UUID, task: uuid.UUID, days: int = 60) -> uuid.UUID:
    rows = _call(db, user, REQUEST, (task, REASON, CONTROL, _today(db) + timedelta(days=days)))
    return uuid.UUID(str(rows[0][0]))


def _task(db: psycopg.Connection, task: uuid.UUID) -> tuple[object, ...]:
    row = db.execute(
        "select status::text, risk_expires_on, accepted_reason, due_date from remediation_tasks "
        "where id = %s",
        (task,),
    ).fetchone()
    assert row
    return tuple(row)


def _outbox(db: psycopg.Connection, kind: str) -> list[str]:
    rows = db.execute(
        "select recipient from private.alert_outbox where kind = %s order by id", (kind,)
    ).fetchall()
    return [str(r[0]) for r in rows]


def _email(db: psycopg.Connection, auth: uuid.UUID) -> str:
    row = db.execute("select lower(email) from users where auth_user_id = %s", (auth,)).fetchone()
    assert row
    return str(row[0])


def test_request_then_other_owner_approves(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    owner2 = _member(db, ws.tenant, "owner")
    req = _request(db, ws.operator, task)
    assert sorted(_outbox(db, "risk_request")) == sorted([_email(db, ws.owner), _email(db, owner2)])
    # 대기 중에는 과제 상태 그대로, 중복 요청 불가
    assert _task(db, task)[0] == "open"
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        _request(db, ws.owner, task)
    # 작업자·열람자는 승인 불가
    for user in (ws.operator, ws.viewer):
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, DECIDE, (req, True, None))
    _call(db, ws.owner, DECIDE, (req, True, "보완 통제 확인"))
    status, expires, reason, _ = _task(db, task)
    assert (status, expires, reason) == ("risk_accepted", _today(db) + timedelta(days=60), REASON)
    assert _outbox(db, "risk_decision") == [_email(db, ws.operator)]
    events = db.execute(
        "select event, detail from remediation_events where task_id = %s "
        "and actor_user_id is not null order by created_at",
        (task,),
    ).fetchall()
    assert [e[0] for e in events] == ["risk_requested", "risk_accepted"]
    assert CONTROL in events[1][1] and "의견: 보완 통제 확인" in events[1][1]
    # 처리된 요청은 다시 결정할 수 없다
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        _call(db, ws.owner, DECIDE, (req, False, "다시 반려 시도"))


def test_self_approval_blocked_unless_sole_owner(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    owner2 = _member(db, ws.tenant, "owner")
    req = _request(db, ws.owner, task)
    with pytest.raises(errors.InsufficientPrivilege, match="다른 소유자"):
        _call(db, ws.owner, DECIDE, (req, True, None))
    # 본인 반려는 가능하지 않아도 되지만 취소는 가능
    _call(db, ws.owner, CANCEL, (req,))
    # 소유자가 한 명뿐이면 본인 승인 허용(기록에 표시)
    db.execute("update users set status = 'suspended' where auth_user_id = %s", (owner2,))
    req2 = _request(db, ws.owner, task)
    _call(db, ws.owner, DECIDE, (req2, True, None))
    row = db.execute(
        "select self_approved from remediation_risk_requests where id = %s", (req2,)
    ).fetchone()
    assert row == (True,)
    detail = db.execute(
        "select detail from remediation_events where task_id = %s and event = 'risk_accepted'",
        (task,),
    ).fetchone()
    assert detail and "단독 소유자 본인 승인" in str(detail[0])


def test_reject_needs_reason_and_keeps_task(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    req = _request(db, ws.operator, task)
    with pytest.raises(errors.InvalidParameterValue):
        _call(db, ws.owner, DECIDE, (req, False, ""))
    _call(db, ws.owner, DECIDE, (req, False, "보완 통제가 불충분함"))
    assert _task(db, task)[0] == "open"
    row = db.execute(
        "select status, decision_note from remediation_risk_requests where id = %s", (req,)
    ).fetchone()
    assert row == ("rejected", "보완 통제가 불충분함")
    assert _outbox(db, "risk_decision") == [_email(db, ws.operator)]
    # 반려 후 다시 요청 가능
    _request(db, ws.operator, task)


@pytest.mark.parametrize(("score", "months"), [(18, 3), (9, 6), (3, 12)])
def test_expiry_cap_by_risk_category(
    db: psycopg.Connection, ws: Ws, score: int, months: int
) -> None:
    """긴급(15점 이상) 3개월, 경고(8점 이상) 6개월, 주의 12개월까지"""
    _complete_run(db, ws, {"U-02": ("vulnerable", score)})
    task = _task_id(db, ws, "U-02")
    today = _today(db)
    row = db.execute(
        "select (%s::date + make_interval(months => %s))::date", (today, months)
    ).fetchone()
    assert row and isinstance(row[0], date)
    cap: date = row[0]
    for bad in (today, cap + timedelta(days=1)):
        with pytest.raises(errors.InvalidParameterValue, match="만료일"):
            _call(db, ws.operator, REQUEST, (task, REASON, CONTROL, bad))
    _call(db, ws.operator, REQUEST, (task, REASON, CONTROL, cap))


def test_validation_and_permissions(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    future = _today(db) + timedelta(days=30)
    with pytest.raises(errors.InvalidParameterValue, match="사유"):
        _call(db, ws.operator, REQUEST, (task, "짧음", CONTROL, future))
    with pytest.raises(errors.InvalidParameterValue, match="보완 통제"):
        _call(db, ws.operator, REQUEST, (task, REASON, "짧음", future))
    for user in (ws.viewer, ws.outsider):
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, REQUEST, (task, REASON, CONTROL, future))
    req = _request(db, ws.operator, task)
    other_op = _member(db, ws.tenant, "operator")
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, other_op, CANCEL, (req,))
    assert _call(db, ws.viewer, "select count(*) from remediation_risk_requests") == [(1,)]
    assert _call(db, ws.outsider, "select count(*) from remediation_risk_requests") == [(0,)]
    _call(db, ws.operator, CANCEL, (req,))
    assert _call(db, ws.viewer, "select status from remediation_risk_requests") == [("cancelled",)]


def test_direct_risk_accept_is_blocked_and_early_end_clears(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    update = (
        "select public.update_remediation_task(p_task_id => %s, p_status => %s, p_reason => %s)"
    )
    with pytest.raises(errors.InvalidParameterValue, match="승인으로만"):
        _call(db, ws.owner, update, (task, "risk_accepted", REASON))
    req = _request(db, ws.operator, task)
    _call(db, ws.owner, DECIDE, (req, True, None))
    # 메모만 바꾸면 수용 유지
    _call(
        db,
        ws.operator,
        "select public.update_remediation_task(p_task_id => %s, p_note => %s)",
        (task, "메모"),
    )
    assert _task(db, task)[0] == "risk_accepted" and _task(db, task)[1] is not None
    # 조치 중으로 바꾸면 수용 종료
    _call(db, ws.operator, update, (task, "in_progress", None))
    status, expires, reason, _ = _task(db, task)
    assert (status, expires, reason) == ("in_progress", None, None)
    row = db.execute(
        "select status from remediation_risk_requests where id = %s", (req,)
    ).fetchone()
    assert row == ("expired",)


def test_expiry_notice_and_auto_reopen(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    req = _request(db, ws.operator, task, days=10)
    _call(db, ws.owner, DECIDE, (req, True, None))
    db.execute(
        "update remediation_tasks set assignee_user_id = "
        "(select id from users where auth_user_id = %s) where id = %s",
        (ws.operator, task),
    )
    today = _today(db)
    # 14일 이내 → 담당자(작업자)·소유자에게 1회
    assert db.execute("select private.process_risk_expiry(%s)", (today,)).fetchone() == (0,)
    assert sorted(_outbox(db, "risk_expiry")) == sorted(
        [_email(db, ws.owner), _email(db, ws.operator)]
    )
    db.execute("select private.process_risk_expiry(%s)", (today + timedelta(days=1),))
    assert len(_outbox(db, "risk_expiry")) == 2  # 같은 만료일로는 다시 보내지 않음
    # 만료일 당일 → 미조치 재개, 새 기한(긴급 7일), 재개 알림
    expiry_day = today + timedelta(days=10)
    assert db.execute("select private.process_risk_expiry(%s)", (expiry_day,)).fetchone() == (1,)
    status, expires, reason, due = _task(db, task)
    assert (status, expires, reason, due) == ("open", None, None, expiry_day + timedelta(days=7))
    assert db.execute(
        "select status from remediation_risk_requests where id = %s", (req,)
    ).fetchone() == ("expired",)
    last = db.execute(
        "select body from private.alert_outbox where kind = 'risk_expiry' order by id desc limit 1"
    ).fetchone()
    assert last and "만료되어 미조치로 재개" in str(last[0])
    assert db.execute(
        "select count(*) from remediation_events where task_id = %s and event = 'risk_expired'",
        (task,),
    ).fetchone() == (1,)


def test_pending_request_on_verified_task_is_auto_cancelled(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    req = _request(db, ws.operator, task)
    _complete_run(db, ws, {"U-01": ("good", 0)})
    assert _task(db, task)[0] == "verified"
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        _call(db, ws.owner, DECIDE, (req, True, None))
    db.execute("select private.process_risk_expiry()")
    assert db.execute(
        "select status from remediation_risk_requests where id = %s", (req,)
    ).fetchone() == ("cancelled",)


def test_anon_cannot_execute(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select p.proname, has_function_privilege('anon', p.oid, 'execute'), "
        "has_function_privilege('authenticated', p.oid, 'execute') from pg_proc p "
        "where p.proname in ('request_risk_acceptance', 'decide_risk_acceptance', "
        "'cancel_risk_request', 'process_risk_expiry')"
    ).fetchall()
    assert sorted(rows) == [
        ("cancel_risk_request", False, True),
        ("decide_risk_acceptance", False, True),
        ("process_risk_expiry", False, False),
        ("request_risk_acceptance", False, True),
    ]
