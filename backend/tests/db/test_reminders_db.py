"""조치 기한 알림: 담당자별 하루 한 통, 3일 전 1회, 기한 초과 주 1회."""

import uuid
from dataclasses import dataclass
from datetime import date, timedelta

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, _one

ENQUEUE = "select private.enqueue_remediation_reminders(%s)"
TODAY = date(2026, 12, 1)


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    owner_user: uuid.UUID
    operator_user: uuid.UUID
    tasks: dict[str, uuid.UUID]


def _user_id(db: psycopg.Connection, auth_id: uuid.UUID) -> uuid.UUID:
    value = _one(db, "select id from users where auth_user_id = %s", (auth_id,))
    assert isinstance(value, uuid.UUID)
    return value


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    db.execute("insert into private.alert_settings values ('app_url', 'https://svc.example')")
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, ip_address) "
        "values (%s, 'web-01', 'linux', '10.0.0.5') returning id",
        (tenant,),
    )
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '진단', 'scoring') "
        "returning id",
        (tenant,),
    )
    for code in ("U-01", "U-02", "U-03", "U-04"):
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, 'vulnerable', 'vulnerable', 18)",
            (tenant, run, asset, code),
        )
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    tasks = {
        code: task_id
        for task_id, code in db.execute(
            "select id, item_code from remediation_tasks where tenant_id = %s", (tenant,)
        ).fetchall()
    }
    return Ws(
        tenant=tenant,
        owner_user=_user_id(db, _member(db, tenant, "owner")),
        operator_user=_user_id(db, _member(db, tenant, "operator")),
        tasks=tasks,
    )


def _set(db: psycopg.Connection, task: uuid.UUID, assignee: uuid.UUID | None, due: date) -> None:
    db.execute(
        "update remediation_tasks set assignee_user_id = %s, due_date = %s where id = %s",
        (assignee, due, task),
    )


def _mails(db: psycopg.Connection) -> list[tuple[str, str, str]]:
    rows = db.execute(
        "select recipient, subject, body from private.alert_outbox "
        "where kind = 'remediation_due' order by id"
    ).fetchall()
    return [(r, s, b) for r, s, b in rows]


def test_one_digest_per_assignee(db: psycopg.Connection, ws: Ws) -> None:
    _set(db, ws.tasks["U-01"], ws.operator_user, TODAY + timedelta(days=3))  # D-3
    _set(db, ws.tasks["U-02"], ws.operator_user, TODAY - timedelta(days=2))  # 2일 초과
    _set(db, ws.tasks["U-03"], ws.operator_user, TODAY + timedelta(days=10))  # 아직 아님
    _set(db, ws.tasks["U-04"], None, TODAY - timedelta(days=5))  # 담당자 없음
    assert _one(db, ENQUEUE, (TODAY,)) == 1
    [(recipient, subject, body)] = _mails(db)
    operator_email = _one(db, "select email from users where id = %s", (ws.operator_user,))
    assert recipient == operator_email
    assert "기한 임박 1건, 기한 초과 1건" in subject
    assert "web-01 (10.0.0.5) / U-01" in body and "(D-3)" in body
    assert "U-02" in body and "(2일 초과)" in body
    assert "U-03" not in body and "U-04" not in body
    assert "https://svc.example/remediation?assignee=me" in body


def test_not_repeated_same_day_and_overdue_weekly(db: psycopg.Connection, ws: Ws) -> None:
    _set(db, ws.tasks["U-01"], ws.owner_user, TODAY + timedelta(days=1))
    _set(db, ws.tasks["U-02"], ws.owner_user, TODAY - timedelta(days=1))
    assert _one(db, ENQUEUE, (TODAY,)) == 1
    assert _one(db, ENQUEUE, (TODAY,)) == 0  # 같은 날 다시 부르면 보내지 않음
    assert _one(db, ENQUEUE, (TODAY + timedelta(days=1),)) == 0  # 초과 알림은 7일 뒤
    db.execute(
        "update remediation_tasks set overdue_notified_at = now() - interval '7 days' "
        "where id = %s",
        (ws.tasks["U-02"],),
    )
    assert _one(db, ENQUEUE, (TODAY + timedelta(days=7),)) == 1
    body = _mails(db)[-1][2]
    # U-02 는 주간 재알림, U-01 은 그사이 기한이 지나 처음으로 '초과' 알림
    assert "U-02" in body and "(8일 초과)" in body
    assert "U-01" in body and "(6일 초과)" in body


def test_due_change_sends_soon_notice_again(db: psycopg.Connection, ws: Ws) -> None:
    _set(db, ws.tasks["U-01"], ws.owner_user, TODAY + timedelta(days=2))
    assert _one(db, ENQUEUE, (TODAY,)) == 1
    db.execute(
        "update remediation_tasks set due_date = %s where id = %s",
        (TODAY + timedelta(days=3), ws.tasks["U-01"]),
    )
    assert _one(db, ENQUEUE, (TODAY,)) == 1


@pytest.mark.parametrize("change", ["verified", "risk_accepted", "inactive", "viewer"])
def test_excluded_cases(db: psycopg.Connection, ws: Ws, change: str) -> None:
    task = ws.tasks["U-01"]
    _set(db, task, ws.operator_user, TODAY - timedelta(days=3))
    if change == "verified":
        db.execute(
            "update remediation_tasks set status = 'verified', verified_at = now() where id = %s",
            (task,),
        )
    elif change == "risk_accepted":
        db.execute(
            "update remediation_tasks set status = 'risk_accepted', "
            "accepted_reason = '사유입니다 충분히', "
            "accepted_at = now() where id = %s",
            (task,),
        )
    elif change == "inactive":
        db.execute("update users set status = 'suspended' where id = %s", (ws.operator_user,))
    else:
        db.execute("update users set role = 'viewer' where id = %s", (ws.operator_user,))
    assert _one(db, ENQUEUE, (TODAY,)) == 0


def test_digest_lists_at_most_30(db: psycopg.Connection, ws: Ws) -> None:
    asset = _one(db, "select asset_id from remediation_tasks where id = %s", (ws.tasks["U-01"],))
    run = _one(db, "select first_run_id from remediation_tasks where id = %s", (ws.tasks["U-01"],))
    codes = [
        r[0]
        for r in db.execute(
            "select item_code from compliance_guidelines where item_code like 'U-%%' "
            "and item_code not in ('U-01','U-02','U-03','U-04') order by item_code limit 31"
        ).fetchall()
    ]
    for code in codes:
        db.execute(
            "insert into remediation_tasks (tenant_id, asset_id, item_code, risk_category, "
            "first_run_id, latest_run_id, latest_run_created_at, due_date, assignee_user_id) "
            "values (%s, %s, %s, 'critical', %s, %s, now(), %s, %s)",
            (ws.tenant, asset, code, run, run, TODAY - timedelta(days=1), ws.owner_user),
        )
    assert _one(db, ENQUEUE, (TODAY,)) == 1
    body = _mails(db)[0][2]
    assert body.count("\n- ") + body.startswith("- ") <= 30
    assert "외 1건" in body
