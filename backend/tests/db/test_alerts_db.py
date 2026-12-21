"""운영 장애 알림: 실패 감지 트리거, 워커 중단 감시, 받는 사람, 발송 보류 조건."""

import uuid

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _new_id, _one, as_role, expect_error

CHECK = "select private.check_worker_heartbeat()"


def _outbox(db: psycopg.Connection) -> list[tuple[str, uuid.UUID | None, str]]:
    rows = db.execute(
        "select kind, ref_id, subject from private.alert_outbox order by id"
    ).fetchall()
    return [(kind, ref, subject) for kind, ref, subject in rows]


@pytest.fixture
def tenant(db: psycopg.Connection) -> uuid.UUID:
    db.execute("insert into private.alert_settings values ('app_url', 'https://svc.example/')")
    return _new_id(db, "insert into tenants (name) values ('보안팀') returning id")


def _run(db: psycopg.Connection, tenant: uuid.UUID, status: str = "parsing") -> uuid.UUID:
    return _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '정기 진단', %s) "
        "returning id",
        (tenant, status),
    )


def test_run_failure_enqueues_one_alert(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    run = _run(db, tenant)
    db.execute("update assessment_runs set status = 'failed' where id = %s", (run,))
    db.execute("update assessment_runs set status = 'failed' where id = %s", (run,))  # 중복 없음
    db.execute(
        "update assessment_runs set title = '이름 변경' where id = %s", (run,)
    )  # 상태 외 변경 무시
    assert [(k, r) for k, r, _ in _outbox(db)] == [("run_failed", run)]
    body = _one(db, "select body from private.alert_outbox where ref_id = %s", (run,))
    assert isinstance(body, str) and f"https://svc.example/assessments/{run}" in body


def test_completed_run_does_not_alert(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    run = _run(db, tenant)
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    assert _outbox(db) == []


def test_report_failure_enqueues_alert(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    run = _run(db, tenant, "completed")
    db.execute(
        "insert into report_jobs (assessment_run_id, tenant_id, status) "
        "values (%s, %s, 'rendering')",
        (run, tenant),
    )
    db.execute(
        "update report_jobs set status = 'failed', error_message = '글꼴 없음' "
        "where assessment_run_id = %s",
        (run,),
    )
    rows = _outbox(db)
    assert [(k, r) for k, r, _ in rows] == [("report_failed", run)]
    body = _one(db, "select body from private.alert_outbox where kind = 'report_failed'")
    assert isinstance(body, str) and "글꼴 없음" in body and "/reports" in body
    assert '"생성 재시도"' in body and "조판" not in body


def test_recipients_are_active_owners_and_operators(
    db: psycopg.Connection, tenant: uuid.UUID
) -> None:
    owner = _member(db, tenant, "owner")
    operator = _member(db, tenant, "operator")
    _member(db, tenant, "viewer")
    _member(db, tenant, "operator", status="suspended")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, other, "owner")

    mine = _one(db, "select private.alert_recipients(%s)", (tenant,))
    everyone = _one(db, "select private.alert_recipients(null)")
    assert isinstance(mine, list) and isinstance(everyone, list)
    assert sorted(mine) == sorted([f"{owner}@example.com", f"{operator}@example.com"])
    assert f"{outsider}@example.com" in everyone and len(everyone) == 3


def test_worker_watchdog_state_machine(db: psycopg.Connection) -> None:
    assert _one(db, CHECK) == "unknown"  # 신호를 받기 전에는 알리지 않는다
    db.execute(
        "insert into private.worker_heartbeats (worker_id, last_seen) "
        "values ('m1', now() - interval '11 minutes')"
    )
    assert _one(db, CHECK) == "down"
    assert _one(db, CHECK) == "still_down"  # 같은 장애는 한 번만
    db.execute("update private.worker_heartbeats set last_seen = now()")
    assert _one(db, CHECK) == "recovered"
    assert _one(db, CHECK) == "ok"
    assert [k for k, _, _ in _outbox(db)] == ["worker_down", "worker_recovered"]


def test_any_live_worker_counts(db: psycopg.Connection) -> None:
    db.execute(
        "insert into private.worker_heartbeats (worker_id, last_seen) values "
        "('old', now() - interval '1 hour'), ('live', now())"
    )
    assert _one(db, CHECK) == "ok"


def test_sender_holds_alerts_without_vault_key(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    db.execute("update assessment_runs set status = 'failed' where id = %s", (_run(db, tenant),))
    assert _one(db, "select private.send_pending_alerts()") == 0
    pending = _one(db, "select count(*) from private.alert_outbox where sent_at is null")
    assert pending == 1


@pytest.mark.parametrize(
    "query",
    [
        "select * from private.alert_outbox",
        "select private.check_worker_heartbeat()",
        "select private.send_pending_alerts()",
        "insert into private.worker_heartbeats (worker_id) values ('x')",
    ],
)
def test_api_roles_cannot_touch_alerts(
    db: psycopg.Connection, tenant: uuid.UUID, query: str
) -> None:
    owner = _member(db, tenant, "owner")
    with as_role(db, "authenticated", owner), expect_error(db, errors.InsufficientPrivilege):
        db.execute(query)


def test_worker_beat_upserts(db: psycopg.Connection) -> None:
    from modules.worker.heartbeat import beat

    beat(db, "m-1", "img:1")
    beat(db, "m-1", "img:2")
    rows = db.execute("select worker_id, version from private.worker_heartbeats").fetchall()
    assert rows == [("m-1", "img:2")]
    assert _one(db, CHECK) == "ok"
