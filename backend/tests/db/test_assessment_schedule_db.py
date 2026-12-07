"""정기 진단 일정: 중요도별 주기·서버 예외·예정일 계산·상태, 정책 권한, 월간·주간 알림."""

import json
import uuid
from datetime import date

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _new_id

SCHEDULE = (
    "select hostname, importance, interval_months, interval_source, last_assessed_on, "
    "next_due_on, schedule_status from public.get_assessment_schedule(%s, %s)"
)
TODAY = date(2026, 12, 7)  # 월요일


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


def _asset(
    db: psycopg.Connection,
    tenant: uuid.UUID,
    host: str,
    cia: tuple[int, int, int],
    last: str | None,
) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, confidentiality_score, integrity_score, "
        "availability_score, last_assessed_at) values (%s, %s, 'linux', %s, %s, %s, "
        "(%s::date + time '10:00') at time zone 'Asia/Seoul') returning id",
        (tenant, host, *cia, last),
    )


@pytest.fixture
def ws(db: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    ids = {
        "tenant": tenant,
        "owner": _member(db, tenant, "owner"),
        "operator": _member(db, tenant, "operator"),
        "viewer": _member(db, tenant, "viewer"),
    }
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    ids["outsider"] = _member(db, other, "owner")
    # 높음(9) 3개월: 9/1 → 12/1 초과 / 보통(6) 6개월: 6/20 → 12/20 이번 달
    # 낮음(3) 12개월: 3/1 → 내년 3/1 / 진단 이력 없음
    ids["db"] = _asset(db, tenant, "db-01", (3, 3, 3), "2026-09-01")
    ids["web"] = _asset(db, tenant, "web-01", (2, 2, 2), "2026-06-20")
    ids["dev"] = _asset(db, tenant, "dev-01", (1, 1, 1), "2026-03-01")
    ids["new"] = _asset(db, tenant, "new-01", (2, 2, 2), None)
    return ids


def test_default_intervals_and_status(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> None:
    rows = _call(db, ws["viewer"], SCHEDULE, (ws["tenant"], TODAY))
    assert rows == [
        ("new-01", 6, 6, "medium", None, None, "never"),
        ("db-01", 9, 3, "high", date(2026, 9, 1), date(2026, 12, 1), "overdue"),
        ("web-01", 6, 6, "medium", date(2026, 6, 20), date(2026, 12, 20), "this_month"),
        ("dev-01", 3, 12, "low", date(2026, 3, 1), date(2027, 3, 1), "upcoming"),
    ]
    assert _call(db, ws["outsider"], SCHEDULE, (ws["tenant"], TODAY)) == []


def test_policy_and_override_change_schedule(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    save = "select public.save_schedule_policy(%s, %s, %s, %s, %s, %s)"
    _call(db, ws["owner"], save, (ws["tenant"], 8, 5, 4, 6, 12))
    _call(db, ws["owner"], "select public.set_asset_schedule(%s, %s, %s)", (ws["web"], 1, False))
    _call(db, ws["owner"], "select public.set_asset_schedule(%s, %s, %s)", (ws["dev"], None, True))
    rows = {r[0]: r for r in _call(db, ws["owner"], SCHEDULE, (ws["tenant"], TODAY))}
    assert rows["db-01"][2:4] == (4, "high") and rows["db-01"][5] == date(2027, 1, 1)
    assert rows["db-01"][6] == "upcoming"
    assert rows["web-01"][2:4] == (1, "override") and rows["web-01"][6] == "overdue"
    assert rows["dev-01"][6] == "excluded"
    # 예외 해제
    _call(db, ws["owner"], "select public.set_asset_schedule(%s, %s, %s)", (ws["web"], None, False))
    rows = {r[0]: r for r in _call(db, ws["owner"], SCHEDULE, (ws["tenant"], TODAY))}
    assert rows["web-01"][3] == "medium"


@pytest.mark.parametrize(
    "args",
    [(5, 5, 3, 6, 12), (10, 4, 3, 6, 12), (7, 4, 0, 6, 12), (7, 4, 3, 25, 12)],
)
def test_policy_validation(
    db: psycopg.Connection, ws: dict[str, uuid.UUID], args: tuple[int, ...]
) -> None:
    with pytest.raises(errors.InvalidParameterValue):
        _call(
            db,
            ws["owner"],
            "select public.save_schedule_policy(%s, %s, %s, %s, %s, %s)",
            (ws["tenant"], *args),
        )


def test_only_owner_changes(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> None:
    for user in (ws["operator"], ws["viewer"], ws["outsider"]):
        with pytest.raises(errors.InsufficientPrivilege):
            _call(
                db,
                user,
                "select public.save_schedule_policy(%s, 7, 4, 3, 6, 12)",
                (ws["tenant"],),
            )
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, "select public.set_asset_schedule(%s, 3, false)", (ws["db"],))
    with pytest.raises(errors.InvalidParameterValue):
        _call(db, ws["owner"], "select public.set_asset_schedule(%s, 30, false)", (ws["db"],))


def _alerts(db: psycopg.Connection, tenant: uuid.UUID) -> list[tuple[str, str, str]]:
    rows = db.execute(
        "select kind, subject, body from private.alert_outbox where tenant_id = %s order by id",
        (tenant,),
    ).fetchall()
    return [(str(a), str(b), str(c)) for a, b, c in rows]


def test_monthly_summary_and_weekly_overdue(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    run = "select private.enqueue_schedule_alerts(%s)"
    # 화요일: 보내지 않음
    db.execute(run, (date(2026, 12, 8),))
    assert _alerts(db, ws["tenant"]) == []
    # 1일(화): 월간 요약 — 이번 달 대상 db-01(오늘 예정)·web-01, 초과 new-01(이력 없음)
    db.execute(run, (date(2026, 12, 1),))
    kind, subject, body = _alerts(db, ws["tenant"])[0]
    assert kind == "schedule_monthly"
    assert subject.endswith("2026년 12월 정기 진단 일정: 이번 달 2대, 기한 초과 1대")
    assert "new-01 / 진단 이력 없음" in body and "web-01 / 예정일 2026-12-20" in body
    assert "dev-01" not in body
    # 월요일: 초과만
    db.execute(run, (TODAY,))
    kind, subject, body = _alerts(db, ws["tenant"])[1]
    assert (kind, subject) == ("schedule_overdue", "[HMS 취약점 진단] 정기 진단 기한 초과 2대")
    assert "db-01 / 예정일 2026-12-01 (6일 초과)" in body and "web-01" not in body
    # 초과가 없으면 월요일 알림 없음
    db.execute("update assets set schedule_excluded = true where tenant_id = %s", (ws["tenant"],))
    db.execute(run, (date(2026, 12, 14),))
    assert len(_alerts(db, ws["tenant"])) == 2


def test_anon_cannot_execute(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select p.proname, has_function_privilege('anon', p.oid, 'execute'), "
        "has_function_privilege('authenticated', p.oid, 'execute') from pg_proc p "
        "where p.proname in ('get_assessment_schedule', 'save_schedule_policy', "
        "'set_asset_schedule', 'enqueue_schedule_alerts')"
    ).fetchall()
    assert sorted(rows) == [
        ("enqueue_schedule_alerts", False, False),
        ("get_assessment_schedule", False, True),
        ("save_schedule_policy", False, True),
        ("set_asset_schedule", False, True),
    ]
