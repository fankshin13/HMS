"""설정 변경 기록: 위험도·진단 주기 정책, 자산 중요도, 인가 메신저의 전·후 값과 조회·변경 제한."""

import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role

LOGS = (
    "select target, action, target_label, before_value, after_value "
    "from config_change_logs order by created_at"
)
TRAIL = (
    "select category, target, detail from public.get_audit_trail(%s, %s, %s, 'config_change') "
    "order by occurred_at"
)


@pytest.fixture
def team(db: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, confidentiality_score, integrity_score, "
        "availability_score) values (%s, 'web-01', 'linux', 2, 2, 2) returning id",
        (tenant,),
    )
    return {
        "tenant": tenant,
        "owner": _member(db, tenant, "owner"),
        "operator": _member(db, tenant, "operator"),
        "outsider": _member(db, other, "owner"),
        "asset": asset,
    }


def _window() -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    return now - timedelta(hours=1), now + timedelta(hours=1)


def test_records_before_and_after(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    t = team["tenant"]
    with as_role(db, "authenticated", team["owner"]):
        db.execute("select public.save_risk_policy(%s, 1.5, 1, 1, 18, 8)", (t,))
        db.execute(
            "select public.save_risk_policy(%s, 1.5, 1, 1, 18, 8)", (t,)
        )  # 그대로 → 기록 없음
        db.execute("select public.save_schedule_policy(%s, 7, 4, 2, 6, 12)", (t,))
        mid = db.execute("select public.add_authorized_messenger(%s, 'Teams')", (t,)).fetchone()
        assert mid is not None
        db.execute("select public.remove_authorized_messenger(%s, %s)", (t, mid[0]))
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.update_asset_importance(%s, 3, 2, 1)", (team["asset"],))
        db.execute("select public.update_asset_importance(%s, 3, 2, 1)", (team["asset"],))

    with as_role(db, "authenticated", team["owner"]):
        rows = db.execute(LOGS).fetchall()
        trail = db.execute(TRAIL, (t, *_window())).fetchall()

    assert [r[:3] for r in rows] == [
        ("risk_policy", "update", "위험도 정책"),
        ("schedule_policy", "update", "진단 주기 정책"),
        ("authorized_messenger", "add", "Teams"),
        ("authorized_messenger", "remove", "Teams"),
        ("asset_importance", "update", "web-01"),
    ]
    assert rows[0][3]["critical_threshold"] == 15 and rows[0][4]["critical_threshold"] == 18
    assert rows[4][3] == {
        "confidentiality_score": 2,
        "integrity_score": 2,
        "availability_score": 2,
    }
    assert [r[2] for r in trail] == [
        "기밀성 가중치 1.00→1.50, 긴급 기준 15→18",
        "높음 주기(개월) 3→2",
        "추가: Teams",
        "삭제: Teams",
        "기밀성 2→3, 가용성 2→1",
    ]
    assert {r[0] for r in trail} == {"config_change"}


def test_only_owner_reads_and_logs_are_append_only(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    with as_role(db, "authenticated", team["owner"]):
        db.execute("select public.update_asset_importance(%s, 1, 1, 1)", (team["asset"],))
    for actor in ("operator", "outsider"):
        with as_role(db, "authenticated", team[actor]):
            assert db.execute("select count(*) from config_change_logs").fetchone() == (0,)
    with as_role(db, "authenticated", team["owner"]):
        assert db.execute("select count(*) from config_change_logs").fetchone() == (1,)
        db.execute("savepoint s")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute(
                "insert into config_change_logs (tenant_id, actor_user_id, target, action) "
                "values (%s, %s, 'risk_policy', 'update')",
                (team["tenant"], team["owner"]),
            )
        db.execute("rollback to savepoint s")
    db.execute("savepoint s")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        db.execute("delete from config_change_logs")
    db.execute("rollback to savepoint s")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        db.execute("update config_change_logs set target_label = 'x'")


def test_rejected_change_leaves_no_log(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    with as_role(db, "authenticated", team["operator"]):
        db.execute("savepoint s")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("select public.save_risk_policy(%s, 2, 1, 1, 20, 8)", (team["tenant"],))
        db.execute("rollback to savepoint s")
    assert db.execute("select count(*) from config_change_logs").fetchone() == (0,)
