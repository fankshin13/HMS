"""인가 메신저 설정: 소유자만 추가·삭제, 구성원은 읽기, 이름 검증."""

import uuid

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role


@pytest.fixture
def team(db: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('HMS R&D센터') returning id")
    owner = _member(db, tenant, "owner")
    operator = _member(db, tenant, "operator")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, other, "owner")
    return tenant, owner, operator, outsider


def test_owner_adds_and_removes(db: psycopg.Connection, team: tuple[uuid.UUID, ...]) -> None:
    tenant, owner, operator, _ = team
    with as_role(db, "authenticated", owner):
        first = db.execute(
            "select public.add_authorized_messenger(%s, %s)", (tenant, "  Company Messenger ")
        ).fetchone()
        db.execute("select public.add_authorized_messenger(%s, 'Teams')", (tenant,))
        # 비교 기준이 같으면 중복
        db.execute("savepoint s")
        with pytest.raises(psycopg.errors.UniqueViolation):
            db.execute("select public.add_authorized_messenger(%s, 'company-messenger')", (tenant,))
        db.execute("rollback to savepoint s")
        for bad in ("ab", "!!!", "x" * 61, "a\nbcd"):
            with pytest.raises(psycopg.errors.InvalidParameterValue):
                db.execute("select public.add_authorized_messenger(%s, %s)", (tenant, bad))
            db.execute("rollback to savepoint s")
    with as_role(db, "authenticated", operator):
        rows = db.execute(
            "select name, match_key from authorized_messengers order by name"
        ).fetchall()
    assert rows == [("Company Messenger", "companymessenger"), ("Teams", "teams")]
    assert first is not None
    with as_role(db, "authenticated", owner):
        db.execute("select public.remove_authorized_messenger(%s, %s)", (tenant, first[0]))
        assert db.execute("select name from authorized_messengers").fetchall() == [("Teams",)]


def test_non_owner_cannot_change(db: psycopg.Connection, team: tuple[uuid.UUID, ...]) -> None:
    tenant, owner, operator, outsider = team
    with as_role(db, "authenticated", owner):
        row = db.execute(
            "select public.add_authorized_messenger(%s, 'Teams')", (tenant,)
        ).fetchone()
    assert row is not None
    for actor in (operator, outsider):
        with as_role(db, "authenticated", actor):
            db.execute("savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("select public.add_authorized_messenger(%s, 'Slack')", (tenant,))
            db.execute("rollback to savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("select public.remove_authorized_messenger(%s, %s)", (tenant, row[0]))
            db.execute("rollback to savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(
                    "insert into authorized_messengers (tenant_id, name, match_key) "
                    "values (%s, 'Slack', 'slack')",
                    (tenant,),
                )
            db.execute("rollback to savepoint s")
    with as_role(db, "authenticated", outsider):
        assert db.execute("select count(*) from authorized_messengers").fetchone() == (0,)
