"""보고서 표기 설정: 소유자만 변경, 구성원은 읽기, 로고 형식·크기 검증."""

import base64
import uuid

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.fixture
def team(db: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('HMS R&D센터') returning id")
    owner = _member(db, tenant, "owner")
    operator = _member(db, tenant, "operator")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, other, "owner")
    return tenant, owner, operator, outsider


def test_owner_saves_name_and_classification(
    db: psycopg.Connection, team: tuple[uuid.UUID, ...]
) -> None:
    tenant, owner, operator, _ = team
    with as_role(db, "authenticated", owner):
        db.execute(
            "select public.save_report_settings(%s, %s, %s)", (tenant, "  교촌에프앤비  ", "대외비")
        )
        db.execute("select public.save_report_settings(%s, %s, %s)", (tenant, "", ""))
        db.execute(
            "select public.save_report_settings(%s, %s, %s)", (tenant, "교촌에프앤비", "내부용")
        )
    with as_role(db, "authenticated", operator):
        row = db.execute(
            "select company_name, classification, updated_by is not null from report_settings"
        ).fetchone()
    assert row == ("교촌에프앤비", "내부용", True)


def test_non_owner_cannot_change(db: psycopg.Connection, team: tuple[uuid.UUID, ...]) -> None:
    tenant, _, operator, outsider = team
    for actor in (operator, outsider):
        with as_role(db, "authenticated", actor):
            db.execute("savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("select public.save_report_settings(%s, 'X', 'Y')", (tenant,))
            db.execute("rollback to savepoint s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("select public.set_report_logo(%s, %s)", (tenant, _b64(PNG)))
            db.execute("rollback to savepoint s")
            # 직접 쓰기도 막힌다
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(
                    "insert into report_settings (tenant_id, company_name) values (%s, 'X')",
                    (tenant,),
                )
            db.execute("rollback to savepoint s")
    with as_role(db, "authenticated", outsider):
        assert db.execute("select count(*) from report_settings").fetchone() == (0,)


def test_logo_type_is_detected_from_content(
    db: psycopg.Connection, team: tuple[uuid.UUID, ...]
) -> None:
    tenant, owner, _, _ = team
    with as_role(db, "authenticated", owner):
        assert db.execute(
            "select public.set_report_logo(%s, %s)", (tenant, _b64(PNG))
        ).fetchone() == ("image/png",)
        assert db.execute(
            "select public.set_report_logo(%s, %s)", (tenant, _b64(JPEG))
        ).fetchone() == ("image/jpeg",)
        stored = db.execute("select logo, logo_content_type from report_settings").fetchone()
        assert stored == (JPEG, "image/jpeg")
        for bad in (_b64(b"<svg onload=alert(1)>"), _b64(PNG + b"\x00" * 262144), "@@not-b64@@"):
            db.execute("savepoint s")
            with pytest.raises(psycopg.errors.InvalidParameterValue):
                db.execute("select public.set_report_logo(%s, %s)", (tenant, bad))
            db.execute("rollback to savepoint s")
        db.execute("select public.set_report_logo(%s, null)", (tenant,))
        assert db.execute("select logo, logo_content_type from report_settings").fetchone() == (
            None,
            None,
        )


def test_anon_cannot_execute(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select p.proname, has_function_privilege('anon', p.oid, 'execute') from pg_proc p "
        "where p.proname in ('save_report_settings', 'set_report_logo')"
    ).fetchall()
    assert sorted(rows) == [("save_report_settings", False), ("set_report_logo", False)]
