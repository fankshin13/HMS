"""워크스페이스·소유자 계정 생성 스크립트(Auth 관리 API 는 가짜로 대체)."""

import re
import uuid

import psycopg
import pytest

from scripts.provision_owner import provision_owner, temporary_password
from tests.db.helpers import _auth_user


def test_temporary_password_has_every_character_class() -> None:
    for _ in range(50):
        pw = temporary_password()
        assert len(pw) == 16
        assert re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw)
        assert re.search(r"\d", pw) and re.search(r"[^A-Za-z0-9]", pw)
    assert temporary_password() != temporary_password()


def test_provision_creates_tenant_owner_with_username(db: psycopg.Connection) -> None:
    created: list[tuple[str, str]] = []

    def fake_create(email: str, password: str) -> str:
        created.append((email, password))
        return str(_auth_user(db, email))

    result = provision_owner(
        db,
        tenant_name=" 테스트 보안팀 ",
        owner_name="홍길동",
        owner_username=" HGD ",
        owner_email="Owner@Example.com",
        create_auth_user=fake_create,
    )
    assert result.username == "hgd"
    assert created == [("owner@example.com", result.temporary_password)]
    row = db.execute(
        "select u.username, u.role, u.status, u.must_change_password, t.name "
        "from users u join tenants t on t.id = u.tenant_id where u.id = %s",
        (uuid.UUID(result.owner_user_id),),
    ).fetchone()
    assert row == ("hgd", "owner", "active", True, "테스트 보안팀")


def test_provision_rolls_back_when_auth_fails(db: psycopg.Connection) -> None:
    def failing(email: str, password: str) -> str:
        raise RuntimeError("auth down")

    before = db.execute("select count(*) from tenants").fetchone()
    with pytest.raises(RuntimeError):
        provision_owner(
            db,
            tenant_name="실패",
            owner_name="홍길동",
            owner_username="hgd",
            owner_email="o@example.com",
            create_auth_user=failing,
        )
    assert db.execute("select count(*) from tenants").fetchone() == before


def test_provision_rejects_bad_username(db: psycopg.Connection) -> None:
    with pytest.raises(ValueError, match="아이디"):
        provision_owner(
            db,
            tenant_name="팀",
            owner_name="홍길동",
            owner_username="1bad",
            owner_email="o@example.com",
            create_auth_user=lambda e, p: str(uuid.uuid4()),
        )
