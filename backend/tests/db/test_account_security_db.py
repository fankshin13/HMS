"""계정 보안 보강: 장기 미사용 자동 잠금, 정지·잠금 시 세션 삭제, 이전 접속 정보."""

import json
import uuid

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error


def _user_id(db: psycopg.Connection, auth_id: uuid.UUID) -> uuid.UUID:
    return uuid.UUID(str(_one(db, "select id from users where auth_user_id = %s", (auth_id,))))


def _session(db: psycopg.Connection, auth_id: uuid.UUID) -> uuid.UUID:
    session = _new_id(
        db, "insert into auth.sessions (user_id) values (%s) returning id", (auth_id,)
    )
    db.execute(
        "insert into auth.refresh_tokens (user_id, session_id) values (%s, %s)",
        (str(auth_id), session),
    )
    return session


def _sessions(db: psycopg.Connection, auth_id: uuid.UUID) -> int:
    return _count(db, "select count(*) from auth.sessions where user_id = %s", (auth_id,))


def _age(db: psycopg.Connection, auth_id: uuid.UUID, days: int) -> None:
    """계정 생성·마지막 로그인을 days 일 전으로 돌린다."""
    db.execute(
        "update users set created_at = now() - make_interval(days => %s) where auth_user_id = %s",
        (days, auth_id),
    )
    db.execute(
        "update access_logs set created_at = now() - make_interval(days => %s) "
        "where user_id = (select id from users where auth_user_id = %s) and event = 'login'",
        (days, auth_id),
    )


@pytest.fixture
def tenant(db: psycopg.Connection) -> uuid.UUID:
    return _new_id(db, "insert into tenants (name) values ('보안팀') returning id")


def _lock_inactive(db: psycopg.Connection) -> int:
    return int(str(_one(db, "select private.lock_inactive_accounts()")))


# --- 장기 미사용 잠금 ---------------------------------------------------------------------


def test_inactive_accounts_lock_after_90_days(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    owner = _member(db, tenant, "owner")
    stale = _member(db, tenant, "operator")
    fresh = _member(db, tenant, "operator")
    _age(db, owner, 10)
    _age(db, stale, 91)
    _age(db, fresh, 89)
    assert _lock_inactive(db) == 1
    row = db.execute(
        "select lock_reason, locked_at is not null from users where auth_user_id = %s", (stale,)
    ).fetchone()
    assert row == ("inactive", True)
    assert (
        _one(
            db,
            "select detail from access_logs where event = 'account' and user_id = %s",
            (_user_id(db, stale),),
        )
        == "장기 미사용(90일) 자동 잠금: -(operator 사용자)"
    )
    # 이미 잠긴 계정은 다시 세지 않는다
    assert _lock_inactive(db) == 0


def test_recent_login_keeps_account_open(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    owner = _member(db, tenant, "owner")
    user = _member(db, tenant, "operator")
    _age(db, owner, 1)
    _age(db, user, 200)
    with as_role(db, "service_role"):
        db.execute("select * from public.record_login_success(%s)", (user,))
    assert _lock_inactive(db) == 0


def test_last_unlocked_owner_is_never_locked(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    first = _member(db, tenant, "owner")
    second = _member(db, tenant, "owner")
    _age(db, first, 120)
    _age(db, second, 100)
    # 둘 다 오래됐어도 한 명은 남긴다
    assert _lock_inactive(db) == 1
    assert (
        _count(
            db, "select count(*) from users where tenant_id = %s and locked_at is null", (tenant,)
        )
        == 1
    )


def test_unlock_restarts_the_90_day_count(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    owner = _member(db, tenant, "owner")
    user = _member(db, tenant, "operator")
    _age(db, user, 120)
    assert _lock_inactive(db) == 1
    with as_role(db, "service_role"):
        db.execute("select public.account_unlock(%s, %s)", (owner, _user_id(db, user)))
    assert _one(db, "select lock_reason from users where auth_user_id = %s", (user,)) is None
    assert _lock_inactive(db) == 0
    assert (
        _one(
            db,
            "select detail from access_logs where event = 'account' and detail like '잠금 해제%%'",
        )
        == "잠금 해제: -(operator 사용자)(장기 미사용)"
    )


def test_lookup_reports_lock_reason(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    _member(db, tenant, "owner")
    user = _member(db, tenant, "operator")
    db.execute("update users set username = 'oper1' where auth_user_id = %s", (user,))
    with as_role(db, "service_role"):
        for _ in range(5):
            db.execute(
                "select * from public.record_login_attempt(%s, false)", (_user_id(db, user),)
            )
        row = db.execute("select locked, lock_reason from public.login_lookup('oper1')").fetchone()
    assert row == (True, "failed_attempts")


def test_lock_inactive_is_not_callable_by_api_roles(
    db: psycopg.Connection, tenant: uuid.UUID
) -> None:
    owner = _member(db, tenant, "owner")
    for role, auth_id in (("authenticated", owner), ("service_role", None), ("anon", None)):
        with as_role(db, role, auth_id), expect_error(db, errors.InsufficientPrivilege):
            db.execute("select private.lock_inactive_accounts()")


# --- 세션 삭제 --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        "update users set status = 'suspended' where auth_user_id = %s",
        "update users set locked_at = now(), lock_reason = 'inactive' where auth_user_id = %s",
        "update users set must_change_password = true where auth_user_id = %s",
    ],
)
def test_sessions_are_revoked_when_access_is_withdrawn(
    db: psycopg.Connection, tenant: uuid.UUID, change: str
) -> None:
    user = _member(db, tenant, "operator")
    db.execute("update users set must_change_password = false where auth_user_id = %s", (user,))
    _session(db, user)
    _session(db, user)
    db.execute(change, (user,))
    assert _sessions(db, user) == 0
    assert (
        _count(db, "select count(*) from auth.refresh_tokens where user_id = %s", (str(user),)) == 0
    )


def test_unrelated_updates_keep_sessions(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    user = _member(db, tenant, "operator")
    _session(db, user)
    db.execute(
        "update users set name = '새 이름', failed_login_count = 2 where auth_user_id = %s", (user,)
    )
    assert _sessions(db, user) == 1


def test_owner_actions_revoke_sessions(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    owner = _member(db, tenant, "owner")
    user = _member(db, tenant, "operator")
    target = _user_id(db, user)
    for action in ("account_reset_mfa", "account_reset_password"):
        _session(db, user)
        with as_role(db, "service_role"):
            db.execute(f"select public.{action}(%s, %s)", (owner, target))
        assert _sessions(db, user) == 0, action
    _session(db, owner)
    assert _sessions(db, owner) == 1


def test_pre_request_rejects_revoked_session(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    user = _member(db, tenant, "operator")
    session = _session(db, user)
    claims = json.dumps(
        {"sub": str(user), "role": "authenticated", "aal": "aal2", "session_id": str(session)}
    )

    set_claims = "select set_config('request.jwt.claims', %s, true)"
    with as_role(db, "authenticated", user):
        db.execute(set_claims, (claims,))
        db.execute("select private.check_request()")  # 살아 있는 세션은 통과
    db.execute("update users set status = 'suspended' where auth_user_id = %s", (user,))
    with as_role(db, "authenticated", user):
        db.execute(set_claims, (claims,))
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute("select private.check_request()")
    # 일반 사용자는 세션 표를 직접 볼 수 없다
    with as_role(db, "authenticated", user), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select count(*) from auth.sessions")


# --- 이전 접속 정보 --------------------------------------------------------------------------


def test_login_success_returns_previous_login(db: psycopg.Connection, tenant: uuid.UUID) -> None:
    user = _member(db, tenant, "operator")
    user_id = _user_id(db, user)
    login = (
        "select previous_at is not null, previous_ip, failed_since "
        "from public.record_login_success(%s, %s)"
    )
    with as_role(db, "service_role"):
        assert db.execute(login, (user, "10.0.0.1")).fetchone() == (False, None, 0)
        db.execute("select * from public.record_login_attempt(%s, false, '10.9.9.9')", (user_id,))
        db.execute("select * from public.record_login_attempt(%s, false, '10.9.9.9')", (user_id,))
        assert db.execute(login, (user, "10.0.0.2")).fetchone() == (True, "10.0.0.1", 2)
        assert db.execute(login, (user, "10.0.0.3")).fetchone() == (True, "10.0.0.2", 0)
