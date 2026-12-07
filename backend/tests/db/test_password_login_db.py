"""ID·비밀번호 로그인, 잠금, 비밀번호 이력, 소유자 계정관리, 2차 인증(aal2) 강제."""

import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _auth_user, _count, _member, _new_id, _one, as_role, expect_error

HMAC_A = "a" * 64
INSERT_RAW = "insert into storage.objects (bucket_id, name) values ('diagnostic-raw', %s)"


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    outsider: uuid.UUID


def _user_id(db: psycopg.Connection, auth_id: uuid.UUID) -> uuid.UUID:
    return uuid.UUID(str(_one(db, "select id from users where auth_user_id = %s", (auth_id,))))


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    w = Ws(
        tenant=tenant,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        outsider=_member(db, other, "owner"),
    )
    for name, auth_id in (
        ("owner1", w.owner),
        ("oper1", w.operator),
        ("viewer1", w.viewer),
        ("outsider", w.outsider),
    ):
        db.execute("update users set username = %s where auth_user_id = %s", (name, auth_id))
    return w


def _svc(db: psycopg.Connection, query: str, params: tuple[object, ...] = ()) -> object:
    with as_role(db, "service_role"):
        row = db.execute(query, params).fetchone()
    return row[0] if row else None


def _logs(db: psycopg.Connection, tenant: uuid.UUID, event: str) -> list[str]:
    rows = db.execute(
        "select detail from access_logs where tenant_id = %s and event = %s order by created_at",
        (tenant, event),
    ).fetchall()
    return [str(r[0]) for r in rows]


# --- 권한 ------------------------------------------------------------------------------------

SERVER_ONLY = [
    "select * from public.login_lookup('owner1')",
    "select * from public.get_accounts(%(auth)s)",
    "select public.record_password_change(%(auth)s, repeat('a', 64))",
    "select public.account_unlock(%(auth)s, gen_random_uuid())",
]


@pytest.mark.parametrize("query", SERVER_ONLY)
def test_account_functions_are_server_only(db: psycopg.Connection, ws: Ws, query: str) -> None:
    for role, auth_id in (("authenticated", ws.owner), ("anon", None)):
        with as_role(db, role, auth_id), expect_error(db, errors.InsufficientPrivilege):
            db.execute(query, {"auth": ws.owner})


def test_users_have_usernames_and_must_change_by_default(db: psycopg.Connection, ws: Ws) -> None:
    assert _one(db, "select must_change_password from users where auth_user_id = %s", (ws.owner,))
    with expect_error(db, errors.CheckViolation):
        db.execute("update users set username = 'Bad Name' where auth_user_id = %s", (ws.owner,))
    with expect_error(db, errors.UniqueViolation):
        db.execute("update users set username = 'owner1' where auth_user_id = %s", (ws.viewer,))


# --- 로그인·잠금 -----------------------------------------------------------------------------


def test_login_lookup_by_username(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "service_role"):
        row = db.execute("select * from public.login_lookup('  OPER1 ')").fetchone()
        assert row is not None
        assert row[1] == ws.operator and row[3] == "active" and row[4] is False
        assert db.execute("select * from public.login_lookup('nobody')").fetchall() == []


def test_five_failures_lock_and_are_recorded(db: psycopg.Connection, ws: Ws) -> None:
    user = _user_id(db, ws.operator)
    attempt = "select * from public.record_login_attempt(%s, %s, '203.0.113.9', 'UA')"
    with as_role(db, "service_role"):
        for n in range(1, 5):
            assert db.execute(attempt, (user, False)).fetchone() == (n, False)
        assert db.execute(attempt, (user, False)).fetchone() == (5, True)
        # 잠긴 뒤에는 맞는 비밀번호여도 횟수를 지우지 않는다(소유자 해제 또는 비밀번호 재설정 필요)
        assert db.execute(attempt, (user, True)).fetchone() == (5, True)
    logs = _logs(db, ws.tenant, "login_failed")
    assert len(logs) == 5 and logs[0] == "비밀번호 오류(연속 1회)" and "계정 잠김" in logs[-1]
    ip = _one(db, "select ip_address from access_logs where event = 'login_failed' limit 1")
    assert ip == "203.0.113.9"


def test_success_resets_failures(db: psycopg.Connection, ws: Ws) -> None:
    user = _user_id(db, ws.viewer)
    attempt = "select * from public.record_login_attempt(%s, %s)"
    with as_role(db, "service_role"):
        db.execute(attempt, (user, False))
        db.execute(attempt, (user, False))
        assert db.execute(attempt, (user, True)).fetchone() == (0, False)
        db.execute("select public.record_login_success(%s, '10.0.0.1', 'UA')", (ws.viewer,))
    assert _logs(db, ws.tenant, "login") == ["아이디·비밀번호·2차 인증 로그인"]


# --- 비밀번호 이력 ---------------------------------------------------------------------------


def test_password_history_keeps_last_four(db: psycopg.Connection, ws: Ws) -> None:
    hmacs = [f"{n:x}" * 64 for n in range(1, 6)]
    with as_role(db, "service_role"):
        for h in hmacs:
            db.execute("select public.record_password_change(%s, %s)", (ws.operator, h))
        reused = "select public.password_reused(%s, %s)"
        assert db.execute(reused, (ws.operator, hmacs[0])).fetchone() == (False,)
        for h in hmacs[1:]:
            assert db.execute(reused, (ws.operator, h.upper())).fetchone() == (True,)
        assert db.execute(reused, (ws.viewer, hmacs[4])).fetchone() == (False,)
    row = db.execute(
        "select must_change_password, password_changed_at is not null from users "
        "where auth_user_id = %s",
        (ws.operator,),
    ).fetchone()
    assert row == (False, True)
    assert _count(db, "select count(*) from private.password_history") == 4


def test_password_change_rejects_bad_hmac(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "service_role"), expect_error(db, errors.InvalidParameterValue):
        db.execute("select public.record_password_change(%s, 'plain-password')", (ws.operator,))


# --- 계정관리 -------------------------------------------------------------------------------

CREATE = "select public.account_create(%s, %s, %s, %s, %s)"


def test_owner_creates_and_links_account(db: psycopg.Connection, ws: Ws) -> None:
    new_auth = _auth_user(db, "kim@example.com")
    with as_role(db, "service_role"):
        user = db.execute(
            CREATE, (ws.owner, " Kim.Mj ", "김민지", "Kim@Example.com ", "operator")
        ).fetchone()
        assert user is not None
        row = db.execute(
            "select username, email, status, auth_user_id from users where id = %s", (user[0],)
        ).fetchone()
        assert row == ("kim.mj", "kim@example.com", "invited", None)
        db.execute("select public.account_link(%s, %s, %s)", (ws.owner, user[0], new_auth))
        accounts = db.execute(
            "select username, status, must_change_password, mfa_enabled, is_self "
            "from public.get_accounts(%s)",
            (ws.owner,),
        ).fetchall()
    assert ("kim.mj", "active", True, False, False) in accounts
    assert ("owner1", "active", True, False, True) in accounts
    assert _logs(db, ws.tenant, "account") == ["계정 생성: kim.mj(김민지), 권한 작업자"]


@pytest.mark.parametrize(
    ("username", "email", "error"),
    [
        ("oper1", "x@example.com", errors.UniqueViolation),
        ("1abc", "x@example.com", errors.InvalidParameterValue),
        ("ab", "x@example.com", errors.InvalidParameterValue),
        ("newbie", "not-an-email", errors.InvalidParameterValue),
    ],
)
def test_create_validates_input(
    db: psycopg.Connection, ws: Ws, username: str, email: str, error: type[Exception]
) -> None:
    with as_role(db, "service_role"), expect_error(db, error):
        db.execute(CREATE, (ws.owner, username, "신규", email, "viewer"))


def test_only_owner_manages_accounts(db: psycopg.Connection, ws: Ws) -> None:
    target = _user_id(db, ws.viewer)
    with as_role(db, "service_role"):
        for actor in (ws.operator, ws.viewer, uuid.uuid4(), None):
            with expect_error(db, errors.InsufficientPrivilege):
                db.execute(CREATE, (actor, "newbie", "신규", "n@example.com", "viewer"))
        # 다른 워크스페이스 소유자는 대상 계정을 찾을 수 없다
        with expect_error(db, errors.NoDataFound):
            db.execute("select public.account_unlock(%s, %s)", (ws.outsider, target))


def test_discard_removes_only_unlinked_rows(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "service_role"):
        user = db.execute(CREATE, (ws.owner, "temp1", "임시", "t@example.com", "viewer")).fetchone()
        assert user is not None
        db.execute("select public.account_discard(%s, %s)", (ws.owner, user[0]))
        db.execute("select public.account_discard(%s, %s)", (ws.owner, _user_id(db, ws.viewer)))
    assert _count(db, "select count(*) from users where username = 'temp1'") == 0
    assert _count(db, "select count(*) from users where auth_user_id = %s", (ws.viewer,)) == 1


def test_update_protects_owners(db: psycopg.Connection, ws: Ws) -> None:
    update = "select public.account_update(%s, %s, %s, %s, %s)"
    me = _user_id(db, ws.owner)
    viewer = _user_id(db, ws.viewer)
    with as_role(db, "service_role"):
        with expect_error(db, errors.CheckViolation):
            db.execute(update, (ws.owner, me, "소유자", f"{ws.owner}@example.com", "operator"))
        assert db.execute(
            update, (ws.owner, viewer, "열람 담당", "viewer2@example.com", "owner")
        ).fetchone() == (ws.viewer,)
        # 소유자가 둘이면 다른 소유자의 권한은 낮출 수 있다
        db.execute(update, (ws.owner, viewer, "열람 담당", "viewer2@example.com", "viewer"))
    logs = _logs(db, ws.tenant, "account")
    assert logs[0].startswith("계정 수정: viewer1(") and "이메일 변경" in logs[0]
    assert "권한 열람자 → 소유자" in logs[0] and "권한 소유자 → 열람자" in logs[1]


def test_reset_unlock_suspend_and_mfa_reset(db: psycopg.Connection, ws: Ws) -> None:
    target = _user_id(db, ws.operator)
    me = _user_id(db, ws.owner)
    db.execute(
        "update users set failed_login_count = 5, locked_at = now(), "
        "lock_reason = 'failed_attempts', must_change_password = false "
        "where id = %s",
        (target,),
    )
    with as_role(db, "service_role"):
        assert db.execute(
            "select public.account_reset_password(%s, %s)", (ws.owner, target)
        ).fetchone() == (ws.operator,)
        row = db.execute(
            "select must_change_password, failed_login_count, locked_at from users where id = %s",
            (target,),
        ).fetchone()
        assert row == (True, 0, None)
        for fn in ("account_reset_password", "account_reset_mfa"):
            with expect_error(db, errors.CheckViolation):
                db.execute(f"select public.{fn}(%s, %s)", (ws.owner, me))
        with expect_error(db, errors.CheckViolation):
            db.execute("select public.account_set_active(%s, %s, false)", (ws.owner, me))
        db.execute("select public.account_set_active(%s, %s, false)", (ws.owner, target))
        db.execute("select public.account_reset_mfa(%s, %s)", (ws.owner, target))
    assert _one(db, "select status from users where id = %s", (target,)) == "suspended"
    # 정지된 계정은 데이터에 접근할 수 없다
    with as_role(db, "authenticated", ws.operator):
        assert _count(db, "select count(*) from tenants") == 0
    with as_role(db, "service_role"):
        db.execute("select public.account_set_active(%s, %s, true)", (ws.owner, target))
    assert _logs(db, ws.tenant, "account") == [
        "비밀번호 초기화(임시 비밀번호 발급): oper1(operator 사용자)",
        "계정 정지: oper1(operator 사용자)",
        "2차 인증 초기화: oper1(operator 사용자)",
        "계정 재개: oper1(operator 사용자)",
    ]


def test_mfa_status_in_account_list(db: psycopg.Connection, ws: Ws) -> None:
    db.execute(
        "insert into auth.mfa_factors (user_id, status) "
        "values (%s, 'verified'), (%s, 'unverified')",
        (ws.operator, ws.viewer),
    )
    with as_role(db, "service_role"):
        rows: dict[str, bool] = dict(
            db.execute(
                "select username, mfa_enabled from public.get_accounts(%s)", (ws.owner,)
            ).fetchall()
        )
    assert rows == {"owner1": False, "oper1": True, "viewer1": False}


# --- 2차 인증 강제 ---------------------------------------------------------------------------


def test_pre_request_requires_aal2_for_signed_in_users(db: psycopg.Connection, ws: Ws) -> None:
    check = "select private.check_request()"
    with (
        as_role(db, "authenticated", ws.operator, aal="aal1"),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(check)
    with as_role(db, "authenticated", ws.operator):
        db.execute(check)
    with as_role(db, "anon"):
        db.execute(check)
    with as_role(db, "service_role"):
        db.execute(check)


def test_storage_requires_aal2(db: psycopg.Connection, ws: Ws) -> None:
    path = f"{ws.tenant}/{uuid.uuid4()}/web-01.txt"
    with (
        as_role(db, "authenticated", ws.operator, aal="aal1"),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(INSERT_RAW, (path,))
    db.execute(INSERT_RAW, (path,))
    with as_role(db, "authenticated", ws.operator, aal="aal1"):
        assert _count(db, "select count(*) from storage.objects where name = %s", (path,)) == 0
    with as_role(db, "authenticated", ws.operator):
        assert _count(db, "select count(*) from storage.objects where name = %s", (path,)) == 1


def test_invitation_functions_are_removed(db: psycopg.Connection) -> None:
    names = ("create_invitation", "revoke_invitation", "inspect_invitation", "accept_invitation")
    assert _count(db, "select count(*) from pg_proc where proname = any(%s)", (list(names),)) == 0
