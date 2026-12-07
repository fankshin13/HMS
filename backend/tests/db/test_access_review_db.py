"""사용자 권한 정기 검토: 분기 검토 건·스냅숏·장기 미사용, 판정 규칙, 완료·불변, 알림, 기록."""

import json
import uuid
from datetime import date

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _new_id, expect_error

DECIDE = "select public.decide_access_review_item(%s, %s, %s, %s)"
COMPLETE = "select public.complete_access_review(%s, %s)"
TODAY = date(2026, 12, 7)  # 4분기 마지막 달 월요일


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


@pytest.fixture
def ws(db: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    ids = {
        "tenant": tenant,
        "owner": _member(db, tenant, "owner"),
        "operator": _member(db, tenant, "operator"),
        "viewer": _member(db, tenant, "viewer"),
        "old": _member(db, tenant, "operator"),
    }
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    ids["outsider"] = _member(db, other, "owner")
    # old: 200일 전 등록, 로그인 기록 없음 → 장기 미사용 / operator: 10일 전 로그인
    db.execute(
        "update users set created_at = now() - interval '200 days' where auth_user_id = %s",
        (ids["old"],),
    )
    db.execute(
        "update users set created_at = now() - interval '200 days' where auth_user_id = %s",
        (ids["operator"],),
    )
    db.execute(
        "insert into access_logs (tenant_id, user_id, event, created_at) "
        "select tenant_id, id, 'login', now() - interval '10 days' from users "
        "where auth_user_id = %s",
        (ids["operator"],),
    )
    return ids


def _items(db: psycopg.Connection, review: uuid.UUID) -> dict[str, tuple[object, ...]]:
    rows = db.execute(
        "select u.auth_user_id, i.id, i.role::text, i.inactive, i.last_login_at is not null "
        "from access_review_items i join users u on u.id = i.user_id where i.review_id = %s",
        (review,),
    ).fetchall()
    return {str(r[0]): tuple(r[1:]) for r in rows}


def _start(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> uuid.UUID:
    rows = _call(db, ws["owner"], "select public.start_access_review(%s)", (ws["tenant"],))
    return uuid.UUID(str(rows[0][0]))


def test_start_snapshots_members_and_flags_inactive(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    review = _start(db, ws)
    assert _start(db, ws) == review  # 같은 분기는 하나
    items = _items(db, review)
    assert len(items) == 4
    assert items[str(ws["old"])][2] is True and items[str(ws["operator"])][2] is False
    assert items[str(ws["operator"])][3] is True
    # 진행 중에 새 계정이 생기면 다시 시작할 때 추가
    newbie = _member(db, ws["tenant"], "viewer")
    _start(db, ws)
    assert str(newbie) in _items(db, review)
    for user in (ws["operator"], ws["viewer"], ws["outsider"]):
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, "select public.start_access_review(%s)", (ws["tenant"],))
    assert _call(db, ws["operator"], "select count(*) from access_reviews") == [(0,)]


def test_decisions_apply_and_are_final(db: psycopg.Connection, ws: dict[str, uuid.UUID]) -> None:
    review = _start(db, ws)
    items = _items(db, review)
    old_item = items[str(ws["old"])][0]
    op_item = items[str(ws["operator"])][0]
    with pytest.raises(errors.InvalidParameterValue, match="사유"):
        _call(db, ws["owner"], DECIDE, (old_item, "deactivate", None, "짧음"))
    _call(db, ws["owner"], DECIDE, (old_item, "deactivate", None, "200일 동안 로그인 없음"))
    _call(db, ws["owner"], DECIDE, (op_item, "change_role", "viewer", "업무 변경으로 열람만 필요"))
    statuses: dict[str, str] = {
        str(a): str(b)
        for a, b in db.execute(
            "select auth_user_id::text, role::text || '/' || status::text from users "
            "where auth_user_id in (%s, %s)",
            (ws["old"], ws["operator"]),
        ).fetchall()
    }
    assert statuses == {str(ws["old"]): "operator/suspended", str(ws["operator"]): "viewer/active"}
    with pytest.raises(errors.ObjectNotInPrerequisiteState, match="이미 판정"):
        _call(db, ws["owner"], DECIDE, (old_item, "keep", None, None))
    with pytest.raises(errors.InvalidParameterValue):
        _call(
            db,
            ws["owner"],
            DECIDE,
            (items[str(ws["viewer"])][0], "change_role", "viewer", "같은 역할"),
        )
    logs = db.execute(
        "select detail from access_logs where event = 'access_review' order by created_at"
    ).fetchall()
    assert len(logs) == 2 and "비활성화 / 사유: 200일 동안 로그인 없음" in logs[0][0]
    assert "역할 변경 → viewer" in logs[1][0]


def test_self_and_last_owner_are_protected(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    review = _start(db, ws)
    own = _items(db, review)[str(ws["owner"])][0]
    with pytest.raises(errors.InsufficientPrivilege, match="본인"):
        _call(db, ws["owner"], DECIDE, (own, "deactivate", None, "본인 비활성화 시도"))
    # 다른 소유자는 판정할 수 있다(소유자 2명 → 1명은 남음)
    owner2 = _member(db, ws["tenant"], "owner")
    _call(db, owner2, DECIDE, (own, "change_role", "operator", "소유자 1명으로 축소"))
    row = db.execute(
        "select role::text from users where auth_user_id = %s", (ws["owner"],)
    ).fetchone()
    assert row == ("operator",)


def test_complete_requires_all_decided_and_locks(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    review = _start(db, ws)
    with pytest.raises(errors.ObjectNotInPrerequisiteState, match="판정하지 않은 계정이 4명"):
        _call(db, ws["owner"], COMPLETE, (review, None))
    for _, (item, *_rest) in _items(db, review).items():
        _call(db, ws["owner"], DECIDE, (item, "keep", None, None))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, ws["operator"], COMPLETE, (review, None))
    _call(db, ws["owner"], COMPLETE, (review, "이상 없음"))
    row = db.execute(
        "select status, completion_note from access_reviews where id = %s", (review,)
    ).fetchone()
    assert row == ("completed", "이상 없음")
    last = db.execute(
        "select detail from access_logs where event = 'access_review' "
        "order by created_at desc limit 1"
    ).fetchone()
    assert last and "권한 검토 완료: 유지 4, 역할 변경 0, 비활성화 0 / 의견: 이상 없음" in last[0]
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("update access_reviews set completion_note = '변조' where id = %s", (review,))
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from access_review_items where review_id = %s", (review,))
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        _call(db, ws["owner"], COMPLETE, (review, None))


def test_daily_job_creates_review_and_notifies_in_last_month(
    db: psycopg.Connection, ws: dict[str, uuid.UUID]
) -> None:
    run = "select private.process_access_reviews(%s)"
    # 11월 화요일: 검토 건만 만들고 알림 없음
    assert db.execute(run, (date(2026, 11, 10),)).fetchone() == (0,)
    assert db.execute(
        "select period_start from access_reviews where tenant_id = %s", (ws["tenant"],)
    ).fetchone() == (date(2026, 10, 1),)
    # 12월 월요일: 소유자에게 알림(다른 워크스페이스 소유자도 각자 받는다)
    sent = db.execute(run, (TODAY,)).fetchone()
    assert sent and int(sent[0]) >= 1
    body = db.execute(
        "select subject, body from private.alert_outbox where kind = 'access_review' "
        "and tenant_id = %s",
        (ws["tenant"],),
    ).fetchone()
    assert body and "2026년 4분기 사용자 권한 검토 미완료 (기한 2026-12-31)" in body[0]
    assert (
        "판정하지 않은 계정: 4명" in body[1]
        and "장기 미사용(90일 이상 로그인 없음): 1명" in body[1]
    )
    # 12월 화요일: 알림 없음
    assert db.execute(run, (date(2026, 12, 8),)).fetchone() == (0,)


def test_anon_cannot_execute(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select p.proname, has_function_privilege('anon', p.oid, 'execute'), "
        "has_function_privilege('authenticated', p.oid, 'execute') from pg_proc p "
        "where p.proname in ('start_access_review', 'decide_access_review_item', "
        "'complete_access_review', 'process_access_reviews', 'ensure_access_review')"
    ).fetchall()
    assert sorted(rows) == [
        ("complete_access_review", False, True),
        ("decide_access_review_item", False, True),
        ("ensure_access_review", False, False),
        ("process_access_reviews", False, False),
        ("start_access_review", False, True),
    ]
