"""조치 증빙: 올리기 권한·경로 검증·5개 제한·무효 표시·삭제 금지·기록 연동."""

import json
import uuid

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import expect_error
from tests.db.test_remediation_db import Ws, _complete_run, _task_id
from tests.db.test_remediation_db import ws as ws

SHA = "a" * 64
REGISTER = (
    "select public.register_remediation_evidence(p_task_id => %s, p_note => %s, "
    "p_storage_path => %s, p_file_name => %s, p_content_type => %s, p_sha256 => %s)"
)
VOID = "select public.void_remediation_evidence(%s, %s)"
INSERT_OBJECT = "insert into storage.objects (bucket_id, name) values ('remediation-evidence', %s)"


def _call(
    db: psycopg.Connection, user: uuid.UUID, query: str, params: tuple[object, ...] = ()
) -> list[tuple[object, ...]]:
    """user(인증 계정 ID)로 로그인한 것처럼 실행한다. 실패해도 세이브포인트만 되돌린다."""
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
def task(db: psycopg.Connection, ws: Ws) -> uuid.UUID:
    _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    return _task_id(db, ws, "U-01")


def _object(db: psycopg.Connection, ws: Ws, task: uuid.UUID, size: int = 2048) -> str:
    path = f"{ws.tenant}/{task}/{uuid.uuid4()}.png"
    db.execute(
        "insert into storage.objects (bucket_id, name, metadata) "
        "values ('remediation-evidence', %s, jsonb_build_object('size', %s))",
        (path, size),
    )
    return path


def _register(
    db: psycopg.Connection,
    user: uuid.UUID,
    task: uuid.UUID,
    path: str | None,
    note: str | None = None,
) -> uuid.UUID:
    params = (
        (task, note, path, "설정 화면.png", "image/png", SHA)
        if path
        else (task, note, None, None, None, None)
    )
    rows = _call(db, user, REGISTER, params)
    return uuid.UUID(str(rows[0][0]))


def test_operator_attaches_file_and_note(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    path = _object(db, ws, task)
    evidence = _register(db, ws.operator, task, path, note="sshd_config 수정 후 재시작")
    assert str(evidence) == path.rsplit("/", 1)[1].removesuffix(".png")
    note_only = _register(db, ws.owner, task, None, note="방화벽 정책으로 차단 완료")
    row = db.execute(
        "select storage_path, size_bytes, content_type from remediation_evidence where id = %s",
        (note_only,),
    ).fetchone()
    assert row == (None, None, None)
    events = db.execute(
        "select event, detail from remediation_events where task_id = %s "
        "and event like 'evidence%%' order by created_at",
        (task,),
    ).fetchall()
    assert [e[0] for e in events] == ["evidence_added", "evidence_added"]
    assert "설정 화면.png (2048 bytes)" in events[0][1] and "sshd_config" in events[0][1]
    # 열람자도 볼 수 있다
    assert _call(db, ws.viewer, "select count(*) from remediation_evidence") == [(2,)]


def test_viewer_and_outsider_cannot_attach(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    for user in (ws.viewer, ws.outsider):
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, REGISTER, (task, "조치 완료했습니다", None, None, None, None))
        with pytest.raises(errors.InsufficientPrivilege):
            _call(db, user, INSERT_OBJECT, (f"{ws.tenant}/{task}/{uuid.uuid4()}.png",))
    _register(db, ws.operator, task, None, note="조치 내용 설명")
    assert _call(db, ws.outsider, "select count(*) from remediation_evidence") == [(0,)]


def test_storage_policy_requires_task_of_same_tenant(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    _call(db, ws.operator, INSERT_OBJECT, (f"{ws.tenant}/{task}/{uuid.uuid4()}.png",))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, ws.operator, INSERT_OBJECT, (f"{ws.tenant}/{uuid.uuid4()}/{uuid.uuid4()}.png",))
    # 덮어쓰기·삭제 정책이 없다
    deleted = _call(
        db,
        ws.owner,
        "with d as (delete from storage.objects where bucket_id = 'remediation-evidence' "
        "returning 1) select count(*) from d",
    )
    assert deleted == [(0,)]


@pytest.mark.parametrize(
    ("kind", "content_type", "message"),
    [
        ("type_mismatch", "application/pdf", "경로나 형식"),
        ("other_task", "image/png", "경로나 형식"),
        ("traversal", "image/png", "경로나 형식"),
        ("missing_object", "image/png", "저장소에"),
    ],
)
def test_rejects_bad_paths_and_missing_objects(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID, kind: str, content_type: str, message: str
) -> None:
    paths = {
        "type_mismatch": _object(db, ws, task),
        "other_task": f"{ws.tenant}/{uuid.uuid4()}/{uuid.uuid4()}.png",
        "traversal": f"{ws.tenant}/{task}/../x.png",
        "missing_object": f"{ws.tenant}/{task}/{uuid.uuid4()}.png",
    }
    with pytest.raises(errors.InvalidParameterValue, match=message):
        _call(db, ws.operator, REGISTER, (task, None, paths[kind], "a.png", content_type, SHA))


def test_bad_hash_name_and_size_are_rejected(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    path = _object(db, ws, task)
    for name, sha in (("a.png", "xyz"), ("../a.png", SHA), ("a\n.png", SHA)):
        with pytest.raises(errors.InvalidParameterValue):
            _call(
                db,
                ws.operator,
                REGISTER,
                (task, None, path, name, "image/png", SHA if sha == SHA else sha),
            )
    big = _object(db, ws, task, size=10 * 1024 * 1024 + 1)
    with pytest.raises(errors.InvalidParameterValue, match="10MB"):
        _call(db, ws.operator, REGISTER, (task, None, big, "a.png", "image/png", SHA))


def test_note_only_needs_five_chars_and_file_limit_is_five(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    with pytest.raises(errors.InvalidParameterValue):
        _register(db, ws.operator, task, None, note="완료")
    ids = [_register(db, ws.operator, task, _object(db, ws, task)) for _ in range(5)]
    with pytest.raises(errors.InvalidParameterValue, match="5개"):
        _register(db, ws.operator, task, _object(db, ws, task))
    # 하나를 무효 처리하면 다시 올릴 수 있다
    _call(db, ws.operator, VOID, (ids[0], "다른 서버 캡처를 잘못 올림"))
    _register(db, ws.operator, task, _object(db, ws, task))


def test_void_rules_and_immutability(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    evidence = _register(db, ws.operator, task, _object(db, ws, task))
    with pytest.raises(errors.InvalidParameterValue):
        _call(db, ws.owner, VOID, (evidence, "짧음"))
    _call(db, ws.owner, VOID, (evidence, "잘못된 파일입니다"))
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        _call(db, ws.owner, VOID, (evidence, "다시 무효 처리"))
    row = db.execute(
        "select voided_at is not null, void_reason from remediation_evidence where id = %s",
        (evidence,),
    ).fetchone()
    assert row == (True, "잘못된 파일입니다")
    events = db.execute(
        "select detail from remediation_events where task_id = %s and event = 'evidence_voided'",
        (task,),
    ).fetchall()
    assert events == [("증빙 무효: 설정 화면.png / 사유: 잘못된 파일입니다",)]
    # 테이블 소유자라도 삭제·변조·무효 취소 불가
    for statement in (
        "delete from remediation_evidence where id = %s",
        "update remediation_evidence set note = '변조' where id = %s",
        "update remediation_evidence set voided_at = null, voided_by = null, "
        "void_reason = null where id = %s",
    ):
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute(statement, (evidence,))


def test_only_uploader_or_owner_can_void(db: psycopg.Connection, ws: Ws, task: uuid.UUID) -> None:
    evidence = _register(db, ws.owner, task, _object(db, ws, task))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, ws.operator, VOID, (evidence, "권한 없는 무효 시도"))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, ws.viewer, VOID, (evidence, "권한 없는 무효 시도"))


def test_evidence_download_is_logged_and_shown_in_audit(
    db: psycopg.Connection, ws: Ws, task: uuid.UUID
) -> None:
    _register(db, ws.operator, task, _object(db, ws, task), note="조치 완료 캡처")
    record = "select public.record_access_event('evidence_download', %s, null, %s, %s, 'UA')"
    _call(db, ws.viewer, record, (ws.tenant, "db-01 U-01 / 설정 화면.png", "10.0.0.5"))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(db, ws.outsider, record, (ws.tenant, "x", None))
    rows = _call(
        db,
        ws.owner,
        "select category, detail, ip_address from public.get_audit_trail(%s, "
        "now() - interval '1 day', now() + interval '1 day')",
        (ws.tenant,),
    )
    assert ("evidence_download", "db-01 U-01 / 설정 화면.png", "10.0.0.5") in rows
    assert any(
        r[0] == "remediation" and str(r[1]).startswith("증빙 첨부: 설정 화면.png") for r in rows
    )


def test_anon_cannot_execute(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select p.proname, has_function_privilege('anon', p.oid, 'execute') from pg_proc p "
        "where p.proname in ('register_remediation_evidence', 'void_remediation_evidence')"
    ).fetchall()
    assert sorted(rows) == [
        ("register_remediation_evidence", False),
        ("void_remediation_evidence", False),
    ]
