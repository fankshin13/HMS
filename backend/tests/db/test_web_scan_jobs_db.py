"""웹 점검 자동 관찰 스캔: 실행기 발급·폐기, 스캔 요청(승인 근거), 실행기의 작업 받기·결과 보고."""

import hashlib
import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.db.helpers import as_role
from tests.db.test_web_app_assessment_db import _asset, _judge_rest, _result, _run, team

__all__ = ["team"]

TOKEN = hashlib.sha256(b"hmsr_test-token").hexdigest()
OTHER_TOKEN = hashlib.sha256(b"hmsr_other-token").hexdigest()
SHA = "c" * 64
REQ = "select public.request_web_scan(%s, "
CLAIM = "select public.runner_claim_web_scan(%s)"
FINISH = (
    "select public.runner_finish_web_scan(%s, %s, %s, '2.16.0', 'zap-baseline.xml', %s, %s, %s)"
)
STATS = {"total": 2, "mapped": 1, "unmapped": 1, "out_of_scope": 0, "filtered": 0}


def _runner(db: psycopg.Connection, team: dict[str, uuid.UUID], token: str = TOKEN) -> uuid.UUID:
    with as_role(db, "authenticated", team["owner"]):
        row = db.execute(
            "select public.create_web_scan_runner(%s, '점검 PC', %s)", (team["tenant"], token)
        ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _request(
    db: psycopg.Connection,
    team: dict[str, uuid.UUID],
    run: uuid.UUID,
    start: str = "now() - interval '1 hour'",
    end: str = "now() + interval '2 hours'",
) -> uuid.UUID:
    with as_role(db, "authenticated", team["operator"]):
        row = db.execute(
            f"select public.request_web_scan(%s, '보안-2026-001', '홍길동', {start}, {end})",
            (run,),
        ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _claim(db: psycopg.Connection, token: str = TOKEN) -> dict[str, object] | None:
    with as_role(db, "service_role"):
        row = db.execute(CLAIM, (token,)).fetchone()
    assert row is not None
    job: dict[str, object] | None = row[0]["job"]
    return job


def _finish(
    db: psycopg.Connection,
    job: uuid.UUID,
    items: list[dict[str, object]],
    error: str | None = None,
    token: str = TOKEN,
) -> dict[str, object]:
    with as_role(db, "service_role"):
        row = db.execute(FINISH, (token, job, error, SHA, Jsonb(STATS), Jsonb(items))).fetchone()
    assert row is not None
    out: dict[str, object] = row[0]
    return out


def _sqli(asset: uuid.UUID) -> dict[str, object]:
    return {
        "asset_id": str(asset),
        "item_code": "WA-02",
        "uris": ["https://www.example.com/search?q=1"],
        "parameters": ["q"],
        "issues": ["OWASP ZAP: SQL Injection (위험도 높음·신뢰도 보통)"],
    }


def test_scan_flow_drafts_results(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    runner = _runner(db, team)
    job = _request(db, team, run)

    claimed = _claim(db)
    assert claimed is not None
    assert claimed["id"] == str(job) and claimed["mode"] == "passive"
    assert claimed["urls"] == ["www.example.com"]
    assert _claim(db) is None  # 한 번에 하나만

    with as_role(db, "service_role"):
        row = db.execute("select public.runner_web_scan_targets(%s, %s)", (TOKEN, job)).fetchone()
    assert row is not None
    assert row[0]["targets"] == [{"asset_id": str(asset), "url": "www.example.com"}]

    out = _finish(db, job, [_sqli(asset)])
    assert out == {"status": "succeeded", "drafted": 1, "skipped_judged": 0}

    state = db.execute(
        "select status, runner_id, items_drafted, result_sha256, approval_doc_no, approver_name "
        "from web_scan_jobs where id = %s",
        (job,),
    ).fetchone()
    assert state == ("succeeded", runner, 1, SHA, "보안-2026-001", "홍길동")
    draft = db.execute(
        "select i.final_status::text, i.judged_at is null, f.tool_names "
        "from inspection_item_results i join web_findings f on f.result_id = i.id where i.id = %s",
        (_result(db, run, asset, "WA-02"),),
    ).fetchone()
    assert draft == ("vulnerable", True, ["zap"])
    log = db.execute(
        "select tool, scan_job_id, u.auth_user_id from web_tool_imports t "
        "join users u on u.id = t.imported_by where t.assessment_run_id = %s",
        (run,),
    ).fetchone()
    assert log == ("zap", job, team["operator"])  # 요청한 사람 이름으로 남긴다

    # 끝난 작업은 다시 보고할 수 없고, 승인 근거는 바꿀 수 없다
    assert _finish(db, job, [_sqli(asset)]) == {"status": "succeeded"}
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
        db.execute("update web_scan_jobs set approver_name = '다른 사람' where id = %s", (job,))


def test_runner_errors_and_cancel(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    _runner(db, team)
    job = _request(db, team, run)
    assert _claim(db) is not None
    assert _finish(db, job, [], error="docker\nnot found") == {"status": "failed"}
    err = db.execute("select status, error from web_scan_jobs where id = %s", (job,)).fetchone()
    assert err == ("failed", "docker not found")

    job2 = _request(db, team, run)
    assert _claim(db) is not None
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.cancel_web_scan(%s)", (job2,))
    # 취소된 작업의 결과는 버린다
    assert _finish(db, job2, [_sqli(asset)]) == {"status": "cancelled"}
    assert db.execute("select count(*) from web_findings").fetchone() == (0,)


def test_runner_token_checks(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    runner = _runner(db, team)
    _runner(db, team, OTHER_TOKEN)
    job = _request(db, team, run)
    assert _claim(db) is not None
    # 다른 실행기는 남의 작업을 볼 수도, 보고할 수도 없다
    with as_role(db, "service_role"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute(FINISH, (OTHER_TOKEN, job, None, SHA, Jsonb(STATS), Jsonb([_sqli(asset)])))
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute(CLAIM, ("0" * 64,))
    # 로그인 사용자는 실행기 함수를 부를 수 없다
    with (
        as_role(db, "authenticated", team["owner"]),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        db.transaction(),
    ):
        db.execute("select public.runner_claim_web_scan(%s)", (TOKEN,))
    # 폐기하면 실행 중 작업은 실패, 토큰은 더 쓸 수 없다
    with as_role(db, "authenticated", team["owner"]):
        db.execute("select public.revoke_web_scan_runner(%s)", (runner,))
    assert db.execute("select status from web_scan_jobs where id = %s", (job,)).fetchone() == (
        "failed",
    )
    with (
        as_role(db, "service_role"),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        db.transaction(),
    ):
        db.execute(CLAIM, (TOKEN,))
    # 화면에서는 토큰 해시를 읽을 수 없다
    with (
        as_role(db, "authenticated", team["owner"]),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        db.transaction(),
    ):
        db.execute("select token_hash from web_scan_runners")
    with as_role(db, "authenticated", team["owner"]):
        assert db.execute("select count(*) from web_scan_runners").fetchone() == (2,)
    with as_role(db, "authenticated", team["operator"]):
        assert db.execute("select count(*) from web_scan_runners").fetchone() == (0,)


def test_request_validation_and_window(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    _runner(db, team)
    with as_role(db, "authenticated", team["operator"]):
        bad = [
            REQ + "'', '홍길동', now(), now() + interval '1 hour')",
            REQ + "'문서', '', now(), now() + interval '1 hour')",
            REQ + "'문서', '홍길동', now(), now() - interval '1 hour')",
            REQ + "'문서', '홍길동', now() - interval '2 hours', now() - interval '1 hour')",
            REQ + "'문서', '홍길동', now(), now() + interval '40 days')",
        ]
        for sql in bad:
            with pytest.raises(psycopg.errors.InvalidParameterValue), db.transaction():
                db.execute(sql, (run,))
    for role in ("viewer", "outsider"):
        with (
            as_role(db, "authenticated", team[role]),
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            db.transaction(),
        ):
            db.execute(
                "select public.request_web_scan(%s, '문서', '홍길동', now(), "
                "now() + interval '1 hour')",
                (run,),
            )
    with (
        as_role(db, "authenticated", team["operator"]),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        db.transaction(),
    ):
        db.execute("select public.create_web_scan_runner(%s, 'PC', %s)", (team["tenant"], SHA))

    # 시간대 전에는 받지 않고, 한 차수에 대기 작업은 하나만
    later = _request(db, team, run, "now() + interval '1 hour'", "now() + interval '3 hours'")
    assert _claim(db) is None
    with (
        as_role(db, "authenticated", team["operator"]),
        pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState),
        db.transaction(),
    ):
        db.execute(REQ + "'문서', '홍길동', now(), now() + interval '1 hour')", (run,))
    # 시간대가 지나면 만료
    db.execute("alter table web_scan_jobs disable trigger web_scan_jobs_guard")
    db.execute(
        "update web_scan_jobs set window_start = now() - interval '3 hours', "
        "window_end = now() - interval '1 hour' where id = %s",
        (later,),
    )
    db.execute("alter table web_scan_jobs enable trigger web_scan_jobs_guard")
    assert _claim(db) is None
    assert db.execute("select status from web_scan_jobs where id = %s", (later,)).fetchone() == (
        "expired",
    )


def test_completed_run_rejects_late_results(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    _runner(db, team)
    job = _request(db, team, run)
    assert _claim(db) is not None
    with as_role(db, "authenticated", team["operator"]):
        _judge_rest(db, run)
        db.execute("select public.complete_web_assessment(%s)", (run,))
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState), db.transaction():
            db.execute(REQ + "'문서', '홍길동', now(), now() + interval '1 hour')", (run,))
    assert _finish(db, job, [_sqli(asset)]) == {"status": "failed"}
    assert db.execute("select count(*) from web_tool_imports").fetchone() == (0,)
