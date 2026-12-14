"""웹 점검 능동 스캔: 테스트 서버 확인, 야간(한국 시간 22~06시)에만 실행기에 넘기기."""

import uuid
from datetime import UTC, datetime

import psycopg
import pytest

from tests.db.helpers import as_role
from tests.db.test_web_app_assessment_db import _asset, _run, team
from tests.db.test_web_scan_jobs_db import TOKEN, _claim, _runner

__all__ = ["team"]

ACTIVE = (
    "select public.request_web_scan(%s, '보안-2026-002', '홍길동', now() - interval '1 hour', "
    "now() + interval '3 days', %s, %s)"
)


def _set_night_end(db: psycopg.Connection, value: str) -> None:
    """야간 판정을 고정한다(테스트 트랜잭션이 끝나면 원래 함수로 돌아간다)."""
    db.execute(
        "create or replace function private.web_night_end(p_at timestamptz) returns timestamptz "
        f"language sql stable set search_path = '' as $$ select {value} $$"
    )


@pytest.mark.parametrize(
    ("at", "expected"),
    [
        ("2026-12-14 23:30+09", datetime(2026, 12, 14, 21, 0, tzinfo=UTC)),  # 다음날 06:00 KST
        ("2026-12-15 03:00+09", datetime(2026, 12, 14, 21, 0, tzinfo=UTC)),
        ("2026-12-15 22:00+09", datetime(2026, 12, 15, 21, 0, tzinfo=UTC)),
        ("2026-12-15 06:00+09", None),
        ("2026-12-15 12:00+09", None),
        ("2026-12-15 21:59+09", None),
    ],
)
def test_night_end(db: psycopg.Connection, at: str, expected: datetime | None) -> None:
    row = db.execute("select private.web_night_end(%s::timestamptz)", (at,)).fetchone()
    assert row is not None and row[0] == expected


def test_active_scan_needs_confirmation_and_night(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    asset = _asset(db, team, "test.example.com")
    run = _run(db, team, [asset])
    _runner(db, team)
    with as_role(db, "authenticated", team["operator"]):
        for mode, confirmed in (("active", False), ("active", None), ("attack", True)):
            with pytest.raises(psycopg.errors.InvalidParameterValue), db.transaction():
                db.execute(ACTIVE, (run, mode, confirmed))
        row = db.execute(ACTIVE, (run, "active", True)).fetchone()
    assert row is not None
    job = uuid.UUID(str(row[0]))
    assert db.execute(
        "select mode, test_env_confirmed from web_scan_jobs where id = %s", (job,)
    ).fetchone() == ("active", True)
    # 방식·확인 값은 바꿀 수 없다
    for sql in (
        "update web_scan_jobs set mode = 'passive' where id = %s",
        "update web_scan_jobs set test_env_confirmed = false where id = %s",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute(sql, (job,))

    # 낮에는 넘기지 않는다
    _set_night_end(db, "null::timestamptz")
    assert _claim(db) is None
    # 야간이면 넘기고, 종료 시각은 야간 끝(허용 시간대 끝보다 이르면)
    _set_night_end(db, "now() + interval '2 hours'")
    claimed = _claim(db)
    assert claimed is not None
    assert claimed["id"] == str(job) and claimed["mode"] == "active"
    end = db.execute(
        "select (%s::timestamptz - now()) "
        "between interval '119 minutes' and interval '121 minutes'",
        (claimed["window_end"],),
    ).fetchone()
    assert end == (True,)
    with as_role(db, "service_role"):
        row = db.execute("select public.runner_web_scan_targets(%s, %s)", (TOKEN, job)).fetchone()
    assert row is not None and row[0]["mode"] == "active"


def test_passive_scan_runs_in_daytime(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    _runner(db, team)
    with as_role(db, "authenticated", team["operator"]):
        # 예전 호출(방식 생략)은 관찰 스캔
        row = db.execute(
            "select public.request_web_scan(%s, '문서', '홍길동', now() - interval '1 hour', "
            "now() + interval '2 hours')",
            (run,),
        ).fetchone()
    assert row is not None
    _set_night_end(db, "null::timestamptz")
    claimed = _claim(db)
    assert claimed is not None and claimed["mode"] == "passive"
    assert db.execute(
        "select test_env_confirmed from web_scan_jobs where id = %s", (row[0],)
    ).fetchone() == (False,)
