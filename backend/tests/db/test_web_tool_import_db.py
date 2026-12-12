"""웹 점검: Burp Suite·OWASP ZAP 결과로 판정 초안 채우기(import_web_tool_findings)."""

import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.db.helpers import as_role
from tests.db.test_web_app_assessment_db import _asset, _judge_rest, _result, _run, team

__all__ = ["team"]

SHA = "a" * 64
STATS = {"total": 5, "mapped": 3, "unmapped": 1, "out_of_scope": 1, "filtered": 0}


def _import(
    db: psycopg.Connection,
    run: uuid.UUID,
    items: list[dict[str, object]],
    tool: str = "burp",
    sha: str = SHA,
) -> dict[str, int]:
    row = db.execute(
        "select public.import_web_tool_findings(%s, %s, '2026.1', 'scan.xml', %s, %s, %s)",
        (run, tool, sha, Jsonb(STATS), Jsonb(items)),
    ).fetchone()
    assert row is not None
    result: dict[str, int] = row[0]
    return result


def _item(asset: uuid.UUID, code: str, **extra: object) -> dict[str, object]:
    item: dict[str, object] = {
        "asset_id": str(asset),
        "item_code": code,
        "uris": ["https://www.example.com/search?q=1"],
        "parameters": ["q"],
        "issues": ["Burp Suite: SQL injection (높음·확실)"],
    }
    item.update(extra)
    return item


def test_import_fills_unjudged_items_as_tool_drafts(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    judged = _result(db, run, asset, "WA-06")
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.save_web_finding(%s, 'good')", (judged,))
        out = _import(db, run, [_item(asset, "WA-02"), _item(asset, "WA-06")])
    assert out == {"drafted": 1, "skipped_judged": 1}

    sqli = _result(db, run, asset, "WA-02")
    row = db.execute(
        "select final_status::text, judged_at is null from inspection_item_results where id = %s",
        (sqli,),
    ).fetchone()
    assert row == ("vulnerable", True)  # 취약 초안이지만 아직 판정하지 않음
    finding = db.execute(
        "select uris, parameters, summary, remediation <> '', note, tool_names "
        "from web_findings where result_id = %s",
        (sqli,),
    ).fetchone()
    assert finding is not None
    assert finding[:4] == (
        "https://www.example.com/search?q=1",
        "q",
        "Burp Suite: SQL injection (높음·확실)",
        True,
    )
    assert "확인 필요" in finding[4] and finding[5] == ["burp"]
    # 사람이 양호로 판정한 항목은 그대로
    kept = db.execute(
        "select final_status::text from inspection_item_results where id = %s", (judged,)
    ).fetchone()
    assert kept == ("good",)
    assert db.execute(
        "select count(*) from web_findings where result_id = %s", (judged,)
    ).fetchone() == (0,)

    log = db.execute(
        "select tool, tool_version, file_name, items_drafted, items_skipped_judged, issues_total, "
        "imported_by is not null from web_tool_imports where assessment_run_id = %s",
        (run,),
    ).fetchone()
    assert log == ("burp", "2026.1", "scan.xml", 1, 1, 5, True)

    # 도구 초안은 확인 전까지 미점검으로 센다
    with as_role(db, "authenticated", team["operator"]):
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="미점검"), db.transaction():
            db.execute("select public.complete_web_assessment(%s)", (run,))
        # 확인(저장)하면 판정한 것이 되고 출처 도구는 남는다
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '', %s, 'q', '검색 SQL 인젝션 확인')",
            (sqli, "https://www.example.com/search"),
        )
        _judge_rest(db, run)
        done = db.execute("select public.complete_web_assessment(%s)", (run,)).fetchone()
    assert done is not None and done[0]["vulnerable_items"] == 1
    confirmed = db.execute(
        "select f.tool_names, i.judged_at is not null from web_findings f "
        "join inspection_item_results i on i.id = f.result_id where f.result_id = %s",
        (sqli,),
    ).fetchone()
    assert confirmed == (["burp"], True)


def test_second_tool_merges_lines(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    with as_role(db, "authenticated", team["operator"]):
        _import(db, run, [_item(asset, "WA-02")])
        _import(
            db,
            run,
            [
                _item(
                    asset,
                    "WA-02",
                    uris=["https://www.example.com/search?q=1", "https://www.example.com/list"],
                    parameters=["q", "id"],
                    issues=["OWASP ZAP: SQL Injection (높음·보통)"],
                )
            ],
            tool="zap",
            sha="b" * 64,
        )
    row = db.execute(
        "select uris, parameters, summary, tool_names from web_findings where result_id = %s",
        (_result(db, run, asset, "WA-02"),),
    ).fetchone()
    assert row == (
        "https://www.example.com/search?q=1\nhttps://www.example.com/list",
        "q\nid",
        "Burp Suite: SQL injection (높음·확실)\nOWASP ZAP: SQL Injection (높음·보통)",
        ["burp", "zap"],
    )
    assert db.execute("select count(*) from web_tool_imports").fetchone() == (2,)


def test_import_rejections(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    other = _asset(db, team, "www.example.com/admin")
    run = _run(db, team, [asset])
    with as_role(db, "authenticated", team["operator"]):
        cases: list[tuple[list[dict[str, object]], str, str]] = [
            ([_item(other, "WA-02")], "burp", SHA),  # 차수 대상이 아닌 URL
            ([_item(asset, "WA-99")], "burp", SHA),  # 없는 항목
            ([_item(asset, "WA-02"), _item(asset, "WA-02")], "burp", SHA),  # 중복
            ([_item(asset, "WA-02", issues=[])], "burp", SHA),  # 근거 없음
            ([_item(asset, "WA-02", uris="x")], "burp", SHA),  # 배열 아님
            ([_item(asset, "WA-02")], "nessus", SHA),  # 지원 안 함
            ([_item(asset, "WA-02")], "burp", "not-a-hash"),
        ]
        for items, tool, sha in cases:
            with pytest.raises(psycopg.errors.InvalidParameterValue), db.transaction():
                _import(db, run, items, tool=tool, sha=sha)
    assert db.execute("select count(*) from web_tool_imports").fetchone() == (0,)

    for role in ("viewer", "outsider"):
        with (
            as_role(db, "authenticated", team[role]),
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            db.transaction(),
        ):
            _import(db, run, [_item(asset, "WA-02")])

    with as_role(db, "authenticated", team["operator"]):
        _judge_rest(db, run)
        db.execute("select public.complete_web_assessment(%s)", (run,))
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState), db.transaction():
            _import(db, run, [_item(asset, "WA-02")])


def test_import_log_is_append_only_and_member_readable(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    with as_role(db, "authenticated", team["operator"]):
        _import(db, run, [_item(asset, "WA-02")])
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
        db.execute("update web_tool_imports set items_drafted = 0")
    with as_role(db, "authenticated", team["viewer"]):
        assert db.execute("select count(*) from web_tool_imports").fetchone() == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute("delete from web_tool_imports")
    with as_role(db, "authenticated", team["outsider"]):
        assert db.execute("select count(*) from web_tool_imports").fetchone() == (0,)


def test_merge_lines_dedupes_and_caps(db: psycopg.Connection) -> None:
    row = db.execute(
        "select private.web_merge_lines(E'a\\nb', array['b', ' c ', '', 'dddd'], 7)"
    ).fetchone()
    assert row == ("a\nb\nc",)
