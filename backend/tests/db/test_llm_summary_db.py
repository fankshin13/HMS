"""LLM 맞춤 조치 요약: 설정(소유자)·요청(소유자·작업자, 취약 항목만)·한도·끔 처리·RLS."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import psycopg
import pytest
from psycopg import errors

from modules.llm.prompt import Prompt
from modules.llm.providers import Generation, LlmError, LlmSettings
from modules.worker.reports import load_report_data
from modules.worker.summaries import claim_next_summary, generate_summary
from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error

SAVE = "select public.save_llm_settings(%s, %s, %s, %s, %s, %s, %s)"


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    run: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    outsider: uuid.UUID
    vulnerable: list[uuid.UUID]
    good: uuid.UUID


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'web-01', 'linux') "
        "returning id",
        (tenant,),
    )
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '진단', 'completed') "
        "returning id",
        (tenant,),
    )
    ids: dict[str, uuid.UUID] = {}
    for code, status, score in (
        ("U-01", "vulnerable", 9),
        ("U-02", "vulnerable", 6),
        ("U-03", "vulnerable", 3),
        ("U-04", "good", 0),
    ):
        ids[code] = _new_id(
            db,
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, %s, %s, %s) returning id",
            (tenant, run, asset, code, status, status, score),
        )
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    return Ws(
        tenant=tenant,
        run=run,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        outsider=_member(db, other, "owner"),
        vulnerable=[ids["U-01"], ids["U-02"], ids["U-03"]],
        good=ids["U-04"],
    )


def _enable(db: psycopg.Connection, ws: Ws, limit: int = 300) -> None:
    with as_role(db, "authenticated", ws.owner):
        db.execute(SAVE, (ws.tenant, "commercial", "claude-opus-5-6", None, None, False, limit))


def test_default_is_disabled_and_requests_are_refused(db: psycopg.Connection, ws: Ws) -> None:
    assert _count(db, "select count(*) from llm_settings") == 0
    with as_role(db, "authenticated", ws.operator):
        with expect_error(db, errors.ObjectNotInPrerequisiteState):
            db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))
        with expect_error(db, errors.ObjectNotInPrerequisiteState):
            db.execute("select public.request_run_remediation_summaries(%s)", (ws.run,))


def test_only_owner_saves_settings_and_change_is_logged(db: psycopg.Connection, ws: Ws) -> None:
    for actor in (ws.operator, ws.viewer, ws.outsider):
        with as_role(db, "authenticated", actor), expect_error(db, errors.InsufficientPrivilege):
            db.execute(SAVE, (ws.tenant, "commercial", "claude-opus-5-6", None, None, False, 10))
    _enable(db, ws)
    with as_role(db, "authenticated", ws.owner):
        # 격리 방식은 주소·모델이 필요하고, 주소 형식을 검사한다
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SAVE, (ws.tenant, "isolated", "claude-opus-5-6", None, None, False, 10))
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(
                SAVE,
                (ws.tenant, "isolated", "claude-opus-5-6", "ftp://x", "llama", False, 10),
            )
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SAVE, (ws.tenant, "commercial", "gpt-x", None, None, False, 10))
        db.execute(
            SAVE,
            (
                ws.tenant,
                "isolated",
                "claude-opus-5-6",
                " https://llm.internal.example.com:8443/v1 ",
                "qwen2.5-72b",
                True,
                50,
            ),
        )
    with as_role(db, "authenticated", ws.viewer):
        row = db.execute(
            "select mode, isolated_endpoint, isolated_model, send_evidence, daily_limit "
            "from llm_settings"
        ).fetchone()
    assert row == ("isolated", "https://llm.internal.example.com:8443/v1", "qwen2.5-72b", True, 50)
    details = [
        r[0]
        for r in db.execute(
            "select private.config_change_detail(target, action, before_value, after_value) "
            "from config_change_logs where target = 'llm_settings' order by created_at"
        ).fetchall()
    ]
    assert details[0] == "연동 방식 disabled→commercial"
    assert details[1].startswith("연동 방식 commercial→isolated, 격리 모델 주소 -→https://")
    with as_role(db, "authenticated", ws.outsider):
        assert _count(db, "select count(*) from llm_settings") == 0


def test_request_rules(db: psycopg.Connection, ws: Ws) -> None:
    _enable(db, ws)
    with as_role(db, "authenticated", ws.viewer), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))
    with as_role(db, "authenticated", ws.outsider), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))
    with as_role(db, "authenticated", ws.operator):
        with expect_error(db, errors.InvalidParameterValue):
            db.execute("select public.request_remediation_summary(%s)", (ws.good,))
        assert _one(db, "select public.request_remediation_summary(%s)", (ws.vulnerable[0],)) == (
            "queued"
        )
        # 대기 중이면 그대로 둔다
        assert _one(db, "select public.request_remediation_summary(%s)", (ws.vulnerable[0],)) == (
            "queued"
        )
        # 직접 쓰기는 막힌다
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute("update remediation_summaries set summary = 'x'")
    with as_role(db, "authenticated", ws.viewer):
        assert _count(db, "select count(*) from remediation_summaries where status = 'queued'") == 1
    with as_role(db, "authenticated", ws.outsider):
        assert _count(db, "select count(*) from remediation_summaries") == 0
    # 판정·점수는 그대로
    assert db.execute(
        "select final_status::text, calculated_risk_score from inspection_item_results "
        "where id = %s",
        (ws.vulnerable[0],),
    ).fetchone() == ("vulnerable", 9)


def test_bulk_request_respects_daily_limit_and_skips_completed(
    db: psycopg.Connection, ws: Ws
) -> None:
    _enable(db, ws, limit=2)
    with as_role(db, "authenticated", ws.operator):
        assert _one(db, "select public.request_run_remediation_summaries(%s)", (ws.run,)) == {
            "queued": 2,
            "over_limit": 1,
        }
        # 위험 점수 높은 순으로 들어간다
        assert sorted(
            r[0]
            for r in db.execute(
                "select inspection_item_result_id from remediation_summaries"
            ).fetchall()
        ) == sorted(ws.vulnerable[:2])
        with expect_error(db, errors.ProgramLimitExceeded):
            db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[2],))
    # 한도를 올리고, 하나를 완료로 만든 뒤 다시 일괄 요청하면 완료된 것은 건너뛴다
    _enable(db, ws, limit=10)
    db.execute(
        "update remediation_summaries set status = 'completed', summary = '요약' "
        "where inspection_item_result_id = %s",
        (ws.vulnerable[0],),
    )
    with as_role(db, "authenticated", ws.operator):
        assert _one(db, "select public.request_run_remediation_summaries(%s)", (ws.run,)) == {
            "queued": 1,
            "over_limit": 0,
        }
        assert _one(db, "select public.request_run_remediation_summaries(%s, true)", (ws.run,)) == {
            "queued": 1,
            "over_limit": 0,
        }
    assert _count(db, "select count(*) from remediation_summaries where status = 'queued'") == 3


def test_disabling_cancels_queued_requests(db: psycopg.Connection, ws: Ws) -> None:
    _enable(db, ws)
    with as_role(db, "authenticated", ws.owner):
        db.execute("select public.request_run_remediation_summaries(%s)", (ws.run,))
        db.execute(SAVE, (ws.tenant, "disabled", "claude-opus-5-6", None, None, False, 300))
    assert db.execute(
        "select count(*), min(error_message) from remediation_summaries where status = 'failed'"
    ).fetchone() == (3, "LLM 연동을 꺼서 취소했습니다")


def test_deleted_run_hides_summaries(db: psycopg.Connection, ws: Ws) -> None:
    _enable(db, ws)
    with as_role(db, "authenticated", ws.owner):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))
    db.execute("update assessment_runs set deleted_at = now() where id = %s", (ws.run,))
    with as_role(db, "authenticated", ws.owner):
        assert _count(db, "select count(*) from remediation_summaries") == 0
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[1],))


class _FakeProvider:
    model = "fake-model"

    def __init__(self, text: str, seen: list[Prompt]) -> None:
        self._text = text
        self._seen = seen

    def generate(self, prompt: Prompt) -> Generation:
        self._seen.append(prompt)
        return Generation(self._text, "fake-model-1", 100, 50)


def test_worker_generates_masked_summary_without_touching_verdict(
    db: psycopg.Connection, ws: Ws
) -> None:
    db.execute(
        "update inspection_item_results set stdout_snippet = %s where id = %s",
        (
            "[판정 근거] PermitRootLogin yes on web-01\nhongdev:x:1001:1001::/home/hongdev:/bin/sh",
            ws.vulnerable[0],
        ),
    )
    _enable(db, ws)
    with as_role(db, "authenticated", ws.operator):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))
    seen: list[Prompt] = []
    answer = '{"summary": "root 원격 접속 차단", "steps": ["백업", "설정"], "verification": "확인"}'
    claimed = claim_next_summary(db)
    assert claimed is not None
    outcome = generate_summary(db, claimed, lambda _s: _FakeProvider(answer, seen))
    assert outcome.status == "completed"
    assert "web-01" not in seen[0].user and "<evidence>" not in seen[0].user
    row = db.execute(
        "select status, summary, provider, model, masked, input_tokens, length(prompt_sha256) "
        "from remediation_summaries"
    ).fetchone()
    assert row == (
        "completed",
        "root 원격 접속 차단\n\n조치 절차\n1. 백업\n2. 설정\n\n확인 방법\n확인",
        "commercial",
        "fake-model-1",
        True,
        100,
        64,
    )
    assert claim_next_summary(db) is None
    # 보고서 자료는 완료된 요약을 함께 읽는다(다른 항목은 빈 문자열)
    data = load_report_data(db, ws.run, ws.tenant, datetime.now(UTC))
    by_code = {i.code: i.ai_remediation for a in data.assets for i in a.items}
    assert by_code["U-01"].startswith("root 원격 접속 차단") and by_code["U-02"] == ""
    assert db.execute(
        "select final_status::text, calculated_risk_score from inspection_item_results "
        "where id = %s",
        (ws.vulnerable[0],),
    ).fetchone() == ("vulnerable", 9)


def test_worker_records_failure_reason(db: psycopg.Connection, ws: Ws) -> None:
    _enable(db, ws)
    with as_role(db, "authenticated", ws.operator):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[0],))

    def broken(_settings: LlmSettings) -> _FakeProvider:
        raise LlmError("워커에 상용 LLM 키(COMMERCIAL_LLM_API_KEY)가 설정되지 않았습니다")

    claimed = claim_next_summary(db)
    assert claimed is not None
    assert generate_summary(db, claimed, broken).status == "failed"
    # 요청 뒤 판정이 양호로 바뀌면 만들지 않는다
    with as_role(db, "authenticated", ws.operator):
        db.execute("select public.request_remediation_summary(%s)", (ws.vulnerable[1],))
    db.execute(
        "update inspection_item_results set final_status = 'good' where id = %s",
        (ws.vulnerable[1],),
    )
    claimed = claim_next_summary(db)
    assert claimed is not None
    assert generate_summary(db, claimed, broken).status == "failed"
    rows = db.execute(
        "select error_message from remediation_summaries order by requested_at"
    ).fetchall()
    assert [r[0] for r in rows] == [
        "워커에 상용 LLM 키(COMMERCIAL_LLM_API_KEY)가 설정되지 않았습니다",
        "취약 항목이 아니어서 만들지 않았습니다(판정이 바뀜)",
    ]
