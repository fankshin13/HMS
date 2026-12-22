"""요금제·자산 티어(소유자 저장, 한도 트리거)와 하이브리드 컨설턴트 리뷰(보고서 게이트)."""

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error

SAVE = "select public.save_billing_plan(%s, %s, %s)"
GET_REVIEW = "select public.get_consultant_review(%s)"
COMPLETE = "select public.complete_consultant_review(%s, %s)"
REQUEST_REPORT = "select public.request_report_generation(%s, %s)"
SHA = "a" * 64


@dataclass(frozen=True)
class Ws:
    tenant: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    outsider: uuid.UUID
    other_tenant: uuid.UUID


@pytest.fixture
def ws(db: psycopg.Connection) -> Ws:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    return Ws(
        tenant=tenant,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        outsider=_member(db, other, "owner"),
        other_tenant=other,
    )


def _save(db: psycopg.Connection, ws: Ws, plan: str, tier: str) -> dict[str, object]:
    with as_role(db, "authenticated", ws.owner):
        value = _one(db, SAVE, (ws.tenant, plan, tier))
    assert isinstance(value, dict)
    return value


def _logs(tenant: uuid.UUID, run: uuid.UUID, count: int, start: int = 0) -> str:
    return json.dumps(
        [
            {
                "file_name": f"srv-{i:03d}.txt",
                "file_size_bytes": 100,
                "storage_path": f"{tenant}/{run}/srv-{i:03d}.txt",
                "parse_status": "success",
                "quarantined_error_lines": 0,
                "hostname": f"srv-{i:03d}",
                "os_type": "linux",
            }
            for i in range(start, start + count)
        ]
    )


def _upload(db: psycopg.Connection, ws: Ws, count: int) -> uuid.UUID:
    run = uuid.uuid4()
    with as_role(db, "authenticated", ws.operator):
        db.execute(
            "select public.register_assessment_upload(%s, %s, %s, %s, %s::jsonb, true)",
            (run, ws.tenant, "정기 진단", SHA, _logs(ws.tenant, run, count)),
        )
    return run


def _review(db: psycopg.Connection, run: uuid.UUID) -> str:
    return str(
        _one(
            db,
            "select review_status from assessment_consultant_reviews where assessment_run_id = %s",
            (run,),
        )
    )


# --- 요금제 저장·조회 ---------------------------------------------------------


def test_new_workspace_starts_per_case_100(db: psycopg.Connection, ws: Ws) -> None:
    row = db.execute(
        "select plan_type, asset_tier, max_assets_limit from workspace_billing_plans "
        "where tenant_id = %s",
        (ws.tenant,),
    ).fetchone()
    assert row == ("per_case", "tier_100", 100)


def test_owner_saves_and_limit_is_mapped_by_server(db: psycopg.Connection, ws: Ws) -> None:
    saved = _save(db, ws, "hybrid", "tier_50")
    assert (saved["plan_type"], saved["asset_tier"], saved["max_assets_limit"]) == (
        "hybrid",
        "tier_50",
        50,
    )
    saved = _save(db, ws, "annual_subscription", "enterprise")
    assert saved["max_assets_limit"] is None
    # 변경 2번 → 설정 변경 기록 2줄, 같은 값 재저장은 기록 없이 멱등
    _save(db, ws, "annual_subscription", "enterprise")
    assert (
        _count(
            db,
            "select count(*) from config_change_logs "
            "where tenant_id = %s and target = 'billing_plan'",
            (ws.tenant,),
        )
        == 2
    )
    detail = _one(
        db,
        "select private.config_change_detail(target, action, before_value, after_value) "
        "from config_change_logs "
        "where tenant_id = %s and target = 'billing_plan' order by created_at limit 1",
        (ws.tenant,),
    )
    assert detail == "요금제 건당 과금→하이브리드, 자산 티어 100대→50대"


@pytest.mark.parametrize("who", ["operator", "viewer", "outsider"])
def test_only_owner_can_save(db: psycopg.Connection, ws: Ws, who: str) -> None:
    user = getattr(ws, who)
    with as_role(db, "authenticated", user), expect_error(db, errors.InsufficientPrivilege):
        db.execute(SAVE, (ws.tenant, "hybrid", "tier_50"))
    assert (
        _one(db, "select plan_type from workspace_billing_plans where tenant_id = %s", (ws.tenant,))
        == "per_case"
    )


def test_invalid_values_rejected(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.owner):
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SAVE, (ws.tenant, "free", "tier_50"))
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SAVE, (ws.tenant, "hybrid", "tier_1000"))


def test_rls_members_read_own_plan_only(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.viewer):
        assert _count(db, "select count(*) from workspace_billing_plans") == 1
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute(
                "update workspace_billing_plans "
                "set asset_tier = 'enterprise', max_assets_limit = null"
            )
    with as_role(db, "authenticated", ws.outsider):
        assert (
            _count(
                db,
                "select count(*) from workspace_billing_plans where tenant_id = %s",
                (ws.tenant,),
            )
            == 0
        )
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select count(*) from workspace_billing_plans")


# --- 자산 티어 한도 -----------------------------------------------------------


def test_tier_limit_boundary_on_upload(db: psycopg.Connection, ws: Ws) -> None:
    _save(db, ws, "per_case", "tier_50")
    _upload(db, ws, 49)
    _upload(db, ws, 50)
    run = uuid.uuid4()
    with (
        as_role(db, "authenticated", ws.operator),
        pytest.raises(psycopg.Error) as caught,
        db.transaction(),
    ):
        db.execute(
            "select public.register_assessment_upload(%s, %s, %s, %s, %s::jsonb, true)",
            (run, ws.tenant, "정기 진단", SHA, _logs(ws.tenant, run, 51)),
        )
    assert caught.value.sqlstate == "HMT01"
    detail = json.loads(str(caught.value.diag.message_detail))
    assert detail == {"asset_tier": "tier_50", "max_assets_limit": 50, "requested_assets": 51}
    # 업로드 전체가 되돌려져 차수가 남지 않는다
    assert _count(db, "select count(*) from assessment_runs where id = %s", (run,)) == 0


@pytest.mark.parametrize(("tier", "limit"), [("tier_150", 150), ("tier_200", 200)])
def test_tier_150_and_200_limits(db: psycopg.Connection, ws: Ws, tier: str, limit: int) -> None:
    saved = _save(db, ws, "annual_subscription", tier)
    assert (saved["asset_tier"], saved["max_assets_limit"]) == (tier, limit)
    _upload(db, ws, limit)
    run = uuid.uuid4()
    with (
        as_role(db, "authenticated", ws.operator),
        pytest.raises(psycopg.Error) as caught,
        db.transaction(),
    ):
        db.execute(
            "select public.register_assessment_upload(%s, %s, %s, %s, %s::jsonb, true)",
            (run, ws.tenant, "정기 진단", SHA, _logs(ws.tenant, run, limit + 1)),
        )
    assert caught.value.sqlstate == "HMT01"
    detail = json.loads(str(caught.value.diag.message_detail))
    assert detail == {"asset_tier": tier, "max_assets_limit": limit, "requested_assets": limit + 1}


def test_tier_change_log_names_new_tiers(db: psycopg.Connection, ws: Ws) -> None:
    _save(db, ws, "per_case", "tier_150")
    _save(db, ws, "per_case", "tier_200")
    rows = db.execute(
        "select private.config_change_detail(target, action, before_value, after_value) "
        "from config_change_logs "
        "where tenant_id = %s and target = 'billing_plan'",
        (ws.tenant,),
    ).fetchall()
    # 한 트랜잭션 안이라 created_at 이 같으므로 순서 없이 비교한다
    assert sorted(r[0] for r in rows) == ["자산 티어 100대→150대", "자산 티어 150대→200대"]


def test_tier_limit_must_match_new_tiers(db: psycopg.Connection, ws: Ws) -> None:
    with expect_error(db, errors.CheckViolation):
        db.execute(
            "update workspace_billing_plans set asset_tier = 'tier_150', max_assets_limit = 200 "
            "where tenant_id = %s",
            (ws.tenant,),
        )


def test_enterprise_has_no_limit(db: psycopg.Connection, ws: Ws) -> None:
    _save(db, ws, "annual_subscription", "enterprise")
    run = _upload(db, ws, 120)
    assert _one(db, "select total_assets from assessment_runs where id = %s", (run,)) == 120


def test_append_upload_counts_cumulative_assets(db: psycopg.Connection, ws: Ws) -> None:
    _save(db, ws, "per_case", "tier_50")
    run = _upload(db, ws, 40)
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    with (
        as_role(db, "authenticated", ws.operator),
        pytest.raises(psycopg.Error) as caught,
        db.transaction(),
    ):
        db.execute(
            "select public.append_assessment_upload(%s, %s, %s, %s::jsonb)",
            (run, ws.tenant, "b" * 64, _logs(ws.tenant, run, 11, start=40)),
        )
    assert caught.value.sqlstate == "HMT01"
    assert _one(db, "select total_assets from assessment_runs where id = %s", (run,)) == 40


def test_lowering_tier_does_not_touch_existing_runs(db: psycopg.Connection, ws: Ws) -> None:
    run = _upload(db, ws, 80)
    _save(db, ws, "per_case", "tier_50")
    # 줄어드는 변경(합치기 등)은 검사하지 않는다
    db.execute("update assessment_runs set total_assets = 70 where id = %s", (run,))
    assert _one(db, "select total_assets from assessment_runs where id = %s", (run,)) == 70


# --- 하이브리드 컨설턴트 리뷰 -------------------------------------------------


def test_review_state_follows_plan_at_creation(db: psycopg.Connection, ws: Ws) -> None:
    normal = _upload(db, ws, 3)
    assert _review(db, normal) == "not_required"
    _save(db, ws, "hybrid", "tier_100")
    hybrid = _upload(db, ws, 3)
    assert _review(db, hybrid) == "pending"
    # 요금제를 다시 바꿔도 이미 만든 차수의 상태는 유지
    _save(db, ws, "per_case", "tier_100")
    assert _review(db, hybrid) == "pending"


def _completed_hybrid_run(db: psycopg.Connection, ws: Ws) -> uuid.UUID:
    _save(db, ws, "hybrid", "tier_100")
    run = _upload(db, ws, 2)
    db.execute("update assessment_runs set status = 'completed' where id = %s", (run,))
    return run


def test_pending_review_blocks_report_generation(db: psycopg.Connection, ws: Ws) -> None:
    run = _completed_hybrid_run(db, ws)
    with (
        as_role(db, "authenticated", ws.operator),
        pytest.raises(psycopg.Error) as caught,
        db.transaction(),
    ):
        db.execute(REQUEST_REPORT, (run, False))
    assert caught.value.sqlstate == "HMT02"
    assert _count(db, "select count(*) from report_jobs where assessment_run_id = %s", (run,)) == 0

    with as_role(db, "authenticated", ws.operator):
        done = _one(db, COMPLETE, (run, "주요 취약 항목 판정 검토 완료"))
    assert isinstance(done, dict)
    assert done["review_status"] == "completed"
    assert done["reviewer_name"] == "operator 사용자"
    assert done["review_note"] == "주요 취약 항목 판정 검토 완료"
    assert done["reviewed_at"] is not None

    with as_role(db, "authenticated", ws.operator):
        db.execute(REQUEST_REPORT, (run, False))
    assert _count(db, "select count(*) from report_jobs where assessment_run_id = %s", (run,)) == 1


def test_complete_is_idempotent_and_keeps_first_result(db: psycopg.Connection, ws: Ws) -> None:
    run = _completed_hybrid_run(db, ws)
    with as_role(db, "authenticated", ws.operator):
        first = _one(db, COMPLETE, (run, "1차"))
    with as_role(db, "authenticated", ws.owner):
        second = _one(db, COMPLETE, (run, "덮어쓰기 시도"))
    assert isinstance(first, dict) and isinstance(second, dict)
    assert second["review_note"] == "1차"
    assert second["reviewer_name"] == "operator 사용자"
    assert second["reviewed_at"] == first["reviewed_at"]


def test_complete_on_non_hybrid_run_conflicts(db: psycopg.Connection, ws: Ws) -> None:
    run = _upload(db, ws, 2)
    with (
        as_role(db, "authenticated", ws.owner),
        pytest.raises(psycopg.Error) as caught,
        db.transaction(),
    ):
        db.execute(COMPLETE, (run, None))
    assert caught.value.sqlstate == "HMT03"


@pytest.mark.parametrize("who", ["viewer", "outsider"])
def test_viewer_and_outsider_cannot_complete(db: psycopg.Connection, ws: Ws, who: str) -> None:
    run = _completed_hybrid_run(db, ws)
    with (
        as_role(db, "authenticated", getattr(ws, who)),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(COMPLETE, (run, None))
    assert _review(db, run) == "pending"


def test_review_read_access(db: psycopg.Connection, ws: Ws) -> None:
    run = _completed_hybrid_run(db, ws)
    with as_role(db, "authenticated", ws.viewer):
        value = _one(db, GET_REVIEW, (run,))
        assert isinstance(value, dict)
        assert (value["plan_type"], value["review_status"]) == ("hybrid", "pending")
        assert _count(db, "select count(*) from assessment_consultant_reviews") == 1
    with as_role(db, "authenticated", ws.outsider):
        with expect_error(db, errors.InsufficientPrivilege):
            db.execute(GET_REVIEW, (run,))
        assert _count(db, "select count(*) from assessment_consultant_reviews") == 0
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        db.execute(GET_REVIEW, (run,))


def test_long_note_rejected(db: psycopg.Connection, ws: Ws) -> None:
    run = _completed_hybrid_run(db, ws)
    with as_role(db, "authenticated", ws.owner), expect_error(db, errors.InvalidParameterValue):
        db.execute(COMPLETE, (run, "가" * 2001))


# --- 동시성: 행 잠금(FOR UPDATE)으로 순서대로 처리 ---------------------------


@pytest.fixture
def committed(database_url: str) -> Iterator[tuple[psycopg.Connection, Ws, uuid.UUID]]:
    """두 연결이 함께 보도록 커밋된 워크스페이스(하이브리드)와 리뷰 대기 차수. 끝나면 지운다.

    설정 변경 기록은 지울 수 없으므로(append-only) 여기서는 기록을 남기지 않는다.
    """
    with psycopg.connect(database_url, autocommit=True) as setup:
        tenant = _new_id(setup, "insert into tenants (name) values ('동시성') returning id")
        other = _new_id(setup, "insert into tenants (name) values ('다른 회사') returning id")
        try:
            ws = Ws(
                tenant=tenant,
                owner=_member(setup, tenant, "owner"),
                operator=_member(setup, tenant, "operator"),
                viewer=_member(setup, tenant, "viewer"),
                outsider=_member(setup, other, "owner"),
                other_tenant=other,
            )
            setup.execute(
                "update workspace_billing_plans set plan_type = 'hybrid' where tenant_id = %s",
                (tenant,),
            )
            run = _new_id(
                setup,
                "insert into assessment_runs (tenant_id, title, status) "
                "values (%s, '진단', 'completed') returning id",
                (tenant,),
            )
            yield setup, ws, run
        finally:
            setup.execute("delete from tenants where id in (%s, %s)", (tenant, other))


def test_concurrent_review_completion_is_serialized(
    database_url: str, committed: tuple[psycopg.Connection, Ws, uuid.UUID]
) -> None:
    _, ws, run = committed
    with psycopg.connect(database_url) as first, psycopg.connect(database_url) as second:
        with as_role(first, "authenticated", ws.owner):
            first.execute(COMPLETE, (run, "먼저"))
            # 첫 트랜잭션이 끝나기 전에는 두 번째 요청이 같은 행을 잡지 못한다
            second.execute("set lock_timeout = '200ms'")
            with (
                as_role(second, "authenticated", ws.operator),
                expect_error(second, errors.LockNotAvailable),
            ):
                second.execute(COMPLETE, (run, "나중"))
            second.rollback()
        first.commit()
        with as_role(second, "authenticated", ws.operator):
            value = _one(second, COMPLETE, (run, "나중"))
        second.commit()
    assert isinstance(value, dict)
    assert value["review_note"] == "먼저"
    assert value["reviewer_name"] == "owner 사용자"


def test_concurrent_plan_saves_are_serialized(
    database_url: str, committed: tuple[psycopg.Connection, Ws, uuid.UUID]
) -> None:
    _, ws, _ = committed
    with psycopg.connect(database_url) as first, psycopg.connect(database_url) as second:
        with as_role(first, "authenticated", ws.owner):
            first.execute(SAVE, (ws.tenant, "per_case", "tier_50"))
            second.execute("set lock_timeout = '200ms'")
            with (
                as_role(second, "authenticated", ws.owner),
                expect_error(second, errors.LockNotAvailable),
            ):
                second.execute(SAVE, (ws.tenant, "annual_subscription", "tier_300"))
            second.rollback()
        first.rollback()
        # 앞 트랜잭션이 끝나면 다음 저장은 바로 진행된다(기록을 남기지 않도록 되돌림)
        with as_role(second, "authenticated", ws.owner):
            saved = _one(second, SAVE, (ws.tenant, "annual_subscription", "tier_300"))
        second.rollback()
    assert isinstance(saved, dict)
    assert saved["max_assets_limit"] == 300
