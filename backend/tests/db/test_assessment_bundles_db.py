"""진단 묶음: 저장·삭제 RPC, 서버별 최신 결과, 비교·ISMS-P·보고서 요청, 권한."""

import uuid
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _count, _member, _new_id, _one, as_role, expect_error


@dataclass(frozen=True)
class Workspace:
    tenant: uuid.UUID
    owner: uuid.UUID
    operator: uuid.UUID
    viewer: uuid.UUID
    other_owner: uuid.UUID
    other_run: uuid.UUID
    dec1: uuid.UUID
    dec3: uuid.UUID
    nov: uuid.UUID


def _asset(db: psycopg.Connection, tenant: uuid.UUID, hostname: str) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, %s, 'linux') "
        "on conflict (tenant_id, hostname) where os_type <> 'webapp' "
        "do update set os_type = excluded.os_type returning id",
        (tenant, hostname),
    )


def _run(
    db: psycopg.Connection,
    tenant: uuid.UUID,
    created: str,
    results: dict[str, dict[str, str]],
    status: str = "completed",
) -> uuid.UUID:
    """results: {호스트: {항목: 판정}}"""
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at, completed_at) "
        "values (%s, '담당자 진단', %s, %s, %s) returning id",
        (tenant, status, created, created),
    )
    for hostname, items in results.items():
        asset = _asset(db, tenant, hostname)
        for code, result in items.items():
            db.execute(
                "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
                "item_code, auto_status, final_status, calculated_risk_score) "
                "values (%s, %s, %s, %s, %s, %s, %s)",
                (tenant, run, asset, code, result, result, 9 if result == "vulnerable" else 0),
            )
    return run


@pytest.fixture
def ws(db: psycopg.Connection) -> Workspace:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    nov = _run(db, tenant, "2026-11-20 10:00+09", {"web-01": {"U-01": "vulnerable"}})
    dec1 = _run(
        db,
        tenant,
        "2026-12-01 10:00+09",
        {"web-01": {"U-01": "vulnerable", "U-02": "good"}, "db-01": {"U-01": "vulnerable"}},
    )
    dec3 = _run(db, tenant, "2026-12-03 10:00+09", {"web-01": {"U-01": "good", "U-02": "good"}})
    return Workspace(
        tenant=tenant,
        owner=_member(db, tenant, "owner"),
        operator=_member(db, tenant, "operator"),
        viewer=_member(db, tenant, "viewer"),
        other_owner=_member(db, other, "owner"),
        other_run=_run(db, other, "2026-12-02 10:00+09", {"x-01": {"U-01": "good"}}),
        dec1=dec1,
        dec3=dec3,
        nov=nov,
    )


def _save(
    db: psycopg.Connection,
    ws: Workspace,
    runs: list[uuid.UUID],
    bundle: uuid.UUID | None = None,
    start: str = "2026-12-01",
    end: str = "2026-12-31",
) -> uuid.UUID:
    return uuid.UUID(
        str(
            _one(
                db,
                "select public.save_assessment_bundle(%s, %s, %s, %s, %s, %s)",
                (ws.tenant, bundle, "2026년 12월 정기 진단", start, end, runs),
            )
        )
    )


def test_operator_creates_bundle_and_latest_result_wins(
    db: psycopg.Connection, ws: Workspace
) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
        picked = db.execute(
            "select a.hostname, i.item_code, i.final_status::text from public.bundle_results(%s) i "
            "join assets a on a.id = i.asset_id order by 1, 2",
            (bundle,),
        ).fetchall()
        overview = db.execute(
            "select run_count, total_assets, superseded_assets, total_checks, vulnerable_count "
            "from public.get_bundle_overview(%s)",
            (bundle,),
        ).fetchone()
    assert picked == [
        ("db-01", "U-01", "vulnerable"),
        ("web-01", "U-01", "good"),
        ("web-01", "U-02", "good"),
    ]
    assert overview == (2, 2, 1, 3, 1)


def test_compare_uses_each_servers_previous_run(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
        rows = db.execute(
            "select hostname, item_code, change, base_run_id from public.compare_bundle(%s) "
            "order by hostname, item_code",
            (bundle,),
        ).fetchall()
    # web-01: 묶음은 12/3 결과, 기준은 직전 12/1 차수 → U-01 개선
    # db-01: 묶음은 12/1 결과, 기준은 없음 → 새 취약
    assert rows == [
        ("db-01", "U-01", "new_vulnerable", None),
        ("web-01", "U-01", "improved", ws.dec1),
    ]


def test_isms_status_reads_bundle_results(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
    with as_role(db, "authenticated", ws.viewer):
        overall = db.execute(
            "select item_count, good_count, vulnerable_count from public.isms_bundle_status(%s) "
            "where control_code = '2.11.2'",
            (bundle,),
        ).fetchone()
    assert overall == (3, 2, 1)


@pytest.mark.parametrize("case", ["outside_period", "not_completed", "other_tenant"])
def test_only_completed_runs_in_period(db: psycopg.Connection, ws: Workspace, case: str) -> None:
    run = {
        "outside_period": ws.nov,
        "not_completed": _run(db, ws.tenant, "2026-12-05 10:00+09", {}, status="queued"),
        "other_tenant": ws.other_run,
    }[case]
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InvalidParameterValue):
        _save(db, ws, [ws.dec1, run])


def test_invalid_period_is_rejected(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator), expect_error(db, errors.InvalidParameterValue):
        _save(db, ws, [ws.dec1], start="2026-12-31", end="2026-12-01")


@pytest.mark.parametrize("actor", ["viewer", "other_owner"])
def test_viewers_and_outsiders_cannot_save(
    db: psycopg.Connection, ws: Workspace, actor: str
) -> None:
    with (
        as_role(db, "authenticated", getattr(ws, actor)),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        _save(db, ws, [ws.dec1])


def test_outsiders_see_nothing(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
    with as_role(db, "authenticated", ws.other_owner):
        assert _count(db, "select count(*) from assessment_bundles") == 0
        assert _count(db, "select count(*) from public.bundle_results(%s)", (bundle,)) == 0
        assert _count(db, "select count(*) from public.compare_bundle(%s)", (bundle,)) == 0


def test_update_replaces_runs_and_expires_reports(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
    db.execute(
        "insert into bundle_report_jobs (bundle_id, tenant_id, status) "
        "values (%s, %s, 'completed')",
        (bundle, ws.tenant),
    )
    db.execute(
        "insert into bundle_generated_reports (tenant_id, bundle_id, report_type, format, "
        "storage_path, file_size_bytes, expires_at) "
        "values (%s, %s, 'summary', 'pdf', %s, 10, now() + interval '1 day')",
        (ws.tenant, bundle, f"{ws.tenant}/bundles/{bundle}/summary.pdf"),
    )
    with as_role(db, "authenticated", ws.owner):
        assert _save(db, ws, [ws.dec3], bundle=bundle) == bundle
    runs = db.execute(
        "select run_id from assessment_bundle_runs where bundle_id = %s", (bundle,)
    ).fetchall()
    assert runs == [(ws.dec3,)]
    assert (
        _count(db, "select count(*) from bundle_report_jobs where bundle_id = %s", (bundle,)) == 0
    )
    assert (
        _count(
            db,
            "select count(*) from bundle_generated_reports where bundle_id = %s "
            "and expires_at > now()",
            (bundle,),
        )
        == 0
    )


def test_report_request_and_delete(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
        result = _one(db, "select public.request_bundle_report_generation(%s)", (bundle,))
        assert isinstance(result, dict) and result["status"] == "queued"
        # 생성 중에는 삭제할 수 없다
        with expect_error(db, errors.ObjectNotInPrerequisiteState):
            db.execute("select public.delete_assessment_bundle(%s)", (bundle,))
    with as_role(db, "authenticated", ws.viewer), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select public.request_bundle_report_generation(%s)", (bundle,))
    db.execute("update bundle_report_jobs set status = 'completed' where bundle_id = %s", (bundle,))
    with as_role(db, "authenticated", ws.operator):
        db.execute("select public.delete_assessment_bundle(%s)", (bundle,))
    assert _count(db, "select count(*) from assessment_bundles where id = %s", (bundle,)) == 0
    # 원래 차수는 그대로
    assert _count(db, "select count(*) from assessment_runs where id = %s", (ws.dec1,)) == 1


def test_completed_bundle_with_hwpx_files_is_not_regenerated(
    db: psycopg.Connection, ws: Workspace
) -> None:
    """4종 DOCX·PDF + 3종 HWPX(11개)가 남아 있으면 다시 생성하지 않는다(force 제외)."""
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
        db.execute("select public.request_bundle_report_generation(%s)", (bundle,))
    db.execute("update bundle_report_jobs set status = 'completed' where bundle_id = %s", (bundle,))
    files = [(t, f) for t in ("detailed", "summary", "risk_plan", "isms") for f in ("docx", "pdf")]
    files += [(t, "hwpx") for t in ("detailed", "summary", "risk_plan")]
    for report_type, fmt in files:
        db.execute(
            "insert into bundle_generated_reports (tenant_id, bundle_id, report_type, format, "
            "storage_path, file_size_bytes, expires_at) "
            "values (%s, %s, %s, %s, %s, 1, now() + interval '1 hour')",
            (
                ws.tenant,
                bundle,
                report_type,
                fmt,
                f"{ws.tenant}/bundles/{bundle}/{report_type}.{fmt}",
            ),
        )
    with as_role(db, "authenticated", ws.operator):
        again = _one(db, "select public.request_bundle_report_generation(%s)", (bundle,))
        forced = _one(db, "select public.request_bundle_report_generation(%s, true)", (bundle,))
    assert isinstance(again, dict) and (again["status"], again["dispatched"]) == (
        "completed",
        False,
    )
    assert isinstance(forced, dict) and forced["dispatched"] is True


def test_anon_cannot_execute(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "anon"), expect_error(db, errors.InsufficientPrivilege):
        db.execute("select public.bundle_results(%s)", (uuid.uuid4(),))


def test_bundle_assets_lists_each_server_once_with_source_run(
    db: psycopg.Connection, ws: Workspace
) -> None:
    with as_role(db, "authenticated", ws.viewer):
        assert _count(db, "select count(*) from public.bundle_assets(%s)", (uuid.uuid4(),)) == 0
    with as_role(db, "authenticated", ws.operator):
        bundle = _save(db, ws, [ws.dec1, ws.dec3])
    with as_role(db, "authenticated", ws.viewer):
        rows = db.execute(
            "select hostname, run_id from public.bundle_assets(%s) order by hostname", (bundle,)
        ).fetchall()
    assert rows == [("db-01", ws.dec1), ("web-01", ws.dec3)]
    with as_role(db, "authenticated", ws.other_owner):
        assert _count(db, "select count(*) from public.bundle_assets(%s)", (bundle,)) == 0


def test_bundle_report_download_is_logged_by_tenant(db: psycopg.Connection, ws: Workspace) -> None:
    with as_role(db, "authenticated", ws.viewer):
        logged = _one(
            db,
            "select public.record_access_event('report_download', %s, null, %s)",
            (ws.tenant, "진단 묶음 결과 보고서"),
        )
    assert logged == 1
    row = db.execute(
        "select tenant_id, run_id, detail from access_logs "
        "where event = 'report_download' and tenant_id = %s",
        (ws.tenant,),
    ).fetchone()
    assert row == (ws.tenant, None, "진단 묶음 결과 보고서")
    # 다른 회사 이름으로는 남길 수 없다
    with (
        as_role(db, "authenticated", ws.other_owner),
        expect_error(db, errors.InsufficientPrivilege),
    ):
        db.execute(
            "select public.record_access_event('report_download', %s, null, 'x')", (ws.tenant,)
        )
    # 차수 다운로드 기록은 예전처럼 차수의 회사로
    with as_role(db, "authenticated", ws.owner):
        assert (
            _one(
                db,
                "select public.record_access_event('report_download', null, %s, 'run')",
                (ws.dec1,),
            )
            == 1
        )
