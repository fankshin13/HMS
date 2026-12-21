"""진단 묶음 보고서: 서버마다 가장 나중 차수 결과로 4종 보고서를 만든다(실제 로컬 DB)."""

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import psycopg
import pytest

from modules.worker.reports import (
    claim_next_report_job,
    generate_reports,
    load_report_data,
    purge_expired,
)
from modules.worker.tasks import run_assessment_parsing
from tests.db.test_report_worker import NOW, MemoryStore
from tests.db.test_worker import HARDENED, UBUNTU, WINDOWS, MemorySource


@pytest.fixture
def conn(database_url: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(database_url, autocommit=True) as connection:
        yield connection


@dataclass
class Bundle:
    tenant: uuid.UUID
    bundle: uuid.UUID
    older: uuid.UUID
    newer: uuid.UUID


def _run(
    conn: psycopg.Connection,
    tenant: uuid.UUID,
    created: str,
    logs: list[tuple[str, str, str]],
) -> uuid.UUID:
    row = conn.execute(
        "insert into assessment_runs (tenant_id, title, created_at) values (%s, %s, %s) "
        "returning id",
        (tenant, f"담당자 진단 {created[:10]}", created),
    ).fetchone()
    assert row
    run = uuid.UUID(str(row[0]))
    files: dict[str, str] = {}
    for index, (hostname, os_type, text) in enumerate(logs):
        path = f"{tenant}/{run}/{index:03d}.txt"
        files[path] = text
        asset = conn.execute(
            "insert into assets (tenant_id, hostname, os_type) values (%s, %s, %s) "
            "on conflict (tenant_id, hostname) where os_type <> 'webapp' "
            "do update set os_type = excluded.os_type "
            "returning id",
            (tenant, hostname, os_type),
        ).fetchone()
        assert asset
        conn.execute(
            "insert into diagnostic_logs (tenant_id, assessment_run_id, asset_id, file_name, "
            "file_size_bytes, storage_path, parse_status) "
            "values (%s, %s, %s, %s, 1, %s, 'success')",
            (tenant, run, asset[0], f"{index:03d}.txt", path),
        )
    run_assessment_parsing(conn, run, tenant, MemorySource(files))
    return run


def make_bundle(conn: psycopg.Connection) -> Bundle:
    tenant_row = conn.execute(
        "insert into tenants (name) values ('묶음 테스트') returning id"
    ).fetchone()
    assert tenant_row
    tenant = uuid.UUID(str(tenant_row[0]))
    older = _run(
        conn,
        tenant,
        "2026-12-01 10:00+09",
        [("app-01", "linux", UBUNTU), ("WIN-01", "windows", WINDOWS)],
    )
    newer = _run(conn, tenant, "2026-12-03 10:00+09", [("app-01", "linux", HARDENED)])
    bundle_row = conn.execute(
        "insert into assessment_bundles (tenant_id, title, period_start, period_end) "
        "values (%s, '2026년 12월 정기 진단', '2026-12-01', '2026-12-31') returning id",
        (tenant,),
    ).fetchone()
    assert bundle_row
    bundle = uuid.UUID(str(bundle_row[0]))
    for run in (older, newer):
        conn.execute(
            "insert into assessment_bundle_runs (bundle_id, run_id, tenant_id) values (%s, %s, %s)",
            (bundle, run, tenant),
        )
    return Bundle(tenant, bundle, older, newer)


def test_bundle_uses_latest_result_per_server(conn: psycopg.Connection) -> None:
    b = make_bundle(conn)
    picked = conn.execute(
        "select a.hostname, i.assessment_run_id, count(*) from public.bundle_results(%s) i "
        "join assets a on a.id = i.asset_id group by 1, 2 order by 1",
        (b.bundle,),
    ).fetchall()
    assert [(h, r) for h, r, _ in picked] == [("WIN-01", b.older), ("app-01", b.newer)]

    data = load_report_data(conn, b.bundle, b.tenant, NOW, "bundle")
    assert data.run_title == "2026년 12월 정기 진단"
    assert sorted(a.hostname for a in data.assets) == ["WIN-01", "app-01"]
    # app-01 은 이전(older) 차수와 비교된다
    assert data.comparison is not None
    assert data.comparison.base_title == "서버별 직전 진단 차수 1개"
    assert any(row.hostname == "app-01" for row in data.comparison.rows)
    # WIN-01 은 직전 차수가 없어 취약 항목이 모두 '새 취약'
    assert all(
        row.change == "new_vulnerable" for row in data.comparison.rows if row.hostname == "WIN-01"
    )
    assert data.isms is not None and data.isms.controls


def test_bundle_overview_counts(conn: psycopg.Connection) -> None:
    b = make_bundle(conn)
    row = conn.execute(
        "select run_count, total_assets, superseded_assets, total_checks from "
        "public.get_bundle_overview(%s)",
        (b.bundle,),
    ).fetchone()
    windows = conn.execute(
        "select count(*) from inspection_item_results i join assets a on a.id = i.asset_id "
        "where i.assessment_run_id = %s and a.hostname = 'WIN-01'",
        (b.older,),
    ).fetchone()
    linux = conn.execute(
        "select count(*) from inspection_item_results where assessment_run_id = %s", (b.newer,)
    ).fetchone()
    assert row is not None and windows is not None and linux is not None
    assert row == (2, 2, 1, windows[0] + linux[0])


def test_bundle_report_job_writes_docx_pdf_and_hwpx_files(conn: psycopg.Connection) -> None:
    b = make_bundle(conn)
    conn.execute(
        "insert into bundle_report_jobs (bundle_id, tenant_id) values (%s, %s)",
        (b.bundle, b.tenant),
    )
    assert claim_next_report_job(conn, "bundle") == (b.bundle, b.tenant)
    store = MemoryStore()
    summary = generate_reports(
        conn, b.bundle, b.tenant, store, now=NOW, parallel=False, kind="bundle"
    )
    assert summary.status == "completed" and summary.files == 11  # 4종 × 2 + HWPX 3종
    assert all(path.startswith(f"{b.tenant}/bundles/{b.bundle}/") for path in store.objects)
    status = conn.execute(
        "select status::text from bundle_report_jobs where bundle_id = %s", (b.bundle,)
    ).fetchone()
    assert status == ("completed",)
    count = conn.execute(
        "select count(*) from bundle_generated_reports where bundle_id = %s", (b.bundle,)
    ).fetchone()
    assert count == (11,)

    # 만료되면 파일·기록·작업을 정리한다
    conn.execute(
        "update bundle_generated_reports set expires_at = now() - interval '1 minute' "
        "where bundle_id = %s",
        (b.bundle,),
    )
    purge_expired(conn, store, MemoryStore())
    assert not store.objects
    left = conn.execute(
        "select count(*) from bundle_report_jobs where bundle_id = %s", (b.bundle,)
    ).fetchone()
    assert left == (0,)
