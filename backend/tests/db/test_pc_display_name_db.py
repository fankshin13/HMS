"""PC 표시 이름: 자산번호가 있는 PC 는 화면·보고서·알림에 자산번호로, 그 밖은 호스트명으로."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, _one, as_role


@dataclass(frozen=True)
class Ctx:
    tenant: uuid.UUID
    owner: uuid.UUID
    run: uuid.UUID
    pc: uuid.UUID
    pc_no_asset_no: uuid.UUID
    server: uuid.UUID


def _asset(
    db: psycopg.Connection, tenant: uuid.UUID, host: str, os_type: str, asset_no: str | None
) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, asset_no, registered_at) "
        "values (%s, %s, %s, %s, now()) returning id",
        (tenant, host, os_type, asset_no),
    )


@pytest.fixture
def ctx(db: psycopg.Connection) -> Ctx:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    owner = _member(db, tenant, "owner")
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) "
        "values (%s, 'PC 진단', 'completed') returning id",
        (tenant,),
    )
    pc = _asset(db, tenant, "홍길동-PC", "windows_pc", "IT-0001")
    bare = _asset(db, tenant, "OLD-PC", "windows_pc", None)
    server = _asset(db, tenant, "web-01", "linux", "SV-0001")
    for asset, code in ((pc, "PC-01"), (bare, "PC-01"), (server, "U-01")):
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, 'vulnerable', 'vulnerable', 18)",
            (tenant, run, asset, code),
        )
    db.execute("select private.sync_remediation(%s)", (run,))
    return Ctx(tenant, owner, run, pc, bare, server)


def test_display_name_rule(db: psycopg.Connection, ctx: Ctx) -> None:
    names: dict[uuid.UUID, str] = dict(
        db.execute(
            "select a.id, public.asset_display_name(a) from assets a where a.tenant_id = %s",
            (ctx.tenant,),
        ).fetchall()
    )
    assert names == {ctx.pc: "IT-0001", ctx.pc_no_asset_no: "OLD-PC", ctx.server: "web-01"}


def test_screens_use_display_name(db: psycopg.Connection, ctx: Ctx) -> None:
    with as_role(db, "authenticated", ctx.owner):
        overview = {
            r[0]: r[1]
            for r in db.execute(
                "select asset_id, hostname from public.get_asset_overview(%s)", (ctx.tenant,)
            ).fetchall()
        }
        schedule = {
            r[0]: r[1]
            for r in db.execute(
                "select asset_id, hostname from public.get_assessment_schedule(%s)", (ctx.tenant,)
            ).fetchall()
        }
        pc_row = db.execute(
            "select public.get_pc_overview(%s, %s, null, null)",
            (ctx.tenant, datetime.now(UTC) - timedelta(days=90)),
        ).fetchone()
        dashboard: Any = _one(db, "select public.get_dashboard_summary(%s)", (ctx.tenant,))
    assert overview[ctx.pc] == "IT-0001" and overview[ctx.server] == "web-01"
    assert schedule[ctx.pc] == "IT-0001"
    assert pc_row is not None
    assert {t["hostname"] for t in pc_row[0]["top"]} == {"IT-0001", "OLD-PC"}
    hosts = {a["hostname"] for a in dashboard["top_assets"]}
    assert "IT-0001" in hosts and "홍길동-PC" not in hosts


def test_rest_computed_column_and_task_label(db: psycopg.Connection, ctx: Ctx) -> None:
    # PostgREST 의 assets(hostname:asset_display_name) 은 이 함수 호출과 같다
    with as_role(db, "authenticated", ctx.owner):
        shown = db.execute(
            "select public.asset_display_name(a) from assets a where a.id = %s", (ctx.pc,)
        ).fetchone()
    assert shown == ("IT-0001",)
    task = _new_id(
        db,
        "select id from remediation_tasks where asset_id = %s and item_code = 'PC-01'",
        (ctx.pc,),
    )
    label = str(_one(db, "select private.remediation_task_label(%s)", (task,)))
    assert label.startswith("IT-0001 / PC-01") and "홍길동" not in label


def test_asset_overview_skips_deleted_runs(db: psycopg.Connection, ctx: Ctx) -> None:
    newer = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at) "
        "values (%s, 'PC 재진단', 'completed', now() + interval '1 minute') returning id",
        (ctx.tenant,),
    )
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
        "item_code, auto_status, final_status, calculated_risk_score) "
        "values (%s, %s, %s, 'PC-01', 'good', 'good', 0)",
        (ctx.tenant, newer, ctx.pc),
    )
    query = (
        "select latest_run_id, vulnerable from public.get_asset_overview(%s) where asset_id = %s"
    )
    with as_role(db, "authenticated", ctx.owner):
        assert db.execute(query, (ctx.tenant, ctx.pc)).fetchone() == (newer, 0)
    db.execute("update assessment_runs set deleted_at = now() where id = %s", (newer,))
    with as_role(db, "authenticated", ctx.owner):
        assert db.execute(query, (ctx.tenant, ctx.pc)).fetchone() == (ctx.run, 1)
