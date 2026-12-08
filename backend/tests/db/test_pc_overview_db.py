"""PC 현황판 집계: 최신 결과만, 항목별 취약 PC 수, 부서별 양호율, 미제출, 상위 목록, 열람 제한."""

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role

Ctx = tuple[uuid.UUID, uuid.UUID, uuid.UUID, dict[str, uuid.UUID]]


def _asset(
    db: psycopg.Connection, tenant: uuid.UUID, host: str, dept: str | None, reg: bool
) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type, department, registered_at) "
        "values (%s, %s, 'windows_pc', %s, case when %s then now() end) returning id",
        (tenant, host, dept, reg),
    )


def _run(db: psycopg.Connection, tenant: uuid.UUID, days_ago: int) -> uuid.UUID:
    return _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status, created_at) "
        "values (%s, 'PC 진단', 'completed', now() - make_interval(days => %s)) returning id",
        (tenant, days_ago),
    )


def _results(
    db: psycopg.Connection, tenant: uuid.UUID, run: uuid.UUID, asset: uuid.UUID, vulns: set[str]
) -> None:
    for n in range(1, 19):
        code = f"PC-{n:02d}"
        status = "vulnerable" if code in vulns else "good"
        db.execute(
            "insert into inspection_item_results "
            "(tenant_id, assessment_run_id, asset_id, item_code, "
            "auto_status, final_status, calculated_risk_score) values (%s, %s, %s, %s, %s, %s, %s)",
            (tenant, run, asset, code, status, status, 18 if status == "vulnerable" else 0),
        )


@pytest.fixture
def ctx(db: psycopg.Connection) -> Ctx:
    tenant = _new_id(db, "insert into tenants (name) values ('HMS R&D센터') returning id")
    owner = _member(db, tenant, "owner")
    viewer = _member(db, tenant, "viewer")
    a = {
        "pc1": _asset(db, tenant, "PC1", "정보보호팀", True),
        "pc2": _asset(db, tenant, "PC2", "정보보호팀", True),
        "pc3": _asset(db, tenant, "PC3", "영업팀", True),
        "pc4": _asset(db, tenant, "PC4", None, False),
    }
    db.execute(
        "insert into asset_contacts (asset_id, tenant_id, user_name) values (%s, %s, '홍길동')",
        (a["pc3"], tenant),
    )
    old, new = _run(db, tenant, 200), _run(db, tenant, 5)
    _results(db, tenant, old, a["pc1"], {"PC-01", "PC-02", "PC-03"})
    _results(db, tenant, new, a["pc1"], {"PC-06"})
    _results(db, tenant, new, a["pc2"], set())
    _results(db, tenant, new, a["pc4"], {"PC-06", "PC-16"})
    # 다른 OS 자산은 집계하지 않는다
    srv = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) "
        "values (%s, 'srv', 'linux') returning id",
        (tenant,),
    )
    db.execute(
        "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, item_code, "
        "auto_status, final_status) values (%s, %s, %s, 'U-01', 'vulnerable', 'vulnerable')",
        (tenant, new, srv),
    )
    return tenant, owner, viewer, a


def _overview(
    db: psycopg.Connection,
    tenant: uuid.UUID,
    days: int = 90,
    dept: str | None = None,
    item: str | None = None,
) -> dict[str, Any]:
    row = db.execute(
        "select public.get_pc_overview(%s, %s, %s, %s)",
        (tenant, datetime.now(UTC) - timedelta(days=days), dept, item),
    ).fetchone()
    assert row is not None
    result: dict[str, Any] = row[0]
    return result


def test_overview_uses_latest_results(db: psycopg.Connection, ctx: Ctx) -> None:
    tenant, owner, _, _ = ctx
    with as_role(db, "authenticated", owner):
        o = _overview(db, tenant, item="PC-06")
    assert o["summary"] == {
        "pcs": 4,
        "registered": 3,
        "assessed": 3,
        "missing": 1,
        "vulnerable_pcs": 2,
        "good_items": 18 * 3 - 3,
        "vulnerable_items": 3,
    }
    items = {i["item_code"]: i for i in o["items"]}
    assert len(items) == 18
    assert (items["PC-06"]["vulnerable"], items["PC-06"]["good"]) == (2, 1)
    assert items["PC-01"]["vulnerable"] == 0  # 오래된 결과는 쓰지 않는다
    assert [t["hostname"] for t in o["top"]] == ["PC4", "PC1"]
    assert [m["hostname"] for m in o["missing"]] == ["PC3"]
    assert o["missing"][0]["user_name"] == "홍길동"
    assert sorted(v["hostname"] for v in o["item_assets"]) == ["PC1", "PC4"]
    depts = {d["department"]: d for d in o["departments"]}
    assert depts["정보보호팀"]["vulnerable_items"] == 1 and depts["정보보호팀"]["good_items"] == 35
    assert depts["영업팀"]["missing"] == 1 and depts[""]["pcs"] == 1
    assert sorted(o["department_names"]) == ["", "영업팀", "정보보호팀"]


def test_period_and_department_filters(db: psycopg.Connection, ctx: Ctx) -> None:
    tenant, owner, _, _ = ctx
    with as_role(db, "authenticated", owner):
        wide = _overview(db, tenant, days=365)
        team = _overview(db, tenant, dept="정보보호팀")
        unset = _overview(db, tenant, dept="")
        short = _overview(db, tenant, days=1)
    # 1년으로 넓혀도 PC1 은 최신(5일 전) 결과만 쓴다
    assert wide["summary"]["vulnerable_items"] == 3
    assert team["summary"]["pcs"] == 2 and team["summary"]["vulnerable_items"] == 1
    assert unset["summary"]["pcs"] == 1
    assert short["summary"]["assessed"] == 0 and short["summary"]["missing"] == 3


def test_viewer_sees_no_contact_names(db: psycopg.Connection, ctx: Ctx) -> None:
    tenant, _, viewer, _ = ctx
    with as_role(db, "authenticated", viewer):
        o = _overview(db, tenant)
    assert o["missing"][0]["hostname"] == "PC3" and o["missing"][0]["user_name"] is None
    outsider_tenant = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, outsider_tenant, "owner")
    with as_role(db, "authenticated", outsider):
        assert _overview(db, tenant)["summary"]["pcs"] == 0


def test_overview_handles_two_hundred_pcs_quickly(db: psycopg.Connection, ctx: Ctx) -> None:
    tenant, owner, _, _ = ctx
    run = _run(db, tenant, 1)
    rows: list[tuple[object, ...]] = []
    for n in range(200):
        asset = _asset(db, tenant, f"BULK-{n:03d}", f"부서{n % 10}", True)
        for k in range(1, 19):
            status = "vulnerable" if (n + k) % 5 == 0 else "good"
            rows.append((tenant, run, asset, f"PC-{k:02d}", status, status))
    with db.cursor() as cur:
        cur.executemany(
            "insert into inspection_item_results "
            "(tenant_id, assessment_run_id, asset_id, item_code, "
            "auto_status, final_status) values (%s, %s, %s, %s, %s, %s)",
            rows,
        )
    started = datetime.now(UTC)
    with as_role(db, "authenticated", owner):
        o = _overview(db, tenant)
    elapsed = (datetime.now(UTC) - started).total_seconds()
    assert o["summary"]["pcs"] == 204 and o["summary"]["assessed"] == 203
    assert len(o["top"]) == 20
    assert elapsed < 3, json.dumps({"elapsed": elapsed})
