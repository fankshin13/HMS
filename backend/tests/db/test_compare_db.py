"""진단 차수 비교: 개선·악화·계속 취약·신규 취약·미확인 분류와 조회 범위."""

import uuid

import psycopg
import pytest

from tests.db.helpers import _member, _new_id, as_role

COMPARE = "select change, hostname, item_code from public.compare_assessment_runs(%s, %s)"


def _run(
    db: psycopg.Connection, tenant: uuid.UUID, results: list[tuple[uuid.UUID, str, str]]
) -> uuid.UUID:
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) values (%s, '진단', 'completed') "
        "returning id",
        (tenant,),
    )
    for asset, code, status in results:
        db.execute(
            "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
            "item_code, auto_status, final_status, calculated_risk_score) "
            "values (%s, %s, %s, %s, %s, %s, %s)",
            (tenant, run, asset, code, status, status, 18 if status == "vulnerable" else 0),
        )
    return run


@pytest.fixture
def setup(db: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    web, db01, new = (
        _new_id(
            db,
            "insert into assets (tenant_id, hostname, os_type) values (%s, %s, 'linux') "
            "returning id",
            (tenant, name),
        )
        for name in ("web-01", "db-01", "new-01")
    )
    base = _run(
        db,
        tenant,
        [
            (web, "U-01", "vulnerable"),  # → 양호: 개선
            (web, "U-02", "good"),  # → 취약: 악화
            (web, "U-03", "vulnerable"),  # → 취약: 계속
            (web, "U-04", "vulnerable"),  # → 해당없음: 미확인
            (web, "U-05", "good"),  # → 양호: 제외
            (db01, "U-01", "vulnerable"),  # db-01 은 비교 차수에 없음: 미확인
        ],
    )
    target = _run(
        db,
        tenant,
        [
            (web, "U-01", "good"),
            (web, "U-02", "vulnerable"),
            (web, "U-03", "vulnerable"),
            (web, "U-04", "na"),
            (web, "U-05", "good"),
            (new, "U-01", "vulnerable"),  # 신규 자산: 신규 취약
        ],
    )
    viewer = _member(db, tenant, "viewer")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    outsider = _member(db, other, "owner")
    return base, target, viewer, outsider


def test_classification(db: psycopg.Connection, setup: tuple[uuid.UUID, ...]) -> None:
    base, target, viewer, _ = setup
    with as_role(db, "authenticated", viewer):
        rows = db.execute(COMPARE, (base, target)).fetchall()
    assert rows == [
        ("regressed", "web-01", "U-02"),
        ("new_vulnerable", "new-01", "U-01"),
        ("still_vulnerable", "web-01", "U-03"),
        ("improved", "web-01", "U-01"),
        ("not_assessed", "db-01", "U-01"),
        ("not_assessed", "web-01", "U-04"),
    ]


def test_outsider_and_same_run_get_nothing(
    db: psycopg.Connection, setup: tuple[uuid.UUID, ...]
) -> None:
    base, target, viewer, outsider = setup
    with as_role(db, "authenticated", outsider):
        assert db.execute(COMPARE, (base, target)).fetchall() == []
    with as_role(db, "authenticated", viewer):
        assert db.execute(COMPARE, (base, base)).fetchall() == []


def test_runs_of_different_tenants_are_not_compared(
    db: psycopg.Connection, setup: tuple[uuid.UUID, ...]
) -> None:
    base, _, _, _ = setup
    other = _new_id(db, "insert into tenants (name) values ('타 회사') returning id")
    foreign = _run(db, other, [])
    assert db.execute(COMPARE, (base, foreign)).fetchall() == []


BASE = "select public.default_compare_base(%s)"


def test_default_base_is_latest_earlier_run_with_shared_assets(
    db: psycopg.Connection, setup: tuple[uuid.UUID, ...]
) -> None:
    base, target, viewer, outsider = setup
    tenant = db.execute("select tenant_id from assessment_runs where id = %s", (base,)).fetchone()
    assert tenant
    other_asset = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) values (%s, 'mail-01', 'linux') "
        "returning id",
        (tenant[0],),
    )
    # 기준보다 늦게 등록됐지만 다른 서버만 진단한 차수, 진행 중인 차수는 건너뛴다
    unrelated = _run(db, tenant[0], [(other_asset, "U-01", "vulnerable")])
    web = db.execute(
        "select id from assets where tenant_id = %s and hostname = 'web-01'", (tenant[0],)
    ).fetchone()
    assert web
    pending = _run(db, tenant[0], [(web[0], "U-01", "good")])
    db.execute("update assessment_runs set status = 'parsing' where id = %s", (pending,))
    db.execute(
        "update assessment_runs set created_at = now() - interval '3 days' where id = %s",
        (base,),
    )
    db.execute(
        "update assessment_runs set created_at = now() - interval '2 days' where id in (%s, %s)",
        (unrelated, pending),
    )
    db.execute(
        "update assessment_runs set created_at = now() - interval '1 day' where id = %s",
        (target,),
    )
    with as_role(db, "authenticated", viewer):
        assert db.execute(BASE, (target,)).fetchone() == (base,)
        assert db.execute(BASE, (base,)).fetchone() == (None,)  # 첫 진단
    with as_role(db, "authenticated", outsider):
        assert db.execute(BASE, (target,)).fetchone() == (None,)
