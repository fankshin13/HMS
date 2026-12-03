"""ISMS-P 통제항목 연계: 기본 대응표, 소유자의 대응 수정·이력, 진단 차수별 통제 이행 현황."""

import uuid

import psycopg
import pytest
from psycopg import errors

from tests.db.helpers import _member, _one, as_role, expect_error
from tests.db.test_remediation_db import Ws, _complete_run, _task_id
from tests.db.test_remediation_db import ws as ws

SET = "select public.set_isms_mapping(%s, %s, %s)"
RESET = "select public.set_isms_mapping(%s, %s, p_reset => true)"
STATUS = (
    "select control_code, item_count, good_count, vulnerable_count, accepted_count, na_count, "
    "overdue_count, status from public.isms_control_status(%s)"
)


def _status(
    db: psycopg.Connection, user: uuid.UUID, run: uuid.UUID
) -> dict[str, tuple[object, ...]]:
    with as_role(db, "authenticated", user):
        rows = db.execute(STATUS, (run,)).fetchall()
    return {row[0]: row[1:] for row in rows}


def test_every_item_has_a_default_control(db: psycopg.Connection) -> None:
    unmapped = db.execute(
        "select item_code from compliance_guidelines g where not exists "
        "(select 1 from isms_default_mappings d where d.item_code = g.item_code)"
    ).fetchall()
    assert unmapped == []
    assert _one(db, "select count(*) from isms_controls") == 20
    assert _one(
        db,
        "select array_agg(control_code order by control_code) from isms_default_mappings "
        "where item_code = 'U-01'",
    ) == ["2.5.5", "2.6.6"]


def test_control_status_rolls_up_item_results(db: psycopg.Connection, ws: Ws) -> None:
    run = _complete_run(
        db,
        ws,
        {
            "U-02": ("good", 0),  # 2.5.4
            "U-04": ("vulnerable", 12),  # 2.5.4·2.7.1
            "U-64": ("vulnerable", 18),  # 2.10.8
            "U-65": ("good", 0),  # 2.9.6
            "U-34": ("na", 0),  # 2.6.2
        },
    )
    s = _status(db, ws.viewer, run)
    assert s["2.5.4"] == (2, 1, 1, 0, 0, 0, "partial")
    assert s["2.10.8"] == (1, 0, 1, 0, 0, 0, "noncompliant")
    assert s["2.9.6"] == (1, 1, 0, 0, 0, 0, "compliant")
    assert s["2.6.2"][-1] == "not_applicable"
    assert s["2.10.9"] == (0, 0, 0, 0, 0, 0, "not_applicable")
    # 2.11.2 는 차수 전체: 과제 기한 전이면 이행
    assert s["2.11.2"] == (5, 2, 2, 0, 1, 0, "compliant")


def test_accepted_risk_counts_as_compliant_and_overdue_marks_2_11_2(
    db: psycopg.Connection, ws: Ws
) -> None:
    run = _complete_run(db, ws, {"U-64": ("vulnerable", 18), "U-02": ("vulnerable", 6)})
    db.execute(
        "update remediation_tasks set status = 'risk_accepted', accepted_at = now(), "
        "accepted_reason = '레거시 장비', accepted_by = "
        "(select id from users where auth_user_id = %s) where id = %s",
        (ws.owner, _task_id(db, ws, "U-64")),
    )
    db.execute(
        "update remediation_tasks set due_date = current_date - 3 where id = %s",
        (_task_id(db, ws, "U-02"),),
    )
    s = _status(db, ws.owner, run)
    assert s["2.10.8"] == (1, 0, 0, 1, 0, 0, "compliant")
    assert s["2.11.2"][-2:] == (1, "partial")


def test_owner_changes_mapping_with_history_and_reset(db: psycopg.Connection, ws: Ws) -> None:
    run = _complete_run(db, ws, {"U-62": ("vulnerable", 6)})  # 기본 2.6.2
    with as_role(db, "authenticated", ws.owner):
        db.execute(SET, (ws.tenant, "U-62", ["2.6.2", "2.10.3", "2.10.3"]))
        assert db.execute(
            "select control_codes from isms_tenant_mappings where item_code = 'U-62'"
        ).fetchone() == (["2.10.3", "2.6.2"],)
        # 같은 값 저장은 이력에 남지 않는다
        db.execute(SET, (ws.tenant, "U-62", ["2.10.3", "2.6.2"]))
        db.execute(SET, (ws.tenant, "U-62", []))  # 연계 안 함
    s = _status(db, ws.owner, run)
    assert s["2.10.3"][0] == 0 and s["2.6.2"][0] == 0
    with as_role(db, "authenticated", ws.owner):
        db.execute(RESET, (ws.tenant, "U-62"))  # 기본으로
        assert db.execute("select count(*) from isms_tenant_mappings").fetchone() == (0,)
        events = db.execute(
            "select before_codes, after_codes, is_default from isms_mapping_events "
            "order by created_at"
        ).fetchall()
    assert events == [
        (["2.6.2"], ["2.10.3", "2.6.2"], False),
        (["2.10.3", "2.6.2"], [], False),
        ([], ["2.6.2"], True),
    ]
    assert _status(db, ws.owner, run)["2.6.2"][0] == 1


@pytest.mark.parametrize("actor", ["operator", "viewer", "outsider"])
def test_only_owner_can_change(db: psycopg.Connection, ws: Ws, actor: str) -> None:
    user = getattr(ws, actor)
    with as_role(db, "authenticated", user), expect_error(db, errors.InsufficientPrivilege):
        db.execute(SET, (ws.tenant, "U-01", ["2.5.1"]))
    with as_role(db, "authenticated", user), expect_error(db, errors.InsufficientPrivilege):
        db.execute(
            "insert into isms_tenant_mappings (tenant_id, item_code, control_codes) "
            "values (%s, 'U-01', '{2.5.1}')",
            (ws.tenant,),
        )


def test_invalid_codes_rejected_and_history_is_append_only(db: psycopg.Connection, ws: Ws) -> None:
    with as_role(db, "authenticated", ws.owner):
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SET, (ws.tenant, "U-01", ["9.9.9"]))
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(SET, (ws.tenant, "X-99", ["2.5.1"]))
        with expect_error(db, errors.InvalidParameterValue):
            db.execute(
                SET, (ws.tenant, "U-01", ["2.5.1", "2.5.2", "2.5.3", "2.5.4", "2.5.5", "2.6.1"])
            )
        db.execute(SET, (ws.tenant, "U-01", ["2.5.1"]))
    with expect_error(db, errors.InsufficientPrivilege):
        db.execute("delete from isms_mapping_events")


def test_other_tenant_cannot_see_mappings_or_status(db: psycopg.Connection, ws: Ws) -> None:
    run = _complete_run(db, ws, {"U-01": ("vulnerable", 18)})
    with as_role(db, "authenticated", ws.owner):
        db.execute(SET, (ws.tenant, "U-01", ["2.5.1"]))
    other_tenant = _one(db, "select tenant_id from users where auth_user_id = %s", (ws.outsider,))
    assert isinstance(other_tenant, uuid.UUID)
    other_member = _member(db, other_tenant, "viewer")
    for user in (ws.outsider, other_member):
        with as_role(db, "authenticated", user):
            assert db.execute("select count(*) from isms_tenant_mappings").fetchone() == (0,)
            assert db.execute("select count(*) from isms_mapping_events").fetchone() == (0,)
            assert db.execute(STATUS, (run,)).fetchall() == []
