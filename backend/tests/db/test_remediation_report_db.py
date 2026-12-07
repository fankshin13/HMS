"""분기 조치 결과 보고서: 요청 권한·분기 검증, 데이터 적재, 조판·저장·만료."""

import io
import json
import uuid
import zipfile
from collections.abc import Iterator
from datetime import UTC, date, datetime

import psycopg
import pytest
from psycopg import errors

from modules.worker.remediation_report import (
    claim_next_remediation_report,
    generate_remediation_report,
    load_remediation_report_data,
    purge_expired_remediation_reports,
    quarter_end,
    quarter_key,
)
from tests.db.helpers import _member, _new_id
from tests.db.test_report_worker import MemoryStore

REQUEST = "select public.request_remediation_report(%s, %s)"
NOW = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)
Q4 = date(2026, 10, 1)


@pytest.fixture
def conn(db: psycopg.Connection) -> Iterator[psycopg.Connection]:
    """테스트가 끝나면 롤백되는 연결(다른 테스트에 데이터가 남지 않게)."""
    yield db


def _call(
    conn: psycopg.Connection, user: uuid.UUID, query: str, params: tuple[object, ...]
) -> list[tuple[object, ...]]:
    claims = json.dumps({"sub": str(user), "role": "authenticated", "aal": "aal2"})
    try:
        with conn.transaction():
            conn.execute("select set_config('request.jwt.claims', %s, true)", (claims,))
            conn.execute("set local role authenticated")
            cur = conn.execute(query, params)
            return cur.fetchall() if cur.description else []
    finally:
        conn.execute("reset role")


def _seed(conn: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(conn, "insert into tenants (name) values ('보안팀') returning id")
    ids = {
        "tenant": tenant,
        "owner": _member(conn, tenant, "owner"),
        "operator": _member(conn, tenant, "operator"),
        "viewer": _member(conn, tenant, "viewer"),
    }
    asset = _new_id(
        conn,
        "insert into assets (tenant_id, hostname, os_type, ip_address, last_assessed_at) "
        "values (%s, 'web-01', 'linux', '10.0.0.1', '2026-11-01') returning id",
        (tenant,),
    )
    users: dict[str, uuid.UUID] = {
        str(role): uuid.UUID(str(uid))
        for role, uid in conn.execute(
            "select role::text, id from users where tenant_id = %s", (tenant,)
        ).fetchall()
    }

    def run(created: str, results: dict[str, tuple[str, int]]) -> uuid.UUID:
        run_id = _new_id(
            conn,
            "insert into assessment_runs (tenant_id, title, status, created_at) "
            "values (%s, %s, 'scoring', %s) returning id",
            (tenant, f"진단 {created}", created),
        )
        for code, (status, score) in results.items():
            conn.execute(
                "insert into inspection_item_results (tenant_id, assessment_run_id, asset_id, "
                "item_code, auto_status, final_status, calculated_risk_score) "
                "values (%s, %s, %s, %s, %s, %s, %s)",
                (tenant, run_id, asset, code, status, status, score),
            )
        conn.execute("update assessment_runs set status = 'completed' where id = %s", (run_id,))
        return run_id

    run(
        "2026-10-05 10:00+09",
        {"U-01": ("vulnerable", 18), "U-02": ("vulnerable", 9), "U-03": ("vulnerable", 3)},
    )
    # U-01 완료(양호 확인)는 완료 시각을 기간 안으로 맞춘다
    run(
        "2026-11-20 10:00+09",
        {"U-01": ("good", 0), "U-02": ("vulnerable", 9), "U-03": ("vulnerable", 3)},
    )
    conn.execute(
        "update remediation_tasks set verified_at = '2026-11-20 11:00+09', "
        "created_at = '2026-10-05 10:00+09' where tenant_id = %s",
        (tenant,),
    )
    conn.execute(
        "update remediation_tasks set due_date = '2026-11-01', assignee_user_id = %s "
        "where tenant_id = %s and item_code = 'U-02'",
        (users["operator"], tenant),
    )
    task3 = conn.execute(
        "select id from remediation_tasks where tenant_id = %s and item_code = 'U-03'", (tenant,)
    ).fetchone()
    assert task3
    # 위험 수용(승인) + 증빙 1건 + 무효 증빙 1건
    conn.execute(
        "insert into remediation_risk_requests (tenant_id, task_id, status, reason, "
        "compensating_control, expires_on, requested_by, decided_by, decided_at) "
        "values (%s, %s, 'approved', '레거시 장비로 패치 불가', '관리망 접근 제한 및 모니터링', "
        "'2027-06-30', %s, %s, '2026-11-25 10:00+09')",
        (tenant, task3[0], users["operator"], users["owner"]),
    )
    conn.execute(
        "update remediation_tasks set status = 'risk_accepted', accepted_reason = 'x', "
        "accepted_at = now(), risk_expires_on = '2027-06-30' where id = %s",
        (task3[0],),
    )
    for name, voided in (("설정 화면.png", False), ("잘못.png", True)):
        conn.execute(
            "insert into remediation_evidence (tenant_id, task_id, storage_path, file_name, "
            "content_type, size_bytes, sha256, uploaded_by, created_at, voided_at, voided_by, "
            "void_reason) select %s, t.id, %s, %s, 'image/png', 2048, %s, %s, "
            "'2026-11-21 10:00+09', %s, %s, %s from remediation_tasks t "
            "where t.tenant_id = %s and t.item_code = 'U-01'",
            (
                tenant,
                f"{tenant}/x/{uuid.uuid4()}.png",
                name,
                "b" * 64,
                users["operator"],
                "2026-11-22 10:00+09" if voided else None,
                users["owner"] if voided else None,
                "다른 서버 캡처" if voided else None,
                tenant,
            ),
        )
    return ids


def test_request_rules(conn: psycopg.Connection) -> None:
    ids = _seed(conn)
    first = _call(conn, ids["operator"], REQUEST, (ids["tenant"], Q4))[0][0]
    assert isinstance(first, dict) and first["status"] == "queued" and first["dispatched"]
    again = _call(conn, ids["owner"], REQUEST, (ids["tenant"], Q4))[0][0]
    assert isinstance(again, dict) and again["dispatched"] is False
    for bad in (date(2026, 11, 1), date(2099, 1, 1)):
        with pytest.raises(errors.InvalidParameterValue):
            _call(conn, ids["owner"], REQUEST, (ids["tenant"], bad))
    with pytest.raises(errors.InsufficientPrivilege):
        _call(conn, ids["viewer"], REQUEST, (ids["tenant"], Q4))
    assert _call(conn, ids["viewer"], "select count(*) from remediation_report_jobs", ()) == [(1,)]


def test_data_and_document(conn: psycopg.Connection) -> None:
    ids = _seed(conn)
    data = load_remediation_report_data(conn, ids["tenant"], Q4, NOW)
    assert (data.period_end, data.runs_in_period, data.assets_in_period) == (
        date(2026, 12, 31),
        2,
        1,
    )
    status = {t.code: t.status for t in data.tasks}
    assert status == {"U-01": "verified", "U-02": "open", "U-03": "risk_accepted"}
    assert [(e.file_name, e.voided_at is not None) for e in data.evidence] == [
        ("설정 화면.png", False),
        ("잘못.png", True),
    ]
    assert [a.reason for a in data.acceptances] == ["레거시 장비로 패치 불가"]
    assert data.schedule_attention == []

    store = MemoryStore()
    job = _call(conn, ids["owner"], REQUEST, (ids["tenant"], Q4))[0][0]
    assert isinstance(job, dict)
    # 같은 테스트 DB 의 다른 테스트가 남긴 대기 작업은 치운다
    conn.execute(
        "update remediation_report_jobs set status = 'failed' "
        "where tenant_id <> %s and status = 'queued'",
        (ids["tenant"],),
    )
    claimed = claim_next_remediation_report(conn)
    assert claimed and claimed[1] == ids["tenant"] and claimed[2] == Q4
    summary = generate_remediation_report(conn, *claimed, store, now=NOW)
    assert summary.status == "completed"
    key = f"{ids['tenant']}/remediation/{quarter_key(Q4)}"
    assert sorted(store.objects) == [f"{key}/remediation.docx", f"{key}/remediation.pdf"]
    with zipfile.ZipFile(io.BytesIO(store.objects[f"{key}/remediation.docx"][0])) as z:
        xml = z.read("word/document.xml").decode()
    for text in (
        "취약점 조치 결과 보고서",
        "2026년 4분기",
        "기간 중 조치 완료",
        "관리망 접근 제한 및 모니터링",
        "설정 화면.png",
        "b" * 64,
        "다른 서버 캡처",
        "U-02",
        "작성일 기준 정기 진단 기한이 지난 서버가 없습니다",
    ):
        assert text in xml, text
    row = conn.execute(
        "select status::text, docx_bytes > 0, pdf_bytes > 0, expires_at > now() "
        "from remediation_report_jobs where id = %s",
        (claimed[0],),
    ).fetchone()
    assert row == ("completed", True, True, True)
    # 만료되면 파일 삭제·경로 비움
    conn.execute(
        "update remediation_report_jobs set expires_at = now() - interval '1 minute' where id = %s",
        (claimed[0],),
    )
    assert purge_expired_remediation_reports(conn, store) == 1
    assert store.objects == {}
    assert conn.execute(
        "select docx_path from remediation_report_jobs where id = %s", (claimed[0],)
    ).fetchone() == (None,)


def test_quarter_helpers() -> None:
    assert quarter_end(date(2026, 1, 1)) == date(2026, 3, 31)
    assert quarter_end(date(2028, 1, 1)) == date(2028, 3, 31)
    assert quarter_end(date(2026, 4, 1)) == date(2026, 6, 30)
    assert quarter_key(date(2026, 10, 1)) == "2026-Q4"


def test_download_event_is_recorded(conn: psycopg.Connection) -> None:
    ids = _seed(conn)
    _call(
        conn,
        ids["viewer"],
        "select public.record_access_event('remediation_report', %s, null, %s, null, null)",
        (ids["tenant"], "2026-Q4 조치 결과 보고서.pdf"),
    )
    row = conn.execute(
        "select event, detail from access_logs where tenant_id = %s", (ids["tenant"],)
    ).fetchone()
    assert row == ("remediation_report", "2026-Q4 조치 결과 보고서.pdf")
