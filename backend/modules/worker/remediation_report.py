"""분기 조치 결과 보고서 조판 태스크와 보존 기한 관리.

상태 전이(remediation_report_jobs): queued → rendering → completed (예외 시 failed).
DOCX·PDF 를 모두 만든 뒤 저장소에 올리고 작업 행에 경로를 기록한다. 24시간 뒤 워커가 지운다.
"""

import calendar
import logging
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from uuid import UUID

import psycopg

from modules.renderer.docx_builder import build_docx
from modules.renderer.logo import normalize_logo
from modules.renderer.pdf_builder import build_pdf
from modules.renderer.remediation_report import (
    AcceptanceRow,
    AccessReviewSummary,
    EvidenceRow,
    RemediationReportData,
    ReviewItemRow,
    ScheduleRow,
    TaskRow,
    build,
)
from modules.worker.reports import CONTENT_TYPES, RETENTION, STALE_RENDERING
from modules.worker.storage import ReportStore

logger = logging.getLogger(__name__)

CLAIM = """
update public.remediation_report_jobs j
set status = 'rendering', started_at = now(), error_message = null
where j.id = (
  select q.id from public.remediation_report_jobs q
  where q.status = 'queued' or (q.status = 'rendering' and q.started_at < now() - %s)
  order by q.requested_at
  limit 1
  for update skip locked
)
returning j.id, j.tenant_id, j.period_start
"""

ORG = """
select coalesce(s.company_name, t.name), coalesce(s.classification, '대외비'), s.logo
from public.tenants t
left join public.report_settings s on s.tenant_id = t.id
where t.id = %s
"""

RUNS = """
select count(distinct r.id), count(distinct i.asset_id)
from public.assessment_runs r
join public.inspection_item_results i on i.assessment_run_id = r.id
where r.tenant_id = %s and r.status = 'completed' and r.deleted_at is null
  and (r.created_at at time zone 'Asia/Seoul')::date between %s and %s
"""

TASKS = """
select coalesce(a.label || ' (' || public.asset_display_name(a) || ')',
  public.asset_display_name(a)),
  a.ip_address, t.item_code, g.name, t.risk_category, t.risk_score,
  t.status::text, t.due_date, (t.created_at at time zone 'Asia/Seoul')::date,
  (t.verified_at at time zone 'Asia/Seoul')::date, vr.title, u.name, t.risk_expires_on,
  (select count(*) from public.remediation_evidence e
   where e.task_id = t.id and e.voided_at is null)
from public.remediation_tasks t
join public.assets a on a.id = t.asset_id
join public.compliance_guidelines g on g.item_code = t.item_code
left join public.assessment_runs vr on vr.id = t.verified_run_id
left join public.users u on u.id = t.assignee_user_id
where t.tenant_id = %s and t.status <> 'merged'
order by public.asset_display_name(a), t.item_code
"""

EVIDENCE = """
select coalesce(a.label || ' (' || public.asset_display_name(a) || ')',
  public.asset_display_name(a)),
  t.item_code, e.file_name, e.size_bytes, e.sha256, e.note, u.name,
  e.created_at, e.voided_at, e.void_reason
from public.remediation_evidence e
join public.remediation_tasks t on t.id = e.task_id
join public.assets a on a.id = t.asset_id
join public.users u on u.id = e.uploaded_by
where e.tenant_id = %s and (e.created_at at time zone 'Asia/Seoul')::date between %s and %s
order by e.created_at
"""

# 작성일 현재 수용 중이거나 대상 기간에 승인된 위험 수용
ACCEPTANCES = """
select coalesce(a.label || ' (' || public.asset_display_name(a) || ')',
  public.asset_display_name(a)),
  t.item_code, g.name, t.risk_category, r.status, r.reason,
  r.compensating_control, rq.name, ap.name, r.decided_at, r.expires_on, r.self_approved
from public.remediation_risk_requests r
join public.remediation_tasks t on t.id = r.task_id
join public.assets a on a.id = t.asset_id
join public.compliance_guidelines g on g.item_code = t.item_code
join public.users rq on rq.id = r.requested_by
join public.users ap on ap.id = r.decided_by
where r.tenant_id = %s and r.status in ('approved', 'expired')
  and (r.status = 'approved'
       or (r.decided_at at time zone 'Asia/Seoul')::date between %s and %s)
order by r.decided_at
"""

SCHEDULE = """
select coalesce(a.label || ' (' || s.hostname || ')', s.hostname), s.ip_address,
  s.schedule_status, s.next_due_on, s.interval_months
from public.get_assessment_schedule(%s) s
left join public.assets a on a.id = s.asset_id
where s.schedule_status in ('overdue', 'never')
"""


REVIEW = """
select r.id, r.status, r.completed_at, u.name, r.completion_note
from public.access_reviews r
left join public.users u on u.id = r.completed_by
where r.tenant_id = %s and r.period_start = %s
"""

REVIEW_ITEMS = """
select i.name, i.email, i.role::text, i.inactive, i.last_login_at, i.decision,
  i.new_role::text, i.reason, d.name
from public.access_review_items i
left join public.users d on d.id = i.decided_by
where i.review_id = %s
order by i.inactive desc, i.role, i.name
"""


def quarter_end(start: date) -> date:
    month = start.month + 2
    return date(start.year, month, calendar.monthrange(start.year, month)[1])


def quarter_key(start: date) -> str:
    return f"{start.year}-Q{(start.month - 1) // 3 + 1}"


def claim_next_remediation_report(conn: psycopg.Connection) -> tuple[UUID, UUID, date] | None:
    with conn.transaction():
        row = conn.execute(CLAIM, (STALE_RENDERING,)).fetchone()
    return (row[0], row[1], row[2]) if row else None


def load_remediation_report_data(
    conn: psycopg.Connection, tenant_id: UUID, period_start: date, generated_at: datetime
) -> RemediationReportData:
    org = conn.execute(ORG, (tenant_id,)).fetchone()
    if org is None:
        raise LookupError("워크스페이스를 찾을 수 없습니다")
    end = quarter_end(period_start)
    runs = conn.execute(RUNS, (tenant_id, period_start, end)).fetchone()
    tasks = [
        TaskRow(
            hostname=r[0],
            ip_address=r[1],
            code=r[2],
            name=r[3],
            category=r[4],
            score=Decimal(r[5]),
            status=r[6],
            due_date=r[7],
            created_on=r[8],
            verified_on=r[9],
            verified_run=r[10],
            assignee=r[11],
            risk_expires_on=r[12],
            evidence_count=int(r[13]),
        )
        for r in conn.execute(TASKS, (tenant_id,)).fetchall()
    ]
    evidence = [
        EvidenceRow(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9])
        for r in conn.execute(EVIDENCE, (tenant_id, period_start, end)).fetchall()
    ]
    acceptances = [
        AcceptanceRow(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11])
        for r in conn.execute(ACCEPTANCES, (tenant_id, period_start, end)).fetchall()
    ]
    schedule = [
        ScheduleRow(r[0], r[1], r[2], r[3], int(r[4]))
        for r in conn.execute(SCHEDULE, (tenant_id,)).fetchall()
    ]
    review_row = conn.execute(REVIEW, (tenant_id, period_start)).fetchone()
    review = None
    if review_row is not None:
        review = AccessReviewSummary(
            status=review_row[1],
            completed_at=review_row[2],
            completed_by=review_row[3],
            note=review_row[4],
            items=[
                ReviewItemRow(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8])
                for r in conn.execute(REVIEW_ITEMS, (review_row[0],)).fetchall()
            ],
        )
    return RemediationReportData(
        organization=org[0],
        classification=org[1],
        logo_png=normalize_logo(org[2]),
        period_start=period_start,
        period_end=end,
        generated_at=generated_at,
        runs_in_period=int(runs[0]) if runs else 0,
        assets_in_period=int(runs[1]) if runs else 0,
        tasks=tasks,
        evidence=evidence,
        acceptances=acceptances,
        schedule_attention=schedule,
        access_review=review,
    )


@dataclass(frozen=True)
class RemediationReportSummary:
    job_id: UUID
    status: str
    total_bytes: int


def generate_remediation_report(
    conn: psycopg.Connection,
    job_id: UUID,
    tenant_id: UUID,
    period_start: date,
    store: ReportStore,
    *,
    now: datetime | None = None,
) -> RemediationReportSummary:
    generated_at = now or datetime.now(UTC)
    prefix = f"{tenant_id}/remediation/{quarter_key(period_start)}"
    try:
        data = load_remediation_report_data(conn, tenant_id, period_start, generated_at)
        document = build(data)
        files = {"docx": build_docx(document), "pdf": build_pdf(document)}
        for fmt, content in files.items():
            store.put(f"{prefix}/remediation.{fmt}", content, CONTENT_TYPES[fmt])
        conn.execute(
            "update public.remediation_report_jobs set status = 'completed', completed_at = now(), "
            "docx_path = %s, pdf_path = %s, docx_bytes = %s, pdf_bytes = %s, "
            "expires_at = now() + %s, error_message = null where id = %s",
            (
                f"{prefix}/remediation.docx",
                f"{prefix}/remediation.pdf",
                len(files["docx"]),
                len(files["pdf"]),
                RETENTION,
                job_id,
            ),
        )
    except Exception as exc:
        logger.exception("조치 결과 보고서 조판 실패: %s", job_id)
        conn.execute(
            "update public.remediation_report_jobs set status = 'failed', error_message = %s "
            "where id = %s",
            (f"{type(exc).__name__}: {exc}"[:500], job_id),
        )
        return RemediationReportSummary(job_id, "failed", 0)
    return RemediationReportSummary(job_id, "completed", sum(len(f) for f in files.values()))


def purge_expired_remediation_reports(conn: psycopg.Connection, store: ReportStore) -> int:
    """보존 기한(24시간)이 지난 조치 결과 보고서 파일을 지우고 작업 행의 경로를 비운다."""
    rows = conn.execute(
        "select id, docx_path, pdf_path from public.remediation_report_jobs "
        "where expires_at <= now() and (docx_path is not null or pdf_path is not null)"
    ).fetchall()
    for job_id, docx, pdf in rows:
        store.delete([p for p in (docx, pdf) if p])
        conn.execute(
            "update public.remediation_report_jobs set docx_path = null, pdf_path = null, "
            "docx_bytes = null, pdf_bytes = null where id = %s",
            (job_id,),
        )
    return len(rows)


__all__ = [
    "claim_next_remediation_report",
    "generate_remediation_report",
    "load_remediation_report_data",
    "purge_expired_remediation_reports",
    "quarter_end",
    "quarter_key",
]
