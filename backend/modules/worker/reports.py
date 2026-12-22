"""보고서(4종, 웹 진단 차수는 웹 결과보고서까지 5종) 생성 태스크와 보존 기한 관리.

상태 전이(report_jobs): queued → rendering → completed (예외 시 failed, 원본 데이터는 보존).
보고서 × 2형식(8개, 웹 진단 차수는 10개) 파일을 모두 만든 뒤에만 저장소에 올리고
generated_reports 를 한 트랜잭션으로 바꾼다(일부만 생성되는 일이 없음).
15분 넘게 rendering 인 작업은 중단된 것으로 보고 다시 선점한다.
"""

import logging
import multiprocessing
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Literal, LiteralString
from uuid import UUID

import psycopg

from modules.renderer.builders import BUILDERS
from modules.renderer.docx_builder import build_docx
from modules.renderer.hwpx_builder import MIMETYPE as HWPX_MIMETYPE
from modules.renderer.hwpx_builder import build_hwpx
from modules.renderer.logo import normalize_logo, normalize_screenshot
from modules.renderer.model import (
    CHANGES,
    AssetResult,
    Change,
    ChangeRow,
    Comparison,
    IsmsControl,
    IsmsFinding,
    IsmsStatus,
    IsmsView,
    ItemRow,
    OverrideRow,
    QuarantinedLog,
    ReportData,
    ReportType,
    RiskLevel,
    RiskPolicyView,
    Status,
    TaskState,
    WebFinding,
    WebGuide,
    WebItemResult,
    WebReport,
    WebStep,
    WebTarget,
    report_types,
)
from modules.renderer.pdf_builder import build_pdf
from modules.worker.storage import ImageSource, ReportStore

logger = logging.getLogger(__name__)

RETENTION = timedelta(hours=24)
STALE_RENDERING = timedelta(minutes=15)
CONTENT_TYPES = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
    "hwpx": HWPX_MIMETYPE,
}
# 아래아한글(HWPX)도 만드는 보고서: 공공·금융 제출용 3종
HWPX_REPORT_TYPES: tuple[ReportType, ...] = ("detailed", "summary", "risk_plan")
STEPS: dict[ReportType, tuple[str, int]] = {
    "detailed": ("detailed", 15),
    "summary": ("summary", 55),
    "risk_plan": ("risk_plan", 70),
    "isms": ("isms", 80),
    "web": ("web", 85),
}

ScopeKind = Literal["run", "bundle"]


@dataclass(frozen=True)
class ReportScope:
    """보고서 대상: 진단 차수 하나(run) 또는 진단 묶음(bundle)."""

    kind: ScopeKind
    id: UUID


# 보고서 대상의 점검 결과·로그. 묶음은 서버마다 가장 나중 차수의 결과만(bundle_results).
RESULTS: dict[ScopeKind, LiteralString] = {
    "run": "(select * from public.inspection_item_results where assessment_run_id = %(scope)s)",
    "bundle": "public.bundle_results(%(scope)s)",
}
LOGS: dict[ScopeKind, LiteralString] = {
    "run": "(select * from public.diagnostic_logs where assessment_run_id = %(scope)s)",
    "bundle": (
        "(select l.* from public.diagnostic_logs l"
        " join public.assessment_bundle_runs br on br.run_id = l.assessment_run_id"
        " where br.bundle_id = %(scope)s and (l.asset_id is null"
        " or (l.assessment_run_id, l.asset_id) in (select distinct s.assessment_run_id, s.asset_id"
        " from public.bundle_results(%(scope)s) s)))"
    ),
}
JOBS: dict[ScopeKind, tuple[LiteralString, LiteralString]] = {
    "run": ("public.report_jobs", "assessment_run_id"),
    "bundle": ("public.bundle_report_jobs", "bundle_id"),
}
OUTPUTS: dict[ScopeKind, LiteralString] = {
    "run": "public.generated_reports",
    "bundle": "public.bundle_generated_reports",
}


def _sql(template: LiteralString, kind: ScopeKind) -> LiteralString:
    table, key = JOBS[kind]
    return (
        template.replace("{results}", RESULTS[kind])
        .replace("{logs}", LOGS[kind])
        .replace("{jobs}", table)
        .replace("{key}", key)
        .replace("{outputs}", OUTPUTS[kind])
    )


def _storage_path(scope: ReportScope, tenant_id: UUID, kind: str, fmt: str) -> str:
    if scope.kind == "bundle":
        return f"{tenant_id}/bundles/{scope.id}/{kind}.{fmt}"
    return f"{tenant_id}/{scope.id}/{kind}.{fmt}"


CLAIM_JOB = """
update {jobs} j
set status = 'rendering', started_at = now(), progress_percentage = 5,
    current_step = 'loading', error_message = null
where j.{key} = (
  select q.{key} from {jobs} q
  where q.status = 'queued' or (q.status = 'rendering' and q.started_at < now() - %s)
  order by q.requested_at
  limit 1
  for update skip locked
)
returning j.{key}, j.tenant_id
"""

PROGRESS = """
update {jobs} set progress_percentage = %s, current_step = %s
where {key} = %s and status = 'rendering'
"""

FAIL_JOB = """
update {jobs}
set status = 'failed', current_step = 'failed', error_message = %s
where {key} = %s
"""


@dataclass(frozen=True)
class ReportJobSummary:
    assessment_run_id: UUID
    status: str
    files: int
    total_bytes: int
    seconds: float


def claim_next_report_job(
    conn: psycopg.Connection, kind: ScopeKind = "run"
) -> tuple[UUID, UUID] | None:
    """대기 중인 생성 작업 하나를 선점한다. kind='bundle' 이면 진단 묶음 보고서."""
    with conn.transaction():
        row = conn.execute(_sql(CLAIM_JOB, kind), (STALE_RENDERING,)).fetchone()
    return (row[0], row[1]) if row else None


# --- 데이터 적재 (서비스 계층) -------------------------------------------------------------------

RUN = """
select r.title, r.created_at, coalesce(s.company_name, t.name),
  coalesce(p.critical_threshold, 15), coalesce(p.warning_threshold, 8),
  coalesce(p.confidentiality_weight, 1.00), coalesce(p.integrity_weight, 1.00),
  coalesce(p.availability_weight, 1.00),
  coalesce(s.classification, '대외비'), s.logo
from public.assessment_runs r
join public.tenants t on t.id = r.tenant_id
left join public.risk_scoring_policies p on p.tenant_id = r.tenant_id
left join public.report_settings s on s.tenant_id = r.tenant_id
where r.id = %(scope)s and r.tenant_id = %(tenant)s
"""

# 묶음 머리말: 진단 등록일은 묶음에 든 차수 중 가장 나중 등록일
BUNDLE = """
select b.title,
  coalesce((select max(r.created_at) from public.assessment_bundle_runs br
            join public.assessment_runs r on r.id = br.run_id where br.bundle_id = b.id),
           b.created_at),
  coalesce(s.company_name, t.name),
  coalesce(p.critical_threshold, 15), coalesce(p.warning_threshold, 8),
  coalesce(p.confidentiality_weight, 1.00), coalesce(p.integrity_weight, 1.00),
  coalesce(p.availability_weight, 1.00),
  coalesce(s.classification, '대외비'), s.logo
from public.assessment_bundles b
join public.tenants t on t.id = b.tenant_id
left join public.risk_scoring_policies p on p.tenant_id = b.tenant_id
left join public.report_settings s on s.tenant_id = b.tenant_id
where b.id = %(scope)s and b.tenant_id = %(tenant)s
"""

ITEMS = """
select a.id,
  coalesce(a.label || ' (' || public.asset_display_name(a) || ')', public.asset_display_name(a)),
  a.os_type::text, a.os_version,
  a.confidentiality_score, a.integrity_score, a.availability_score,
  i.item_code, g.name, g.category::text, g.risk_level::text,
  i.auto_status::text, i.final_status::text, i.calculated_risk_score,
  coalesce(i.stdout_snippet, ''), i.raw_log_start_line, i.raw_log_end_line,
  coalesce(g.good_condition, ''), coalesce(g.vulnerable_condition, ''),
  coalesce(g.remediation_guide, ''),
  exists (select 1 from public.override_audit_logs o where o.inspection_item_result_id = i.id),
  coalesce(m.summary, '')
from {results} i
join public.assets a on a.id = i.asset_id
join public.compliance_guidelines g on g.item_code = i.item_code
left join public.remediation_summaries m
  on m.inspection_item_result_id = i.id and m.status = 'completed'
order by public.asset_display_name(a), a.id, i.item_code
"""

ASSET_ERRORS = """
select l.asset_id, sum(l.quarantined_error_lines)
from {logs} l
where l.asset_id is not null
group by l.asset_id
"""

OVERRIDES = """
select o.created_at,
  coalesce(a.label || ' (' || public.asset_display_name(a) || ')', public.asset_display_name(a)),
  i.item_code, g.name, o.previous_status::text,
  o.new_status::text, o.override_reason, u.name, u.email
from public.override_audit_logs o
join {results} i on i.id = o.inspection_item_result_id
join public.assets a on a.id = i.asset_id
join public.compliance_guidelines g on g.item_code = i.item_code
left join public.users u on u.id = o.actor_user_id
order by o.created_at, a.hostname, i.item_code
"""

QUARANTINED = """
select l.file_name,
  coalesce(a.label || ' (' || public.asset_display_name(a) || ')', public.asset_display_name(a)),
  l.quarantined_error_lines, l.error_details
from {logs} l
left join public.assets a on a.id = l.asset_id
where l.parse_status <> 'success'
order by l.file_name
"""

BASE_RUN = """
select b.id, b.title, b.created_at
from public.assessment_runs b
where b.id = public.default_compare_base(%s)
"""

COMPARE = """
select c.change, coalesce(a.label || ' (' || c.hostname || ')', c.hostname), c.ip_address,
  c.item_code, c.item_name, c.risk_level::text,
  c.base_status::text, c.target_status::text, c.base_score, c.target_score
from public.compare_assessment_runs(%s, %s) c
left join public.assets a on a.id = c.asset_id
"""

# 묶음 비교: 서버마다 직전 완료 차수가 다르다
BUNDLE_COMPARE = """
select c.change, coalesce(a.label || ' (' || c.hostname || ')', c.hostname), c.ip_address,
  c.item_code, c.item_name, c.risk_level::text,
  c.base_status::text, c.target_status::text, c.base_score, c.target_score,
  c.base_run_id, c.base_run_created_at
from public.compare_bundle(%s) c
left join public.assets a on a.id = c.asset_id
"""

ISMS_CONTROLS: dict[ScopeKind, LiteralString] = {
    "run": """
select control_code, domain, name, description, item_count, good_count, vulnerable_count,
  accepted_count, na_count, overdue_count, status
from public.isms_control_status(%(scope)s)
""",
    "bundle": """
select control_code, domain, name, description, item_count, good_count, vulnerable_count,
  accepted_count, na_count, overdue_count, status
from public.isms_bundle_status(%(scope)s)
""",
}

ISMS_ITEMS = """
select m.control_code, array_agg(distinct m.item_code::text)
from public.isms_effective_mappings(%(tenant)s) m
join (select distinct r.item_code from {results} r) r on r.item_code = m.item_code
group by m.control_code
"""

ISMS_FINDINGS = """
select m.control_code,
  coalesce(a.label || ' (' || public.asset_display_name(a) || ')', public.asset_display_name(a)),
  r.item_code, g.name, t.status::text, t.due_date,
  coalesce(t.status in ('open', 'in_progress')
    and t.due_date < (now() at time zone 'Asia/Seoul')::date, false)
from {results} r
join public.assets a on a.id = r.asset_id
join public.compliance_guidelines g on g.item_code = r.item_code
join public.isms_effective_mappings(%(tenant)s) m on m.item_code = r.item_code
left join public.remediation_tasks t
  on t.tenant_id = r.tenant_id and t.asset_id = r.asset_id and t.item_code = r.item_code
  and t.status <> 'merged'
where r.final_status = 'vulnerable'
order by m.control_code, a.hostname, r.item_code
"""

ISMS_OVERDUE = """
select coalesce(a.label || ' (' || public.asset_display_name(a) || ')',
  public.asset_display_name(a)),
  r.item_code, g.name, t.status::text, t.due_date
from {results} r
join public.assets a on a.id = r.asset_id
join public.compliance_guidelines g on g.item_code = r.item_code
join public.remediation_tasks t
  on t.tenant_id = r.tenant_id and t.asset_id = r.asset_id and t.item_code = r.item_code
  and t.status <> 'merged'
where r.final_status = 'vulnerable'
  and t.status in ('open', 'in_progress') and t.due_date < (now() at time zone 'Asia/Seoul')::date
order by t.due_date, a.hostname, r.item_code
"""

WEB_RUN = """
select r.kind::text, r.started_at, r.completed_at
from public.assessment_runs r
where r.id = %(scope)s and r.tenant_id = %(tenant)s
"""

WEB_GUIDES = """
select g.item_code, coalesce(g.ref_code, ''), g.name, g.standard_criteria, g.good_condition,
  g.vulnerable_condition, g.remediation_guide
from public.compliance_guidelines g
where g.category = 'web_application'
order by g.item_code
"""

# 점검 대상 URL 은 정규화한 hostname, 서비스 명은 자산 라벨 → 용도 순
WEB_RESULTS = """
select a.id, a.hostname, a.ip_address,
  coalesce(nullif(btrim(a.label), ''), nullif(btrim(a.purpose), '')),
  i.id, i.item_code, coalesce(g.ref_code, ''), g.name, i.final_status::text,
  f.result_id is not null, coalesce(f.page_menu, ''), coalesce(f.uris, ''),
  coalesce(f.parameters, ''), coalesce(f.summary, ''), coalesce(f.remediation, ''),
  coalesce(f.note, ''), f.recheck_status::text
from public.inspection_item_results i
join public.assets a on a.id = i.asset_id
join public.compliance_guidelines g on g.item_code = i.item_code
left join public.web_findings f on f.result_id = i.id
where i.assessment_run_id = %(scope)s and i.tenant_id = %(tenant)s
  and g.category = 'web_application'
order by a.hostname, a.id, i.item_code
"""

WEB_STEPS = """
select s.result_id, s.description, s.image_path
from public.web_finding_steps s
join public.inspection_item_results i on i.id = s.result_id
where i.assessment_run_id = %(scope)s and s.tenant_id = %(tenant)s
order by s.result_id, s.ord
"""

ISMS_STATES: dict[str, IsmsStatus] = {
    "compliant": "compliant",
    "partial": "partial",
    "noncompliant": "noncompliant",
    "not_applicable": "not_applicable",
}
TASK_STATES: dict[str, TaskState] = {
    "open": "open",
    "in_progress": "in_progress",
    "fixed_pending": "fixed_pending",
    "verified": "verified",
    "risk_accepted": "risk_accepted",
}

CHANGE_KINDS: dict[str, Change] = {c: c for c in CHANGES}
STATUSES: dict[str, Status] = {"good": "good", "vulnerable": "vulnerable", "na": "na"}
LEVELS: dict[str, RiskLevel] = {"high": "high", "medium": "medium", "low": "low"}


def _split_snippet(snippet: str) -> tuple[str, str]:
    head, _, rest = snippet.partition("\n")
    if head.startswith("[판정 근거] "):
        return head.removeprefix("[판정 근거] "), rest
    return "", snippet


def _error_reasons(details: object) -> list[str]:
    if isinstance(details, list):
        return [str(e.get("reason", "")) for e in details if isinstance(e, dict)][:3]
    if isinstance(details, dict) and "message" in details:
        return [str(details["message"])]
    return []


def _status_or_none(value: str | None) -> Status | None:
    return STATUSES[value] if value is not None else None


def _decimal_or_none(value: object) -> Decimal | None:
    return Decimal(str(value)) if value is not None else None


def _change_row(r: tuple[object, ...]) -> ChangeRow:
    return ChangeRow(
        change=CHANGE_KINDS[str(r[0])],
        hostname=str(r[1]),
        ip_address=str(r[2]) if r[2] is not None else None,
        code=str(r[3]),
        name=str(r[4]),
        risk_level=LEVELS[str(r[5])],
        base_status=_status_or_none(str(r[6]) if r[6] is not None else None),
        target_status=_status_or_none(str(r[7]) if r[7] is not None else None),
        base_score=_decimal_or_none(r[8]),
        target_score=_decimal_or_none(r[9]),
    )


def load_comparison(conn: psycopg.Connection, run_id: UUID) -> Comparison | None:
    """같은 자산을 진단한 직전 완료 차수와의 비교. 없으면 None(첫 진단)."""
    base = conn.execute(BASE_RUN, (run_id,)).fetchone()
    if base is None:
        return None
    rows = [_change_row(r) for r in conn.execute(COMPARE, (base[0], run_id)).fetchall()]
    return Comparison(base_title=base[1], base_created_at=base[2], rows=rows)


def load_bundle_comparison(conn: psycopg.Connection, bundle_id: UUID) -> Comparison | None:
    """묶음 비교: 서버마다 직전 완료 차수와 비교. 직전 차수가 있는 서버가 없으면 None."""
    raw = conn.execute(BUNDLE_COMPARE, (bundle_id,)).fetchall()
    bases = {(r[10], r[11]) for r in raw if r[10] is not None}
    if not bases:
        return None
    latest = max(created for _, created in bases)
    return Comparison(
        base_title=f"서버별 직전 진단 차수 {len(bases)}개",
        base_created_at=latest,
        rows=[_change_row(r) for r in raw],
    )


def _item_sort_key(code: str) -> tuple[int, int]:
    prefix, _, number = code.partition("-")
    order = ("U", "W", "D", "WEB", "WA", "N", "S", "CA")
    return (order.index(prefix) if prefix in order else len(order), int(number or 0))


def load_isms(
    conn: psycopg.Connection, run_id: UUID, tenant_id: UUID, kind: ScopeKind = "run"
) -> IsmsView:
    """ISMS-P 통제항목 이행 현황(화면과 같은 RPC)과 통제항목별 취약 판정·조치 상태."""
    params = {"scope": run_id, "tenant": tenant_id}
    items = {
        r[0]: sorted(r[1], key=_item_sort_key)
        for r in conn.execute(_sql(ISMS_ITEMS, kind), params).fetchall()
    }
    controls = [
        IsmsControl(
            code=r[0],
            domain=r[1],
            name=r[2],
            description=r[3],
            item_count=r[4],
            good_count=r[5],
            vulnerable_count=r[6],
            accepted_count=r[7],
            na_count=r[8],
            overdue_count=r[9],
            status=ISMS_STATES[r[10]],
            item_codes=items.get(r[0], []),
        )
        for r in conn.execute(ISMS_CONTROLS[kind], params).fetchall()
    ]
    findings = [
        IsmsFinding(r[0], r[1], r[2], r[3], TASK_STATES.get(r[4] or "", "none"), r[5], r[6])
        for r in conn.execute(_sql(ISMS_FINDINGS, kind), params).fetchall()
    ]
    # 2.11.2 는 항목 대응이 아니라 차수 전체: 기한 초과 미조치 과제를 그대로 싣는다
    findings += [
        IsmsFinding("2.11.2", r[0], r[1], r[2], TASK_STATES[r[3]], r[4], True)
        for r in conn.execute(_sql(ISMS_OVERDUE, kind), params).fetchall()
    ]
    changed = conn.execute(
        "select count(*) from public.isms_tenant_mappings where tenant_id = %s", (tenant_id,)
    ).fetchone()
    return IsmsView(controls, findings, int(changed[0]) if changed else 0)


def _web_image(images: ImageSource | None, prefix: str, path: str) -> bytes | None:
    """화면 캡처를 읽어 정규화한다. 이 차수 폴더 밖 경로·읽기 실패·손상 이미지는 None."""
    if images is None or not path.startswith(prefix) or ".." in path:
        logger.warning("웹 진단 화면 캡처 경로가 올바르지 않아 생략합니다")
        return None
    try:
        raw = images.get(path)
    except Exception as exc:
        logger.warning("웹 진단 화면 캡처를 불러오지 못했습니다: %s", type(exc).__name__)
        return None
    return normalize_screenshot(raw)


def load_web(
    conn: psycopg.Connection, run_id: UUID, tenant_id: UUID, images: ImageSource | None
) -> WebReport | None:
    """웹 취약점 진단 차수(kind 'web')의 URL 별 판정·발견 내용·재현 절차. 그 밖의 차수는 None."""
    params = {"scope": run_id, "tenant": tenant_id}
    run = conn.execute(WEB_RUN, params).fetchone()
    if run is None or run[0] != "web":
        return None
    guides = sorted(
        (
            WebGuide(r[0], r[1], r[2], r[3], r[4], r[5], r[6])
            for r in conn.execute(WEB_GUIDES).fetchall()
        ),
        key=lambda g: _item_sort_key(g.code),
    )
    prefix = f"{tenant_id}/{run_id}/"
    steps: dict[UUID, list[WebStep]] = {}
    for result_id, description, image_path in conn.execute(WEB_STEPS, params).fetchall():
        png = _web_image(images, prefix, image_path) if image_path else None
        steps.setdefault(result_id, []).append(
            WebStep(description, png, image_missing=bool(image_path) and png is None)
        )

    targets: list[WebTarget] = []
    current: UUID | None = None
    for r in conn.execute(WEB_RESULTS, params).fetchall():
        if r[0] != current:
            current = r[0]
            targets.append(WebTarget(r[1], r[2], r[3], [], []))
        target = targets[-1]
        status = STATUSES[r[8]]
        recheck = _status_or_none(r[16])
        target.results.append(
            WebItemResult(r[5], r[6], r[7], status, r[13] if r[9] else "", recheck)
        )
        if status == "vulnerable":
            target.findings.append(
                WebFinding(
                    code=r[5],
                    ref_code=r[6],
                    name=r[7],
                    page_menu=r[10],
                    uris=r[11],
                    parameters=r[12],
                    summary=r[13],
                    remediation=r[14],
                    note=r[15],
                    recheck=recheck,
                    steps=steps.get(r[4], []),
                )
            )
    for target in targets:
        target.results.sort(key=lambda x: _item_sort_key(x.code))
        target.findings.sort(key=lambda x: _item_sort_key(x.code))
    return WebReport(started_at=run[1], completed_at=run[2], targets=targets, guides=guides)


def load_report_data(
    conn: psycopg.Connection,
    run_id: UUID,
    tenant_id: UUID,
    generated_at: datetime,
    kind: ScopeKind = "run",
    images: ImageSource | None = None,
) -> ReportData:
    """보고서 자료. kind='bundle' 이면 run_id 자리에 진단 묶음 id 를 준다.

    웹 취약점 진단 차수는 웹 결과보고서 자료(화면 캡처는 images 에서 읽음)를 더한다.
    """
    params = {"scope": run_id, "tenant": tenant_id}
    run = conn.execute(RUN if kind == "run" else BUNDLE, params).fetchone()
    if run is None:
        raise LookupError(
            "진단 차수를 찾을 수 없습니다" if kind == "run" else "진단 묶음을 찾을 수 없습니다"
        )
    errors: dict[UUID, int] = {
        row[0]: int(row[1] or 0)
        for row in conn.execute(_sql(ASSET_ERRORS, kind), params).fetchall()
    }

    assets: list[AssetResult] = []
    current: UUID | None = None
    items: list[ItemRow] = []
    meta: tuple[str, str, str | None, int, int, int] | None = None

    def flush() -> None:
        if current is not None and meta is not None:
            hostname, os_type, os_version, c, i, a = meta
            assets.append(
                AssetResult(
                    hostname,
                    os_type,
                    os_version,
                    c,
                    i,
                    a,
                    list(items),
                    errors.get(current, 0),
                )
            )

    for row in conn.execute(_sql(ITEMS, kind), params).fetchall():
        asset_id = row[0]
        if asset_id != current:
            flush()
            current, items = asset_id, []
            meta = (row[1], row[2], row[3], row[4], row[5], row[6])
        reason, evidence = _split_snippet(row[14])
        items.append(
            ItemRow(
                code=row[7],
                name=row[8],
                category=row[9],
                risk_level=LEVELS[row[10]],
                auto_status=STATUSES[row[11]],
                final_status=STATUSES[row[12]],
                score=Decimal(row[13]),
                reason=reason,
                evidence=evidence,
                start_line=row[15],
                end_line=row[16],
                good_condition=row[17],
                vulnerable_condition=row[18],
                remediation=row[19],
                overridden=row[20],
                ai_remediation=row[21],
            )
        )
    flush()

    overrides = [
        OverrideRow(
            created_at=r[0],
            hostname=r[1],
            code=r[2],
            name=r[3],
            previous=STATUSES[r[4]],
            new=STATUSES[r[5]],
            reason=r[6],
            actor=f"{r[7]} ({r[8]})" if r[7] else "알 수 없음",
        )
        for r in conn.execute(_sql(OVERRIDES, kind), params).fetchall()
    ]
    quarantined = [
        QuarantinedLog(r[0], r[1], r[2], _error_reasons(r[3]))
        for r in conn.execute(_sql(QUARANTINED, kind), params).fetchall()
    ]
    return ReportData(
        organization=run[2],
        run_title=run[0],
        run_created_at=run[1],
        generated_at=generated_at,
        policy=RiskPolicyView(run[3], run[4], Decimal(run[5]), Decimal(run[6]), Decimal(run[7])),
        assets=assets,
        overrides=overrides,
        quarantined=quarantined,
        comparison=(
            load_comparison(conn, run_id) if kind == "run" else load_bundle_comparison(conn, run_id)
        ),
        classification=run[8],
        logo_png=normalize_logo(run[9]),
        isms=load_isms(conn, run_id, tenant_id, kind),
        web=load_web(conn, run_id, tenant_id, images) if kind == "run" else None,
    )


# --- 생성 --------------------------------------------------------------------------------------


def render_one(kind: ReportType, data: ReportData) -> tuple[ReportType, dict[str, bytes]]:
    """보고서 하나의 DOCX·PDF(3종은 HWPX 포함). 별도 프로세스에서 실행할 수 있도록 최상위 함수."""
    document = BUILDERS[kind](data)
    files = {"docx": build_docx(document), "pdf": build_pdf(document)}
    if kind in HWPX_REPORT_TYPES:
        files["hwpx"] = build_hwpx(document)
    return kind, files


def render_all(
    data: ReportData, progress: Callable[[str, int], None], *, parallel: bool = True
) -> dict[tuple[ReportType, str], bytes]:
    """이 자료의 보고서(4종, 웹 진단 차수는 5종)를 모두 만든다.

    parallel 이면 보고서마다 프로세스를 나눠 동시에 생성한다.
    """
    kinds = report_types(data)
    files: dict[tuple[ReportType, str], bytes] = {}
    if parallel:
        context = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(max_workers=len(kinds), mp_context=context) as pool:
            progress("rendering", 15)
            futures = [pool.submit(render_one, kind, data) for kind in kinds]
            for done, future in enumerate(futures, start=1):
                kind, outputs = future.result()
                files.update({(kind, fmt): content for fmt, content in outputs.items()})
                progress(STEPS[kind][0], 15 + done * 68 // len(kinds))
    else:
        for kind in kinds:
            step, percent = STEPS[kind]
            progress(step, percent)
            _, outputs = render_one(kind, data)
            files.update({(kind, fmt): content for fmt, content in outputs.items()})
    return files


DELETE_OUTPUTS = "delete from {outputs} where {key} = %s"
INSERT_OUTPUT = (
    "insert into {outputs} (tenant_id, {key}, report_type, format, storage_path, "
    "file_size_bytes, expires_at) values (%s, %s, %s, %s, %s, %s, now() + %s)"
)
COMPLETE_JOB = (
    "update {jobs} set status = 'completed', progress_percentage = 100, "
    "current_step = 'completed', completed_at = now() where {key} = %s"
)


def generate_reports(
    conn: psycopg.Connection,
    run_id: UUID,
    tenant_id: UUID,
    store: ReportStore,
    *,
    now: datetime | None = None,
    parallel: bool = True,
    kind: ScopeKind = "run",
    images: ImageSource | None = None,
) -> ReportJobSummary:
    """보고서를 만든다. kind='bundle' 이면 run_id 자리에 진단 묶음 id 를 준다.

    images: 웹 진단 화면 캡처 버킷(web-findings). 웹 진단 차수만 읽는다.
    """
    started = datetime.now(UTC)
    generated_at = now or started
    scope = ReportScope(kind, run_id)

    def progress(step: str, percent: int) -> None:
        conn.execute(_sql(PROGRESS, kind), (percent, step, run_id))

    uploaded: list[str] = []
    try:
        data = load_report_data(conn, run_id, tenant_id, generated_at, kind, images)
        files = render_all(data, progress, parallel=parallel)
        progress("uploading", 88)
        rows = []
        for (report, fmt), content in files.items():
            path = _storage_path(scope, tenant_id, report, fmt)
            store.put(path, content, CONTENT_TYPES[fmt])
            uploaded.append(path)
            rows.append((tenant_id, run_id, report, fmt, path, len(content)))
        progress("saving", 96)
        with conn.transaction():
            conn.execute(_sql(DELETE_OUTPUTS, kind), (run_id,))
            with conn.cursor() as cur:
                cur.executemany(_sql(INSERT_OUTPUT, kind), [(*row, RETENTION) for row in rows])
            conn.execute(_sql(COMPLETE_JOB, kind), (run_id,))
    except Exception as exc:
        logger.exception("보고서 생성 실패: %s %s", kind, run_id)
        message = f"{type(exc).__name__}: {exc}"[:500]
        conn.execute(_sql(FAIL_JOB, kind), (message, run_id))
        if uploaded:
            try:
                store.delete(uploaded)
            except Exception:
                logger.exception("실패한 생성의 임시 산출물 정리 실패: %s", run_id)
        return ReportJobSummary(run_id, "failed", 0, 0, _elapsed(started))
    return ReportJobSummary(
        run_id, "completed", len(files), sum(len(f) for f in files.values()), _elapsed(started)
    )


def _elapsed(started: datetime) -> float:
    return (datetime.now(UTC) - started).total_seconds()


# --- 보존 기한 관리 ----------------------------------------------------------------------------


@dataclass(frozen=True)
class HousekeepingSummary:
    expired_reports: int
    purged_runs: int


def purge_expired(
    conn: psycopg.Connection, reports: ReportStore, raw: ReportStore
) -> HousekeepingSummary:
    """24시간 보존 기한이 지난 보고서를 지우고, 제로 리텐션 테넌트는 원본 로그도 지운다.

    원본 로그 자동 파기 대상: zero_retention_enabled 테넌트에서
    보고서 생성 후 보존 기한이 지난 차수.
    """
    # 원본 파기를 먼저 한다(보고서 만료 처리가 생성 작업 기록을 지우기 전에 대상을 찾아야 함)
    targets = conn.execute(
        """
        select r.id, r.tenant_id,
          array_agg(l.storage_path) filter (where l.storage_path is not null)
        from public.assessment_runs r
        join public.tenants t on t.id = r.tenant_id and t.zero_retention_enabled
        join public.report_jobs j on j.assessment_run_id = r.id and j.status = 'completed'
        left join public.diagnostic_logs l on l.assessment_run_id = r.id
        where r.raw_logs_purged_at is null and r.status = 'completed'
          and j.completed_at <= now() - %s
        group by r.id, r.tenant_id
        """,
        (RETENTION,),
    ).fetchall()
    for run_id, tenant_id, paths in targets:
        if paths:
            raw.delete(list(paths))
        with conn.transaction():
            cleared = conn.execute(
                "update public.diagnostic_logs set storage_path = null "
                "where assessment_run_id = %s and storage_path is not null",
                (run_id,),
            ).rowcount
            conn.execute(
                "update public.assessment_runs set raw_logs_purged_at = now() where id = %s",
                (run_id,),
            )
            conn.execute(
                "insert into public.purge_audit_logs (tenant_id, assessment_run_id, trigger, "
                "purged_log_count) values (%s, %s, 'expiry', %s)",
                (tenant_id, run_id, cleared),
            )
    expired = conn.execute(
        "select assessment_run_id, storage_path from public.generated_reports "
        "where expires_at <= now()"
    ).fetchall()
    if expired:
        reports.delete([row[1] for row in expired])
        runs = sorted({row[0] for row in expired})
        with conn.transaction():
            conn.execute(
                "delete from public.generated_reports where expires_at <= now() "
                "and storage_path = any(%s)",
                ([row[1] for row in expired],),
            )
            conn.execute(
                "delete from public.report_jobs j where j.assessment_run_id = any(%s) "
                "and not exists (select 1 from public.generated_reports g "
                "where g.assessment_run_id = j.assessment_run_id)",
                (runs,),
            )

    bundle_expired = conn.execute(
        "select bundle_id, storage_path from public.bundle_generated_reports "
        "where expires_at <= now()"
    ).fetchall()
    if bundle_expired:
        reports.delete([row[1] for row in bundle_expired])
        bundles = sorted({row[0] for row in bundle_expired})
        with conn.transaction():
            conn.execute(
                "delete from public.bundle_generated_reports where expires_at <= now() "
                "and storage_path = any(%s)",
                ([row[1] for row in bundle_expired],),
            )
            conn.execute(
                "delete from public.bundle_report_jobs j where j.bundle_id = any(%s) "
                "and j.status in ('completed', 'failed') "
                "and not exists (select 1 from public.bundle_generated_reports g "
                "where g.bundle_id = j.bundle_id)",
                (bundles,),
            )

    return HousekeepingSummary(len(expired) + len(bundle_expired), len(targets))
