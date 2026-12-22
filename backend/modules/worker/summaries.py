"""조치 요약 대기열: 요청 1건을 선점해 LLM 으로 권고문을 만들고 저장한다.

판정 결과·위험 점수는 읽기만 한다. 보낸 내용은 해시만 저장하고, 실패 사유에는 비밀을 넣지 않는다.
"""

import logging
from dataclasses import dataclass
from uuid import UUID

import psycopg

from modules.llm.prompt import ItemContext, SummaryFormatError, build_prompt, format_summary
from modules.llm.providers import LlmError, LlmSettings, ProviderFactory, provider_from_env

STALE_GENERATING = "10 minutes"

CLAIM = """
update public.remediation_summaries m
set status = 'generating', started_at = now(), error_message = null
where m.id = (
  select q.id from public.remediation_summaries q
  where q.status = 'queued' or (q.status = 'generating' and q.started_at < now() - %s::interval)
  order by q.requested_at
  limit 1
  for update skip locked
)
returning m.id
"""

CONTEXT = """
select coalesce(s.mode, 'disabled'), coalesce(s.commercial_model, 'claude-opus-5-6'),
  s.isolated_endpoint, s.isolated_model, coalesce(s.send_evidence, false),
  i.final_status::text,
  g.item_code, g.name, g.risk_level::text, g.standard_criteria, g.vulnerable_condition,
  g.remediation_guide, a.os_type::text, a.os_version, a.environment,
  a.hostname, a.label, a.ip_address, coalesce(i.stdout_snippet, '')
from public.remediation_summaries m
join public.inspection_item_results i on i.id = m.inspection_item_result_id
join public.assets a on a.id = i.asset_id
join public.compliance_guidelines g on g.item_code = i.item_code
left join public.llm_settings s on s.tenant_id = m.tenant_id
where m.id = %s
"""

COMPLETE = """
update public.remediation_summaries
set status = 'completed', summary = %s, provider = %s, model = %s, prompt_sha256 = %s,
    masked = %s, input_tokens = %s, output_tokens = %s, error_message = null, completed_at = now()
where id = %s and status = 'generating'
"""

FAIL = """
update public.remediation_summaries
set status = 'failed', error_message = left(%s, 500), completed_at = now()
where id = %s and status = 'generating'
"""


@dataclass(frozen=True)
class SummaryOutcome:
    summary_id: UUID
    status: str


def claim_next_summary(conn: psycopg.Connection) -> UUID | None:
    with conn.transaction():
        row = conn.execute(CLAIM, (STALE_GENERATING,)).fetchone()
    return row[0] if row else None


def _split_reason(snippet: str) -> tuple[str, str]:
    """판정 근거(첫 줄)와 스크립트 원문(나머지). 보고서 쪽 _split_snippet 과 같은 규칙."""
    head, _, rest = snippet.partition("\n")
    if head.startswith("[판정 근거] "):
        return head.removeprefix("[판정 근거] "), rest
    return "", snippet


def generate_summary(
    conn: psycopg.Connection, summary_id: UUID, factory: ProviderFactory = provider_from_env
) -> SummaryOutcome:
    row = conn.execute(CONTEXT, (summary_id,)).fetchone()
    if row is None:
        return SummaryOutcome(summary_id, "missing")
    settings = LlmSettings(row[0], row[1], row[2], row[3], bool(row[4]))
    try:
        if settings.mode == "disabled":
            raise LlmError("LLM 연동이 꺼져 있습니다")
        if row[5] != "vulnerable":
            raise LlmError("취약 항목이 아니어서 만들지 않았습니다(판정이 바뀜)")
        reason, evidence = _split_reason(row[18])
        ctx = ItemContext(
            item_code=row[6],
            item_name=row[7],
            risk_level=row[8],
            standard_criteria=row[9],
            vulnerable_condition=row[10],
            remediation_guide=row[11],
            os_type=row[12],
            os_version=row[13],
            environment=row[14],
            hostname=row[15],
            label=row[16],
            ip_address=row[17],
            reason=reason,
            evidence=evidence,
        )
        commercial = settings.mode == "commercial"
        # 상용: 가림 적용, 증적은 소유자가 켰을 때만. 격리(사내): 가림 없이 증적 포함.
        prompt = build_prompt(
            ctx, mask=commercial, send_evidence=settings.send_evidence or not commercial
        )
        provider = factory(settings)
        result = provider.generate(prompt)
        text = format_summary(result.text)
    except (LlmError, SummaryFormatError) as exc:
        conn.execute(FAIL, (str(exc), summary_id))
        logging.warning("조치 요약 %s 실패: %s", summary_id, exc)
        return SummaryOutcome(summary_id, "failed")
    conn.execute(
        COMPLETE,
        (
            text,
            settings.mode,
            result.model[:100],
            prompt.sha256(provider.model),
            prompt.masked,
            result.input_tokens,
            result.output_tokens,
            summary_id,
        ),
    )
    return SummaryOutcome(summary_id, "completed")
