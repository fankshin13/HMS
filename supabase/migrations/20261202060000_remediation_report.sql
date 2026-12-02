-- 분기 조치 결과 보고서: 분기(1·4·7·10월 1일 시작) 단위로 조치 실적·현황·위험 수용·증빙을 DOCX·PDF 로 만든다.
--   - 생성 요청: 소유자·작업자. 조판은 워커가 한다(진단 보고서와 같은 방식). 같은 분기를 다시 만들면 덮어쓴다.
--   - 산출물: reports 버킷 <tenant>/remediation/<YYYY-Qn>/remediation.{docx,pdf}, 24시간 보관(필요하면 다시 생성).
--   - 다운로드는 접속·작업 기록(remediation_report)에 남는다.

create table public.remediation_report_jobs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  period_start date not null check (
    extract(day from period_start) = 1 and extract(month from period_start) in (1, 4, 7, 10)
  ),
  status public.report_job_status not null default 'queued',
  error_message varchar(1000),
  requested_by uuid,
  requested_at timestamptz not null default now(),
  started_at timestamptz,
  completed_at timestamptz,
  docx_path text,
  pdf_path text,
  docx_bytes int,
  pdf_bytes int,
  expires_at timestamptz,
  constraint remediation_report_unique_period unique (tenant_id, period_start),
  constraint remediation_report_requester_fk foreign key (requested_by, tenant_id)
    references public.users (id, tenant_id) on delete set null (requested_by)
);
create index remediation_report_queue_idx on public.remediation_report_jobs (status, requested_at);
create index remediation_report_requester_idx on public.remediation_report_jobs (requested_by, tenant_id);

alter table public.remediation_report_jobs enable row level security;
revoke all on table public.remediation_report_jobs from public, anon, authenticated, service_role;
grant select on public.remediation_report_jobs to authenticated;
create policy remediation_report_select_member on public.remediation_report_jobs
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

alter table public.access_logs drop constraint access_logs_event_check;
alter table public.access_logs add constraint access_logs_event_check
  check (event in ('login', 'report_download', 'audit_export', 'evidence_download', 'remediation_report'));

-- ---------------------------------------------------------------------------
-- 생성 요청 (소유자·작업자). 진행 중이면 그 상태를 돌려준다. 미래 분기는 거부.
-- ---------------------------------------------------------------------------
create function public.request_remediation_report(p_tenant_id uuid, p_period_start date)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid;
  v_job public.remediation_report_jobs%rowtype;
  v_today date := (now() at time zone 'Asia/Seoul')::date;
begin
  select u.id into v_actor from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor is null then
    raise exception '조치 결과 보고서를 만들 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_period_start is null or extract(day from p_period_start) <> 1
     or extract(month from p_period_start) not in (1, 4, 7, 10) then
    raise exception '분기 시작일(1·4·7·10월 1일)을 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if p_period_start > v_today then
    raise exception '아직 시작하지 않은 분기입니다' using errcode = 'invalid_parameter_value';
  end if;

  select j.* into v_job from public.remediation_report_jobs j
  where j.tenant_id = p_tenant_id and j.period_start = p_period_start for update;
  if v_job.id is not null and v_job.status in ('queued', 'rendering') then
    return jsonb_build_object('id', v_job.id, 'status', v_job.status, 'dispatched', false);
  end if;

  insert into public.remediation_report_jobs as j (tenant_id, period_start, status, requested_by, requested_at)
  values (p_tenant_id, p_period_start, 'queued', v_actor, now())
  on conflict (tenant_id, period_start) do update
  set status = 'queued', error_message = null, requested_by = excluded.requested_by, requested_at = now(),
      started_at = null, completed_at = null
  returning j.* into v_job;
  return jsonb_build_object('id', v_job.id, 'status', v_job.status, 'dispatched', true);
end;
$$;

-- ---------------------------------------------------------------------------
-- 접속 기록: 조치 결과 보고서 다운로드(구성원). 나머지는 20261202030000 과 같다.
-- ---------------------------------------------------------------------------
create or replace function public.record_access_event(
  p_event text,
  p_tenant_id uuid default null,
  p_run_id uuid default null,
  p_detail text default null,
  p_ip text default null,
  p_user_agent text default null
)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ip text;
  v_count int;
  v_tenant uuid;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  begin
    v_ip := host(nullif(btrim(coalesce(p_ip, '')), '')::inet);
  exception when others then
    v_ip := null;
  end;

  if p_event = 'login' then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'login', '매직 링크 로그인', v_ip, left(p_user_agent, 300)
    from public.users u
    where u.auth_user_id = (select auth.uid()) and u.status = 'active';
  elsif p_event = 'report_download' then
    select r.tenant_id into v_tenant from public.assessment_runs r where r.id = p_run_id;
    insert into public.access_logs (tenant_id, user_id, event, run_id, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'report_download', p_run_id, left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where v_tenant is not null and u.tenant_id = v_tenant
      and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  elsif p_event = 'audit_export' then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'audit_export', left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
      and u.status = 'active' and u.role = 'owner';
  elsif p_event in ('evidence_download', 'remediation_report') then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, p_event, left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  else
    raise exception '알 수 없는 기록 종류입니다' using errcode = 'invalid_parameter_value';
  end if;
  get diagnostics v_count = row_count;
  if v_count = 0 and p_event <> 'login' then
    raise exception '기록할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return v_count;
end;
$$;

revoke execute on function public.request_remediation_report(uuid, date) from public, anon, authenticated, service_role;
grant execute on function public.request_remediation_report(uuid, date) to authenticated;
