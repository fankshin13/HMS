-- 진단 묶음: 기간을 정하고 그 기간의 진단 차수 여러 개를 골라 하나로 본다.
-- 결과 화면·항목 상세·이전 진단 비교·ISMS-P 현황·4종 보고서를 묶음 단위로 쓴다.
--
-- · 같은 서버가 묶음 안 여러 차수에 있으면 가장 나중에 등록된 차수의 결과만 쓴다(bundle_results).
-- · 원래 차수와 결과는 바꾸지 않는다. 판정 변경은 차수 화면에서 하고, 묶음은 그 결과를 그대로 읽는다.
-- · 비교 기준은 서버마다 다르다: 묶음에서 쓰는 차수보다 먼저 등록된, 그 서버의 직전 완료 차수.
-- · 보고서는 차수 보고서와 같은 방식(대기열·24시간 보존)으로 별도 표에 둔다.
--   저장 경로: reports/<tenant_id>/bundles/<bundle_id>/<report_type>.<format>

create table public.assessment_bundles (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  title varchar(200) not null check (char_length(btrim(title)) between 1 and 200),
  period_start date not null,
  period_end date not null,
  created_by uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint assessment_bundles_period check (period_end >= period_start),
  constraint assessment_bundles_id_tenant unique (id, tenant_id),
  constraint assessment_bundles_creator_fk foreign key (created_by, tenant_id)
    references public.users (id, tenant_id) on delete set null (created_by)
);
create index assessment_bundles_tenant_idx on public.assessment_bundles (tenant_id, period_end desc);
create index assessment_bundles_creator_idx on public.assessment_bundles (created_by, tenant_id);
create trigger set_updated_at before update on public.assessment_bundles
  for each row execute function private.set_updated_at();

create table public.assessment_bundle_runs (
  bundle_id uuid not null,
  run_id uuid not null,
  tenant_id uuid not null,
  added_at timestamptz not null default now(),
  primary key (bundle_id, run_id),
  constraint assessment_bundle_runs_bundle_fk foreign key (bundle_id, tenant_id)
    references public.assessment_bundles (id, tenant_id) on delete cascade,
  constraint assessment_bundle_runs_run_fk foreign key (run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade
);
create index assessment_bundle_runs_run_idx on public.assessment_bundle_runs (run_id, tenant_id);
create index assessment_bundle_runs_bundle_tenant_idx on public.assessment_bundle_runs (bundle_id, tenant_id);

alter table public.assessment_bundles enable row level security;
alter table public.assessment_bundle_runs enable row level security;
revoke all on table public.assessment_bundles from public, anon, authenticated, service_role;
revoke all on table public.assessment_bundle_runs from public, anon, authenticated, service_role;
grant select on public.assessment_bundles, public.assessment_bundle_runs to authenticated, service_role;
create policy assessment_bundles_select_member on public.assessment_bundles
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create policy assessment_bundle_runs_select_member on public.assessment_bundle_runs
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 묶음 보고서 대기열·산출물 (차수 보고서와 같은 구조)
-- ---------------------------------------------------------------------------
create table public.bundle_report_jobs (
  bundle_id uuid primary key,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  status public.report_job_status not null default 'queued',
  progress_percentage int not null default 0 check (progress_percentage between 0 and 100),
  current_step varchar(50) not null default 'queued',
  error_message varchar(1000),
  requested_by uuid,
  requested_at timestamptz not null default now(),
  started_at timestamptz,
  completed_at timestamptz,
  constraint bundle_report_jobs_bundle_fk foreign key (bundle_id, tenant_id)
    references public.assessment_bundles (id, tenant_id) on delete cascade,
  constraint bundle_report_jobs_requester_fk foreign key (requested_by, tenant_id)
    references public.users (id, tenant_id) on delete set null (requested_by)
);
create index bundle_report_jobs_queue_idx on public.bundle_report_jobs (status, requested_at);
create index bundle_report_jobs_tenant_idx on public.bundle_report_jobs (tenant_id);
create index bundle_report_jobs_requester_idx on public.bundle_report_jobs (requested_by, tenant_id);

create table public.bundle_generated_reports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  bundle_id uuid not null,
  report_type public.report_type not null,
  format public.report_format not null,
  storage_path varchar(500) not null unique,
  file_size_bytes bigint not null check (file_size_bytes >= 0),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint bundle_generated_reports_bundle_fk foreign key (bundle_id, tenant_id)
    references public.assessment_bundles (id, tenant_id) on delete cascade,
  constraint bundle_generated_reports_unique unique (bundle_id, report_type, format)
);
create index bundle_generated_reports_tenant_idx on public.bundle_generated_reports (tenant_id);
create index bundle_generated_reports_bundle_idx on public.bundle_generated_reports (bundle_id, tenant_id);
create index bundle_generated_reports_expires_idx on public.bundle_generated_reports (expires_at);

alter table public.bundle_report_jobs enable row level security;
alter table public.bundle_generated_reports enable row level security;
revoke all on table public.bundle_report_jobs from public, anon, authenticated, service_role;
revoke all on table public.bundle_generated_reports from public, anon, authenticated, service_role;
grant select on public.bundle_report_jobs, public.bundle_generated_reports to authenticated;
grant select, insert, update, delete on public.bundle_report_jobs, public.bundle_generated_reports to service_role;
create policy bundle_report_jobs_select_member on public.bundle_report_jobs
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create policy bundle_generated_reports_select_member on public.bundle_generated_reports
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 묶음 결과: 서버마다 묶음 안에서 가장 나중에 등록된 차수의 결과만. 호출자 권한(RLS)으로 읽는다.
-- ---------------------------------------------------------------------------
create function public.bundle_results(p_bundle_id uuid)
returns setof public.inspection_item_results
language sql
stable
set search_path = ''
as $$
  select i.*
  from public.inspection_item_results i
  join (
    select distinct on (x.asset_id) x.asset_id, x.run_id
    from (
      select distinct r2.asset_id, br.run_id, r.created_at
      from public.assessment_bundle_runs br
      join public.assessment_runs r on r.id = br.run_id
      join public.inspection_item_results r2 on r2.assessment_run_id = br.run_id
      where br.bundle_id = p_bundle_id
    ) x
    order by x.asset_id, x.created_at desc, x.run_id desc
  ) pick on pick.run_id = i.assessment_run_id and pick.asset_id = i.asset_id;
$$;
revoke execute on function public.bundle_results(uuid) from public, anon;
grant execute on function public.bundle_results(uuid) to authenticated, service_role;

-- 묶음의 서버 목록과 각 서버 결과를 가져온 차수(항목 상세의 서버 필터·출처 표시용). 호출자 권한(RLS).
create function public.bundle_assets(p_bundle_id uuid)
returns table (asset_id uuid, hostname varchar, run_id uuid, run_title varchar)
language sql
stable
set search_path = ''
as $$
  select distinct on (x.asset_id) x.asset_id, a.hostname, x.run_id, r.title
  from (
    select distinct i.asset_id, i.assessment_run_id as run_id
    from public.bundle_results(p_bundle_id) i
  ) x
  join public.assets a on a.id = x.asset_id
  join public.assessment_runs r on r.id = x.run_id
  order by x.asset_id;
$$;
revoke execute on function public.bundle_assets(uuid) from public, anon;
grant execute on function public.bundle_assets(uuid) to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 묶음 저장(만들기·고치기). 소유자·작업자. 차수는 분석 완료 + 기간(서울 날짜) 안에 등록된 것만.
-- 구성이 바뀌면 만들어 둔 보고서는 바로 만료하고 조판 기록을 지운다(파일은 워커가 정리).
-- ---------------------------------------------------------------------------
create function public.save_assessment_bundle(
  p_tenant_id uuid,
  p_bundle_id uuid,
  p_title text,
  p_period_start date,
  p_period_end date,
  p_run_ids uuid[]
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_title text := btrim(coalesce(p_title, ''));
  v_id uuid := p_bundle_id;
  v_runs uuid[];
  v_bad int;
begin
  if not private.has_tenant_role(p_tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 묶음을 저장할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  if v_user is null then
    raise exception '진단 묶음을 저장할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(v_title) not between 1 and 200 then
    raise exception '묶음 이름은 1~200자여야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if p_period_start is null or p_period_end is null or p_period_end < p_period_start
     or p_period_end - p_period_start > 366 then
    raise exception '기간이 올바르지 않습니다(최대 1년)' using errcode = 'invalid_parameter_value';
  end if;
  select coalesce(array_agg(distinct x), '{}') into v_runs from unnest(p_run_ids) x where x is not null;
  if cardinality(v_runs) not between 1 and 500 then
    raise exception '진단 차수를 1~500개 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;

  select count(*) into v_bad
  from unnest(v_runs) x
  left join public.assessment_runs r on r.id = x and r.tenant_id = p_tenant_id
  where r.id is null or r.status <> 'completed'
     or (r.created_at at time zone 'Asia/Seoul')::date not between p_period_start and p_period_end;
  if v_bad > 0 then
    raise exception '기간 안에 등록된 분석 완료 차수만 묶을 수 있습니다(맞지 않는 차수 %개)', v_bad
      using errcode = 'invalid_parameter_value';
  end if;

  if v_id is null then
    insert into public.assessment_bundles (tenant_id, title, period_start, period_end, created_by)
    values (p_tenant_id, v_title, p_period_start, p_period_end, v_user)
    returning id into v_id;
  else
    update public.assessment_bundles
    set title = v_title, period_start = p_period_start, period_end = p_period_end
    where id = v_id and tenant_id = p_tenant_id;
    if not found then
      raise exception '진단 묶음을 찾을 수 없습니다' using errcode = 'no_data_found';
    end if;
    if exists (
      select 1 from public.bundle_report_jobs j
      where j.bundle_id = v_id and j.status in ('queued', 'rendering')
    ) then
      raise exception '보고서를 만드는 중에는 묶음을 고칠 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
    end if;
    delete from public.assessment_bundle_runs where bundle_id = v_id and run_id <> all (v_runs);
    update public.bundle_generated_reports set expires_at = now()
    where bundle_id = v_id and expires_at > now();
    delete from public.bundle_report_jobs where bundle_id = v_id;
  end if;

  insert into public.assessment_bundle_runs (bundle_id, run_id, tenant_id)
  select v_id, x, p_tenant_id from unnest(v_runs) x
  on conflict (bundle_id, run_id) do nothing;
  return v_id;
end;
$$;
revoke execute on function public.save_assessment_bundle(uuid, uuid, text, date, date, uuid[])
  from public, anon, authenticated, service_role;
grant execute on function public.save_assessment_bundle(uuid, uuid, text, date, date, uuid[]) to authenticated;

-- 묶음 삭제(소유자·작업자). 보고서 파일은 호출자가 저장소에서 먼저 지운다. 원래 차수는 그대로.
create function public.delete_assessment_bundle(p_bundle_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
begin
  select b.tenant_id into v_tenant from public.assessment_bundles b where b.id = p_bundle_id for update;
  if v_tenant is null
     or not private.has_tenant_role(v_tenant, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 묶음이 없거나 삭제할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if exists (
    select 1 from public.bundle_report_jobs j
    where j.bundle_id = p_bundle_id and j.status in ('queued', 'rendering')
  ) then
    raise exception '보고서를 만드는 중에는 묶음을 삭제할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  delete from public.assessment_bundles where id = p_bundle_id;
end;
$$;
revoke execute on function public.delete_assessment_bundle(uuid) from public, anon, authenticated, service_role;
grant execute on function public.delete_assessment_bundle(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 묶음 요약: 차수·서버·판정 수와 위험 등급별 취약 수
-- ---------------------------------------------------------------------------
create function public.get_bundle_overview(p_bundle_id uuid)
returns table (
  run_count int,
  total_assets int,
  superseded_assets int,
  quarantined_logs int,
  total_checks int,
  good_count int,
  vulnerable_count int,
  na_count int,
  critical_count int,
  warning_count int,
  caution_count int,
  max_risk_score numeric,
  critical_threshold int,
  warning_threshold int
)
language sql
stable
set search_path = ''
as $$
  with b as (
    select b.id, b.tenant_id,
      coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = b.tenant_id), 15) as critical,
      coalesce((select p.warning_threshold from public.risk_scoring_policies p where p.tenant_id = b.tenant_id), 8) as warning
    from public.assessment_bundles b where b.id = p_bundle_id
  ),
  res as (select * from public.bundle_results(p_bundle_id)),
  member_assets as (
    select i.asset_id, count(distinct i.assessment_run_id) as runs
    from public.assessment_bundle_runs br
    join public.inspection_item_results i on i.assessment_run_id = br.run_id
    where br.bundle_id = p_bundle_id
    group by i.asset_id
  )
  select
    (select count(*)::int from public.assessment_bundle_runs br where br.bundle_id = b.id),
    (select count(distinct asset_id)::int from res),
    (select count(*)::int from member_assets where runs > 1),
    (select count(*)::int from public.diagnostic_logs l
       join public.assessment_bundle_runs br on br.run_id = l.assessment_run_id
       where br.bundle_id = b.id and l.parse_status <> 'success'),
    (select count(*)::int from res),
    (select count(*)::int from res where final_status = 'good'),
    (select count(*)::int from res where final_status = 'vulnerable'),
    (select count(*)::int from res where final_status = 'na'),
    (select count(*)::int from res where final_status = 'vulnerable' and calculated_risk_score >= b.critical),
    (select count(*)::int from res where final_status = 'vulnerable'
       and calculated_risk_score >= b.warning and calculated_risk_score < b.critical),
    (select count(*)::int from res where final_status = 'vulnerable' and calculated_risk_score < b.warning),
    coalesce((select max(calculated_risk_score) from res), 0),
    b.critical,
    b.warning
  from b;
$$;
revoke execute on function public.get_bundle_overview(uuid) from public, anon;
grant execute on function public.get_bundle_overview(uuid) to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 묶음 비교: 서버마다 묶음에서 쓰는 차수와 그 서버의 직전 완료 차수를 비교한다.
-- ---------------------------------------------------------------------------
create function public.compare_bundle(p_bundle_id uuid)
returns table (
  change text,
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  item_code varchar,
  item_name varchar,
  risk_level public.compliance_risk_level,
  base_status public.item_status,
  target_status public.item_status,
  base_score numeric,
  target_score numeric,
  base_run_id uuid,
  base_run_title varchar,
  base_run_created_at timestamptz
)
language sql
stable
set search_path = ''
as $$
  with target as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, i.assessment_run_id,
      r.created_at as run_created_at, i.tenant_id
    from public.bundle_results(p_bundle_id) i
    join public.assessment_runs r on r.id = i.assessment_run_id
  ),
  target_assets as (
    select distinct asset_id, assessment_run_id, run_created_at, tenant_id from target
  ),
  base_runs as (
    select ta.asset_id,
      (select b.id from public.assessment_runs b
       where b.tenant_id = ta.tenant_id and b.status = 'completed' and b.created_at < ta.run_created_at
         and exists (select 1 from public.inspection_item_results bi
                     where bi.assessment_run_id = b.id and bi.asset_id = ta.asset_id)
       order by b.created_at desc, b.id desc limit 1) as base_run_id
    from target_assets ta
  ),
  base as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, i.assessment_run_id
    from base_runs br
    join public.inspection_item_results i on i.assessment_run_id = br.base_run_id and i.asset_id = br.asset_id
  ),
  paired as (
    select t.asset_id, t.item_code,
      b.final_status as base_status, t.final_status as target_status,
      b.calculated_risk_score as base_score, t.calculated_risk_score as target_score,
      br.base_run_id,
      case
        when b.final_status = 'vulnerable' and t.final_status = 'vulnerable' then 'still_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'good' then 'improved'
        when b.final_status in ('good', 'na') and t.final_status = 'vulnerable' then 'regressed'
        when b.asset_id is null and t.final_status = 'vulnerable' then 'new_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'na' then 'not_assessed'
      end as change
    from target t
    join base_runs br on br.asset_id = t.asset_id
    left join base b on b.asset_id = t.asset_id and b.item_code = t.item_code
    union all
    -- 직전에는 취약이었는데 이번 차수에 항목 결과가 없는 경우
    select b.asset_id, b.item_code, b.final_status, null, b.calculated_risk_score, null,
      b.assessment_run_id, 'not_assessed'
    from base b
    where b.final_status = 'vulnerable'
      and not exists (select 1 from target t where t.asset_id = b.asset_id and t.item_code = b.item_code)
  )
  select p.change, p.asset_id, a.hostname, a.ip_address, p.item_code, g.name, g.risk_level,
    p.base_status, p.target_status, p.base_score, p.target_score,
    p.base_run_id, br.title, br.created_at
  from paired p
  join public.assets a on a.id = p.asset_id
  join public.compliance_guidelines g on g.item_code = p.item_code
  left join public.assessment_runs br on br.id = p.base_run_id
  where p.change is not null
  order by
    case p.change when 'regressed' then 1 when 'new_vulnerable' then 2 when 'still_vulnerable' then 3
                  when 'improved' then 4 else 5 end,
    coalesce(p.target_score, p.base_score) desc, a.hostname, p.item_code;
$$;
revoke execute on function public.compare_bundle(uuid) from public, anon;
grant execute on function public.compare_bundle(uuid) to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 묶음 ISMS-P 통제항목 이행 현황 (isms_control_status 와 같은 규칙, 결과만 묶음 결과)
-- ---------------------------------------------------------------------------
create function public.isms_bundle_status(p_bundle_id uuid)
returns table (
  control_code varchar,
  domain varchar,
  name varchar,
  description varchar,
  sort_order int,
  item_count int,
  good_count int,
  vulnerable_count int,
  accepted_count int,
  na_count int,
  overdue_count int,
  status text
)
language sql
stable
set search_path = ''
as $$
  with bundle as (
    select b.id, b.tenant_id from public.assessment_bundles b where b.id = p_bundle_id
  ),
  results as (
    select r.item_code, r.final_status,
      (t.status = 'risk_accepted') as accepted,
      (t.status in ('open', 'in_progress') and t.due_date < (now() at time zone 'Asia/Seoul')::date) as overdue
    from public.bundle_results(p_bundle_id) r
    left join public.remediation_tasks t
      on t.tenant_id = r.tenant_id and t.asset_id = r.asset_id and t.item_code = r.item_code and t.status <> 'merged'
  ),
  mapped as (
    select m.control_code, res.*
    from bundle
    cross join lateral public.isms_effective_mappings(bundle.tenant_id) m
    join results res on res.item_code = m.item_code
  ),
  counts as (
    select control_code,
      count(*)::int as item_count,
      count(*) filter (where final_status = 'good')::int as good_count,
      count(*) filter (where final_status = 'vulnerable' and not coalesce(accepted, false))::int as vulnerable_count,
      count(*) filter (where final_status = 'vulnerable' and coalesce(accepted, false))::int as accepted_count,
      count(*) filter (where final_status = 'na')::int as na_count,
      count(*) filter (where final_status = 'vulnerable' and coalesce(overdue, false))::int as overdue_count
    from mapped group by control_code
    union all
    select '2.11.2',
      count(*)::int,
      count(*) filter (where final_status = 'good')::int,
      count(*) filter (where final_status = 'vulnerable' and not coalesce(accepted, false))::int,
      count(*) filter (where final_status = 'vulnerable' and coalesce(accepted, false))::int,
      count(*) filter (where final_status = 'na')::int,
      count(*) filter (where final_status = 'vulnerable' and coalesce(overdue, false))::int
    from results
  )
  select c.code, c.domain, c.name, c.description, c.sort_order,
    coalesce(k.item_count, 0), coalesce(k.good_count, 0), coalesce(k.vulnerable_count, 0),
    coalesce(k.accepted_count, 0), coalesce(k.na_count, 0), coalesce(k.overdue_count, 0),
    case
      when coalesce(k.item_count, 0) = coalesce(k.na_count, 0) then 'not_applicable'
      when c.code = '2.11.2' then case when k.overdue_count > 0 then 'partial' else 'compliant' end
      when k.vulnerable_count = 0 then 'compliant'
      when k.good_count + k.accepted_count = 0 then 'noncompliant'
      else 'partial'
    end
  from public.isms_controls c
  left join counts k on k.control_code = c.code
  where exists (select 1 from bundle)
  order by c.sort_order;
$$;
revoke execute on function public.isms_bundle_status(uuid) from public, anon;
grant execute on function public.isms_bundle_status(uuid) to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 묶음 보고서 조판 요청(소유자·작업자). request_report_generation 과 같은 규칙.
-- ---------------------------------------------------------------------------
create function public.request_bundle_report_generation(p_bundle_id uuid, p_force boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_bundle public.assessment_bundles%rowtype;
  v_actor_id uuid;
  v_job public.bundle_report_jobs%rowtype;
  v_valid int;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select b.* into v_bundle from public.assessment_bundles b where b.id = p_bundle_id;
  select u.id into v_actor_id
  from public.users u
  where v_bundle.id is not null
    and u.tenant_id = v_bundle.tenant_id
    and u.auth_user_id = (select auth.uid())
    and u.status = 'active'
    and u.role in ('owner', 'operator');
  if v_actor_id is null then
    raise exception '진단 묶음이 없거나 보고서를 생성할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if exists (
    select 1 from public.assessment_bundle_runs br
    join public.assessment_runs r on r.id = br.run_id
    where br.bundle_id = p_bundle_id and r.status <> 'completed'
  ) then
    raise exception '분석 중인 진단 차수가 있어 보고서를 생성할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  select j.* into v_job from public.bundle_report_jobs j where j.bundle_id = p_bundle_id for update;
  if v_job.bundle_id is not null and v_job.status in ('queued', 'rendering') then
    return jsonb_build_object('bundle_id', p_bundle_id, 'status', v_job.status, 'dispatched', false);
  end if;

  select count(*) into v_valid
  from public.bundle_generated_reports g
  where g.bundle_id = p_bundle_id and g.expires_at > now();
  if not p_force and v_job.status = 'completed' and v_valid = 8 then
    return jsonb_build_object('bundle_id', p_bundle_id, 'status', 'completed', 'dispatched', false);
  end if;

  insert into public.bundle_report_jobs as j (
    bundle_id, tenant_id, status, progress_percentage, current_step, error_message,
    requested_by, requested_at, started_at, completed_at
  ) values (
    p_bundle_id, v_bundle.tenant_id, 'queued', 0, 'queued', null, v_actor_id, now(), null, null
  )
  on conflict (bundle_id) do update
  set status = 'queued', progress_percentage = 0, current_step = 'queued', error_message = null,
      requested_by = excluded.requested_by, requested_at = now(), started_at = null, completed_at = null;

  return jsonb_build_object('bundle_id', p_bundle_id, 'status', 'queued', 'dispatched', true);
end;
$$;
revoke execute on function public.request_bundle_report_generation(uuid, boolean) from public, anon, authenticated, service_role;
grant execute on function public.request_bundle_report_generation(uuid, boolean) to authenticated;

-- ---------------------------------------------------------------------------
-- 접속 기록: 진단 묶음 보고서 다운로드는 차수 없이 테넌트로 남긴다(구성원만).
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
    if p_run_id is null then
      v_tenant := p_tenant_id; -- 진단 묶음 보고서: 차수 없이 테넌트로 기록
    else
      select r.tenant_id into v_tenant from public.assessment_runs r where r.id = p_run_id;
    end if;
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
