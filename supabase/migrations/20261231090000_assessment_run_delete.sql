-- 진단 차수 삭제(삭제 표시).
-- 감사 기록(원본 파기·보고서 다운로드·추가 업로드·판정 변경·조치 이력)이 차수를 참조하고 지울 수 없으므로
-- 행을 지우지 않고 deleted_at 으로 표시한 뒤 화면·집계·묶음·일정·비교에서 모두 뺀다.
-- 사람이 손댄 조치 과제(담당자·메모·위험 수용·증빙·수동 변경)가 걸려 있거나,
-- 이 차수에서만 나온 조치 과제가 있으면 삭제를 막는다.

alter table public.assessment_runs
  add column deleted_at timestamptz,
  add column deleted_by uuid references public.users (id);

-- 삭제 이력(추가만 가능)
create table public.assessment_run_deletions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  assessment_run_id uuid not null,
  actor_user_id uuid not null references public.users (id),
  reason varchar(500) not null check (length(btrim(reason)) > 0),
  result_count integer not null check (result_count >= 0),
  log_count integer not null check (log_count >= 0),
  repointed_task_count integer not null check (repointed_task_count >= 0),
  removed_bundle_count integer not null check (removed_bundle_count >= 0),
  created_at timestamptz not null default clock_timestamp(),
  foreign key (assessment_run_id, tenant_id) references public.assessment_runs (id, tenant_id)
);
create index assessment_run_deletions_tenant_idx
  on public.assessment_run_deletions (tenant_id, created_at desc);
alter table public.assessment_run_deletions enable row level security;
create policy assessment_run_deletions_select_member on public.assessment_run_deletions
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create trigger assessment_run_deletions_no_update_delete
  before update or delete on public.assessment_run_deletions
  for each row execute function private.reject_audit_log_mutation();
create trigger assessment_run_deletions_no_truncate
  before truncate on public.assessment_run_deletions
  for each statement execute function private.reject_audit_log_mutation();
revoke all on public.assessment_run_deletions from anon, authenticated;
grant select on public.assessment_run_deletions to authenticated;

-- 화면에서 삭제된 차수와 그 결과·로그를 숨긴다(멤버 조회 정책)
drop policy assessment_runs_select_member on public.assessment_runs;
create policy assessment_runs_select_member on public.assessment_runs
  for select to authenticated
  using ((select private.is_tenant_member(tenant_id)) and deleted_at is null);

drop policy inspection_results_select_member on public.inspection_item_results;
create policy inspection_results_select_member on public.inspection_item_results
  for select to authenticated
  using (
    (select private.is_tenant_member(tenant_id))
    and exists (
      select 1 from public.assessment_runs r
      where r.id = assessment_run_id and r.deleted_at is null
    )
  );

drop policy diagnostic_logs_select_member on public.diagnostic_logs;
create policy diagnostic_logs_select_member on public.diagnostic_logs
  for select to authenticated
  using (
    (select private.is_tenant_member(tenant_id))
    and exists (
      select 1 from public.assessment_runs r
      where r.id = assessment_run_id and r.deleted_at is null
    )
  );

-- 삭제된 차수에는 추가 업로드·판정 변경·보고서·묶음 추가를 막는다(관리자 권한 함수·워커 포함)
create or replace function private.reject_deleted_run()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  v_run uuid;
begin
  if tg_table_name = 'assessment_runs' then
    if old.deleted_at is not null
       and (new.deleted_at is null or new.status is distinct from old.status) then
      raise exception '삭제된 진단 차수입니다' using errcode = 'no_data_found';
    end if;
    return new;
  end if;
  -- 묶음 표는 run_id, 나머지는 assessment_run_id
  v_run := coalesce(to_jsonb(new) ->> 'run_id', to_jsonb(new) ->> 'assessment_run_id')::uuid;
  if exists (select 1 from public.assessment_runs r where r.id = v_run and r.deleted_at is not null) then
    raise exception '삭제된 진단 차수입니다' using errcode = 'no_data_found';
  end if;
  return new;
end;
$$;

create trigger assessment_runs_reject_deleted
  before update on public.assessment_runs
  for each row execute function private.reject_deleted_run();
create trigger diagnostic_logs_reject_deleted
  before insert on public.diagnostic_logs
  for each row execute function private.reject_deleted_run();
create trigger inspection_results_reject_deleted
  before insert or update of final_status on public.inspection_item_results
  for each row execute function private.reject_deleted_run();
create trigger report_jobs_reject_deleted
  before insert or update on public.report_jobs
  for each row execute function private.reject_deleted_run();
create trigger assessment_bundle_runs_reject_deleted
  before insert on public.assessment_bundle_runs
  for each row execute function private.reject_deleted_run();

-- 워커(관리자 권한)도 거치는 차수 선택 함수에서 삭제된 차수를 뺀다
create or replace function public.default_compare_base(p_run_id uuid)
returns uuid
language sql
stable
set search_path = ''
as $$
  select b.id
  from public.assessment_runs t
  join public.assessment_runs b
    on b.tenant_id = t.tenant_id and b.id <> t.id and b.status = 'completed'
   and b.created_at < t.created_at and b.deleted_at is null
  where t.id = p_run_id
    and exists (
      select 1
      from public.inspection_item_results bi
      join public.inspection_item_results ti
        on ti.asset_id = bi.asset_id and ti.assessment_run_id = t.id
      where bi.assessment_run_id = b.id
    )
  order by b.created_at desc
  limit 1;
$$;

create or replace function public.compare_bundle(p_bundle_id uuid)
returns table (
  change text, asset_id uuid, hostname varchar, ip_address varchar, item_code varchar,
  item_name varchar, risk_level public.compliance_risk_level, base_status public.item_status,
  target_status public.item_status, base_score numeric, target_score numeric,
  base_run_id uuid, base_run_title varchar, base_run_created_at timestamptz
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
         and b.deleted_at is null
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

-- 삭제 가능 여부(화면 확인용, 삭제 함수도 같은 기준을 쓴다)
create or replace function private.run_delete_blocker(p_run_id uuid)
returns text
language sql
stable
security definer
set search_path = ''
as $$
  with refs as (
    select t.* from public.remediation_tasks t
    where t.status <> 'merged'
      and (p_run_id in (t.first_run_id, t.latest_run_id) or t.verified_run_id = p_run_id)
  )
  select case
    when exists (
      select 1 from refs t
      where t.assignee_user_id is not null or t.note is not null or t.accepted_at is not null
        or t.status in ('in_progress', 'fixed_pending', 'risk_accepted')
        or exists (select 1 from public.remediation_risk_requests q where q.task_id = t.id)
        or exists (select 1 from public.remediation_evidence e where e.task_id = t.id)
        or exists (select 1 from public.remediation_events ev
                   where ev.task_id = t.id and ev.event not in ('created', 'reopened', 'verified'))
    ) then 'remediation_in_use'
    when exists (
      select 1 from refs t
      where not exists (
        select 1 from public.inspection_item_results i
        join public.assessment_runs r on r.id = i.assessment_run_id
        where i.asset_id = t.asset_id and i.item_code = t.item_code
          and r.id <> p_run_id and r.status = 'completed' and r.deleted_at is null
      )
    ) then 'remediation_only_here'
    when exists (
      select 1 from public.assessment_bundle_runs br
      join public.bundle_report_jobs j on j.bundle_id = br.bundle_id
      where br.run_id = p_run_id and j.status in ('queued', 'rendering')
    ) then 'bundle_report_running'
    when exists (
      select 1 from public.report_jobs j
      where j.assessment_run_id = p_run_id and j.status in ('queued', 'rendering')
    ) then 'report_running'
  end;
$$;
revoke all on function private.run_delete_blocker(uuid) from public, anon, authenticated;

create or replace function public.get_run_delete_check(p_run_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
begin
  select r.* into v_run from public.assessment_runs r where r.id = p_run_id and r.deleted_at is null;
  if v_run.id is null
     or not private.has_tenant_role(v_run.tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 차수가 없거나 삭제할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return jsonb_build_object(
    'blocker', case when v_run.status in ('queued', 'parsing', 'scoring', 'rendering') then 'in_progress'
                    else private.run_delete_blocker(p_run_id) end,
    'result_count', (select count(*) from public.inspection_item_results i where i.assessment_run_id = p_run_id),
    'asset_count', (select count(distinct i.asset_id) from public.inspection_item_results i
                    where i.assessment_run_id = p_run_id),
    'task_count', (select count(*) from public.remediation_tasks t
                   where t.status <> 'merged'
                     and (p_run_id in (t.first_run_id, t.latest_run_id) or t.verified_run_id = p_run_id)),
    'bundle_count', (select count(*) from public.assessment_bundle_runs br where br.run_id = p_run_id)
  );
end;
$$;
revoke all on function public.get_run_delete_check(uuid) from public, anon;
grant execute on function public.get_run_delete_check(uuid) to authenticated;

-- 차수 삭제(소유자·운영자). 원본 로그·보고서 파일은 화면 서버가 먼저 지운다.
create or replace function public.delete_assessment_run(p_run_id uuid, p_reason text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
  v_actor uuid;
  v_blocker text;
  v_reason text := btrim(coalesce(p_reason, ''));
  v_results int;
  v_logs int;
  v_had_reports boolean;
  v_tasks int := 0;
  v_bundles int;
  v_critical numeric;
  v_warning numeric;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select r.* into v_run from public.assessment_runs r where r.id = p_run_id for update;
  select u.id into v_actor
  from public.users u
  where v_run.id is not null and v_run.deleted_at is null
    and u.tenant_id = v_run.tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor is null then
    raise exception '진단 차수가 없거나 삭제할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if length(v_reason) = 0 or length(v_reason) > 500 then
    raise exception '삭제 사유를 1~500자로 입력하세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_run.status in ('queued', 'parsing', 'scoring', 'rendering') then
    raise exception '분석이 진행 중인 진단 차수는 삭제할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  v_blocker := private.run_delete_blocker(p_run_id);
  if v_blocker is not null then
    raise exception '연결된 작업이 있어 삭제할 수 없습니다: %', v_blocker
      using errcode = 'object_not_in_prerequisite_state', detail = v_blocker;
  end if;

  select count(*) into v_results from public.inspection_item_results where assessment_run_id = p_run_id;

  -- 원본 로그·보고서 정리(파기 감사 기록을 함께 남긴다)
  update public.diagnostic_logs set storage_path = null
  where assessment_run_id = p_run_id and storage_path is not null;
  get diagnostics v_logs = row_count;
  v_had_reports := exists (select 1 from public.generated_reports where assessment_run_id = p_run_id);
  delete from public.generated_reports where assessment_run_id = p_run_id;
  delete from public.report_jobs where assessment_run_id = p_run_id;
  if v_logs > 0 or v_had_reports then
    insert into public.purge_audit_logs (tenant_id, assessment_run_id, actor_user_id, purged_log_count, purged_reports)
    values (v_run.tenant_id, p_run_id, v_actor, v_logs, v_had_reports);
  end if;

  delete from public.assessment_bundle_runs where run_id = p_run_id;
  get diagnostics v_bundles = row_count;

  update public.assessment_runs
  set deleted_at = now(), deleted_by = v_actor,
      raw_logs_purged_at = coalesce(raw_logs_purged_at, case when v_logs > 0 then now() end)
  where id = p_run_id;

  -- 조치 과제: 처음 발견 차수는 남은 가장 이른 차수로, 최신·검증 차수는 남은 가장 최근 차수 판정으로 다시 맞춘다
  select coalesce(p.critical_threshold, 15), coalesce(p.warning_threshold, 8)
    into v_critical, v_warning
  from (select 1) one
  left join public.risk_scoring_policies p on p.tenant_id = v_run.tenant_id;

  drop table if exists pg_temp.run_delete_tasks;
  create temporary table run_delete_tasks on commit drop as
  select t.id, t.asset_id, t.item_code, t.status, t.first_run_id, t.latest_run_id, t.verified_run_id,
    (select r.id from public.inspection_item_results i
     join public.assessment_runs r on r.id = i.assessment_run_id
     where i.asset_id = t.asset_id and i.item_code = t.item_code
       and r.status = 'completed' and r.deleted_at is null
     order by r.created_at, r.id limit 1) as earliest_run,
    (select r.id from public.inspection_item_results i
     join public.assessment_runs r on r.id = i.assessment_run_id
     where i.asset_id = t.asset_id and i.item_code = t.item_code
       and r.status = 'completed' and r.deleted_at is null
     order by r.created_at desc, r.id desc limit 1) as latest_run
  from public.remediation_tasks t
  where t.tenant_id = v_run.tenant_id and t.status <> 'merged'
    and (p_run_id in (t.first_run_id, t.latest_run_id) or t.verified_run_id = p_run_id);
  v_tasks := (select count(*) from pg_temp.run_delete_tasks);

  update public.remediation_tasks t
  set first_run_id = d.earliest_run, updated_at = now()
  from pg_temp.run_delete_tasks d
  where t.id = d.id and d.first_run_id = p_run_id;

  -- 최신·검증 차수가 삭제된 과제: 남은 최근 차수 판정 기준
  with target as (
    select d.id, d.status, d.latest_run as run_id, r.created_at as run_created_at,
      (coalesce(r.completed_at, r.created_at) at time zone 'Asia/Seoul')::date as base_on,
      i.final_status, s.category, s.score
    from pg_temp.run_delete_tasks d
    join public.assessment_runs r on r.id = d.latest_run
    join public.inspection_item_results i
      on i.assessment_run_id = d.latest_run and i.asset_id = d.asset_id and i.item_code = d.item_code
    left join private.remediation_run_items(d.latest_run, v_critical, v_warning) s
      on s.asset_id = d.asset_id and s.item_code = d.item_code
    where p_run_id = d.latest_run_id or d.verified_run_id = p_run_id
  ),
  changed as (
    update public.remediation_tasks t
    set latest_run_id = x.run_id, latest_run_created_at = x.run_created_at,
        risk_category = coalesce(x.category, t.risk_category), risk_score = coalesce(x.score, t.risk_score),
        status = case
          when x.final_status = 'vulnerable' then 'open'::public.remediation_status
          when x.final_status = 'good' then 'verified'::public.remediation_status
          else t.status end,
        verified_run_id = case
          when x.final_status = 'vulnerable' then null
          when x.final_status = 'good' then x.run_id
          else t.verified_run_id end,
        verified_at = case
          when x.final_status = 'vulnerable' then null
          when x.final_status = 'good' then coalesce(t.verified_at, now())
          else t.verified_at end,
        due_date = case
          when x.final_status = 'vulnerable' and t.status = 'verified'
            then x.base_on + private.remediation_due_days(coalesce(x.category, t.risk_category::text))
          else t.due_date end,
        updated_at = now()
    from target x
    where t.id = x.id
    returning t.id, x.status as before, t.status as after
  )
  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, run_id, detail)
  select v_run.tenant_id, c.id, v_actor, 'updated', c.before, c.after, p_run_id,
    '진단 차수 삭제로 남은 최근 차수 판정 기준으로 다시 반영'
  from changed c;

  -- 자산의 마지막 진단 시각(진단 일정 계산용)을 남은 차수 기준으로 다시 계산
  update public.assets a
  set last_assessed_at = (
    select max(coalesce(l.processed_at, r.completed_at, r.created_at))
    from public.diagnostic_logs l
    join public.assessment_runs r on r.id = l.assessment_run_id
    where l.asset_id = a.id and r.status = 'completed' and r.deleted_at is null
  ), updated_at = now()
  where a.id in (select distinct l.asset_id from public.diagnostic_logs l
                 where l.assessment_run_id = p_run_id and l.asset_id is not null);

  insert into public.assessment_run_deletions (
    tenant_id, assessment_run_id, actor_user_id, reason, result_count, log_count,
    repointed_task_count, removed_bundle_count
  ) values (v_run.tenant_id, p_run_id, v_actor, v_reason, v_results, v_logs, v_tasks, v_bundles);

  return jsonb_build_object(
    'assessment_run_id', p_run_id, 'result_count', v_results, 'log_count', v_logs,
    'task_count', v_tasks, 'bundle_count', v_bundles
  );
end;
$$;
revoke all on function public.delete_assessment_run(uuid, text) from public, anon;
grant execute on function public.delete_assessment_run(uuid, text) to authenticated;
