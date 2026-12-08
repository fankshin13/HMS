-- 자산 합치기(소유자): 같은 자산이 이름 변경·별칭 등으로 두 건이 된 경우 한 건으로 합친다.
--   * 없어질 자산(source)의 진단 결과·원본 로그·조치 과제를 남길 자산(target)으로 옮긴 뒤 source 를 지운다.
--   * 두 자산에 같은 항목 과제가 있으면 target 과제를 살리고 source 과제는 '통합됨'(merged)으로 보관한다
--     (이력·증빙은 감사 기록이라 지우거나 옮기지 않는다). 통합된 과제는 목록·집계·알림에서 빠진다.
--   * 같은 진단 차수에 두 자산 결과가 함께 있으면 합치지 않는다.
--   * 누가 무엇을 합쳤는지 asset_merges 에 남긴다(수정 불가).

-- 1) 조치 과제: 통합 상태와 통합 대상
alter table public.remediation_tasks
  add column merged_into_task_id uuid,
  add constraint fk_remediation_merged_into foreign key (merged_into_task_id, tenant_id)
    references public.remediation_tasks (id, tenant_id),
  add constraint ck_remediation_merged check ((status = 'merged') = (merged_into_task_id is not null));

-- 같은 자산·항목의 '살아 있는' 과제는 하나만
alter table public.remediation_tasks drop constraint uq_remediation_asset_item;
create unique index uq_remediation_asset_item_active
  on public.remediation_tasks (tenant_id, asset_id, item_code) where status <> 'merged';

-- 통합된 과제는 바꾸지 않는다(자산 합치기에서 다른 자산으로 다시 옮기는 경우만 허용)
create function private.guard_merged_remediation_task() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if old.status = 'merged' and (
       new.status is distinct from old.status
       or new.merged_into_task_id is distinct from old.merged_into_task_id
       or new.assignee_user_id is distinct from old.assignee_user_id
       or new.due_date is distinct from old.due_date
       or new.note is distinct from old.note) then
    raise exception '통합된 조치 과제는 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  return new;
end;
$$;
revoke execute on function private.guard_merged_remediation_task() from public, anon, authenticated;
create trigger remediation_tasks_guard_merged
  before update on public.remediation_tasks
  for each row execute function private.guard_merged_remediation_task();

alter table public.remediation_events drop constraint remediation_events_event_check;
alter table public.remediation_events add constraint remediation_events_event_check
  check (event in ('created', 'reopened', 'verified', 'updated', 'risk_accepted', 'evidence_added',
                   'evidence_voided', 'risk_requested', 'risk_rejected', 'risk_cancelled', 'risk_expired',
                   'merged'));

create or replace function private.remediation_status_label(p_status public.remediation_status)
returns text
language sql
immutable
set search_path = ''
as $$
  select case p_status when 'open' then '미조치' when 'in_progress' then '조치 중'
         when 'fixed_pending' then '조치 완료(확인 대기)' when 'verified' then '완료'
         when 'risk_accepted' then '위험 수용' when 'merged' then '통합됨' else p_status::text end;
$$;

-- 2) 진단 반영: 통합된 과제는 건드리지 않는다
create or replace function private.sync_remediation(p_run_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
  v_critical numeric;
  v_warning numeric;
  v_base date;
begin
  select r.* into v_run from public.assessment_runs r where r.id = p_run_id;
  if v_run.id is null or v_run.status <> 'completed' then
    return;
  end if;
  select coalesce(p.critical_threshold, 15), coalesce(p.warning_threshold, 8)
    into v_critical, v_warning
  from (select 1) one
  left join public.risk_scoring_policies p on p.tenant_id = v_run.tenant_id;
  v_base := (coalesce(v_run.completed_at, v_run.created_at) at time zone 'Asia/Seoul')::date;

  -- 최신 차수가 아니면(더 나중 차수가 이미 반영됨) 과제를 되돌리지 않는다: latest_run_created_at 비교

  -- 1) 새 취약 항목 → 과제 생성
  with created as (
    insert into public.remediation_tasks as t (
      tenant_id, asset_id, item_code, status, risk_category, risk_score,
      first_run_id, latest_run_id, latest_run_created_at, due_date
    )
    select v_run.tenant_id, s.asset_id, s.item_code, 'open', s.category, s.score,
      p_run_id, p_run_id, v_run.created_at, v_base + private.remediation_due_days(s.category)
    from private.remediation_run_items(p_run_id, v_critical, v_warning) s
    where s.final_status = 'vulnerable'
    on conflict (tenant_id, asset_id, item_code) where status <> 'merged' do nothing
    returning t.id
  )
  insert into public.remediation_events (tenant_id, task_id, event, to_status, run_id, detail)
  select v_run.tenant_id, c.id, 'created', 'open', p_run_id, '진단에서 취약 항목으로 발견'
  from created c;

  -- 2) 완료였던 항목이 다시 취약 → 다시 열기
  with reopened as (
    update public.remediation_tasks t
    set status = 'open', risk_category = s.category, risk_score = s.score,
        latest_run_id = p_run_id, latest_run_created_at = v_run.created_at,
        due_date = v_base + private.remediation_due_days(s.category),
        verified_run_id = null, verified_at = null, updated_at = now()
    from private.remediation_run_items(p_run_id, v_critical, v_warning) s
    where t.tenant_id = v_run.tenant_id and t.asset_id = s.asset_id and t.item_code = s.item_code
      and s.final_status = 'vulnerable' and t.status = 'verified'
      and t.latest_run_created_at <= v_run.created_at and t.latest_run_id <> p_run_id
    returning t.id
  )
  insert into public.remediation_events (tenant_id, task_id, event, from_status, to_status, run_id, detail)
  select v_run.tenant_id, r.id, 'reopened', 'verified', 'open', p_run_id, '완료된 항목이 다시 취약으로 발견'
  from reopened r;

  -- 3) 계속 취약 → 최신 차수·점수만 갱신(상태·담당자·기한 유지)
  update public.remediation_tasks t
  set risk_category = s.category, risk_score = s.score,
      latest_run_id = p_run_id, latest_run_created_at = v_run.created_at, updated_at = now()
  from private.remediation_run_items(p_run_id, v_critical, v_warning) s
  where t.tenant_id = v_run.tenant_id and t.asset_id = s.asset_id and t.item_code = s.item_code
    and s.final_status = 'vulnerable' and t.status not in ('verified', 'merged')
    and t.latest_run_created_at <= v_run.created_at;

  -- 4) 같은 자산·항목이 '양호' → 완료(검증)
  with verified as (
    update public.remediation_tasks t
    set status = 'verified', verified_run_id = p_run_id, verified_at = now(),
        latest_run_id = p_run_id, latest_run_created_at = v_run.created_at, updated_at = now()
    from private.remediation_run_items(p_run_id, v_critical, v_warning) s, (select t2.id, t2.status as before from public.remediation_tasks t2
                                where t2.tenant_id = v_run.tenant_id) prev
    where prev.id = t.id
      and t.tenant_id = v_run.tenant_id and t.asset_id = s.asset_id and t.item_code = s.item_code
      and s.final_status = 'good' and t.status not in ('verified', 'merged')
      and t.latest_run_created_at <= v_run.created_at
    returning t.id, prev.before
  )
  insert into public.remediation_events (tenant_id, task_id, event, from_status, to_status, run_id, detail)
  select v_run.tenant_id, v.id, 'verified', v.before, 'verified', p_run_id, '진단에서 양호로 확인'
  from verified v;
end;
$$;

-- 조치 과제 수정: 통합된 과제와 '통합됨' 지정은 막는다
create or replace function public.update_remediation_task(
  p_task_id uuid,
  p_status public.remediation_status default null,
  p_assignee_user_id uuid default null,
  p_clear_assignee boolean default false,
  p_due_date date default null,
  p_note text default null,
  p_reason text default null
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_task public.remediation_tasks%rowtype;
  v_actor public.users%rowtype;
  v_status public.remediation_status;
  v_changes text[] := array[]::text[];
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
begin
  perform p_reason; -- 예전 직접 수용 사유(호환용으로 남김, 사용하지 않음)
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select t.* into v_task from public.remediation_tasks t where t.id = p_task_id for update;
  select u.* into v_actor from public.users u
  where v_task.id is not null and u.tenant_id = v_task.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor.id is null then
    raise exception '조치 과제가 없거나 수정할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_task.status = 'verified' then
    raise exception '완료(양호 확인)된 과제는 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_task.status = 'merged' then
    raise exception '통합된 과제는 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  v_status := coalesce(p_status, v_task.status);
  if v_status = 'merged' then
    raise exception '통합됨은 자산 합치기로만 지정됩니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_status = 'verified' then
    raise exception '완료는 다음 진단에서 양호로 확인될 때만 지정됩니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_status = 'risk_accepted' and v_task.status <> 'risk_accepted' then
    raise exception '위험 수용은 요청 후 소유자 승인으로만 지정됩니다' using errcode = 'invalid_parameter_value';
  end if;
  if p_assignee_user_id is not null and not exists (
    select 1 from public.users u
    where u.id = p_assignee_user_id and u.tenant_id = v_task.tenant_id
      and u.status = 'active' and u.role in ('owner', 'operator')
  ) then
    raise exception '담당자는 같은 워크스페이스의 활성 소유자·작업자여야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(coalesce(v_note, '')) > 1000 then
    raise exception '메모는 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if p_due_date is not null and p_due_date < (v_task.created_at at time zone 'Asia/Seoul')::date then
    raise exception '조치 기한은 과제 생성일 이후여야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  if v_status is distinct from v_task.status then
    v_changes := v_changes || ('상태: ' || private.remediation_status_label(v_task.status) || ' → '
      || private.remediation_status_label(v_status)
      || case when v_task.status = 'risk_accepted' then '(위험 수용 종료)' else '' end);
  end if;
  if p_clear_assignee and v_task.assignee_user_id is not null then
    v_changes := v_changes || '담당자 해제'::text;
  elsif p_assignee_user_id is not null and p_assignee_user_id is distinct from v_task.assignee_user_id then
    v_changes := v_changes || ('담당자: ' || (select u.name from public.users u where u.id = p_assignee_user_id));
  end if;
  if p_due_date is not null and p_due_date is distinct from v_task.due_date then
    v_changes := v_changes || ('기한: ' || v_task.due_date || ' → ' || p_due_date);
  end if;
  if p_note is not null and v_note is distinct from v_task.note then
    v_changes := v_changes || '메모 변경'::text;
  end if;

  update public.remediation_tasks t
  set status = v_status,
      assignee_user_id = case when p_clear_assignee then null
                              else coalesce(p_assignee_user_id, t.assignee_user_id) end,
      due_date = coalesce(p_due_date, t.due_date),
      note = case when p_note is null then t.note else v_note end,
      accepted_reason = case when v_status = 'risk_accepted' then t.accepted_reason end,
      accepted_by = case when v_status = 'risk_accepted' then t.accepted_by end,
      accepted_at = case when v_status = 'risk_accepted' then t.accepted_at end,
      risk_expires_on = case when v_status = 'risk_accepted' then t.risk_expires_on end,
      risk_expiry_notified_for = case when v_status = 'risk_accepted' then t.risk_expiry_notified_for end,
      updated_at = now()
  where t.id = p_task_id;

  if v_task.status = 'risk_accepted' and v_status <> 'risk_accepted' then
    update public.remediation_risk_requests r
    set status = 'expired', decision_note = coalesce(r.decision_note || ' / ', '') || '수용 조기 종료'
    where r.task_id = p_task_id and r.status = 'approved';
  end if;

  if cardinality(v_changes) > 0 then
    insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
    values (v_task.tenant_id, p_task_id, v_actor.id, 'updated', v_task.status, v_status,
      left(array_to_string(v_changes, ', '), 1000));
  end if;

  return jsonb_build_object('task_id', p_task_id, 'status', v_status, 'changes', cardinality(v_changes));
end;
$$;

-- ISMS 현황: 통합된 과제는 같은 자산·항목의 살아 있는 과제와 겹치므로 제외
create or replace function public.isms_control_status(p_run_id uuid)
returns table (
  control_code varchar, domain varchar, name varchar, description varchar, sort_order int,
  item_count int, good_count int, vulnerable_count int, accepted_count int, na_count int,
  overdue_count int, status text
)
language sql
stable
security invoker
set search_path = ''
as $$
  with run as (
    select r.id, r.tenant_id from public.assessment_runs r where r.id = p_run_id
  ),
  results as (
    select r.item_code, r.final_status,
      (t.status = 'risk_accepted') as accepted,
      (t.status in ('open', 'in_progress') and t.due_date < (now() at time zone 'Asia/Seoul')::date) as overdue
    from public.inspection_item_results r
    join run on r.assessment_run_id = run.id
    left join public.remediation_tasks t
      on t.tenant_id = r.tenant_id and t.asset_id = r.asset_id and t.item_code = r.item_code and t.status <> 'merged'
  ),
  mapped as (
    select m.control_code, res.*
    from run
    cross join lateral public.isms_effective_mappings(run.tenant_id) m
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
  where exists (select 1 from run)
  order by c.sort_order;
$$;

-- 증빙은 살아 있는 과제에만 올린다
create function private.guard_evidence_on_merged_task() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if exists (select 1 from public.remediation_tasks t where t.id = new.task_id and t.status = 'merged') then
    raise exception '통합된 과제에는 증빙을 올릴 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  return new;
end;
$$;
revoke execute on function private.guard_evidence_on_merged_task() from public, anon, authenticated;
create trigger remediation_evidence_guard_merged
  before insert on public.remediation_evidence
  for each row execute function private.guard_evidence_on_merged_task();

-- 3) 합치기 이력(수정 불가, 워크스페이스 삭제 때만 함께 지워짐)
create table public.asset_merges (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  merged_by uuid references public.users (id) on delete set null,
  source_hostname varchar(255) not null,
  source_os_type public.os_family not null,
  target_asset_id uuid,
  target_hostname varchar(255) not null,
  results_moved int not null,
  logs_moved int not null,
  tasks_moved int not null,
  tasks_merged int not null,
  created_at timestamptz not null default now()
);
create index asset_merges_tenant_created_idx on public.asset_merges (tenant_id, created_at desc);
alter table public.asset_merges enable row level security;
revoke all on table public.asset_merges from public, anon, authenticated, service_role;
grant select on public.asset_merges to authenticated;
create policy asset_merges_select_owner on public.asset_merges
  for select to authenticated
  using (private.has_tenant_role(tenant_id, array['owner']::public.user_role[]));

create function private.reject_asset_merge_mutation() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'asset_merges is append-only: % is not allowed', tg_op
    using errcode = 'insufficient_privilege';
end;
$$;
revoke execute on function private.reject_asset_merge_mutation() from public, anon, authenticated;
create trigger asset_merges_append_only
  before update on public.asset_merges
  for each row execute function private.reject_asset_merge_mutation();

-- 4) 합치기(p_apply = false 면 같은 계산 뒤 되돌리고 결과만 돌려준다)
create function public.merge_assets(
  p_tenant_id uuid,
  p_source_id uuid,
  p_target_id uuid,
  p_apply boolean
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_source public.assets%rowtype;
  v_target public.assets%rowtype;
  v_task record;
  v_target_task uuid;
  v_runs uuid[];
  v_run uuid;
  v_results int := 0;
  v_logs int := 0;
  v_moved int := 0;
  v_merged int := 0;
  v_detail text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '자산을 합칠 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_source_id is null or p_target_id is null or p_source_id = p_target_id then
    raise exception '서로 다른 두 자산을 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  select a.* into v_source from public.assets a
  where a.id = p_source_id and a.tenant_id = p_tenant_id for update;
  select a.* into v_target from public.assets a
  where a.id = p_target_id and a.tenant_id = p_tenant_id for update;
  if v_source.id is null or v_target.id is null then
    raise exception '자산을 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
  if v_source.os_type <> v_target.os_type then
    raise exception '같은 종류의 자산끼리만 합칠 수 있습니다(%, %)', v_source.os_type, v_target.os_type
      using errcode = 'invalid_parameter_value';
  end if;
  if exists (
    select 1 from public.inspection_item_results s
    join public.inspection_item_results t
      on t.assessment_run_id = s.assessment_run_id and t.item_code = s.item_code and t.asset_id = p_target_id
    where s.asset_id = p_source_id
  ) then
    raise exception '두 자산이 같은 진단 차수에 함께 들어 있어 합칠 수 없습니다'
      using errcode = 'object_not_in_prerequisite_state';
  end if;

  begin
    select coalesce(array_agg(x.run_id order by x.created_at), '{}') into v_runs
    from (
      select r.assessment_run_id as run_id, min(ar.created_at) as created_at
      from public.inspection_item_results r
      join public.assessment_runs ar on ar.id = r.assessment_run_id
      where r.asset_id = p_source_id
      group by r.assessment_run_id
    ) x;

    update public.inspection_item_results r set asset_id = p_target_id where r.asset_id = p_source_id;
    get diagnostics v_results = row_count;
    update public.diagnostic_logs d set asset_id = p_target_id where d.asset_id = p_source_id;
    get diagnostics v_logs = row_count;

    for v_task in
      select t.id, t.item_code, t.status from public.remediation_tasks t
      where t.asset_id = p_source_id order by t.created_at
    loop
      v_target_task := null;
      if v_task.status <> 'merged' then
        select t.id into v_target_task from public.remediation_tasks t
        where t.tenant_id = p_tenant_id and t.asset_id = p_target_id
          and t.item_code = v_task.item_code and t.status <> 'merged';
      end if;
      if v_target_task is not null then
        v_detail := format('자산 합치기: %s → %s, 같은 항목 과제로 통합', v_source.hostname, v_target.hostname);
        update public.remediation_tasks t
        set status = 'merged', merged_into_task_id = v_target_task, asset_id = p_target_id, updated_at = now()
        where t.id = v_task.id;
        insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
        values (p_tenant_id, v_task.id, v_user, 'merged', v_task.status, 'merged', v_detail);
        insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
        select p_tenant_id, t.id, v_user, 'merged', t.status, t.status,
          format('자산 합치기: %s 의 같은 항목 과제를 이 과제로 통합', v_source.hostname)
        from public.remediation_tasks t where t.id = v_target_task;
        v_merged := v_merged + 1;
      else
        update public.remediation_tasks t set asset_id = p_target_id, updated_at = now() where t.id = v_task.id;
        if v_task.status <> 'merged' then
          insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
          values (p_tenant_id, v_task.id, v_user, 'merged', v_task.status, v_task.status,
            format('자산 합치기: %s → %s 로 옮김', v_source.hostname, v_target.hostname));
        end if;
        v_moved := v_moved + 1;
      end if;
    end loop;

    -- 담당자: 남길 자산에 없을 때만 옮긴다
    if exists (select 1 from public.asset_contacts c where c.asset_id = p_target_id) then
      delete from public.asset_contacts c where c.asset_id = p_source_id;
    else
      update public.asset_contacts c set asset_id = p_target_id where c.asset_id = p_source_id;
    end if;

    -- 남길 자산의 빈 칸만 없어질 자산 값으로 채운다
    update public.assets a set
      ip_address = coalesce(a.ip_address, v_source.ip_address),
      os_version = coalesce(a.os_version, v_source.os_version),
      label = coalesce(a.label, v_source.label),
      tags = (select coalesce(array_agg(distinct x order by x), '{}')
              from unnest(coalesce(a.tags, '{}') || coalesce(v_source.tags, '{}')) x),
      asset_no = coalesce(a.asset_no, v_source.asset_no),
      purpose = coalesce(a.purpose, v_source.purpose),
      location = coalesce(a.location, v_source.location),
      department = coalesce(a.department, v_source.department),
      managing_department = coalesce(a.managing_department, v_source.managing_department),
      security_grade = coalesce(a.security_grade, v_source.security_grade),
      registered_at = coalesce(a.registered_at, v_source.registered_at),
      last_assessed_at = greatest(a.last_assessed_at, v_source.last_assessed_at)
    where a.id = p_target_id;

    delete from public.assets a where a.id = p_source_id;

    -- 옮긴 결과로 과제 상태를 다시 맞춘다(차수 순서대로)
    foreach v_run in array v_runs loop
      perform private.sync_remediation(v_run);
    end loop;
    perform private.recalculate_risk_scores(p_tenant_id, p_target_id);

    insert into public.asset_merges (
      tenant_id, merged_by, source_hostname, source_os_type, target_asset_id, target_hostname,
      results_moved, logs_moved, tasks_moved, tasks_merged
    ) values (
      p_tenant_id, v_user, v_source.hostname, v_source.os_type, p_target_id, v_target.hostname,
      v_results, v_logs, v_moved, v_merged
    );

    if not coalesce(p_apply, false) then
      raise exception using errcode = 'HMSPV', message = 'preview';
    end if;
  exception when sqlstate 'HMSPV' then
    null;
  end;

  return jsonb_build_object(
    'applied', coalesce(p_apply, false),
    'source_hostname', v_source.hostname,
    'target_hostname', v_target.hostname,
    'results_moved', v_results,
    'logs_moved', v_logs,
    'tasks_moved', v_moved,
    'tasks_merged', v_merged
  );
end;
$$;

revoke execute on function public.merge_assets(uuid, uuid, uuid, boolean)
  from public, anon, authenticated, service_role;
grant execute on function public.merge_assets(uuid, uuid, uuid, boolean) to authenticated;
