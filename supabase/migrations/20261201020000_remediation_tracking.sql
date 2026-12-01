-- 조치 이행 관리: 취약 항목(자산 × 점검 항목)마다 조치 과제를 두고 담당자·기한·상태를 추적한다.
--
-- 상태: open(미조치) → in_progress(조치 중) → fixed_pending(조치 완료·확인 대기) → verified(완료)
--       risk_accepted(위험 수용: 소유자 승인, 사유 기록)
-- 규칙
--   - 과제는 진단이 완료될 때 자동으로 생기고 갱신된다(같은 자산·항목은 과제 하나를 계속 이어 간다).
--   - verified(완료)는 사람이 지정할 수 없다. 다음 진단에서 같은 자산·항목이 '양호'로 나와야 된다.
--   - 완료된 항목이 다시 취약으로 나오면 과제를 다시 연다(미조치, 새 기한).
--   - 기한 기본값: 발견 시점의 위험 등급 기준 긴급 7일 · 경고 30일 · 주의 90일. 담당자가 바꿀 수 있다.
--   - 담당자는 같은 워크스페이스의 활성 소유자·작업자만. 위험 수용은 소유자만.
--   - 모든 변경은 remediation_events(추가·조회만)에 남는다.

create type public.remediation_status as enum ('open', 'in_progress', 'fixed_pending', 'verified', 'risk_accepted');

create table public.remediation_tasks (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  asset_id uuid not null,
  item_code varchar(20) not null references public.compliance_guidelines (item_code),
  status public.remediation_status not null default 'open',
  risk_category varchar(10) not null check (risk_category in ('critical', 'warning', 'caution')),
  risk_score numeric(5, 2) not null default 0,
  first_run_id uuid not null,
  latest_run_id uuid not null,
  latest_run_created_at timestamptz not null,
  assignee_user_id uuid,
  due_date date not null,
  note varchar(1000),
  accepted_reason varchar(1000),
  accepted_by uuid,
  accepted_at timestamptz,
  verified_run_id uuid,
  verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint uq_remediation_asset_item unique (tenant_id, asset_id, item_code),
  constraint uq_remediation_id_tenant unique (id, tenant_id),
  constraint remediation_asset_fk foreign key (asset_id, tenant_id)
    references public.assets (id, tenant_id) on delete cascade,
  constraint remediation_first_run_fk foreign key (first_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint remediation_latest_run_fk foreign key (latest_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint remediation_verified_run_fk foreign key (verified_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete set null (verified_run_id),
  constraint remediation_assignee_fk foreign key (assignee_user_id, tenant_id)
    references public.users (id, tenant_id) on delete set null (assignee_user_id),
  constraint remediation_accepted_by_fk foreign key (accepted_by, tenant_id)
    references public.users (id, tenant_id) on delete set null (accepted_by),
  constraint remediation_accept_has_reason check (
    status <> 'risk_accepted' or (accepted_reason is not null and accepted_at is not null)
  ),
  constraint remediation_verified_has_run check (status <> 'verified' or verified_at is not null)
);
create index remediation_tenant_status_idx on public.remediation_tasks (tenant_id, status, due_date);
create index remediation_asset_idx on public.remediation_tasks (asset_id, tenant_id);
create index remediation_assignee_idx on public.remediation_tasks (assignee_user_id, tenant_id);
create index remediation_first_run_idx on public.remediation_tasks (first_run_id, tenant_id);
create index remediation_latest_run_idx on public.remediation_tasks (latest_run_id, tenant_id);
create index remediation_verified_run_idx on public.remediation_tasks (verified_run_id, tenant_id);
create index remediation_accepted_by_idx on public.remediation_tasks (accepted_by, tenant_id);
create index remediation_item_idx on public.remediation_tasks (item_code);

create table public.remediation_events (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  task_id uuid not null,
  actor_user_id uuid, -- null: 시스템(진단 결과에 따른 자동 변경)
  event varchar(20) not null check (event in ('created', 'reopened', 'verified', 'updated', 'risk_accepted')),
  from_status public.remediation_status,
  to_status public.remediation_status,
  detail varchar(1000),
  run_id uuid,
  created_at timestamptz not null default clock_timestamp(), -- 한 트랜잭션 안의 여러 변경도 순서가 남도록
  constraint remediation_events_task_fk foreign key (task_id, tenant_id)
    references public.remediation_tasks (id, tenant_id) on delete cascade,
  constraint remediation_events_actor_fk foreign key (actor_user_id, tenant_id)
    references public.users (id, tenant_id)
);
create index remediation_events_task_idx on public.remediation_events (task_id, created_at desc);
create index remediation_events_tenant_idx on public.remediation_events (tenant_id);
create index remediation_events_actor_idx on public.remediation_events (actor_user_id, tenant_id);

create trigger remediation_events_no_update_delete
  before update or delete on public.remediation_events
  for each row execute function private.reject_audit_log_mutation();
create trigger remediation_events_no_truncate
  before truncate on public.remediation_events
  for each statement execute function private.reject_audit_log_mutation();

alter table public.remediation_tasks enable row level security;
alter table public.remediation_events enable row level security;
revoke all on table public.remediation_tasks, public.remediation_events from public, anon, authenticated, service_role;
grant select on public.remediation_tasks, public.remediation_events to authenticated;
grant select on public.remediation_tasks, public.remediation_events to service_role;
create policy remediation_tasks_select_member on public.remediation_tasks
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create policy remediation_events_select_member on public.remediation_events
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 진단 결과 → 조치 과제 동기화 (진단 완료·판정 변경 시 호출, 여러 번 불러도 같은 결과)
-- ---------------------------------------------------------------------------
create function private.remediation_due_days(p_category text)
returns int
language sql
immutable
set search_path = ''
as $$
  select case p_category when 'critical' then 7 when 'warning' then 30 else 90 end;
$$;

-- 차수의 판정과 발견 시점 위험 등급
create function private.remediation_run_items(p_run_id uuid, p_critical numeric, p_warning numeric)
returns table (asset_id uuid, item_code varchar, final_status public.item_status, score numeric, category text)
language sql
stable
security definer
set search_path = ''
as $$
  select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score,
    case when i.calculated_risk_score >= p_critical then 'critical'
         when i.calculated_risk_score >= p_warning then 'warning'
         else 'caution' end
  from public.inspection_item_results i
  where i.assessment_run_id = p_run_id;
$$;

create function private.sync_remediation(p_run_id uuid)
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
    on conflict (tenant_id, asset_id, item_code) do nothing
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
    and s.final_status = 'vulnerable' and t.status <> 'verified'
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
      and s.final_status = 'good' and t.status <> 'verified'
      and t.latest_run_created_at <= v_run.created_at
    returning t.id, prev.before
  )
  insert into public.remediation_events (tenant_id, task_id, event, from_status, to_status, run_id, detail)
  select v_run.tenant_id, v.id, 'verified', v.before, 'verified', p_run_id, '진단에서 양호로 확인'
  from verified v;
end;
$$;

revoke execute on function private.sync_remediation(uuid), private.remediation_due_days(text),
  private.remediation_run_items(uuid, numeric, numeric)
  from public, anon, authenticated;

create function private.sync_remediation_on_run()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.status = 'completed' and old.status is distinct from 'completed' then
    perform private.sync_remediation(new.id);
  end if;
  return new;
end;
$$;

create trigger assessment_runs_sync_remediation
  after update of status on public.assessment_runs
  for each row execute function private.sync_remediation_on_run();

-- 판정 변경(예외 처리)도 반영한다: 완료된 차수의 항목 판정이 바뀌면 그 차수를 다시 동기화
create function private.sync_remediation_on_override()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.final_status is distinct from old.final_status then
    perform private.sync_remediation(new.assessment_run_id);
  end if;
  return new;
end;
$$;

create trigger inspection_results_sync_remediation
  after update of final_status on public.inspection_item_results
  for each row execute function private.sync_remediation_on_override();

-- ---------------------------------------------------------------------------
-- 과제 수정 (owner·operator). 바꾸지 않을 값은 null 로 둔다(담당자 해제는 p_clear_assignee).
-- verified 는 지정할 수 없고, 완료된 과제는 수정할 수 없다. risk_accepted 는 소유자만, 사유 10자 이상.
-- ---------------------------------------------------------------------------
create function public.update_remediation_task(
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
  v_reason text := nullif(btrim(coalesce(p_reason, '')), '');
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
begin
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

  v_status := coalesce(p_status, v_task.status);
  if v_status = 'verified' then
    raise exception '완료는 다음 진단에서 양호로 확인될 때만 지정됩니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_status = 'risk_accepted' and v_task.status <> 'risk_accepted' then
    if v_actor.role <> 'owner' then
      raise exception '위험 수용은 워크스페이스 소유자만 승인할 수 있습니다' using errcode = 'insufficient_privilege';
    end if;
    if v_reason is null or char_length(v_reason) < 10 or char_length(v_reason) > 1000 then
      raise exception '위험 수용 사유를 10자 이상 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
    end if;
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
    v_changes := v_changes || ('상태: ' || v_task.status || ' → ' || v_status);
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
      accepted_reason = case when v_status = 'risk_accepted' and t.status <> 'risk_accepted' then v_reason
                             when v_status = 'risk_accepted' then t.accepted_reason else null end,
      accepted_by = case when v_status = 'risk_accepted' and t.status <> 'risk_accepted' then v_actor.id
                         when v_status = 'risk_accepted' then t.accepted_by else null end,
      accepted_at = case when v_status = 'risk_accepted' and t.status <> 'risk_accepted' then now()
                         when v_status = 'risk_accepted' then t.accepted_at else null end,
      updated_at = now()
  where t.id = p_task_id;

  if cardinality(v_changes) > 0 then
    insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
    values (
      v_task.tenant_id, p_task_id, v_actor.id,
      case when v_status = 'risk_accepted' and v_task.status <> 'risk_accepted' then 'risk_accepted' else 'updated' end,
      v_task.status, v_status,
      left(array_to_string(v_changes, ', ')
        || case when v_status = 'risk_accepted' and v_task.status <> 'risk_accepted' then ' / 사유: ' || v_reason else '' end, 1000)
    );
  end if;

  return jsonb_build_object('task_id', p_task_id, 'status', v_status, 'changes', cardinality(v_changes));
end;
$$;

revoke execute on function public.update_remediation_task(uuid, public.remediation_status, uuid, boolean, date, text, text)
  from public, anon, authenticated, service_role;
grant execute on function public.update_remediation_task(uuid, public.remediation_status, uuid, boolean, date, text, text)
  to authenticated;

-- ---------------------------------------------------------------------------
-- 기존 완료 차수로 과제를 채운다(오래된 차수부터)
-- ---------------------------------------------------------------------------
do $do$
declare
  v_run uuid;
begin
  for v_run in select r.id from public.assessment_runs r where r.status = 'completed' order by r.created_at loop
    perform private.sync_remediation(v_run);
  end loop;
end
$do$;
