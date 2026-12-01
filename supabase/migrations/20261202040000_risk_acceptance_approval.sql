-- 위험 수용 승인 절차: 요청 → 소유자 승인·반려, 위험 등급별 최대 기간, 만료 14일 전 알림, 만료 시 자동 재개.
--   - 요청: 소유자·작업자. 사유·보완 통제(각 10자 이상)·만료일 필수. 과제당 대기 중 요청은 1건.
--   - 승인·반려: 소유자. 요청자 본인은 승인할 수 없다(활성 소유자가 1명뿐이면 예외로 허용하고 기록에 표시).
--   - 최대 기간(승인일 기준이 아니라 요청 시 만료일 상한): 긴급 3개월, 경고 6개월, 주의 12개월.
--   - 만료일이 되면(매일 09:05 KST) '미조치'로 되돌리고 위험 등급 기준 새 기한을 준다. 14일 전에 담당자·소유자에게 메일.
--   - 직접 '위험 수용'으로 바꾸는 길은 막는다(update_remediation_task). 기존 수용 과제는 만료일을 채운다.

alter table public.remediation_tasks
  add column risk_expires_on date,
  add column risk_expiry_notified_for date;

create table public.remediation_risk_requests (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  task_id uuid not null,
  status varchar(10) not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'cancelled', 'expired')),
  reason varchar(1000) not null check (char_length(reason) >= 10),
  compensating_control varchar(1000) not null check (char_length(compensating_control) >= 10),
  expires_on date not null,
  requested_by uuid not null,
  requested_at timestamptz not null default clock_timestamp(),
  decided_by uuid,
  decided_at timestamptz,
  decision_note varchar(500),
  self_approved boolean not null default false,
  constraint risk_requests_task_fk foreign key (task_id, tenant_id)
    references public.remediation_tasks (id, tenant_id) on delete cascade,
  constraint risk_requests_requester_fk foreign key (requested_by, tenant_id)
    references public.users (id, tenant_id),
  constraint risk_requests_decider_fk foreign key (decided_by, tenant_id)
    references public.users (id, tenant_id),
  constraint risk_requests_decided check (
    status = 'pending' or decided_at is not null
  )
);
create unique index risk_requests_one_pending on public.remediation_risk_requests (task_id) where status = 'pending';
create index risk_requests_tenant_status_idx on public.remediation_risk_requests (tenant_id, status);
create index risk_requests_task_idx on public.remediation_risk_requests (task_id, tenant_id, requested_at desc);
create index risk_requests_requester_idx on public.remediation_risk_requests (requested_by, tenant_id);
create index risk_requests_decider_idx on public.remediation_risk_requests (decided_by, tenant_id);

alter table public.remediation_risk_requests enable row level security;
revoke all on table public.remediation_risk_requests from public, anon, authenticated, service_role;
grant select on public.remediation_risk_requests to authenticated;
create policy risk_requests_select_member on public.remediation_risk_requests
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

alter table public.remediation_events drop constraint remediation_events_event_check;
alter table public.remediation_events add constraint remediation_events_event_check
  check (event in ('created', 'reopened', 'verified', 'updated', 'risk_accepted', 'evidence_added',
    'evidence_voided', 'risk_requested', 'risk_rejected', 'risk_cancelled', 'risk_expired'));

alter table private.alert_outbox drop constraint alert_outbox_kind_check;
alter table private.alert_outbox add constraint alert_outbox_kind_check
  check (kind in ('run_failed', 'report_failed', 'worker_down', 'worker_recovered', 'test', 'remediation_due',
    'risk_request', 'risk_decision', 'risk_expiry'));

-- 위험 등급별 최대 수용 기간(개월)
create function private.risk_acceptance_max_months(p_category text)
returns int
language sql
immutable
set search_path = ''
as $$
  select case p_category when 'critical' then 3 when 'warning' then 6 else 12 end;
$$;

create function private.seoul_today()
returns date
language sql
stable
set search_path = ''
as $$
  select (now() at time zone 'Asia/Seoul')::date;
$$;

-- 과제 표시 이름: "호스트 (IP) / 항목코드 항목명"
create function private.remediation_task_label(p_task_id uuid)
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select a.hostname || coalesce(' (' || a.ip_address || ')', '') || ' / ' || t.item_code || ' ' || g.name
  from public.remediation_tasks t
  join public.assets a on a.id = t.asset_id
  join public.compliance_guidelines g on g.item_code = t.item_code
  where t.id = p_task_id;
$$;

-- 기존 수용 과제: 수용일 + 최대 기간(이미 지났으면 14일 뒤)으로 만료일을 채운다
update public.remediation_tasks t
set risk_expires_on = greatest(
  ((t.accepted_at at time zone 'Asia/Seoul')::date
    + make_interval(months => private.risk_acceptance_max_months(t.risk_category)))::date,
  private.seoul_today() + 14)
where t.status = 'risk_accepted' and t.risk_expires_on is null;

-- ---------------------------------------------------------------------------
-- 요청 (소유자·작업자)
-- ---------------------------------------------------------------------------
create function public.request_risk_acceptance(
  p_task_id uuid,
  p_reason text,
  p_compensating_control text,
  p_expires_on date
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_task public.remediation_tasks%rowtype;
  v_actor public.users%rowtype;
  v_reason text := nullif(btrim(coalesce(p_reason, '')), '');
  v_control text := nullif(btrim(coalesce(p_compensating_control, '')), '');
  v_today date := private.seoul_today();
  v_max date;
  v_id uuid;
  v_owner record;
begin
  select t.* into v_task from public.remediation_tasks t where t.id = p_task_id for update;
  select u.* into v_actor from public.users u
  where v_task.id is not null and u.tenant_id = v_task.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor.id is null then
    raise exception '조치 과제가 없거나 위험 수용을 요청할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_task.status not in ('open', 'in_progress', 'fixed_pending') then
    raise exception '진행 중인 과제만 위험 수용을 요청할 수 있습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if exists (select 1 from public.remediation_risk_requests r where r.task_id = p_task_id and r.status = 'pending') then
    raise exception '이미 승인 대기 중인 요청이 있습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_reason is null or char_length(v_reason) < 10 or char_length(v_reason) > 1000 then
    raise exception '수용 사유를 10자 이상 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_control is null or char_length(v_control) < 10 or char_length(v_control) > 1000 then
    raise exception '보완 통제를 10자 이상 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  v_max := (v_today + make_interval(months => private.risk_acceptance_max_months(v_task.risk_category)))::date;
  if p_expires_on is null or p_expires_on <= v_today or p_expires_on > v_max then
    raise exception '만료일은 내일부터 %까지 고를 수 있습니다(위험 등급별 최대 기간)', v_max
      using errcode = 'invalid_parameter_value';
  end if;

  insert into public.remediation_risk_requests (tenant_id, task_id, reason, compensating_control, expires_on, requested_by)
  values (v_task.tenant_id, p_task_id, v_reason, v_control, p_expires_on, v_actor.id)
  returning id into v_id;

  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
  values (v_task.tenant_id, p_task_id, v_actor.id, 'risk_requested', v_task.status, v_task.status,
    left('위험 수용 요청(만료 ' || p_expires_on || ') / 사유: ' || v_reason || ' / 보완 통제: ' || v_control, 1000));

  -- 소유자에게 승인 요청 메일(요청자 본인 제외)
  for v_owner in
    select u.email from public.users u
    where u.tenant_id = v_task.tenant_id and u.status = 'active' and u.role = 'owner' and u.id <> v_actor.id
  loop
    insert into private.alert_outbox (tenant_id, kind, ref_id, recipient, subject, body)
    values (v_task.tenant_id, 'risk_request', v_id, lower(v_owner.email),
      '[HMS 취약점 진단] 위험 수용 승인 요청: ' || private.remediation_task_label(p_task_id),
      v_actor.name || ' 님이 위험 수용 승인을 요청했습니다.' || chr(10) || chr(10)
        || '- 대상: ' || private.remediation_task_label(p_task_id) || chr(10)
        || '- 만료 요청일: ' || p_expires_on || chr(10)
        || '- 사유: ' || v_reason || chr(10)
        || '- 보완 통제: ' || v_control || chr(10) || chr(10)
        || '승인·반려: ' || private.app_link('/remediation?status=risk_pending'));
  end loop;
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 승인·반려 (소유자)
-- ---------------------------------------------------------------------------
create function public.decide_risk_acceptance(p_request_id uuid, p_approve boolean, p_note text default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.remediation_risk_requests%rowtype;
  v_task public.remediation_tasks%rowtype;
  v_actor public.users%rowtype;
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
  v_self boolean;
  v_owners int;
  v_requester public.users%rowtype;
begin
  select r.* into v_req from public.remediation_risk_requests r where r.id = p_request_id for update;
  select u.* into v_actor from public.users u
  where v_req.id is not null and u.tenant_id = v_req.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role = 'owner';
  if v_actor.id is null then
    raise exception '요청이 없거나 승인·반려할 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if v_req.status <> 'pending' then
    raise exception '이미 처리된 요청입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if p_approve is null then
    raise exception '승인 또는 반려를 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(coalesce(v_note, '')) > 500 then
    raise exception '의견은 500자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if not p_approve and (v_note is null or char_length(v_note) < 5) then
    raise exception '반려 사유를 5자 이상 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  v_self := v_req.requested_by = v_actor.id;
  if v_self and p_approve then
    select count(*) into v_owners from public.users u
    where u.tenant_id = v_req.tenant_id and u.status = 'active' and u.role = 'owner';
    if v_owners > 1 then
      raise exception '본인이 요청한 위험 수용은 다른 소유자가 승인해야 합니다' using errcode = 'insufficient_privilege';
    end if;
  end if;
  select t.* into v_task from public.remediation_tasks t where t.id = v_req.task_id for update;
  if p_approve and v_task.status not in ('open', 'in_progress', 'fixed_pending') then
    raise exception '과제가 진행 중이 아니어서 승인할 수 없습니다(요청을 취소해 주세요)'
      using errcode = 'object_not_in_prerequisite_state';
  end if;
  if p_approve and v_req.expires_on <= private.seoul_today() then
    raise exception '요청한 만료일이 이미 지났습니다(새로 요청해 주세요)' using errcode = 'object_not_in_prerequisite_state';
  end if;

  update public.remediation_risk_requests
  set status = case when p_approve then 'approved' else 'rejected' end,
      decided_by = v_actor.id, decided_at = clock_timestamp(), decision_note = v_note,
      self_approved = v_self and p_approve
  where id = p_request_id;

  if p_approve then
    update public.remediation_tasks
    set status = 'risk_accepted', accepted_reason = v_req.reason, accepted_by = v_actor.id, accepted_at = now(),
        risk_expires_on = v_req.expires_on, risk_expiry_notified_for = null, updated_at = now()
    where id = v_req.task_id;
  end if;

  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
  values (v_req.tenant_id, v_req.task_id, v_actor.id,
    case when p_approve then 'risk_accepted' else 'risk_rejected' end,
    v_task.status, case when p_approve then 'risk_accepted'::public.remediation_status else v_task.status end,
    left(case when p_approve then '위험 수용 승인(만료 ' || v_req.expires_on || ')'
              || case when v_self then ' — 단독 소유자 본인 승인' else '' end
         else '위험 수용 반려' end
      || ' / 사유: ' || v_req.reason || ' / 보완 통제: ' || v_req.compensating_control
      || coalesce(' / 의견: ' || v_note, ''), 1000));

  -- 요청자에게 결과 메일(본인 결정이면 생략)
  select u.* into v_requester from public.users u where u.id = v_req.requested_by;
  if not v_self and v_requester.status = 'active' then
    insert into private.alert_outbox (tenant_id, kind, ref_id, recipient, subject, body)
    values (v_req.tenant_id, 'risk_decision', v_req.id, lower(v_requester.email),
      '[HMS 취약점 진단] 위험 수용 ' || case when p_approve then '승인' else '반려' end || ': '
        || private.remediation_task_label(v_req.task_id),
      v_actor.name || ' 님이 위험 수용 요청을 ' || case when p_approve then '승인' else '반려' end || '했습니다.'
        || chr(10) || chr(10)
        || '- 대상: ' || private.remediation_task_label(v_req.task_id) || chr(10)
        || case when p_approve then '- 만료일: ' || v_req.expires_on || ' (만료되면 자동으로 미조치로 돌아갑니다)' || chr(10) else '' end
        || coalesce('- 의견: ' || v_note || chr(10), '') || chr(10)
        || '확인: ' || private.app_link('/remediation?status=' || case when p_approve then 'risk_accepted' else 'active' end));
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- 요청 취소 (요청자 또는 소유자)
-- ---------------------------------------------------------------------------
create function public.cancel_risk_request(p_request_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.remediation_risk_requests%rowtype;
  v_actor public.users%rowtype;
begin
  select r.* into v_req from public.remediation_risk_requests r where r.id = p_request_id for update;
  select u.* into v_actor from public.users u
  where v_req.id is not null and u.tenant_id = v_req.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active'
    and (u.role = 'owner' or (u.role = 'operator' and u.id = v_req.requested_by));
  if v_actor.id is null then
    raise exception '요청이 없거나 취소할 권한이 없습니다(요청자 또는 소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if v_req.status <> 'pending' then
    raise exception '이미 처리된 요청입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  update public.remediation_risk_requests
  set status = 'cancelled', decided_by = v_actor.id, decided_at = clock_timestamp()
  where id = p_request_id;
  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, detail)
  values (v_req.tenant_id, v_req.task_id, v_actor.id, 'risk_cancelled', '위험 수용 요청 취소');
end;
$$;

-- ---------------------------------------------------------------------------
-- 만료 처리 (예약 작업, 매일 09:05 KST). 반환: 재개한 과제 수
-- ---------------------------------------------------------------------------
create function private.process_risk_expiry(p_today date default null)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := coalesce(p_today, private.seoul_today());
  v_reopened uuid[];
  v_to record;
begin
  -- 1) 완료·수용 등으로 진행 중이 아닌 과제의 대기 요청은 정리
  update public.remediation_risk_requests r
  set status = 'cancelled', decided_at = clock_timestamp(), decision_note = '과제가 진행 중이 아니어서 자동 취소'
  from public.remediation_tasks t
  where t.id = r.task_id and r.status = 'pending' and t.status not in ('open', 'in_progress', 'fixed_pending');

  -- 2) 만료일이 된 수용 → 미조치로 재개(위험 등급 기준 새 기한)
  with expired as (
    update public.remediation_tasks t
    set status = 'open', due_date = v_today + private.remediation_due_days(t.risk_category),
        accepted_reason = null, accepted_by = null, accepted_at = null,
        risk_expires_on = null, risk_expiry_notified_for = null, updated_at = now()
    where t.status = 'risk_accepted' and t.risk_expires_on <= v_today
    returning t.id, t.tenant_id, t.due_date
  ), logged as (
    insert into public.remediation_events (tenant_id, task_id, event, from_status, to_status, detail)
    select e.tenant_id, e.id, 'risk_expired', 'risk_accepted', 'open',
      '위험 수용 기간 만료 → 미조치로 재개(새 기한 ' || e.due_date || ')'
    from expired e
    returning task_id
  ), closed as (
    update public.remediation_risk_requests r
    set status = 'expired'
    from expired e
    where r.task_id = e.id and r.status = 'approved'
    returning r.id
  )
  select coalesce(array_agg(e.id), '{}') into v_reopened from expired e;

  -- 3) 만료 14일 전 알림 + 오늘 만료(재개)된 과제 알림: 담당자·소유자별 한 통
  for v_to in
    with soon as (
      select t.id, t.tenant_id, t.assignee_user_id, t.risk_expires_on as day, false as reopened
      from public.remediation_tasks t
      where t.status = 'risk_accepted' and t.risk_expires_on between v_today + 1 and v_today + 14
        and t.risk_expiry_notified_for is distinct from t.risk_expires_on
      union all
      select t.id, t.tenant_id, t.assignee_user_id, v_today, true
      from public.remediation_tasks t
      where t.id = any(v_reopened)
    )
    select u.tenant_id, lower(u.email) as email, u.name,
      array_agg(s.id order by s.day) as ids,
      string_agg('- ' || private.remediation_task_label(s.id)
        || case when s.reopened then ' → 만료되어 미조치로 재개' else ' → 만료일 ' || s.day end,
        chr(10) order by s.day) as lines
    from soon s
    join public.users u on u.tenant_id = s.tenant_id and u.status = 'active'
      and (u.role = 'owner' or (u.id = s.assignee_user_id and u.role = 'operator'))
    group by u.tenant_id, lower(u.email), u.name
  loop
    insert into private.alert_outbox (tenant_id, kind, recipient, subject, body)
    values (v_to.tenant_id, 'risk_expiry', v_to.email,
      '[HMS 취약점 진단] 위험 수용 만료 알림 ' || cardinality(v_to.ids) || '건',
      v_to.name || ' 님, 위험 수용 기간이 곧 끝나거나 끝난 과제입니다.' || chr(10) || chr(10)
        || v_to.lines || chr(10) || chr(10)
        || '계속 수용하려면 만료 전에 다시 요청·승인을 받아 주세요. 만료되면 미조치로 돌아가고 새 조치 기한이 정해집니다.'
        || chr(10) || '확인: ' || private.app_link('/remediation?status=risk_accepted'));
  end loop;

  update public.remediation_tasks t
  set risk_expiry_notified_for = t.risk_expires_on
  where t.status = 'risk_accepted' and t.risk_expires_on between v_today + 1 and v_today + 14
    and t.risk_expiry_notified_for is distinct from t.risk_expires_on;
  return cardinality(v_reopened);
end;
$$;

-- ---------------------------------------------------------------------------
-- 과제 수정: '위험 수용'으로 직접 바꾸는 것은 막는다(요청·승인 절차로만). 수용을 끝내면 만료일을 지운다.
-- 나머지는 20261201050000 과 같다.
-- ---------------------------------------------------------------------------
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

  v_status := coalesce(p_status, v_task.status);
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

revoke execute on function public.request_risk_acceptance(uuid, text, text, date),
  public.decide_risk_acceptance(uuid, boolean, text), public.cancel_risk_request(uuid)
  from public, anon, authenticated, service_role;
grant execute on function public.request_risk_acceptance(uuid, text, text, date),
  public.decide_risk_acceptance(uuid, boolean, text), public.cancel_risk_request(uuid)
  to authenticated;
revoke execute on function private.process_risk_expiry(date), private.risk_acceptance_max_months(text),
  private.seoul_today(), private.remediation_task_label(uuid)
  from public, anon, authenticated, service_role;

-- 매일 00:05 UTC(= 09:05 한국 시간), 조치 기한 알림(09:00) 뒤
do $do$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('hms-risk-expiry', '5 0 * * *', 'select private.process_risk_expiry()');
  else
    raise notice 'pg_cron 이 없어 위험 수용 만료 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;
