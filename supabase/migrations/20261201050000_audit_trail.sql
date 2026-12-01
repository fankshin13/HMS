-- 접속·작업 기록(감사 대응): 로그인, 보고서 다운로드, 원본 파기, 판정 변경, 조치 과제 변경을 한 화면에서
-- 조회·내려받는다(소유자 전용). 기록은 추가만 되고 수정·삭제할 수 없다. 자동 삭제하지 않는다(1년 이상 보관).
--
-- 새 기록: access_logs — 로그인, 보고서 다운로드, 기록 내려받기(CSV). 웹 서버가 요청 처리 중에 남긴다.
-- 기존 기록: purge_audit_logs(원본 파기), override_audit_logs(판정 변경), remediation_events(사람이 바꾼 조치 과제)

create table public.access_logs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  user_id uuid not null,
  event varchar(20) not null check (event in ('login', 'report_download', 'audit_export')),
  run_id uuid,
  detail varchar(500),
  ip_address varchar(45),
  user_agent varchar(300),
  created_at timestamptz not null default clock_timestamp(),
  constraint access_logs_user_fk foreign key (user_id, tenant_id)
    references public.users (id, tenant_id),
  constraint access_logs_run_fk foreign key (run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete set null (run_id)
);
create index access_logs_tenant_time_idx on public.access_logs (tenant_id, created_at desc);
create index access_logs_user_idx on public.access_logs (user_id, tenant_id);
create index access_logs_run_idx on public.access_logs (run_id, tenant_id);

create trigger access_logs_no_update_delete
  before update or delete on public.access_logs
  for each row execute function private.reject_audit_log_mutation();
create trigger access_logs_no_truncate
  before truncate on public.access_logs
  for each statement execute function private.reject_audit_log_mutation();

alter table public.access_logs enable row level security;
revoke all on table public.access_logs from public, anon, authenticated, service_role;
grant select on public.access_logs to authenticated;
create policy access_logs_select_owner on public.access_logs
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));

-- ---------------------------------------------------------------------------
-- 기록 남기기 (로그인한 사용자 본인 명의로만). 웹 서버가 요청의 IP·브라우저 정보를 넘긴다.
--   login          : 활성 소속 워크스페이스마다 1건
--   report_download: p_run_id 의 워크스페이스 구성원이어야 함
--   audit_export   : p_tenant_id 의 소유자여야 함
-- ---------------------------------------------------------------------------
create function public.record_access_event(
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

revoke execute on function public.record_access_event(text, uuid, uuid, text, text, text)
  from public, anon, authenticated, service_role;
grant execute on function public.record_access_event(text, uuid, uuid, text, text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- 기록 문구용 한글 상태 이름
-- ---------------------------------------------------------------------------
create function private.item_status_label(p_status public.item_status)
returns text
language sql
immutable
set search_path = ''
as $$
  select case p_status when 'good' then '양호' when 'vulnerable' then '취약' when 'na' then '해당없음'
         else p_status::text end;
$$;

create function private.remediation_status_label(p_status public.remediation_status)
returns text
language sql
immutable
set search_path = ''
as $$
  select case p_status when 'open' then '미조치' when 'in_progress' then '조치 중'
         when 'fixed_pending' then '조치 완료(확인 대기)' when 'verified' then '완료'
         when 'risk_accepted' then '위험 수용' else p_status::text end;
$$;

-- ---------------------------------------------------------------------------
-- 통합 조회 (소유자 전용). 최신순, 기간·종류 필터, 쪽 나누기(total 은 전체 건수)
-- 종류: login | report_download | audit_export | raw_purge | item_override | remediation
-- ---------------------------------------------------------------------------
create function public.get_audit_trail(
  p_tenant_id uuid,
  p_from timestamptz,
  p_to timestamptz,
  p_category text default null,
  p_limit int default 50,
  p_offset int default 0
)
returns table (
  occurred_at timestamptz,
  category text,
  actor_name text,
  actor_email text,
  target text,
  detail text,
  ip_address text,
  total bigint
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not private.has_tenant_role(p_tenant_id, array['owner']::public.user_role[]) then
    raise exception '접속·작업 기록은 워크스페이스 소유자만 볼 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_from is null or p_to is null or p_to < p_from then
    raise exception '조회 기간을 확인해 주세요' using errcode = 'invalid_parameter_value';
  end if;

  return query
  with trail as (
    select a.created_at as at, a.event::text as cat, u.name::text as who, u.email::text as mail,
      coalesce(r.title, '')::text as tgt, coalesce(a.detail, '')::text as what, a.ip_address::text as ip
    from public.access_logs a
    join public.users u on u.id = a.user_id
    left join public.assessment_runs r on r.id = a.run_id
    where a.tenant_id = p_tenant_id and a.created_at between p_from and p_to
    union all
    select p.created_at, 'raw_purge', coalesce(u.name, '시스템(보존 기한 자동 파기)'), coalesce(u.email, ''),
      coalesce(r.title, ''),
      '원본 로그 ' || p.purged_log_count || '개 파기' || case when p.purged_reports then ', 보고서 포함' else '' end,
      null
    from public.purge_audit_logs p
    left join public.users u on u.id = p.actor_user_id
    left join public.assessment_runs r on r.id = p.assessment_run_id
    where p.tenant_id = p_tenant_id and p.created_at between p_from and p_to
    union all
    select o.created_at, 'item_override', u.name, u.email,
      coalesce(s.hostname, '') || ' ' || i.item_code,
      private.item_status_label(o.previous_status) || ' → ' || private.item_status_label(o.new_status)
        || ' / 사유: ' || left(o.override_reason, 300),
      null
    from public.override_audit_logs o
    join public.users u on u.id = o.actor_user_id
    join public.inspection_item_results i on i.id = o.inspection_item_result_id
    left join public.assets s on s.id = i.asset_id
    where o.tenant_id = p_tenant_id and o.created_at between p_from and p_to
    union all
    select e.created_at, 'remediation', u.name, u.email,
      coalesce(s.hostname, '') || ' ' || t.item_code,
      coalesce(e.detail, e.event),
      null
    from public.remediation_events e
    join public.users u on u.id = e.actor_user_id
    join public.remediation_tasks t on t.id = e.task_id
    left join public.assets s on s.id = t.asset_id
    where e.tenant_id = p_tenant_id and e.actor_user_id is not null and e.created_at between p_from and p_to
  )
  select t.at, t.cat, t.who, t.mail, t.tgt, t.what, t.ip, count(*) over ()
  from trail t
  where p_category is null or t.cat = p_category
  order by t.at desc
  limit least(greatest(p_limit, 1), 50000) offset greatest(p_offset, 0);
end;
$$;

revoke execute on function public.get_audit_trail(uuid, timestamptz, timestamptz, text, int, int)
  from public, anon, authenticated, service_role;
grant execute on function public.get_audit_trail(uuid, timestamptz, timestamptz, text, int, int) to authenticated;

-- ---------------------------------------------------------------------------
-- 조치 과제 변경 이력의 상태 문구를 한글로(그 밖은 20261201020000 과 같다)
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
    v_changes := v_changes || ('상태: ' || private.remediation_status_label(v_task.status) || ' → '
      || private.remediation_status_label(v_status));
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
