-- 사용자 권한 정기 검토(분기): 소유자가 계정마다 유지·역할 변경·비활성화를 판정하고 완료를 확인한다.
--   - 검토 건은 분기마다 하나. 매일 09:15 KST 예약 작업이 현재 분기 검토 건을 만들고(활성·초대 중 계정 스냅숏),
--     분기 마지막 달(3·6·9·12월) 1일과 매주 월요일에 미완료면 소유자에게 메일로 알린다. 소유자가 직접 시작할 수도 있다.
--   - 장기 미사용: 마지막 로그인(없으면 등록일)이 검토 시작일 기준 90일을 넘은 계정.
--   - 판정은 계정마다 한 번(되돌릴 수 없음). 역할 변경·비활성화는 즉시 반영. 본인 계정 비활성화·역할 변경과
--     마지막 활성 소유자를 없애는 판정은 거부. 완료한 검토는 수정할 수 없다.
--   - 판정·완료는 접속·작업 기록(access_review)에 남는다.

create table public.access_reviews (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  period_start date not null check (
    extract(day from period_start) = 1 and extract(month from period_start) in (1, 4, 7, 10)
  ),
  status varchar(10) not null default 'open' check (status in ('open', 'completed')),
  started_at timestamptz not null default now(),
  started_by uuid,
  completed_at timestamptz,
  completed_by uuid,
  completion_note varchar(1000),
  constraint access_reviews_unique_period unique (tenant_id, period_start),
  constraint access_reviews_id_tenant unique (id, tenant_id),
  constraint access_reviews_starter_fk foreign key (started_by, tenant_id)
    references public.users (id, tenant_id),
  constraint access_reviews_completer_fk foreign key (completed_by, tenant_id)
    references public.users (id, tenant_id),
  constraint access_reviews_completed check (status = 'open' or (completed_at is not null and completed_by is not null))
);
create index access_reviews_starter_idx on public.access_reviews (started_by, tenant_id);
create index access_reviews_completer_idx on public.access_reviews (completed_by, tenant_id);

create table public.access_review_items (
  id uuid primary key default gen_random_uuid(),
  review_id uuid not null,
  tenant_id uuid not null,
  user_id uuid not null,
  name varchar(100) not null,
  email varchar(255) not null,
  role public.user_role not null,
  user_status public.user_status not null,
  last_login_at timestamptz,
  registered_at timestamptz not null,
  inactive boolean not null,
  decision varchar(12) check (decision in ('keep', 'change_role', 'deactivate')),
  new_role public.user_role,
  reason varchar(500),
  decided_by uuid,
  decided_at timestamptz,
  constraint access_review_items_unique unique (review_id, user_id),
  constraint access_review_items_review_fk foreign key (review_id, tenant_id)
    references public.access_reviews (id, tenant_id) on delete cascade,
  constraint access_review_items_user_fk foreign key (user_id, tenant_id)
    references public.users (id, tenant_id) on delete cascade,
  constraint access_review_items_decider_fk foreign key (decided_by, tenant_id)
    references public.users (id, tenant_id),
  constraint access_review_items_decided check (
    (decision is null and decided_at is null and decided_by is null)
    or (decision is not null and decided_at is not null and decided_by is not null)
  ),
  constraint access_review_items_new_role check ((decision = 'change_role') = (new_role is not null))
);
create index access_review_items_review_idx on public.access_review_items (review_id, tenant_id);
create index access_review_items_user_idx on public.access_review_items (user_id, tenant_id);
create index access_review_items_decider_idx on public.access_review_items (decided_by, tenant_id);

alter table public.access_reviews enable row level security;
alter table public.access_review_items enable row level security;
revoke all on table public.access_reviews, public.access_review_items from public, anon, authenticated, service_role;
grant select on public.access_reviews, public.access_review_items to authenticated;
create policy access_reviews_select_owner on public.access_reviews
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));
create policy access_review_items_select_owner on public.access_review_items
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));

alter table public.access_logs drop constraint access_logs_event_check;
alter table public.access_logs add constraint access_logs_event_check
  check (event in ('login', 'report_download', 'audit_export', 'evidence_download', 'remediation_report',
    'access_review'));

alter table private.alert_outbox drop constraint alert_outbox_kind_check;
alter table private.alert_outbox add constraint alert_outbox_kind_check
  check (kind in ('run_failed', 'report_failed', 'worker_down', 'worker_recovered', 'test', 'remediation_due',
    'risk_request', 'risk_decision', 'risk_expiry', 'schedule_monthly', 'schedule_overdue', 'access_review'));

create function private.quarter_start(p_day date)
returns date
language sql
immutable
set search_path = ''
as $$
  select make_date(extract(year from p_day)::int, ((extract(month from p_day)::int - 1) / 3) * 3 + 1, 1);
$$;

-- ---------------------------------------------------------------------------
-- 검토 건 만들기(현재 분기, 없으면) + 진행 중이면 새 계정 추가. 반환: 검토 ID
-- ---------------------------------------------------------------------------
create function private.ensure_access_review(p_tenant_id uuid, p_actor uuid default null, p_today date default null)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := coalesce(p_today, (now() at time zone 'Asia/Seoul')::date);
  v_review public.access_reviews%rowtype;
begin
  insert into public.access_reviews (tenant_id, period_start, started_by)
  values (p_tenant_id, private.quarter_start(v_today), p_actor)
  on conflict (tenant_id, period_start) do nothing;
  select r.* into v_review from public.access_reviews r
  where r.tenant_id = p_tenant_id and r.period_start = private.quarter_start(v_today);

  if v_review.status = 'open' then
    insert into public.access_review_items (review_id, tenant_id, user_id, name, email, role, user_status,
      last_login_at, registered_at, inactive)
    select v_review.id, u.tenant_id, u.id, u.name, u.email, u.role, u.status, l.last_login, u.created_at,
      coalesce(l.last_login, u.created_at) < (v_today - 90)::timestamptz
    from public.users u
    left join lateral (
      select max(a.created_at) as last_login from public.access_logs a
      where a.user_id = u.id and a.tenant_id = u.tenant_id and a.event = 'login'
    ) l on true
    where u.tenant_id = p_tenant_id and u.status in ('active', 'invited')
    on conflict (review_id, user_id) do nothing;
  end if;
  return v_review.id;
end;
$$;

-- 소유자가 직접 시작(또는 새 계정 반영)
create function public.start_access_review(p_tenant_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid;
begin
  select u.id into v_actor from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_actor is null then
    raise exception '권한 검토는 워크스페이스 소유자만 할 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  return private.ensure_access_review(p_tenant_id, v_actor);
end;
$$;

-- ---------------------------------------------------------------------------
-- 계정 판정 (소유자). keep | change_role(p_new_role) | deactivate. 변경·비활성화는 사유 5자 이상.
-- ---------------------------------------------------------------------------
create function public.decide_access_review_item(
  p_item_id uuid,
  p_decision text,
  p_new_role public.user_role default null,
  p_reason text default null
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_item public.access_review_items%rowtype;
  v_review public.access_reviews%rowtype;
  v_actor public.users%rowtype;
  v_target public.users%rowtype;
  v_reason text := nullif(btrim(coalesce(p_reason, '')), '');
  v_owners int;
  v_detail text;
begin
  select i.* into v_item from public.access_review_items i where i.id = p_item_id for update;
  select u.* into v_actor from public.users u
  where v_item.id is not null and u.tenant_id = v_item.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role = 'owner';
  if v_actor.id is null then
    raise exception '검토 항목이 없거나 판정할 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  select r.* into v_review from public.access_reviews r where r.id = v_item.review_id;
  if v_review.status <> 'open' then
    raise exception '완료된 검토는 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_item.decision is not null then
    raise exception '이미 판정한 계정입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if p_decision is null or p_decision not in ('keep', 'change_role', 'deactivate') then
    raise exception '유지·역할 변경·비활성화 중 하나를 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(coalesce(v_reason, '')) > 500 then
    raise exception '사유는 500자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if p_decision <> 'keep' and (v_reason is null or char_length(v_reason) < 5) then
    raise exception '역할 변경·비활성화 사유를 5자 이상 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;

  select u.* into v_target from public.users u where u.id = v_item.user_id for update;
  if p_decision <> 'keep' then
    if v_target.id = v_actor.id then
      raise exception '본인 계정의 역할 변경·비활성화는 다른 소유자가 판정해야 합니다'
        using errcode = 'insufficient_privilege';
    end if;
    if p_decision = 'change_role' and (p_new_role is null or p_new_role = v_target.role) then
      raise exception '바꿀 역할을 골라 주세요(현재와 다른 역할)' using errcode = 'invalid_parameter_value';
    end if;
    if v_target.role = 'owner' and v_target.status = 'active'
       and (p_decision = 'deactivate' or p_new_role <> 'owner') then
      select count(*) into v_owners from public.users u
      where u.tenant_id = v_target.tenant_id and u.status = 'active' and u.role = 'owner';
      if v_owners <= 1 then
        raise exception '마지막 활성 소유자는 바꿀 수 없습니다' using errcode = 'invalid_parameter_value';
      end if;
    end if;
    update public.users
    set role = case when p_decision = 'change_role' then p_new_role else role end,
        status = case when p_decision = 'deactivate' then 'suspended'::public.user_status else status end,
        updated_at = now()
    where id = v_target.id;
  end if;

  update public.access_review_items
  set decision = p_decision, new_role = case when p_decision = 'change_role' then p_new_role end,
      reason = v_reason, decided_by = v_actor.id, decided_at = clock_timestamp()
  where id = p_item_id;

  v_detail := v_item.name || ' (' || v_item.email || ', ' || v_item.role || ') '
    || case p_decision when 'keep' then '유지' when 'change_role' then '역할 변경 → ' || p_new_role
       else '비활성화' end
    || coalesce(' / 사유: ' || v_reason, '');
  insert into public.access_logs (tenant_id, user_id, event, detail)
  values (v_item.tenant_id, v_actor.id, 'access_review',
    left(to_char(v_review.period_start, 'YYYY') || '-Q' || ((extract(month from v_review.period_start)::int - 1) / 3 + 1)
      || ' 권한 검토: ' || v_detail, 500));
end;
$$;

-- ---------------------------------------------------------------------------
-- 검토 완료 (소유자). 모든 계정을 판정해야 한다.
-- ---------------------------------------------------------------------------
create function public.complete_access_review(p_review_id uuid, p_note text default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_review public.access_reviews%rowtype;
  v_actor uuid;
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
  v_left int;
  v_counts record;
begin
  select r.* into v_review from public.access_reviews r where r.id = p_review_id for update;
  select u.id into v_actor from public.users u
  where v_review.id is not null and u.tenant_id = v_review.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role = 'owner';
  if v_actor is null then
    raise exception '검토가 없거나 완료할 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if v_review.status <> 'open' then
    raise exception '이미 완료된 검토입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if char_length(coalesce(v_note, '')) > 1000 then
    raise exception '의견은 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  select count(*) into v_left from public.access_review_items i
  where i.review_id = p_review_id and i.decision is null;
  if v_left > 0 then
    raise exception '판정하지 않은 계정이 %명 있습니다', v_left using errcode = 'object_not_in_prerequisite_state';
  end if;
  select count(*) filter (where i.decision = 'keep') as keep,
         count(*) filter (where i.decision = 'change_role') as changed,
         count(*) filter (where i.decision = 'deactivate') as deactivated
    into v_counts
  from public.access_review_items i where i.review_id = p_review_id;

  update public.access_reviews
  set status = 'completed', completed_at = clock_timestamp(), completed_by = v_actor, completion_note = v_note
  where id = p_review_id;
  insert into public.access_logs (tenant_id, user_id, event, detail)
  values (v_review.tenant_id, v_actor, 'access_review',
    left(to_char(v_review.period_start, 'YYYY') || '-Q' || ((extract(month from v_review.period_start)::int - 1) / 3 + 1)
      || ' 권한 검토 완료: 유지 ' || v_counts.keep || ', 역할 변경 ' || v_counts.changed
      || ', 비활성화 ' || v_counts.deactivated || coalesce(' / 의견: ' || v_note, ''), 500));
end;
$$;

-- 완료된 검토와 판정된 항목은 고칠 수 없다(관리자 연결 포함)
create function private.guard_access_review() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_table_name = 'access_reviews' then
    if tg_op = 'DELETE' or old.status = 'completed' then
      raise exception '완료된 권한 검토는 수정·삭제할 수 없습니다' using errcode = 'insufficient_privilege';
    end if;
  elsif tg_op = 'DELETE' or old.decision is not null then
    raise exception '판정한 검토 항목은 수정·삭제할 수 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return new;
end;
$$;

create trigger access_reviews_guard
  before update or delete on public.access_reviews
  for each row execute function private.guard_access_review();
create trigger access_review_items_guard
  before update or delete on public.access_review_items
  for each row execute function private.guard_access_review();

-- ---------------------------------------------------------------------------
-- 예약 작업(매일 09:15 KST): 현재 분기 검토 건 만들기, 분기 마지막 달 1일·월요일에 미완료 알림. 반환: 알림 수
-- ---------------------------------------------------------------------------
create function private.process_access_reviews(p_today date default null)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := coalesce(p_today, (now() at time zone 'Asia/Seoul')::date);
  v_last_month boolean := extract(month from v_today)::int % 3 = 0;
  v_notify boolean;
  v_tenant record;
  v_review public.access_reviews%rowtype;
  v_left int;
  v_inactive int;
  v_owner record;
  v_count int := 0;
  v_end date;
  v_label text;
begin
  v_notify := v_last_month and (extract(day from v_today) = 1 or extract(isodow from v_today) = 1);
  v_end := (private.quarter_start(v_today) + interval '3 months' - interval '1 day')::date;
  v_label := to_char(v_today, 'YYYY') || '년 ' || ((extract(month from v_today)::int - 1) / 3 + 1) || '분기';
  for v_tenant in
    select t.id from public.tenants t
    where exists (select 1 from public.users u where u.tenant_id = t.id and u.status = 'active' and u.role = 'owner')
  loop
    perform private.ensure_access_review(v_tenant.id, null, v_today);
    if not v_notify then
      continue;
    end if;
    select r.* into v_review from public.access_reviews r
    where r.tenant_id = v_tenant.id and r.period_start = private.quarter_start(v_today);
    if v_review.status <> 'open' then
      continue;
    end if;
    select count(*) filter (where i.decision is null), count(*) filter (where i.inactive and i.decision is null)
      into v_left, v_inactive
    from public.access_review_items i where i.review_id = v_review.id;
    for v_owner in
      select lower(u.email) as email, u.name from public.users u
      where u.tenant_id = v_tenant.id and u.status = 'active' and u.role = 'owner'
    loop
      insert into private.alert_outbox (tenant_id, kind, ref_id, recipient, subject, body)
      values (v_tenant.id, 'access_review', v_review.id, v_owner.email,
        '[HMS 취약점 진단] ' || v_label || ' 사용자 권한 검토 미완료 (기한 ' || v_end || ')',
        v_owner.name || ' 님, ' || v_label || ' 사용자 권한 검토가 아직 완료되지 않았습니다.' || chr(10) || chr(10)
          || '- 판정하지 않은 계정: ' || v_left || '명' || chr(10)
          || '- 그중 장기 미사용(90일 이상 로그인 없음): ' || v_inactive || '명' || chr(10)
          || '- 기한: ' || v_end || chr(10) || chr(10)
          || '계정마다 유지·역할 변경·비활성화를 판정한 뒤 검토 완료를 눌러 주세요.' || chr(10)
          || '검토: ' || private.app_link('/settings/access-review'));
      v_count := v_count + 1;
    end loop;
  end loop;
  return v_count;
end;
$$;

revoke execute on function public.start_access_review(uuid),
  public.decide_access_review_item(uuid, text, public.user_role, text),
  public.complete_access_review(uuid, text)
  from public, anon, authenticated, service_role;
grant execute on function public.start_access_review(uuid),
  public.decide_access_review_item(uuid, text, public.user_role, text),
  public.complete_access_review(uuid, text)
  to authenticated;
revoke execute on function private.ensure_access_review(uuid, uuid, date), private.process_access_reviews(date),
  private.quarter_start(date), private.guard_access_review()
  from public, anon, authenticated, service_role;

do $do$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('hms-access-review', '15 0 * * *', 'select private.process_access_reviews()');
  else
    raise notice 'pg_cron 이 없어 권한 검토 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;
