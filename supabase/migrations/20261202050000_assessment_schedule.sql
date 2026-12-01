-- 정기 진단 일정: 서버별 진단 주기(중요도별 기본 + 서버별 예외)로 다음 진단 예정일을 계산하고 누락을 알린다.
--   - 중요도 = 기밀성+무결성+가용성(3~9). 기본: 높음(7 이상) 3개월, 보통 6개월, 낮음(4 이하) 12개월. 소유자가 바꾼다.
--   - 서버별 예외: 주기(1~24개월) 직접 지정 또는 일정 관리 제외(폐기 예정 등). 소유자만.
--   - 다음 예정일 = 마지막 진단일(한국 날짜) + 주기. 진단 이력이 없으면 '진단 이력 없음'(초과로 본다).
--   - 알림(매일 09:10 KST 확인): 매월 1일 이번 달 대상·초과 요약, 그 밖의 월요일에는 초과 서버가 있으면 다시 알림.
--     받는 사람: 활성 소유자·작업자(기존 알림과 같음).

create table public.assessment_schedule_policies (
  tenant_id uuid primary key references public.tenants (id) on delete cascade,
  high_min_importance int not null default 7 check (high_min_importance between 4 and 9),
  low_max_importance int not null default 4 check (low_max_importance between 3 and 8),
  high_months int not null default 3 check (high_months between 1 and 24),
  medium_months int not null default 6 check (medium_months between 1 and 24),
  low_months int not null default 12 check (low_months between 1 and 24),
  updated_by uuid,
  updated_at timestamptz not null default now(),
  constraint schedule_policy_bands check (low_max_importance < high_min_importance),
  constraint schedule_policy_updater_fk foreign key (updated_by, tenant_id)
    references public.users (id, tenant_id)
);
create index schedule_policy_updater_idx on public.assessment_schedule_policies (updated_by, tenant_id);

alter table public.assessment_schedule_policies enable row level security;
revoke all on table public.assessment_schedule_policies from public, anon, authenticated, service_role;
grant select on public.assessment_schedule_policies to authenticated;
create policy schedule_policies_select_member on public.assessment_schedule_policies
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

alter table public.assets
  add column schedule_interval_months smallint check (schedule_interval_months between 1 and 24),
  add column schedule_excluded boolean not null default false;

alter table private.alert_outbox drop constraint alert_outbox_kind_check;
alter table private.alert_outbox add constraint alert_outbox_kind_check
  check (kind in ('run_failed', 'report_failed', 'worker_down', 'worker_recovered', 'test', 'remediation_due',
    'risk_request', 'risk_decision', 'risk_expiry', 'schedule_monthly', 'schedule_overdue'));

-- ---------------------------------------------------------------------------
-- 서버별 진단 일정 (호출자 권한, RLS 적용). p_today 는 시험용.
-- schedule_status: excluded | never | overdue | this_month | upcoming
-- ---------------------------------------------------------------------------
create function public.get_assessment_schedule(p_tenant_id uuid, p_today date default null)
returns table (
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  importance int,
  interval_months int,
  interval_source text,
  last_assessed_on date,
  next_due_on date,
  days_left int,
  schedule_status text
)
language sql
stable
security invoker
set search_path = ''
as $$
  with today as (
    select coalesce(p_today, (now() at time zone 'Asia/Seoul')::date) as d
  ), policy as (
    select coalesce(p.high_min_importance, 7) as high_min, coalesce(p.low_max_importance, 4) as low_max,
      coalesce(p.high_months, 3) as high_m, coalesce(p.medium_months, 6) as medium_m,
      coalesce(p.low_months, 12) as low_m
    from (select 1) one
    left join public.assessment_schedule_policies p on p.tenant_id = p_tenant_id
  ), base as (
    select a.id, a.hostname, a.ip_address, a.schedule_excluded,
      (a.confidentiality_score + a.integrity_score + a.availability_score) as imp,
      a.schedule_interval_months,
      (a.last_assessed_at at time zone 'Asia/Seoul')::date as last_on
    from public.assets a
    where a.tenant_id = p_tenant_id
  ), calc as (
    select b.*,
      coalesce(b.schedule_interval_months::int,
        case when b.imp >= p.high_min then p.high_m when b.imp <= p.low_max then p.low_m else p.medium_m end)
        as months,
      case when b.schedule_interval_months is not null then 'override'
           when b.imp >= p.high_min then 'high' when b.imp <= p.low_max then 'low' else 'medium' end as source
    from base b cross join policy p
  )
  select c.id, c.hostname, c.ip_address, c.imp, c.months, c.source, c.last_on,
    (c.last_on + make_interval(months => c.months))::date as next_on,
    ((c.last_on + make_interval(months => c.months))::date - t.d)::int as days_left,
    case when c.schedule_excluded then 'excluded'
         when c.last_on is null then 'never'
         when (c.last_on + make_interval(months => c.months))::date < t.d then 'overdue'
         when (c.last_on + make_interval(months => c.months))::date
              < (date_trunc('month', t.d) + interval '1 month')::date then 'this_month'
         else 'upcoming' end
  from calc c cross join today t
  order by
    case when c.schedule_excluded then 4 when c.last_on is null then 0 else 1 end,
    (c.last_on + make_interval(months => c.months))::date nulls first, c.hostname;
$$;

-- ---------------------------------------------------------------------------
-- 주기 정책 저장 (소유자)
-- ---------------------------------------------------------------------------
create function public.save_schedule_policy(
  p_tenant_id uuid,
  p_high_min_importance int,
  p_low_max_importance int,
  p_high_months int,
  p_medium_months int,
  p_low_months int
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '진단 주기는 워크스페이스 소유자만 바꿀 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_high_min_importance is null or p_low_max_importance is null
     or p_high_min_importance not between 4 and 9 or p_low_max_importance not between 3 and 8
     or p_low_max_importance >= p_high_min_importance then
    raise exception '중요도 구간은 3 ≤ 낮음 상한 < 높음 하한 ≤ 9 이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if coalesce(p_high_months, 0) not between 1 and 24 or coalesce(p_medium_months, 0) not between 1 and 24
     or coalesce(p_low_months, 0) not between 1 and 24 then
    raise exception '주기는 1~24개월이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  insert into public.assessment_schedule_policies (tenant_id, high_min_importance, low_max_importance,
    high_months, medium_months, low_months, updated_by, updated_at)
  values (p_tenant_id, p_high_min_importance, p_low_max_importance, p_high_months, p_medium_months,
    p_low_months, v_user, now())
  on conflict (tenant_id) do update
    set high_min_importance = excluded.high_min_importance, low_max_importance = excluded.low_max_importance,
        high_months = excluded.high_months, medium_months = excluded.medium_months,
        low_months = excluded.low_months, updated_by = excluded.updated_by, updated_at = excluded.updated_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- 서버별 예외 (소유자). p_interval_months null = 기본 주기, p_excluded = 일정 관리 제외
-- ---------------------------------------------------------------------------
create function public.set_asset_schedule(
  p_asset_id uuid, p_interval_months int default null, p_excluded boolean default false
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
begin
  select a.tenant_id into v_tenant from public.assets a where a.id = p_asset_id;
  if v_tenant is null or not private.has_tenant_role(v_tenant, array['owner']::public.user_role[]) then
    raise exception '자산이 없거나 진단 주기를 바꿀 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if p_interval_months is not null and p_interval_months not between 1 and 24 then
    raise exception '주기는 1~24개월이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  update public.assets
  set schedule_interval_months = p_interval_months, schedule_excluded = coalesce(p_excluded, false),
      updated_at = now()
  where id = p_asset_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 일정 알림 (예약 작업, 매일 09:10 KST). 1일: 월간 요약, 월요일(1일 제외): 초과 서버가 있으면 알림.
-- 반환: 대기열에 넣은 메일 수(워크스페이스 단위)
-- ---------------------------------------------------------------------------
create function private.enqueue_schedule_alerts(p_today date default null)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := coalesce(p_today, (now() at time zone 'Asia/Seoul')::date);
  v_monthly boolean := extract(day from v_today) = 1;
  v_weekly boolean := extract(isodow from v_today) = 1 and extract(day from v_today) <> 1;
  v_tenant record;
  v_due int;
  v_over int;
  v_lines text;
  v_more int;
  v_count int := 0;
begin
  if not v_monthly and not v_weekly then
    return 0;
  end if;
  for v_tenant in select t.id from public.tenants t loop
    select count(*) filter (where s.schedule_status in ('overdue', 'never')),
           count(*) filter (where s.schedule_status = 'this_month'),
           string_agg(line, chr(10) order by ord) filter (where ord <= 30),
           greatest(count(*) - 30, 0)
      into v_over, v_due, v_lines, v_more
    from (
      select s.schedule_status,
        row_number() over (order by s.next_due_on nulls first, s.hostname) as ord,
        '- ' || s.hostname || coalesce(' (' || s.ip_address || ')', '') || ' / '
          || case s.schedule_status
               when 'never' then '진단 이력 없음'
               when 'overdue' then '예정일 ' || s.next_due_on || ' (' || -s.days_left || '일 초과)'
               else '예정일 ' || s.next_due_on end
          || ' / 주기 ' || s.interval_months || '개월' as line
      from public.get_assessment_schedule(v_tenant.id, v_today) s
      where s.schedule_status in ('overdue', 'never')
         or (v_monthly and s.schedule_status = 'this_month')
    ) s;

    if (v_monthly and v_over + v_due > 0) or (v_weekly and v_over > 0) then
      insert into private.alert_outbox (tenant_id, kind, subject, body)
      values (v_tenant.id,
        case when v_monthly then 'schedule_monthly' else 'schedule_overdue' end,
        '[HMS 취약점 진단] ' || case when v_monthly
            then to_char(v_today, 'YYYY"년 "FMMM"월"') || ' 정기 진단 일정: 이번 달 ' || v_due || '대, 기한 초과 ' || v_over || '대'
            else '정기 진단 기한 초과 ' || v_over || '대' end,
        case when v_monthly then '이번 달 진단할 서버와 진단 기한이 지난 서버입니다.'
             else '진단 기한이 지난 서버가 있습니다. 진단 후 결과를 올리면 목록에서 빠집니다.' end
          || chr(10) || chr(10) || v_lines
          || case when v_more > 0 then chr(10) || '외 ' || v_more || '대' else '' end || chr(10) || chr(10)
          || '확인: ' || private.app_link('/assets?schedule=attention') || chr(10)
          || '주기 기준은 설정 > 진단 주기에서 바꿀 수 있습니다.');
      v_count := v_count + 1;
    end if;
  end loop;
  return v_count;
end;
$$;

revoke execute on function public.get_assessment_schedule(uuid, date) from public, anon, authenticated, service_role;
grant execute on function public.get_assessment_schedule(uuid, date) to authenticated;
revoke execute on function public.save_schedule_policy(uuid, int, int, int, int, int),
  public.set_asset_schedule(uuid, int, boolean)
  from public, anon, authenticated, service_role;
grant execute on function public.save_schedule_policy(uuid, int, int, int, int, int),
  public.set_asset_schedule(uuid, int, boolean)
  to authenticated;
revoke execute on function private.enqueue_schedule_alerts(date) from public, anon, authenticated, service_role;

-- 매일 00:10 UTC(= 09:10 한국 시간)
do $do$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('hms-assessment-schedule', '10 0 * * *', 'select private.enqueue_schedule_alerts()');
  else
    raise notice 'pg_cron 이 없어 정기 진단 일정 알림 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;
