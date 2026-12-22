-- 판매 요금제·자산 규모 티어와 하이브리드 컨설턴트 최종 리뷰.
--
-- 1) workspace_billing_plans: 워크스페이스(테넌트)마다 1행. 요금제(건당 과금·연간 구독·하이브리드)와
--    자산 티어(50·100·300대·Enterprise 무제한). 한도(max_assets_limit)는 티어에서 서버가 정한다.
--    새 워크스페이스는 건당 과금 + 100대, 이 마이그레이션 시점의 기존 워크스페이스는
--    연간 구독 + Enterprise로 시작한다(이미 100대가 넘는 차수를 쓰고 있을 수 있음).
-- 2) 자산 한도: 진단 차수의 누적 자산 수(assessment_runs.total_assets, 추가 업로드 합산)가
--    늘어날 때 한도를 넘으면 그 업로드 전체를 되돌린다(SQLSTATE HMT01, detail 에 한도·요청 수).
-- 3) assessment_consultant_reviews: 진단 차수마다 1행. 차수를 만들 때의 요금제가 하이브리드면
--    'pending', 아니면 'not_required'. 이후 요금제를 바꿔도 이미 만든 차수의 상태는 유지한다(감사 일관성).
--    'pending' 인 차수는 보고서 생성 요청(report_jobs)이 막힌다.
-- 4) 요금제 변경은 소유자만, 설정 변경 기록(전·후 값)에 남는다. 리뷰 완료는 소유자·작업자.

-- ---------------------------------------------------------------------------
-- 요금제·자산 티어
-- ---------------------------------------------------------------------------
create table public.workspace_billing_plans (
  tenant_id uuid primary key references public.tenants (id) on delete cascade,
  plan_type text not null default 'per_case'
    check (plan_type in ('per_case', 'annual_subscription', 'hybrid')),
  asset_tier text not null default 'tier_100'
    check (asset_tier in ('tier_50', 'tier_100', 'tier_300', 'enterprise')),
  max_assets_limit int default 100 check (max_assets_limit is null or max_assets_limit > 0),
  updated_by uuid references public.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint workspace_billing_plans_tier_limit check (
    (asset_tier = 'tier_50' and max_assets_limit = 50) or
    (asset_tier = 'tier_100' and max_assets_limit = 100) or
    (asset_tier = 'tier_300' and max_assets_limit = 300) or
    (asset_tier = 'enterprise' and max_assets_limit is null)
  )
);
create index workspace_billing_plans_updated_by_idx on public.workspace_billing_plans (updated_by);

alter table public.workspace_billing_plans enable row level security;
revoke all on table public.workspace_billing_plans from public, anon, authenticated, service_role;
grant select on public.workspace_billing_plans to authenticated;
create policy workspace_billing_plans_select_member on public.workspace_billing_plans
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- 기존 워크스페이스: 연간 구독 + Enterprise(무제한)
insert into public.workspace_billing_plans (tenant_id, plan_type, asset_tier, max_assets_limit)
select t.id, 'annual_subscription', 'enterprise', null from public.tenants t
on conflict (tenant_id) do nothing;

-- 새 워크스페이스: 기본값(건당 과금 + 100대) 행을 바로 만든다
create function private.create_default_billing_plan()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.workspace_billing_plans (tenant_id) values (new.id)
  on conflict (tenant_id) do nothing;
  return new;
end;
$$;
revoke all on function private.create_default_billing_plan() from public;
create trigger tenants_default_billing_plan
  after insert on public.tenants
  for each row execute function private.create_default_billing_plan();

-- ---------------------------------------------------------------------------
-- 하이브리드 컨설턴트 최종 리뷰 (진단 차수 1:1)
-- ---------------------------------------------------------------------------
create table public.assessment_consultant_reviews (
  assessment_run_id uuid primary key,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  review_status text not null default 'not_required'
    check (review_status in ('not_required', 'pending', 'completed')),
  reviewer_user_id uuid,
  review_note text check (review_note is null or char_length(review_note) <= 2000),
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint assessment_consultant_reviews_run_fk foreign key (assessment_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint assessment_consultant_reviews_reviewer_fk foreign key (reviewer_user_id, tenant_id)
    references public.users (id, tenant_id) on delete set null (reviewer_user_id),
  constraint assessment_consultant_reviews_completed check (
    review_status <> 'completed' or reviewed_at is not null)
);
create index assessment_consultant_reviews_tenant_status_idx
  on public.assessment_consultant_reviews (tenant_id, review_status);
create index assessment_consultant_reviews_reviewer_idx
  on public.assessment_consultant_reviews (reviewer_user_id, tenant_id);

alter table public.assessment_consultant_reviews enable row level security;
revoke all on table public.assessment_consultant_reviews from public, anon, authenticated, service_role;
grant select on public.assessment_consultant_reviews to authenticated;
create policy assessment_consultant_reviews_select_member on public.assessment_consultant_reviews
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- 기존 차수는 리뷰 대상이 아니다
insert into public.assessment_consultant_reviews (assessment_run_id, tenant_id, review_status)
select r.id, r.tenant_id, 'not_required' from public.assessment_runs r
on conflict (assessment_run_id) do nothing;

-- 차수를 만들 때 그 시점 요금제로 리뷰 상태를 정한다
create function private.init_assessment_review_state()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.assessment_consultant_reviews (assessment_run_id, tenant_id, review_status)
  select new.id, new.tenant_id,
    case when exists (
      select 1 from public.workspace_billing_plans b
      where b.tenant_id = new.tenant_id and b.plan_type = 'hybrid'
    ) then 'pending' else 'not_required' end
  on conflict (assessment_run_id) do nothing;
  return new;
end;
$$;
revoke all on function private.init_assessment_review_state() from public;
create trigger assessment_runs_init_review
  after insert on public.assessment_runs
  for each row execute function private.init_assessment_review_state();

-- ---------------------------------------------------------------------------
-- 자산 티어 한도: 차수의 누적 자산 수가 늘어날 때만 검사(경계값 = 한도는 허용)
-- ---------------------------------------------------------------------------
create function private.check_asset_tier_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_plan public.workspace_billing_plans%rowtype;
begin
  if tg_op = 'UPDATE' and new.total_assets <= old.total_assets then
    return new;
  end if;
  select b.* into v_plan from public.workspace_billing_plans b where b.tenant_id = new.tenant_id;
  if v_plan.max_assets_limit is not null and new.total_assets > v_plan.max_assets_limit then
    raise exception '설정된 자산 티어 한도(%대)를 초과하여 진단을 생성할 수 없습니다. 요청 자산: %대',
      v_plan.max_assets_limit, new.total_assets
      using errcode = 'HMT01',
            detail = jsonb_build_object('asset_tier', v_plan.asset_tier,
              'max_assets_limit', v_plan.max_assets_limit, 'requested_assets', new.total_assets)::text;
  end if;
  return new;
end;
$$;
revoke all on function private.check_asset_tier_limit() from public;
create trigger assessment_runs_asset_tier_limit
  before insert or update of total_assets on public.assessment_runs
  for each row execute function private.check_asset_tier_limit();

-- ---------------------------------------------------------------------------
-- 보고서 생성 게이트: 리뷰 대기(pending) 차수는 보고서 요청을 막는다
-- (INSERT ... ON CONFLICT DO UPDATE 로 재생성할 때도 BEFORE INSERT 가 먼저 실행됨)
-- ---------------------------------------------------------------------------
create function private.assert_report_generation_allowed()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if exists (
    select 1 from public.assessment_consultant_reviews c
    where c.assessment_run_id = new.assessment_run_id and c.review_status = 'pending'
  ) then
    raise exception '하이브리드 요금제에서는 컨설턴트 최종 리뷰 완료 후 보고서를 생성할 수 있습니다'
      using errcode = 'HMT02';
  end if;
  return new;
end;
$$;
revoke all on function private.assert_report_generation_allowed() from public;
create trigger report_jobs_consultant_review_gate
  before insert on public.report_jobs
  for each row execute function private.assert_report_generation_allowed();

-- ---------------------------------------------------------------------------
-- 설정 변경 기록에 '요금제·자산 티어' 추가
-- ---------------------------------------------------------------------------
alter table public.config_change_logs drop constraint config_change_logs_target_check;
alter table public.config_change_logs add constraint config_change_logs_target_check
  check (target in ('risk_policy', 'schedule_policy', 'asset_importance', 'authorized_messenger',
                    'asset_environment', 'llm_settings', 'billing_plan'));

create or replace function private.config_change_detail(p_target text, p_action text, p_before jsonb, p_after jsonb)
returns text
language sql
immutable
set search_path = ''
as $$
  select case
    when p_action = 'add' then '추가: ' || coalesce(p_after ->> 'name', '')
    when p_action = 'remove' then '삭제: ' || coalesce(p_before ->> 'name', '')
    when p_target = 'asset_environment' then '환경 '
      || case p_before ->> 'environment' when 'test' then '테스트' when 'production' then '운영' else '-' end || '→'
      || case p_after ->> 'environment' when 'test' then '테스트' when 'production' then '운영' else '-' end
    when p_target = 'billing_plan' then coalesce((
      select string_agg(f.label || ' ' || f.old_label || '→' || f.new_label, ', ' order by f.ord)
      from (
        select 1 as ord, '요금제' as label,
          case p_before ->> 'plan_type' when 'per_case' then '건당 과금' when 'annual_subscription' then '연간 구독'
            when 'hybrid' then '하이브리드' else '-' end as old_label,
          case p_after ->> 'plan_type' when 'per_case' then '건당 과금' when 'annual_subscription' then '연간 구독'
            when 'hybrid' then '하이브리드' else '-' end as new_label,
          (p_before -> 'plan_type') is distinct from (p_after -> 'plan_type') as changed
        union all
        select 2, '자산 티어',
          case p_before ->> 'asset_tier' when 'tier_50' then '50대' when 'tier_100' then '100대'
            when 'tier_300' then '300대' when 'enterprise' then 'Enterprise' else '-' end,
          case p_after ->> 'asset_tier' when 'tier_50' then '50대' when 'tier_100' then '100대'
            when 'tier_300' then '300대' when 'enterprise' then 'Enterprise' else '-' end,
          (p_before -> 'asset_tier') is distinct from (p_after -> 'asset_tier')
      ) as f
      where f.changed
    ), '')
    else coalesce((
      select string_agg(f.label || ' ' || coalesce(p_before ->> f.key, '-') || '→' || coalesce(p_after ->> f.key, '-'),
                        ', ' order by f.ord)
      from (values
        ('risk_policy', 'confidentiality_weight', '기밀성 가중치', 1),
        ('risk_policy', 'integrity_weight', '무결성 가중치', 2),
        ('risk_policy', 'availability_weight', '가용성 가중치', 3),
        ('risk_policy', 'critical_threshold', '긴급 기준', 4),
        ('risk_policy', 'warning_threshold', '경고 기준', 5),
        ('schedule_policy', 'high_min_importance', '높음 하한', 1),
        ('schedule_policy', 'low_max_importance', '낮음 상한', 2),
        ('schedule_policy', 'high_months', '높음 주기(개월)', 3),
        ('schedule_policy', 'medium_months', '보통 주기(개월)', 4),
        ('schedule_policy', 'low_months', '낮음 주기(개월)', 5),
        ('asset_importance', 'confidentiality_score', '기밀성', 1),
        ('asset_importance', 'integrity_score', '무결성', 2),
        ('asset_importance', 'availability_score', '가용성', 3),
        ('llm_settings', 'mode', '연동 방식', 1),
        ('llm_settings', 'commercial_model', '상용 모델', 2),
        ('llm_settings', 'isolated_endpoint', '격리 모델 주소', 3),
        ('llm_settings', 'isolated_model', '격리 모델', 4),
        ('llm_settings', 'send_evidence', '증적 전송', 5),
        ('llm_settings', 'daily_limit', '하루 한도', 6)
      ) as f (target, key, label, ord)
      where f.target = p_target and (p_before -> f.key) is distinct from (p_after -> f.key)
    ), '')
  end;
$$;

-- ---------------------------------------------------------------------------
-- 요금제·자산 티어 저장 (소유자). 한도는 티어에서 서버가 정한다. 같은 값이면 기록 없이 그대로.
-- ---------------------------------------------------------------------------
create function public.save_billing_plan(p_tenant_id uuid, p_plan_type text, p_asset_tier text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_old public.workspace_billing_plans%rowtype;
  v_limit int;
  v_row public.workspace_billing_plans%rowtype;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '요금제를 바꿀 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if p_plan_type is null or p_plan_type not in ('per_case', 'annual_subscription', 'hybrid')
     or p_asset_tier is null or p_asset_tier not in ('tier_50', 'tier_100', 'tier_300', 'enterprise') then
    raise exception '요금제 또는 자산 티어 값이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  v_limit := case p_asset_tier when 'tier_50' then 50 when 'tier_100' then 100 when 'tier_300' then 300 end;

  select b.* into v_old from public.workspace_billing_plans b where b.tenant_id = p_tenant_id for update;
  perform private.log_config_change(p_tenant_id, v_user, 'billing_plan', 'update', null, '요금제·자산 티어',
    jsonb_build_object('plan_type', coalesce(v_old.plan_type, 'per_case'),
                       'asset_tier', coalesce(v_old.asset_tier, 'tier_100')),
    jsonb_build_object('plan_type', p_plan_type, 'asset_tier', p_asset_tier));

  insert into public.workspace_billing_plans (tenant_id, plan_type, asset_tier, max_assets_limit, updated_by, updated_at)
  values (p_tenant_id, p_plan_type, p_asset_tier, v_limit, v_user, now())
  on conflict (tenant_id) do update
    set plan_type = excluded.plan_type, asset_tier = excluded.asset_tier,
        max_assets_limit = excluded.max_assets_limit, updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
    where public.workspace_billing_plans.plan_type is distinct from excluded.plan_type
       or public.workspace_billing_plans.asset_tier is distinct from excluded.asset_tier;

  select b.* into v_row from public.workspace_billing_plans b where b.tenant_id = p_tenant_id;
  return jsonb_build_object('tenant_id', v_row.tenant_id, 'plan_type', v_row.plan_type,
    'asset_tier', v_row.asset_tier, 'max_assets_limit', v_row.max_assets_limit, 'updated_at', v_row.updated_at);
end;
$$;

-- ---------------------------------------------------------------------------
-- 리뷰 상태 조회 (차수 열람 권한이 있는 모든 역할). 리뷰어 이름을 함께 돌려준다.
-- ---------------------------------------------------------------------------
create function public.get_consultant_review(p_run_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
  v_result jsonb;
begin
  select r.tenant_id into v_tenant from public.assessment_runs r
  where r.id = p_run_id and r.deleted_at is null;
  if v_tenant is null or not private.is_tenant_member(v_tenant) then
    raise exception '진단 차수가 없거나 열람 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  select jsonb_build_object(
    'assessment_run_id', p_run_id,
    'plan_type', b.plan_type,
    'review_status', coalesce(c.review_status, 'not_required'),
    'reviewer_name', u.name,
    'review_note', c.review_note,
    'reviewed_at', c.reviewed_at
  ) into v_result
  from (select 1) as one
  left join public.assessment_consultant_reviews c on c.assessment_run_id = p_run_id
  left join public.users u on u.id = c.reviewer_user_id and u.tenant_id = v_tenant
  left join public.workspace_billing_plans b on b.tenant_id = v_tenant;
  return v_result;
end;
$$;

-- ---------------------------------------------------------------------------
-- 컨설턴트 최종 리뷰 완료 (소유자·작업자). 이미 완료면 덮어쓰지 않고 그대로 돌려준다.
-- ---------------------------------------------------------------------------
create function public.complete_consultant_review(p_run_id uuid, p_review_note text default null)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
  v_user uuid;
  v_status text;
  v_note text := nullif(btrim(coalesce(p_review_note, '')), '');
begin
  select r.tenant_id into v_tenant from public.assessment_runs r
  where r.id = p_run_id and r.deleted_at is null;
  if v_tenant is null
     or not private.has_tenant_role(v_tenant, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 차수가 없거나 리뷰를 완료할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_note is not null and char_length(v_note) > 2000 then
    raise exception '리뷰 의견은 2000자 이하여야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select c.review_status into v_status from public.assessment_consultant_reviews c
  where c.assessment_run_id = p_run_id for update;
  if v_status is null or v_status = 'not_required' then
    raise exception '이 진단 차수는 컨설턴트 리뷰 대상이 아닙니다' using errcode = 'HMT03';
  end if;

  if v_status = 'pending' then
    select u.id into v_user from public.users u
    where u.tenant_id = v_tenant and u.auth_user_id = (select auth.uid()) and u.status = 'active';
    update public.assessment_consultant_reviews
    set review_status = 'completed', reviewer_user_id = v_user, review_note = v_note,
        reviewed_at = now(), updated_at = now()
    where assessment_run_id = p_run_id;
  end if;
  return public.get_consultant_review(p_run_id);
end;
$$;

revoke execute on function public.save_billing_plan(uuid, text, text) from public, anon, authenticated, service_role;
revoke execute on function public.get_consultant_review(uuid) from public, anon, authenticated, service_role;
revoke execute on function public.complete_consultant_review(uuid, text) from public, anon, authenticated, service_role;
grant execute on function public.save_billing_plan(uuid, text, text) to authenticated;
grant execute on function public.get_consultant_review(uuid) to authenticated;
grant execute on function public.complete_consultant_review(uuid, text) to authenticated;
