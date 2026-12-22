-- 자산 티어에 150대·200대를 추가한다(50·100·150·200·300대·Enterprise 6단계).
-- 기존 워크스페이스의 티어 값은 바뀌지 않는다. 한도는 여전히 서버가 티어에서 정한다.

alter table public.workspace_billing_plans drop constraint workspace_billing_plans_asset_tier_check;
alter table public.workspace_billing_plans add constraint workspace_billing_plans_asset_tier_check
  check (asset_tier in ('tier_50', 'tier_100', 'tier_150', 'tier_200', 'tier_300', 'enterprise'));

alter table public.workspace_billing_plans drop constraint workspace_billing_plans_tier_limit;
alter table public.workspace_billing_plans add constraint workspace_billing_plans_tier_limit check (
  (asset_tier = 'tier_50' and max_assets_limit = 50) or
  (asset_tier = 'tier_100' and max_assets_limit = 100) or
  (asset_tier = 'tier_150' and max_assets_limit = 150) or
  (asset_tier = 'tier_200' and max_assets_limit = 200) or
  (asset_tier = 'tier_300' and max_assets_limit = 300) or
  (asset_tier = 'enterprise' and max_assets_limit is null)
);

-- 설정 변경 기록의 티어 이름에 150대·200대 추가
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
            when 'tier_150' then '150대' when 'tier_200' then '200대'
            when 'tier_300' then '300대' when 'enterprise' then 'Enterprise' else '-' end,
          case p_after ->> 'asset_tier' when 'tier_50' then '50대' when 'tier_100' then '100대'
            when 'tier_150' then '150대' when 'tier_200' then '200대'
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

-- 요금제·자산 티어 저장: 150대·200대 허용
create or replace function public.save_billing_plan(p_tenant_id uuid, p_plan_type text, p_asset_tier text)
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
     or p_asset_tier is null or p_asset_tier not in ('tier_50', 'tier_100', 'tier_150', 'tier_200', 'tier_300', 'enterprise') then
    raise exception '요금제 또는 자산 티어 값이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  v_limit := case p_asset_tier when 'tier_50' then 50 when 'tier_100' then 100
    when 'tier_150' then 150 when 'tier_200' then 200 when 'tier_300' then 300 end;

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
