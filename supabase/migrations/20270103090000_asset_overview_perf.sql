-- 자산 목록 조회(get_asset_overview) 시간 초과 수정, PC 현황판(get_pc_overview)도 같은 방식으로 빠르게.
-- 차수 삭제(20261231090000) 이후 판정 결과 RLS 가 행마다 차수 삭제 여부를 다시 확인하면서,
-- 자산마다 '최근 완료 차수'를 찾는 하위 조회가 로그인 사용자 권한에서 8초 제한을 넘겼다.
-- security definer 로 RLS 를 거치지 않고, 구성원 확인과 삭제된 차수 제외를 함수 안에서 직접 한다
-- (구성원이 아니면 지금처럼 빈 결과).

create or replace function public.get_asset_overview(p_tenant_id uuid)
 returns table(asset_id uuid, hostname character varying, ip_address character varying, label character varying, tags text[], os_type os_family, os_version character varying, confidentiality_score integer, integrity_score integer, availability_score integer, last_assessed_at timestamp with time zone, latest_run_id uuid, latest_run_title character varying, checks integer, vulnerable integer, critical integer, max_risk_score numeric, asset_no character varying, department character varying)
 language sql
 stable
 security definer
 set search_path to ''
as $function$
  with policy as (
    select coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical
  ),
  latest as (
    -- 자산별 가장 최근 완료 차수(삭제된 차수 제외)
    select distinct on (x.asset_id) x.asset_id, r.id, r.title
    from (
      select distinct i.asset_id, i.assessment_run_id
      from public.inspection_item_results i
      where i.tenant_id = p_tenant_id
    ) x
    join public.assessment_runs r on r.id = x.assessment_run_id
    where r.tenant_id = p_tenant_id and r.status = 'completed' and r.deleted_at is null
    order by x.asset_id, r.created_at desc
  ),
  stats as (
    select i.asset_id,
      count(*)::int as checks,
      count(*) filter (where i.final_status = 'vulnerable')::int as vulnerable,
      count(*) filter (where i.final_status = 'vulnerable' and i.calculated_risk_score >= (select critical from policy))::int as critical,
      max(i.calculated_risk_score) as max_score
    from latest l
    join public.inspection_item_results i on i.assessment_run_id = l.id and i.asset_id = l.asset_id
    group by i.asset_id
  )
  select
    a.id, public.asset_display_name(a)::varchar, a.ip_address, a.label, a.tags, a.os_type, a.os_version,
    a.confidentiality_score, a.integrity_score, a.availability_score, a.last_assessed_at,
    latest.id, latest.title,
    coalesce(stats.checks, 0), coalesce(stats.vulnerable, 0), coalesce(stats.critical, 0),
    coalesce(stats.max_score, 0),
    a.asset_no, a.department
  from public.assets a
  left join latest on latest.asset_id = a.id
  left join stats on stats.asset_id = a.id
  where a.tenant_id = p_tenant_id and private.is_tenant_member(p_tenant_id)
  order by coalesce(stats.max_score, 0) desc, public.asset_display_name(a);
$function$;

revoke execute on function public.get_asset_overview(uuid) from public, anon;
grant execute on function public.get_asset_overview(uuid) to authenticated;

-- PC 현황판: 같은 이유로 security definer + 구성원 확인 + 삭제된 차수 제외(그 밖은 20270102090000 과 같다)
CREATE OR REPLACE FUNCTION public.get_pc_overview(p_tenant_id uuid, p_since timestamp with time zone, p_department text DEFAULT NULL::text, p_item text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  with policy as (
    select coalesce(
      (select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15
    ) as critical
  ),
  pcs as (
    select a.id, public.asset_display_name(a)::varchar as hostname, a.label, a.department, a.asset_no, a.registered_at
    from public.assets a
    where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc'
      and private.is_tenant_member(p_tenant_id)
      and (p_department is null or coalesce(a.department, '') = p_department)
  ),
  latest as (
    select p.id as asset_id, r.id as run_id, r.created_at as assessed_at
    from pcs p
    cross join lateral (
      select r.id, r.created_at
      from public.assessment_runs r
      where r.tenant_id = p_tenant_id and r.status = 'completed' and r.created_at >= p_since
        and r.deleted_at is null
        and exists (
          select 1 from public.inspection_item_results i
          where i.assessment_run_id = r.id and i.asset_id = p.id
        )
      order by r.created_at desc
      limit 1
    ) r
  ),
  res as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, l.run_id, l.assessed_at
    from latest l
    join public.inspection_item_results i on i.assessment_run_id = l.run_id and i.asset_id = l.asset_id
  ),
  per_pc as (
    select p.id, p.hostname, p.label, p.department, p.asset_no, p.registered_at,
      l.run_id, l.assessed_at,
      count(r.item_code) filter (where r.final_status = 'vulnerable')::int as vulnerable,
      count(r.item_code) filter (where r.final_status = 'good')::int as good,
      count(r.item_code) filter (
        where r.final_status = 'vulnerable' and r.calculated_risk_score >= (select critical from policy)
      )::int as critical,
      coalesce(max(r.calculated_risk_score), 0) as max_score
    from pcs p
    left join latest l on l.asset_id = p.id
    left join res r on r.asset_id = p.id
    group by p.id, p.hostname, p.label, p.department, p.asset_no, p.registered_at, l.run_id, l.assessed_at
  )
  select jsonb_build_object(
    'summary', (
      select jsonb_build_object(
        'pcs', count(*),
        'registered', count(*) filter (where registered_at is not null),
        'assessed', count(*) filter (where run_id is not null),
        'missing', count(*) filter (where registered_at is not null and run_id is null),
        'vulnerable_pcs', count(*) filter (where vulnerable > 0),
        'good_items', coalesce(sum(good), 0),
        'vulnerable_items', coalesce(sum(vulnerable), 0)
      )
      from per_pc
    ),
    'departments', coalesce((
      select jsonb_agg(d order by d ->> 'department')
      from (
        select jsonb_build_object(
          'department', coalesce(department, ''),
          'pcs', count(*),
          'assessed', count(*) filter (where run_id is not null),
          'missing', count(*) filter (where registered_at is not null and run_id is null),
          'vulnerable_pcs', count(*) filter (where vulnerable > 0),
          'good_items', coalesce(sum(good), 0),
          'vulnerable_items', coalesce(sum(vulnerable), 0)
        ) as d
        from per_pc
        group by coalesce(department, '')
      ) x
    ), '[]'::jsonb),
    'items', coalesce((
      select jsonb_agg(jsonb_build_object(
        'item_code', g.item_code,
        'name', g.name,
        'risk_level', g.risk_level,
        'vulnerable', coalesce(c.vulnerable, 0),
        'good', coalesce(c.good, 0),
        'na', coalesce(c.na, 0)
      ) order by g.item_code)
      from public.compliance_guidelines g
      left join (
        select item_code,
          count(*) filter (where final_status = 'vulnerable')::int as vulnerable,
          count(*) filter (where final_status = 'good')::int as good,
          count(*) filter (where final_status = 'na')::int as na
        from res
        group by item_code
      ) c on c.item_code = g.item_code
      where g.item_code like 'PC-%'
    ), '[]'::jsonb),
    'top', coalesce((
      select jsonb_agg(t order by (t ->> 'vulnerable')::int desc, (t ->> 'max_score')::numeric desc, t ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', id, 'hostname', hostname, 'label', label, 'department', department,
          'run_id', run_id, 'vulnerable', vulnerable, 'critical', critical, 'max_score', max_score
        ) as t
        from per_pc
        where vulnerable > 0
        order by vulnerable desc, max_score desc, hostname
        limit 20
      ) x
    ), '[]'::jsonb),
    'missing', coalesce((
      select jsonb_agg(m order by m ->> 'department', m ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', p.id, 'hostname', p.hostname, 'department', p.department, 'asset_no', p.asset_no,
          'user_name', c.user_name
        ) as m
        from per_pc p
        -- 사용자 이름은 소유자·작업자만(asset_contacts RLS 와 같은 조건)
        left join public.asset_contacts c on c.asset_id = p.id
          and private.has_tenant_role(p_tenant_id, array['owner', 'operator']::public.user_role[])
        where p.registered_at is not null and p.run_id is null
        order by p.department, p.hostname
        limit 500
      ) x
    ), '[]'::jsonb),
    'item_assets', case when p_item is null then '[]'::jsonb else coalesce((
      select jsonb_agg(v order by v ->> 'department', v ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', p.id, 'hostname', p.hostname, 'label', p.label, 'department', p.department,
          'run_id', r.run_id, 'risk_score', r.calculated_risk_score
        ) as v
        from res r
        join pcs p on p.id = r.asset_id
        where r.item_code = p_item and r.final_status = 'vulnerable'
        limit 1000
      ) x
    ), '[]'::jsonb) end,
    'department_names', coalesce((
      select jsonb_agg(distinct coalesce(a.department, ''))
      from public.assets a
      where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc' and private.is_tenant_member(p_tenant_id)
    ), '[]'::jsonb)
  );
$function$;

revoke execute on function public.get_pc_overview(uuid, timestamptz, text, text) from public, anon;
grant execute on function public.get_pc_overview(uuid, timestamptz, text, text) to authenticated;
