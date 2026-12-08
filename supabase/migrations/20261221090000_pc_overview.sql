-- 사용자 PC 현황판 집계.
--   - 대상: 운영체제가 사용자 PC(windows_pc)인 자산. p_department 를 주면 그 사용부서만('' 는 부서 미지정).
--   - PC 마다 p_since 이후 완료된 진단 차수 중 가장 최근 결과 1건을 쓴다(여러 번 올려도 최신만).
--   - 미제출: 자산 대장으로 등록된 PC(registered_at 있음) 중 기간 안에 결과가 없는 것.
--   - 양호율 = 양호 항목 / (양호 + 취약) 항목. 해당 없음(na)은 빼고 계산한다.
--   - security invoker: 호출자의 RLS 그대로 적용(담당자 이름은 소유자·운영자에게만 채워진다).

create function public.get_pc_overview(
  p_tenant_id uuid,
  p_since timestamptz,
  p_department text default null,
  p_item text default null
)
returns jsonb
language sql
stable
security invoker
set search_path = ''
as $$
  with policy as (
    select coalesce(
      (select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15
    ) as critical
  ),
  pcs as (
    select a.id, a.hostname, a.label, a.department, a.asset_no, a.registered_at
    from public.assets a
    where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc'
      and (p_department is null or coalesce(a.department, '') = p_department)
  ),
  latest as (
    select p.id as asset_id, r.id as run_id, r.created_at as assessed_at
    from pcs p
    cross join lateral (
      select r.id, r.created_at
      from public.assessment_runs r
      where r.tenant_id = p_tenant_id and r.status = 'completed' and r.created_at >= p_since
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
        left join public.asset_contacts c on c.asset_id = p.id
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
      where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc'
    ), '[]'::jsonb)
  );
$$;

revoke execute on function public.get_pc_overview(uuid, timestamptz, text, text) from public, anon, authenticated, service_role;
grant execute on function public.get_pc_overview(uuid, timestamptz, text, text) to authenticated;

create index if not exists assets_tenant_os_idx on public.assets (tenant_id, os_type);
