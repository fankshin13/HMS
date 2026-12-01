-- 진단 차수 비교: 같은 자산·같은 항목의 판정을 두 차수 사이에서 비교한다(호출자 권한, RLS 적용).
--
-- 분류(change)
--   improved          : 기준 취약 → 비교 양호(판정 변경으로 양호가 된 것 포함)
--   regressed         : 기준 양호·해당없음 → 비교 취약
--   still_vulnerable  : 둘 다 취약
--   new_vulnerable    : 기준 차수에 그 자산·항목이 없고 비교 차수에서 취약
--   not_assessed      : 기준 취약인데 비교 차수에서 확인되지 않음(자산·항목이 빠졌거나 해당없음)
--                       — 조치 이행의 '완료'와 같게, 양호로 확인된 것만 개선으로 본다
-- 둘 다 양호·해당없음인 항목은 돌려주지 않는다.

create function public.compare_assessment_runs(p_base_run_id uuid, p_target_run_id uuid)
returns table (
  change text,
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  item_code varchar,
  item_name varchar,
  risk_level public.compliance_risk_level,
  base_status public.item_status,
  target_status public.item_status,
  base_score numeric,
  target_score numeric
)
language sql
stable
security invoker
set search_path = ''
as $$
  with runs as (
    select b.tenant_id
    from public.assessment_runs b
    join public.assessment_runs t on t.id = p_target_run_id and t.tenant_id = b.tenant_id
    where b.id = p_base_run_id and b.id <> t.id
  ),
  base as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score
    from public.inspection_item_results i
    where i.assessment_run_id = p_base_run_id and exists (select 1 from runs)
  ),
  target as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score
    from public.inspection_item_results i
    where i.assessment_run_id = p_target_run_id and exists (select 1 from runs)
  ),
  paired as (
    select coalesce(t.asset_id, b.asset_id) as asset_id,
      coalesce(t.item_code, b.item_code) as item_code,
      b.final_status as base_status, t.final_status as target_status,
      b.calculated_risk_score as base_score, t.calculated_risk_score as target_score,
      case
        when b.final_status = 'vulnerable' and t.final_status = 'vulnerable' then 'still_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'good' then 'improved'
        when b.final_status in ('good', 'na') and t.final_status = 'vulnerable' then 'regressed'
        when b.asset_id is null and t.final_status = 'vulnerable' then 'new_vulnerable'
        when b.final_status = 'vulnerable' and (t.asset_id is null or t.final_status = 'na') then 'not_assessed'
      end as change
    from base b
    full join target t on t.asset_id = b.asset_id and t.item_code = b.item_code
  )
  select p.change, p.asset_id, a.hostname, a.ip_address, p.item_code, g.name, g.risk_level,
    p.base_status, p.target_status, p.base_score, p.target_score
  from paired p
  join public.assets a on a.id = p.asset_id
  join public.compliance_guidelines g on g.item_code = p.item_code
  where p.change is not null
  order by
    case p.change when 'regressed' then 1 when 'new_vulnerable' then 2 when 'still_vulnerable' then 3
                  when 'improved' then 4 else 5 end,
    coalesce(p.target_score, p.base_score) desc, a.hostname, p.item_code;
$$;

revoke execute on function public.compare_assessment_runs(uuid, uuid) from public, anon, authenticated, service_role;
grant execute on function public.compare_assessment_runs(uuid, uuid) to authenticated;
