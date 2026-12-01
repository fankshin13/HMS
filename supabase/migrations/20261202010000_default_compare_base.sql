-- 비교 기본 기준 차수: 이 차수보다 먼저 등록된 완료 차수 중, 같은 자산을 하나 이상 진단한 가장 최근 차수.
-- 서버 묶음을 나눠 진단하는 경우(예: 한 서버만 재진단) 바로 앞 차수가 다른 서버들이면 비교가 무의미하므로
-- 겹치는 자산이 있는 차수를 고른다. 화면(비교 기본값)과 보고서가 같은 규칙을 쓴다(호출자 권한, RLS 적용).
create function public.default_compare_base(p_run_id uuid)
returns uuid
language sql
stable
security invoker
set search_path = ''
as $$
  select b.id
  from public.assessment_runs t
  join public.assessment_runs b
    on b.tenant_id = t.tenant_id and b.id <> t.id and b.status = 'completed'
   and b.created_at < t.created_at
  where t.id = p_run_id
    and exists (
      select 1
      from public.inspection_item_results bi
      join public.inspection_item_results ti
        on ti.asset_id = bi.asset_id and ti.assessment_run_id = t.id
      where bi.assessment_run_id = b.id
    )
  order by b.created_at desc
  limit 1;
$$;

revoke execute on function public.default_compare_base(uuid) from public, anon, authenticated, service_role;
grant execute on function public.default_compare_base(uuid) to authenticated;
