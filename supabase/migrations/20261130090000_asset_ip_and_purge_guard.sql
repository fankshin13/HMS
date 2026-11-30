-- 자산 IP 직접 입력(업로드 시 IP 는 브라우저에서 가명 처리되므로 담당자가 자산 목록에서 입력)과
-- 원본 파기 안전장치(분석 진행 중인 진단 차수는 파기 불가).

-- ---------------------------------------------------------------------------
-- 자산 IP 입력 (owner/operator). 빈 값이면 지운다. IPv4/IPv6 단일 주소만 허용(대역 표기 불가).
-- ---------------------------------------------------------------------------
create function public.update_asset_ip(p_asset_id uuid, p_ip_address text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_asset public.assets%rowtype;
  v_value text := nullif(btrim(coalesce(p_ip_address, '')), '');
  v_inet inet;
  v_full_mask int;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select a.* into v_asset from public.assets a where a.id = p_asset_id for update;
  if v_asset.id is null
     or not private.has_tenant_role(v_asset.tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '자산이 없거나 IP 를 변경할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;

  if v_value is not null then
    begin
      v_inet := v_value::inet;
    exception when others then
      raise exception 'IP 주소 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end;
    v_full_mask := case family(v_inet) when 4 then 32 else 128 end;
    if masklen(v_inet) <> v_full_mask then
      raise exception '대역이 아닌 단일 IP 주소를 입력해 주세요' using errcode = 'invalid_parameter_value';
    end if;
    v_value := host(v_inet);
  end if;

  update public.assets set ip_address = v_value, updated_at = now() where id = p_asset_id;
  return jsonb_build_object('asset_id', p_asset_id, 'ip_address', v_value);
end;
$$;

revoke execute on function public.update_asset_ip(uuid, text) from public, anon, authenticated, service_role;
grant execute on function public.update_asset_ip(uuid, text) to authenticated;

-- ---------------------------------------------------------------------------
-- 자산 개요에 IP 추가 (반환 형식이 바뀌므로 다시 만든다)
-- ---------------------------------------------------------------------------
drop function public.get_asset_overview(uuid);

create function public.get_asset_overview(p_tenant_id uuid)
returns table (
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  os_type public.os_family,
  os_version varchar,
  confidentiality_score int,
  integrity_score int,
  availability_score int,
  last_assessed_at timestamptz,
  latest_run_id uuid,
  latest_run_title varchar,
  checks int,
  vulnerable int,
  critical int,
  max_risk_score numeric
)
language sql
stable
security invoker
set search_path = ''
as $$
  with policy as (
    select coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical
  )
  select
    a.id, a.hostname, a.ip_address, a.os_type, a.os_version,
    a.confidentiality_score, a.integrity_score, a.availability_score, a.last_assessed_at,
    latest.id, latest.title,
    coalesce(stats.checks, 0), coalesce(stats.vulnerable, 0), coalesce(stats.critical, 0),
    coalesce(stats.max_score, 0)
  from public.assets a
  cross join policy
  left join lateral (
    select r.id, r.title
    from public.assessment_runs r
    where r.tenant_id = a.tenant_id and r.status = 'completed'
      and exists (select 1 from public.inspection_item_results i where i.assessment_run_id = r.id and i.asset_id = a.id)
    order by r.created_at desc
    limit 1
  ) latest on true
  left join lateral (
    select
      count(*)::int as checks,
      count(*) filter (where i.final_status = 'vulnerable')::int as vulnerable,
      count(*) filter (where i.final_status = 'vulnerable' and i.calculated_risk_score >= policy.critical)::int as critical,
      max(i.calculated_risk_score) as max_score
    from public.inspection_item_results i
    where i.assessment_run_id = latest.id and i.asset_id = a.id
  ) stats on true
  where a.tenant_id = p_tenant_id
  order by coalesce(stats.max_score, 0) desc, a.hostname;
$$;

revoke execute on function public.get_asset_overview(uuid) from public, anon, authenticated, service_role;
grant execute on function public.get_asset_overview(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 원본 파기 안전장치: 분석 진행 중(queued·parsing·scoring)이면 거부한다.
-- 그 밖의 동작은 20261128050000 과 같다.
-- ---------------------------------------------------------------------------
create or replace function public.purge_raw_diagnostic_data(p_run_id uuid, p_purge_reports boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
  v_actor_id uuid;
  v_count int;
  v_purged_at timestamptz;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;

  select r.* into v_run from public.assessment_runs r where r.id = p_run_id for update;
  select u.id into v_actor_id
  from public.users u
  where v_run.id is not null
    and u.tenant_id = v_run.tenant_id
    and u.auth_user_id = (select auth.uid())
    and u.status = 'active'
    and u.role in ('owner', 'operator');
  if v_actor_id is null then
    raise exception '진단 차수가 없거나 원본을 파기할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_run.status in ('queued', 'parsing', 'scoring') then
    raise exception '분석이 진행 중인 진단 차수는 원본을 파기할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  update public.diagnostic_logs set storage_path = null
  where assessment_run_id = p_run_id and storage_path is not null;
  get diagnostics v_count = row_count;

  if p_purge_reports then
    delete from public.generated_reports where assessment_run_id = p_run_id;
    delete from public.report_jobs where assessment_run_id = p_run_id;
  end if;

  update public.assessment_runs
  set raw_logs_purged_at = coalesce(raw_logs_purged_at, now())
  where id = p_run_id
  returning raw_logs_purged_at into v_purged_at;

  insert into public.purge_audit_logs (tenant_id, assessment_run_id, actor_user_id, purged_log_count, purged_reports)
  values (v_run.tenant_id, p_run_id, v_actor_id, v_count, p_purge_reports);

  return jsonb_build_object(
    'assessment_run_id', p_run_id, 'purged_log_count', v_count, 'purged_at', v_purged_at
  );
end;
$$;
