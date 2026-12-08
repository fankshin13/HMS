-- 자산 합치기 보완: 합친 뒤 없어질 자산의 차수만이 아니라 남길 자산의 모든 차수를 시간 순서로 다시 반영한다.
-- (옮겨 온 과제가 남길 자산의 더 최근 차수에서 양호였는데 미조치로 남던 문제)
create or replace function public.merge_assets(
  p_tenant_id uuid,
  p_source_id uuid,
  p_target_id uuid,
  p_apply boolean
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_source public.assets%rowtype;
  v_target public.assets%rowtype;
  v_task record;
  v_target_task uuid;
  v_runs uuid[];
  v_run uuid;
  v_results int := 0;
  v_logs int := 0;
  v_moved int := 0;
  v_merged int := 0;
  v_detail text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '자산을 합칠 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_source_id is null or p_target_id is null or p_source_id = p_target_id then
    raise exception '서로 다른 두 자산을 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  select a.* into v_source from public.assets a
  where a.id = p_source_id and a.tenant_id = p_tenant_id for update;
  select a.* into v_target from public.assets a
  where a.id = p_target_id and a.tenant_id = p_tenant_id for update;
  if v_source.id is null or v_target.id is null then
    raise exception '자산을 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
  if v_source.os_type <> v_target.os_type then
    raise exception '같은 종류의 자산끼리만 합칠 수 있습니다(%, %)', v_source.os_type, v_target.os_type
      using errcode = 'invalid_parameter_value';
  end if;
  if exists (
    select 1 from public.inspection_item_results s
    join public.inspection_item_results t
      on t.assessment_run_id = s.assessment_run_id and t.item_code = s.item_code and t.asset_id = p_target_id
    where s.asset_id = p_source_id
  ) then
    raise exception '두 자산이 같은 진단 차수에 함께 들어 있어 합칠 수 없습니다'
      using errcode = 'object_not_in_prerequisite_state';
  end if;

  begin
    update public.inspection_item_results r set asset_id = p_target_id where r.asset_id = p_source_id;
    get diagnostics v_results = row_count;
    -- 남길 자산의 모든 차수(옮겨 온 차수 포함)를 시간 순서로 다시 반영한다.
    -- 옮겨 온 과제가 남길 자산의 더 최근 차수에서 양호로 확인됐을 수 있다.
    select coalesce(array_agg(x.run_id order by x.created_at), '{}') into v_runs
    from (
      select r.assessment_run_id as run_id, min(ar.created_at) as created_at
      from public.inspection_item_results r
      join public.assessment_runs ar on ar.id = r.assessment_run_id
      where r.asset_id = p_target_id
      group by r.assessment_run_id
    ) x;
    update public.diagnostic_logs d set asset_id = p_target_id where d.asset_id = p_source_id;
    get diagnostics v_logs = row_count;

    for v_task in
      select t.id, t.item_code, t.status from public.remediation_tasks t
      where t.asset_id = p_source_id order by t.created_at
    loop
      v_target_task := null;
      if v_task.status <> 'merged' then
        select t.id into v_target_task from public.remediation_tasks t
        where t.tenant_id = p_tenant_id and t.asset_id = p_target_id
          and t.item_code = v_task.item_code and t.status <> 'merged';
      end if;
      if v_target_task is not null then
        v_detail := format('자산 합치기: %s → %s, 같은 항목 과제로 통합', v_source.hostname, v_target.hostname);
        update public.remediation_tasks t
        set status = 'merged', merged_into_task_id = v_target_task, asset_id = p_target_id, updated_at = now()
        where t.id = v_task.id;
        insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
        values (p_tenant_id, v_task.id, v_user, 'merged', v_task.status, 'merged', v_detail);
        insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
        select p_tenant_id, t.id, v_user, 'merged', t.status, t.status,
          format('자산 합치기: %s 의 같은 항목 과제를 이 과제로 통합', v_source.hostname)
        from public.remediation_tasks t where t.id = v_target_task;
        v_merged := v_merged + 1;
      else
        update public.remediation_tasks t set asset_id = p_target_id, updated_at = now() where t.id = v_task.id;
        if v_task.status <> 'merged' then
          insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
          values (p_tenant_id, v_task.id, v_user, 'merged', v_task.status, v_task.status,
            format('자산 합치기: %s → %s 로 옮김', v_source.hostname, v_target.hostname));
        end if;
        v_moved := v_moved + 1;
      end if;
    end loop;

    -- 담당자: 남길 자산에 없을 때만 옮긴다
    if exists (select 1 from public.asset_contacts c where c.asset_id = p_target_id) then
      delete from public.asset_contacts c where c.asset_id = p_source_id;
    else
      update public.asset_contacts c set asset_id = p_target_id where c.asset_id = p_source_id;
    end if;

    -- 남길 자산의 빈 칸만 없어질 자산 값으로 채운다
    update public.assets a set
      ip_address = coalesce(a.ip_address, v_source.ip_address),
      os_version = coalesce(a.os_version, v_source.os_version),
      label = coalesce(a.label, v_source.label),
      tags = (select coalesce(array_agg(distinct x order by x), '{}')
              from unnest(coalesce(a.tags, '{}') || coalesce(v_source.tags, '{}')) x),
      asset_no = coalesce(a.asset_no, v_source.asset_no),
      purpose = coalesce(a.purpose, v_source.purpose),
      location = coalesce(a.location, v_source.location),
      department = coalesce(a.department, v_source.department),
      managing_department = coalesce(a.managing_department, v_source.managing_department),
      security_grade = coalesce(a.security_grade, v_source.security_grade),
      registered_at = coalesce(a.registered_at, v_source.registered_at),
      last_assessed_at = greatest(a.last_assessed_at, v_source.last_assessed_at)
    where a.id = p_target_id;

    delete from public.assets a where a.id = p_source_id;

    -- 옮긴 결과로 과제 상태를 다시 맞춘다(차수 순서대로)
    foreach v_run in array v_runs loop
      perform private.sync_remediation(v_run);
    end loop;
    perform private.recalculate_risk_scores(p_tenant_id, p_target_id);

    insert into public.asset_merges (
      tenant_id, merged_by, source_hostname, source_os_type, target_asset_id, target_hostname,
      results_moved, logs_moved, tasks_moved, tasks_merged
    ) values (
      p_tenant_id, v_user, v_source.hostname, v_source.os_type, p_target_id, v_target.hostname,
      v_results, v_logs, v_moved, v_merged
    );

    if not coalesce(p_apply, false) then
      raise exception using errcode = 'HMSPV', message = 'preview';
    end if;
  exception when sqlstate 'HMSPV' then
    null;
  end;

  return jsonb_build_object(
    'applied', coalesce(p_apply, false),
    'source_hostname', v_source.hostname,
    'target_hostname', v_target.hostname,
    'results_moved', v_results,
    'logs_moved', v_logs,
    'tasks_moved', v_moved,
    'tasks_merged', v_merged
  );
end;
$$;
