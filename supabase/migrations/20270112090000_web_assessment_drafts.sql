-- 웹 진단 입력 화면 보완.
--   1) 입력 중(parsing)인 웹 진단 차수도 삭제할 수 있게 한다(분석 대기·진행 중인 스크립트 차수는 그대로 막는다).
--      get_run_delete_check·delete_assessment_run 은 20261231090000 과 같고 이 조건만 다르다.
--   2) 입력 중인 웹 차수의 화면 캡처는 소유자·작업자가 지울 수 있다(바꾼 캡처 정리, 차수 삭제 전 파일 정리).
--      점검을 완료한 차수의 캡처는 지울 수 없다.

create or replace function public.get_run_delete_check(p_run_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
begin
  select r.* into v_run from public.assessment_runs r where r.id = p_run_id and r.deleted_at is null;
  if v_run.id is null
     or not private.has_tenant_role(v_run.tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 차수가 없거나 삭제할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return jsonb_build_object(
    'blocker', case when v_run.status in ('queued', 'parsing', 'scoring', 'rendering')
                         and not (v_run.kind = 'web' and v_run.status = 'parsing') then 'in_progress'
                    else private.run_delete_blocker(p_run_id) end,
    'result_count', (select count(*) from public.inspection_item_results i where i.assessment_run_id = p_run_id),
    'asset_count', (select count(distinct i.asset_id) from public.inspection_item_results i
                    where i.assessment_run_id = p_run_id),
    'task_count', (select count(*) from public.remediation_tasks t
                   where t.status <> 'merged'
                     and (p_run_id in (t.first_run_id, t.latest_run_id) or t.verified_run_id = p_run_id)),
    'bundle_count', (select count(*) from public.assessment_bundle_runs br where br.run_id = p_run_id)
  );
end;
$$;

create or replace function public.delete_assessment_run(p_run_id uuid, p_reason text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
  v_actor uuid;
  v_blocker text;
  v_reason text := btrim(coalesce(p_reason, ''));
  v_results int;
  v_logs int;
  v_had_reports boolean;
  v_tasks int := 0;
  v_bundles int;
  v_critical numeric;
  v_warning numeric;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select r.* into v_run from public.assessment_runs r where r.id = p_run_id for update;
  select u.id into v_actor
  from public.users u
  where v_run.id is not null and v_run.deleted_at is null
    and u.tenant_id = v_run.tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor is null then
    raise exception '진단 차수가 없거나 삭제할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if length(v_reason) = 0 or length(v_reason) > 500 then
    raise exception '삭제 사유를 1~500자로 입력하세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_run.status in ('queued', 'parsing', 'scoring', 'rendering')
     and not (v_run.kind = 'web' and v_run.status = 'parsing') then
    raise exception '분석이 진행 중인 진단 차수는 삭제할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  v_blocker := private.run_delete_blocker(p_run_id);
  if v_blocker is not null then
    raise exception '연결된 작업이 있어 삭제할 수 없습니다: %', v_blocker
      using errcode = 'object_not_in_prerequisite_state', detail = v_blocker;
  end if;

  select count(*) into v_results from public.inspection_item_results where assessment_run_id = p_run_id;

  -- 원본 로그·보고서 정리(파기 감사 기록을 함께 남긴다)
  update public.diagnostic_logs set storage_path = null
  where assessment_run_id = p_run_id and storage_path is not null;
  get diagnostics v_logs = row_count;
  v_had_reports := exists (select 1 from public.generated_reports where assessment_run_id = p_run_id);
  delete from public.generated_reports where assessment_run_id = p_run_id;
  delete from public.report_jobs where assessment_run_id = p_run_id;
  if v_logs > 0 or v_had_reports then
    insert into public.purge_audit_logs (tenant_id, assessment_run_id, actor_user_id, purged_log_count, purged_reports)
    values (v_run.tenant_id, p_run_id, v_actor, v_logs, v_had_reports);
  end if;

  delete from public.assessment_bundle_runs where run_id = p_run_id;
  get diagnostics v_bundles = row_count;

  update public.assessment_runs
  set deleted_at = now(), deleted_by = v_actor,
      raw_logs_purged_at = coalesce(raw_logs_purged_at, case when v_logs > 0 then now() end)
  where id = p_run_id;

  -- 조치 과제: 처음 발견 차수는 남은 가장 이른 차수로, 최신·검증 차수는 남은 가장 최근 차수 판정으로 다시 맞춘다
  select coalesce(p.critical_threshold, 15), coalesce(p.warning_threshold, 8)
    into v_critical, v_warning
  from (select 1) one
  left join public.risk_scoring_policies p on p.tenant_id = v_run.tenant_id;

  drop table if exists pg_temp.run_delete_tasks;
  create temporary table run_delete_tasks on commit drop as
  select t.id, t.asset_id, t.item_code, t.status, t.first_run_id, t.latest_run_id, t.verified_run_id,
    (select r.id from public.inspection_item_results i
     join public.assessment_runs r on r.id = i.assessment_run_id
     where i.asset_id = t.asset_id and i.item_code = t.item_code
       and r.status = 'completed' and r.deleted_at is null
     order by r.created_at, r.id limit 1) as earliest_run,
    (select r.id from public.inspection_item_results i
     join public.assessment_runs r on r.id = i.assessment_run_id
     where i.asset_id = t.asset_id and i.item_code = t.item_code
       and r.status = 'completed' and r.deleted_at is null
     order by r.created_at desc, r.id desc limit 1) as latest_run
  from public.remediation_tasks t
  where t.tenant_id = v_run.tenant_id and t.status <> 'merged'
    and (p_run_id in (t.first_run_id, t.latest_run_id) or t.verified_run_id = p_run_id);
  v_tasks := (select count(*) from pg_temp.run_delete_tasks);

  update public.remediation_tasks t
  set first_run_id = d.earliest_run, updated_at = now()
  from pg_temp.run_delete_tasks d
  where t.id = d.id and d.first_run_id = p_run_id;

  -- 최신·검증 차수가 삭제된 과제: 남은 최근 차수 판정 기준
  with target as (
    select d.id, d.status, d.latest_run as run_id, r.created_at as run_created_at,
      (coalesce(r.completed_at, r.created_at) at time zone 'Asia/Seoul')::date as base_on,
      i.final_status, s.category, s.score
    from pg_temp.run_delete_tasks d
    join public.assessment_runs r on r.id = d.latest_run
    join public.inspection_item_results i
      on i.assessment_run_id = d.latest_run and i.asset_id = d.asset_id and i.item_code = d.item_code
    left join private.remediation_run_items(d.latest_run, v_critical, v_warning) s
      on s.asset_id = d.asset_id and s.item_code = d.item_code
    where p_run_id = d.latest_run_id or d.verified_run_id = p_run_id
  ),
  changed as (
    update public.remediation_tasks t
    set latest_run_id = x.run_id, latest_run_created_at = x.run_created_at,
        risk_category = coalesce(x.category, t.risk_category), risk_score = coalesce(x.score, t.risk_score),
        status = case
          when x.final_status = 'vulnerable' then 'open'::public.remediation_status
          when x.final_status = 'good' then 'verified'::public.remediation_status
          else t.status end,
        verified_run_id = case
          when x.final_status = 'vulnerable' then null
          when x.final_status = 'good' then x.run_id
          else t.verified_run_id end,
        verified_at = case
          when x.final_status = 'vulnerable' then null
          when x.final_status = 'good' then coalesce(t.verified_at, now())
          else t.verified_at end,
        due_date = case
          when x.final_status = 'vulnerable' and t.status = 'verified'
            then x.base_on + private.remediation_due_days(coalesce(x.category, t.risk_category::text))
          else t.due_date end,
        updated_at = now()
    from target x
    where t.id = x.id
    returning t.id, x.status as before, t.status as after
  )
  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, run_id, detail)
  select v_run.tenant_id, c.id, v_actor, 'updated', c.before, c.after, p_run_id,
    '진단 차수 삭제로 남은 최근 차수 판정 기준으로 다시 반영'
  from changed c;

  -- 자산의 마지막 진단 시각(진단 일정 계산용)을 남은 차수 기준으로 다시 계산
  update public.assets a
  set last_assessed_at = (
    select max(coalesce(l.processed_at, r.completed_at, r.created_at))
    from public.diagnostic_logs l
    join public.assessment_runs r on r.id = l.assessment_run_id
    where l.asset_id = a.id and r.status = 'completed' and r.deleted_at is null
  ), updated_at = now()
  where a.id in (select distinct l.asset_id from public.diagnostic_logs l
                 where l.assessment_run_id = p_run_id and l.asset_id is not null);

  insert into public.assessment_run_deletions (
    tenant_id, assessment_run_id, actor_user_id, reason, result_count, log_count,
    repointed_task_count, removed_bundle_count
  ) values (v_run.tenant_id, p_run_id, v_actor, v_reason, v_results, v_logs, v_tasks, v_bundles);

  return jsonb_build_object(
    'assessment_run_id', p_run_id, 'result_count', v_results, 'log_count', v_logs,
    'task_count', v_tasks, 'bundle_count', v_bundles
  );
end;
$$;

create policy web_findings_delete_draft on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'web-findings'
    and (select private.has_tenant_role(
      private.try_uuid((storage.foldername(name))[1]),
      array['owner', 'operator']::public.user_role[]
    ))
    and exists (
      select 1 from public.assessment_runs r
      where r.id = private.try_uuid((storage.foldername(name))[2])
        and r.tenant_id = private.try_uuid((storage.foldername(name))[1])
        and r.kind = 'web' and r.status = 'parsing' and r.deleted_at is null
    )
  );
