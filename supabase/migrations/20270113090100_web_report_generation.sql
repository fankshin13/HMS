-- 보고서 조판 요청: 산출물 완비 기준을 차수 종류에 맞춘다.
--   웹 취약점 진단 차수(kind 'web')는 4종 + 웹 결과보고서 = 5종 × 2형식,
--   그 밖의 차수는 'web' 을 뺀 4종 × 2형식. 나머지는 20261207090100 과 같다.

create or replace function public.request_report_generation(p_run_id uuid, p_force boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs%rowtype;
  v_actor_id uuid;
  v_job public.report_jobs%rowtype;
  v_valid int;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;

  select r.* into v_run from public.assessment_runs r where r.id = p_run_id;
  select u.id into v_actor_id
  from public.users u
  where v_run.id is not null
    and u.tenant_id = v_run.tenant_id
    and u.auth_user_id = (select auth.uid())
    and u.status = 'active'
    and u.role in ('owner', 'operator');
  if v_actor_id is null then
    raise exception '진단 차수가 없거나 보고서를 생성할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_run.status <> 'completed' then
    raise exception '진단 분석이 완료되지 않아 보고서를 생성할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  select j.* into v_job from public.report_jobs j where j.assessment_run_id = p_run_id for update;

  if v_job.assessment_run_id is not null and v_job.status in ('queued', 'rendering') then
    return jsonb_build_object('assessment_run_id', p_run_id, 'status', v_job.status, 'dispatched', false);
  end if;

  select count(*) into v_valid
  from public.generated_reports g
  where g.assessment_run_id = p_run_id and g.expires_at > now();
  -- 웹 취약점 진단 차수는 웹 결과보고서까지, 그 밖의 차수는 'web' 을 뺀 유형만 만든다
  if not p_force and v_job.status = 'completed'
     and v_valid >= (cardinality(enum_range(null::public.report_type))
                     - case when v_run.kind = 'web' then 0 else 1 end) * 2 then
    return jsonb_build_object('assessment_run_id', p_run_id, 'status', 'completed', 'dispatched', false);
  end if;

  insert into public.report_jobs as j (
    assessment_run_id, tenant_id, status, progress_percentage, current_step, error_message,
    requested_by, requested_at, started_at, completed_at
  ) values (
    p_run_id, v_run.tenant_id, 'queued', 0, 'queued', null, v_actor_id, now(), null, null
  )
  on conflict (assessment_run_id) do update
  set status = 'queued', progress_percentage = 0, current_step = 'queued', error_message = null,
      requested_by = excluded.requested_by, requested_at = now(), started_at = null, completed_at = null;

  return jsonb_build_object('assessment_run_id', p_run_id, 'status', 'queued', 'dispatched', true);
end;
$$;
