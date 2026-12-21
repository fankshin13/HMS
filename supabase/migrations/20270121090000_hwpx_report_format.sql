-- 아래아한글(HWPX) 보고서 형식.
-- 워커가 상세·결과·위험평가 3종을 DOCX·PDF 와 함께 HWPX(KS X 6101)로도 만든다.
-- 구형 HWP(바이너리)는 만들지 않는다(한글 프로그램에서 열어 HWP 로 저장).

-- 1) 보고서 형식 열거형. 새 값은 이 트랜잭션 안에서 쓰지 않는다(ADD VALUE 제약).
alter type public.report_format add value if not exists 'hwpx';

-- 2) 보고서 저장소가 HWPX 파일(application/hwp+zip)을 받도록 허용 형식에 추가
update storage.buckets
set allowed_mime_types = array_append(allowed_mime_types, 'application/hwp+zip')
where id = 'reports'
  and not ('application/hwp+zip' = any (allowed_mime_types));

-- 3) 묶음 보고서 "이미 생성됨" 판단: 형식이 늘어 파일이 8개를 넘으므로 최소 개수로 비교한다.
--    (본문은 20261230090000_assessment_bundles.sql 과 같고 v_valid 비교만 바뀐다)
create or replace function public.request_bundle_report_generation(p_bundle_id uuid, p_force boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_bundle public.assessment_bundles%rowtype;
  v_actor_id uuid;
  v_job public.bundle_report_jobs%rowtype;
  v_valid int;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select b.* into v_bundle from public.assessment_bundles b where b.id = p_bundle_id;
  select u.id into v_actor_id
  from public.users u
  where v_bundle.id is not null
    and u.tenant_id = v_bundle.tenant_id
    and u.auth_user_id = (select auth.uid())
    and u.status = 'active'
    and u.role in ('owner', 'operator');
  if v_actor_id is null then
    raise exception '진단 묶음이 없거나 보고서를 생성할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if exists (
    select 1 from public.assessment_bundle_runs br
    join public.assessment_runs r on r.id = br.run_id
    where br.bundle_id = p_bundle_id and r.status <> 'completed'
  ) then
    raise exception '분석 중인 진단 차수가 있어 보고서를 생성할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  select j.* into v_job from public.bundle_report_jobs j where j.bundle_id = p_bundle_id for update;
  if v_job.bundle_id is not null and v_job.status in ('queued', 'rendering') then
    return jsonb_build_object('bundle_id', p_bundle_id, 'status', v_job.status, 'dispatched', false);
  end if;

  select count(*) into v_valid
  from public.bundle_generated_reports g
  where g.bundle_id = p_bundle_id and g.expires_at > now();
  if not p_force and v_job.status = 'completed' and v_valid >= 8 then
    return jsonb_build_object('bundle_id', p_bundle_id, 'status', 'completed', 'dispatched', false);
  end if;

  insert into public.bundle_report_jobs as j (
    bundle_id, tenant_id, status, progress_percentage, current_step, error_message,
    requested_by, requested_at, started_at, completed_at
  ) values (
    p_bundle_id, v_bundle.tenant_id, 'queued', 0, 'queued', null, v_actor_id, now(), null, null
  )
  on conflict (bundle_id) do update
  set status = 'queued', progress_percentage = 0, current_step = 'queued', error_message = null,
      requested_by = excluded.requested_by, requested_at = now(), started_at = null, completed_at = null;

  return jsonb_build_object('bundle_id', p_bundle_id, 'status', 'queued', 'dispatched', true);
end;
$$;
revoke execute on function public.request_bundle_report_generation(uuid, boolean) from public, anon, authenticated, service_role;
grant execute on function public.request_bundle_report_generation(uuid, boolean) to authenticated;
