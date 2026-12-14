-- 자산 운영/테스트 구분과 운영 자산 능동 스캔 차단.
-- 모든 자산은 '운영'(production)으로 시작하고, 소유자만 '테스트'로 바꿀 수 있다(변경 전·후는 설정 변경 기록에 남김).
-- 능동 스캔은 대상 웹 자산이 모두 '테스트'일 때만 요청·실행된다. 요청 때, 실행기가 작업을 받을 때,
-- 실행 중 URL 사이마다(상태 확인), 결과를 보낼 때 다시 확인해 운영 자산이 섞이면 작업을 실패로 닫는다.

alter table public.assets
  add column environment text not null default 'production'
    constraint assets_environment_check check (environment in ('production', 'test'));

alter table public.config_change_logs drop constraint config_change_logs_target_check;
alter table public.config_change_logs add constraint config_change_logs_target_check
  check (target in ('risk_policy', 'schedule_policy', 'asset_importance', 'authorized_messenger', 'asset_environment'));

-- 화면 표시용 문장: 자산 환경은 '환경 운영→테스트' 로 보인다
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
        ('asset_importance', 'availability_score', '가용성', 3)
      ) as f (target, key, label, ord)
      where f.target = p_target and (p_before -> f.key) is distinct from (p_after -> f.key)
    ), '')
  end;
$$;

-- 자산 환경 변경(소유자만). 값이 같으면 기록하지 않는다.
create function public.set_asset_environment(p_asset_id uuid, p_environment text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_asset public.assets%rowtype;
  v_actor uuid;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select a.* into v_asset from public.assets a where a.id = p_asset_id for update;
  if v_asset.id is null
     or not private.has_tenant_role(v_asset.tenant_id, array['owner']::public.user_role[]) then
    raise exception '자산이 없거나 운영/테스트 구분을 바꿀 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if p_environment is null or p_environment not in ('production', 'test') then
    raise exception '환경은 운영 또는 테스트여야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select u.id into v_actor from public.users u
  where u.tenant_id = v_asset.tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  perform private.log_config_change(v_asset.tenant_id, v_actor, 'asset_environment', 'update', v_asset.id,
    public.asset_display_name(v_asset),
    jsonb_build_object('environment', v_asset.environment),
    jsonb_build_object('environment', p_environment));

  update public.assets set environment = p_environment, updated_at = now() where id = p_asset_id;
  return p_environment;
end;
$$;
revoke all on function public.set_asset_environment(uuid, text) from public, anon;
grant execute on function public.set_asset_environment(uuid, text) to authenticated;

-- 스캔 대상 중 '테스트'가 아닌(운영이거나 사라진) 자산이 있으면 true
create function private.web_targets_include_production(p_targets jsonb)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from jsonb_array_elements(coalesce(p_targets, '[]'::jsonb)) t
    left join public.assets a on a.id = (t ->> 'asset_id')::uuid
    where a.id is null or a.environment <> 'test'
  );
$$;
revoke all on function private.web_targets_include_production(jsonb) from public, anon, authenticated;

create or replace function public.request_web_scan(
  p_run_id uuid,
  p_approval_doc_no text,
  p_approver_name text,
  p_window_start timestamptz,
  p_window_end timestamptz,
  p_mode text default 'passive',
  p_test_env_confirmed boolean default false
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
  v_user uuid;
  v_doc text := btrim(coalesce(p_approval_doc_no, ''));
  v_approver text := btrim(coalesce(p_approver_name, ''));
  v_mode text := coalesce(p_mode, 'passive');
  v_targets jsonb;
  v_id uuid;
begin
  v_user := private.web_operator(v_run.tenant_id);
  if v_run.status <> 'parsing' then
    raise exception '점검을 완료한 차수는 스캔할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_mode not in ('passive', 'active') then
    raise exception '스캔 방식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_mode = 'active' and coalesce(p_test_env_confirmed, false) is not true then
    raise exception '능동 스캔은 테스트 서버 대상이며 승인 문서에 능동 점검이 포함됨을 확인해야 합니다'
      using errcode = 'invalid_parameter_value';
  end if;
  if char_length(v_doc) not between 1 and 100 or v_doc ~ '[[:cntrl:]]' then
    raise exception '승인 문서 번호를 1~100자로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(v_approver) not between 1 and 100 or v_approver ~ '[[:cntrl:]]' then
    raise exception '승인자를 1~100자로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if p_window_start is null or p_window_end is null or p_window_end <= p_window_start
     or p_window_end - p_window_start > interval '31 days' or p_window_end <= now() then
    raise exception '스캔 허용 시간대를 확인해 주세요(끝 시각은 지금 이후, 최대 31일)' using errcode = 'invalid_parameter_value';
  end if;
  if exists (select 1 from public.web_scan_jobs j
             where j.assessment_run_id = v_run.id and j.status in ('queued', 'running')) then
    raise exception '이 차수에는 이미 대기 중이거나 실행 중인 스캔이 있습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  select coalesce(jsonb_agg(jsonb_build_object('asset_id', a.id, 'url', a.hostname) order by a.hostname), '[]')
  into v_targets
  from public.assets a
  where a.tenant_id = v_run.tenant_id and a.os_type = 'webapp'
    and a.id in (select i.asset_id from public.inspection_item_results i where i.assessment_run_id = v_run.id);
  if jsonb_array_length(v_targets) = 0 then
    raise exception '점검 대상 URL 이 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_mode = 'active' and private.web_targets_include_production(v_targets) then
    raise exception '운영 자산이 포함되어 능동 스캔을 요청할 수 없습니다(자산 목록에서 소유자가 테스트로 지정해야 합니다)'
      using errcode = 'object_not_in_prerequisite_state';
  end if;

  insert into public.web_scan_jobs (tenant_id, assessment_run_id, requested_by, approval_doc_no, approver_name,
    window_start, window_end, targets, mode, test_env_confirmed)
  values (v_run.tenant_id, v_run.id, v_user, v_doc, v_approver, p_window_start, p_window_end, v_targets,
    v_mode, v_mode = 'active')
  returning id into v_id;
  return v_id;
end;
$$;

-- 작업 받기: 운영 자산이 섞인 능동 대기 작업은 실패로 닫고 넘기지 않는다
create or replace function public.runner_claim_web_scan(p_token_hash text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners := private.web_scan_runner_by_token(p_token_hash);
  v_job public.web_scan_jobs%rowtype;
  v_night_end timestamptz := private.web_night_end(now());
begin
  -- 시간대가 지난 대기 작업은 만료, 오래 끝나지 않은 실행 작업은 실패로 닫는다
  update public.web_scan_jobs
  set status = 'expired', finished_at = now()
  where tenant_id = v_runner.tenant_id and status = 'queued' and window_end <= now();
  update public.web_scan_jobs
  set status = 'failed', finished_at = now(), error = '허용 시간대가 지나도록 결과가 오지 않았습니다'
  where tenant_id = v_runner.tenant_id and status = 'running' and window_end + interval '1 hour' <= now();
  -- 차수가 완료·삭제된 대기 작업은 실패로 닫는다
  update public.web_scan_jobs j
  set status = 'failed', finished_at = now(), error = '차수가 입력 중이 아닙니다'
  from public.assessment_runs r
  where r.id = j.assessment_run_id and j.tenant_id = v_runner.tenant_id and j.status = 'queued'
    and (r.status <> 'parsing' or r.deleted_at is not null);
  -- 요청 뒤 대상이 운영으로 바뀐 능동 작업은 실패로 닫는다
  update public.web_scan_jobs j
  set status = 'failed', finished_at = now(), error = '운영 자산이 포함되어 능동 스캔을 실행하지 않았습니다'
  where j.tenant_id = v_runner.tenant_id and j.status = 'queued' and j.mode = 'active'
    and private.web_targets_include_production(j.targets);

  select j.* into v_job from public.web_scan_jobs j
  where j.tenant_id = v_runner.tenant_id and j.status = 'queued'
    and j.window_start <= now() and now() < j.window_end
    and (j.mode = 'passive' or v_night_end is not null)
  order by j.created_at
  limit 1
  for update skip locked;
  if v_job.id is null then
    return jsonb_build_object('job', null);
  end if;

  update public.web_scan_jobs
  set status = 'running', runner_id = v_runner.id, claimed_at = now()
  where id = v_job.id;
  return jsonb_build_object('job', jsonb_build_object(
    'id', v_job.id,
    'mode', v_job.mode,
    'window_end', case when v_job.mode = 'active' then least(v_job.window_end, v_night_end) else v_job.window_end end,
    'urls', (select coalesce(jsonb_agg(t ->> 'url'), '[]') from jsonb_array_elements(v_job.targets) t)
  ));
end;
$$;

-- 상태 확인·결과 보고 전에 부른다: 실행 중 대상이 운영으로 바뀐 능동 작업은 실패로 닫아
-- 실행기는 다음 URL 로 넘어가지 않고, 보낸 결과는 반영되지 않는다
create or replace function public.runner_web_scan_targets(p_token_hash text, p_job_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners := private.web_scan_runner_by_token(p_token_hash);
  v_job public.web_scan_jobs := private.web_scan_running_job(v_runner, p_job_id);
begin
  if v_job.status = 'running' and v_job.mode = 'active' and private.web_targets_include_production(v_job.targets) then
    update public.web_scan_jobs
    set status = 'failed', finished_at = now(), error = '운영 자산이 포함되어 능동 스캔을 중단했습니다'
    where id = v_job.id;
    v_job.status := 'failed';
  end if;
  return jsonb_build_object('status', v_job.status, 'mode', v_job.mode, 'targets', v_job.targets);
end;
$$;
