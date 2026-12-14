-- 웹 점검: 능동 스캔(공격 문자열을 실제로 보내 반응을 보는 점검)을 추가한다.
--   - 결과는 관찰 스캔과 같이 '도구 초안 — 확인 필요'로만 들어간다(판정은 담당자가 저장).
--   - 능동 스캔은 테스트 서버 대상임과 승인 문서에 능동 점검이 포함됨을 요청자가 확인해야 요청할 수 있다(기록·변경 불가).
--   - 능동 스캔은 한국 시간 야간(22:00~06:00)에만 실행기에 넘기고, 실행기에 알려 주는 종료 시각도 06:00 을 넘지 않는다.
--     요청 속도 제한은 실행기가 ZAP 설정(호스트당 1 연결·요청 간 지연)으로 건다.

alter table public.web_scan_jobs drop constraint web_scan_jobs_mode_check;
alter table public.web_scan_jobs add constraint web_scan_jobs_mode_check check (mode in ('passive', 'active'));
alter table public.web_scan_jobs add column test_env_confirmed boolean not null default false;
alter table public.web_scan_jobs add constraint web_scan_jobs_active_confirmed
  check (mode = 'passive' or test_env_confirmed);

-- 승인 근거·대상·시간대·방식·테스트 서버 확인은 요청 뒤에 바꿀 수 없다
create or replace function private.guard_web_scan_job_update() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if (new.id, new.tenant_id, new.assessment_run_id, new.requested_by, new.approval_doc_no, new.approver_name,
      new.window_start, new.window_end, new.mode, new.targets, new.created_at, new.test_env_confirmed)
     is distinct from
     (old.id, old.tenant_id, old.assessment_run_id, old.requested_by, old.approval_doc_no, old.approver_name,
      old.window_start, old.window_end, old.mode, old.targets, old.created_at, old.test_env_confirmed) then
    raise exception 'web_scan_jobs: 승인 근거·대상·시간대·방식은 바꿀 수 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if old.status in ('succeeded', 'failed', 'cancelled', 'expired') then
    raise exception 'web_scan_jobs: 끝난 작업은 바꿀 수 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return new;
end;
$$;

-- 야간(한국 시간 22:00~06:00)이면 이번 야간이 끝나는 시각, 아니면 null
create function private.web_night_end(p_at timestamptz)
returns timestamptz
language sql
stable
set search_path = ''
as $$
  select case
    when extract(hour from p_at at time zone 'Asia/Seoul') >= 22
      then ((p_at at time zone 'Asia/Seoul')::date + 1 + time '06:00') at time zone 'Asia/Seoul'
    when extract(hour from p_at at time zone 'Asia/Seoul') < 6
      then ((p_at at time zone 'Asia/Seoul')::date + time '06:00') at time zone 'Asia/Seoul'
  end;
$$;
revoke all on function private.web_night_end(timestamptz) from public, anon, authenticated;

-- 요청: 방식(관찰·능동)과 테스트 서버 확인을 받는다
drop function public.request_web_scan(uuid, text, text, timestamptz, timestamptz);
create function public.request_web_scan(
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

  insert into public.web_scan_jobs (tenant_id, assessment_run_id, requested_by, approval_doc_no, approver_name,
    window_start, window_end, targets, mode, test_env_confirmed)
  values (v_run.tenant_id, v_run.id, v_user, v_doc, v_approver, p_window_start, p_window_end, v_targets,
    v_mode, v_mode = 'active')
  returning id into v_id;
  return v_id;
end;
$$;
revoke all on function public.request_web_scan(uuid, text, text, timestamptz, timestamptz, text, boolean)
  from public, anon;
grant execute on function public.request_web_scan(uuid, text, text, timestamptz, timestamptz, text, boolean)
  to authenticated;

-- 작업 받기: 능동 스캔은 야간에만 넘기고, 알려 주는 종료 시각은 허용 시간대 끝과 야간 끝 중 이른 쪽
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
  return jsonb_build_object('status', v_job.status, 'mode', v_job.mode, 'targets', v_job.targets);
end;
$$;
