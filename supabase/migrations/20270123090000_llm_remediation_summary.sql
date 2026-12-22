-- LLM 맞춤 조치 요약: 취약 항목과 자산 환경을 바탕으로 실무자가 바로 적용할 조치 권고문을 만든다.
--   - 워크스페이스마다 연동 방식을 고른다: 끔(disabled, 기본) / 상용(commercial, Claude API) / 격리(isolated, 사내 모델).
--   - 상용 방식은 호스트명·IP·계정명을 가려 보내고, 스크립트 원문(증적)은 소유자가 켤 때만 가려서 보낸다.
--   - 요약은 판정(자동·최종)·위험 점수를 바꾸지 않는다. 별도 표에만 저장하고 보고서는 완료된 요약을 우선 쓴다.
--   - 실제 호출은 워커가 한다(키는 워커 환경 변수에만 둠). DB 에는 보낸 내용의 해시만 남기고 원문은 남기지 않는다.

-- ---------------------------------------------------------------------------
-- 연동 설정 (워크스페이스마다 1행, 구성원 읽기·소유자 변경)
-- ---------------------------------------------------------------------------
create table public.llm_settings (
  tenant_id uuid primary key references public.tenants (id) on delete cascade,
  mode text not null default 'disabled' check (mode in ('disabled', 'commercial', 'isolated')),
  commercial_model text not null default 'claude-opus-5-6'
    check (commercial_model in ('claude-opus-5-6', 'claude-sonnet-5-6', 'claude-haiku-5-5')),
  isolated_endpoint text check (isolated_endpoint is null or (
    char_length(isolated_endpoint) <= 300 and isolated_endpoint ~ '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$')),
  isolated_model text check (isolated_model is null or (
    char_length(isolated_model) <= 100 and isolated_model ~ '^[A-Za-z0-9._:/-]+$')),
  send_evidence boolean not null default false,
  daily_limit int not null default 300 check (daily_limit between 1 and 5000),
  updated_by uuid references public.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  constraint llm_settings_isolated_ready check (
    mode <> 'isolated' or (isolated_endpoint is not null and isolated_model is not null))
);
create index llm_settings_updated_by_idx on public.llm_settings (updated_by);

alter table public.llm_settings enable row level security;
revoke all on table public.llm_settings from public, anon, authenticated, service_role;
grant select on public.llm_settings to authenticated;
create policy llm_settings_select_member on public.llm_settings
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 항목별 조치 요약 (판정 결과 1건당 1행, 다시 만들면 덮어씀)
-- ---------------------------------------------------------------------------
create table public.remediation_summaries (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  inspection_item_result_id uuid not null,
  status text not null default 'queued' check (status in ('queued', 'generating', 'completed', 'failed')),
  summary text check (summary is null or char_length(summary) <= 4000),
  provider text check (provider is null or provider in ('commercial', 'isolated')),
  model text check (model is null or char_length(model) <= 100),
  prompt_sha256 char(64) check (prompt_sha256 is null or prompt_sha256 ~ '^[0-9a-f]{64}$'),
  masked boolean,
  input_tokens int check (input_tokens is null or input_tokens >= 0),
  output_tokens int check (output_tokens is null or output_tokens >= 0),
  error_message text check (error_message is null or char_length(error_message) <= 500),
  requested_by uuid references public.users (id) on delete set null,
  requested_at timestamptz not null default now(),
  started_at timestamptz,
  completed_at timestamptz,
  constraint uq_remediation_summary_result unique (inspection_item_result_id),
  constraint remediation_summaries_result_fk foreign key (inspection_item_result_id, tenant_id)
    references public.inspection_item_results (id, tenant_id) on delete cascade,
  constraint remediation_summaries_completed check (status <> 'completed' or summary is not null)
);
create index remediation_summaries_tenant_requested_idx on public.remediation_summaries (tenant_id, requested_at desc);
create index remediation_summaries_queue_idx on public.remediation_summaries (requested_at)
  where status in ('queued', 'generating');
create index remediation_summaries_requested_by_idx on public.remediation_summaries (requested_by);

alter table public.remediation_summaries enable row level security;
revoke all on table public.remediation_summaries from public, anon, authenticated, service_role;
grant select on public.remediation_summaries to authenticated;
create policy remediation_summaries_select_member on public.remediation_summaries
  for select to authenticated
  using (
    (select private.is_tenant_member(tenant_id))
    and exists (
      select 1 from public.inspection_item_results i
      join public.assessment_runs r on r.id = i.assessment_run_id
      where i.id = inspection_item_result_id and r.deleted_at is null
    )
  );

-- ---------------------------------------------------------------------------
-- 설정 변경 기록에 'LLM 조치 요약 설정' 추가
-- ---------------------------------------------------------------------------
alter table public.config_change_logs drop constraint config_change_logs_target_check;
alter table public.config_change_logs add constraint config_change_logs_target_check
  check (target in ('risk_policy', 'schedule_policy', 'asset_importance', 'authorized_messenger',
                    'asset_environment', 'llm_settings'));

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
        ('asset_importance', 'availability_score', '가용성', 3),
        ('llm_settings', 'mode', '연동 방식', 1),
        ('llm_settings', 'commercial_model', '상용 모델', 2),
        ('llm_settings', 'isolated_endpoint', '격리 모델 주소', 3),
        ('llm_settings', 'isolated_model', '격리 모델', 4),
        ('llm_settings', 'send_evidence', '증적 전송', 5),
        ('llm_settings', 'daily_limit', '하루 한도', 6)
      ) as f (target, key, label, ord)
      where f.target = p_target and (p_before -> f.key) is distinct from (p_after -> f.key)
    ), '')
  end;
$$;

-- ---------------------------------------------------------------------------
-- 설정 저장 (소유자). 끔으로 바꾸면 대기 중인 요청을 취소(실패 처리)한다.
-- ---------------------------------------------------------------------------
create function public.save_llm_settings(
  p_tenant_id uuid,
  p_mode text,
  p_commercial_model text,
  p_isolated_endpoint text,
  p_isolated_model text,
  p_send_evidence boolean,
  p_daily_limit int
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_old public.llm_settings%rowtype;
  v_endpoint text := nullif(btrim(coalesce(p_isolated_endpoint, '')), '');
  v_model text := nullif(btrim(coalesce(p_isolated_model, '')), '');
  v_new jsonb;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception 'LLM 연동 설정을 바꿀 권한이 없습니다(소유자만)' using errcode = 'insufficient_privilege';
  end if;
  if p_mode is null or p_mode not in ('disabled', 'commercial', 'isolated')
     or p_commercial_model is null
     or p_commercial_model not in ('claude-opus-5-6', 'claude-sonnet-5-6', 'claude-haiku-5-5')
     or p_daily_limit is null or p_daily_limit not between 1 and 5000 then
    raise exception '입력값이 허용 범위를 벗어났습니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_endpoint is not null and (char_length(v_endpoint) > 300
     or v_endpoint !~ '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$') then
    raise exception '격리 모델 주소 형식이 올바르지 않습니다(http(s)://호스트[:포트]/경로)' using errcode = 'invalid_parameter_value';
  end if;
  if v_model is not null and (char_length(v_model) > 100 or v_model !~ '^[A-Za-z0-9._:/-]+$') then
    raise exception '격리 모델 이름 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if p_mode = 'isolated' and (v_endpoint is null or v_model is null) then
    raise exception '격리 방식은 모델 주소와 모델 이름이 필요합니다' using errcode = 'invalid_parameter_value';
  end if;

  select s.* into v_old from public.llm_settings s where s.tenant_id = p_tenant_id for update;
  v_new := jsonb_build_object('mode', p_mode, 'commercial_model', p_commercial_model,
    'isolated_endpoint', v_endpoint, 'isolated_model', v_model,
    'send_evidence', coalesce(p_send_evidence, false), 'daily_limit', p_daily_limit);
  perform private.log_config_change(p_tenant_id, v_user, 'llm_settings', 'update', null,
    'LLM 조치 요약 설정',
    jsonb_build_object('mode', coalesce(v_old.mode, 'disabled'),
      'commercial_model', coalesce(v_old.commercial_model, 'claude-opus-5-6'),
      'isolated_endpoint', v_old.isolated_endpoint, 'isolated_model', v_old.isolated_model,
      'send_evidence', coalesce(v_old.send_evidence, false), 'daily_limit', coalesce(v_old.daily_limit, 300)),
    v_new);

  insert into public.llm_settings (tenant_id, mode, commercial_model, isolated_endpoint, isolated_model,
    send_evidence, daily_limit, updated_by, updated_at)
  values (p_tenant_id, p_mode, p_commercial_model, v_endpoint, v_model, coalesce(p_send_evidence, false),
    p_daily_limit, v_user, now())
  on conflict (tenant_id) do update
    set mode = excluded.mode, commercial_model = excluded.commercial_model,
        isolated_endpoint = excluded.isolated_endpoint, isolated_model = excluded.isolated_model,
        send_evidence = excluded.send_evidence, daily_limit = excluded.daily_limit,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at;

  if p_mode = 'disabled' then
    update public.remediation_summaries
    set status = 'failed', error_message = 'LLM 연동을 꺼서 취소했습니다', completed_at = now()
    where tenant_id = p_tenant_id and status = 'queued';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- 요청 공통: 연동이 켜져 있는지, 오늘 남은 한도(한국 시간 기준 하루, 항목 수)
-- ---------------------------------------------------------------------------
create function private.llm_remaining_quota(p_tenant_id uuid)
returns int
language sql
stable
security definer
set search_path = ''
as $$
  select greatest(coalesce(s.daily_limit, 0) - (
    select count(*)::int from public.remediation_summaries m
    where m.tenant_id = p_tenant_id
      and m.requested_at >= (date_trunc('day', now() at time zone 'Asia/Seoul') at time zone 'Asia/Seoul')
  ), 0)
  from public.llm_settings s
  where s.tenant_id = p_tenant_id and s.mode <> 'disabled';
$$;
revoke all on function private.llm_remaining_quota(uuid) from public;

-- 요청 1건을 대기열에 넣는다(이미 대기·생성 중이면 그대로). 함수 안에서만 부른다.
create function private.enqueue_remediation_summary(p_tenant_id uuid, p_result_id uuid, p_user uuid)
returns boolean
language sql
security definer
set search_path = ''
as $$
  with up as (
    insert into public.remediation_summaries (tenant_id, inspection_item_result_id, status, requested_by, requested_at)
    values (p_tenant_id, p_result_id, 'queued', p_user, now())
    on conflict (inspection_item_result_id) do update
      set status = 'queued', requested_by = excluded.requested_by, requested_at = excluded.requested_at,
          started_at = null, completed_at = null, error_message = null
      where public.remediation_summaries.status in ('completed', 'failed')
    returning 1
  )
  select exists (select 1 from up);
$$;
revoke all on function private.enqueue_remediation_summary(uuid, uuid, uuid) from public;

-- ---------------------------------------------------------------------------
-- 항목 1건 생성·재생성 요청 (소유자·작업자, 취약 항목만)
-- ---------------------------------------------------------------------------
create function public.request_remediation_summary(p_result_id uuid)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
  v_status public.item_status;
  v_user uuid;
  v_current text;
begin
  select i.tenant_id, i.final_status into v_tenant, v_status
  from public.inspection_item_results i
  join public.assessment_runs r on r.id = i.assessment_run_id and r.deleted_at is null
  where i.id = p_result_id;
  if v_tenant is null
     or not private.has_tenant_role(v_tenant, array['owner', 'operator']::public.user_role[]) then
    raise exception '항목이 없거나 조치 요약을 요청할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_status <> 'vulnerable' then
    raise exception '취약 항목만 조치 요약을 만들 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;
  if not exists (select 1 from public.llm_settings s where s.tenant_id = v_tenant and s.mode <> 'disabled') then
    raise exception 'LLM 연동이 꺼져 있습니다(설정 > LLM 연동)' using errcode = 'object_not_in_prerequisite_state';
  end if;
  select m.status into v_current from public.remediation_summaries m where m.inspection_item_result_id = p_result_id;
  if v_current in ('queued', 'generating') then
    return v_current;
  end if;
  if private.llm_remaining_quota(v_tenant) <= 0 then
    raise exception '오늘 요청 한도를 모두 썼습니다' using errcode = 'program_limit_exceeded';
  end if;
  select u.id into v_user from public.users u
  where u.tenant_id = v_tenant and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  perform private.enqueue_remediation_summary(v_tenant, p_result_id, v_user);
  return 'queued';
end;
$$;

-- ---------------------------------------------------------------------------
-- 차수의 취약 항목 일괄 요청 (소유자·작업자). 남은 한도만큼 위험 점수 높은 순으로 넣는다.
-- p_regenerate=false 면 완료된 요약이 있는 항목은 건너뛴다.
-- ---------------------------------------------------------------------------
create function public.request_run_remediation_summaries(p_run_id uuid, p_regenerate boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant uuid;
  v_user uuid;
  v_quota int;
  v_targets uuid[];
  v_total int;
  v_queued int := 0;
  v_id uuid;
begin
  select r.tenant_id into v_tenant from public.assessment_runs r
  where r.id = p_run_id and r.deleted_at is null;
  if v_tenant is null
     or not private.has_tenant_role(v_tenant, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 차수가 없거나 조치 요약을 요청할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if not exists (select 1 from public.llm_settings s where s.tenant_id = v_tenant and s.mode <> 'disabled') then
    raise exception 'LLM 연동이 꺼져 있습니다(설정 > LLM 연동)' using errcode = 'object_not_in_prerequisite_state';
  end if;
  select u.id into v_user from public.users u
  where u.tenant_id = v_tenant and u.auth_user_id = (select auth.uid()) and u.status = 'active';

  select array_agg(i.id order by i.calculated_risk_score desc, i.item_code, i.id) into v_targets
  from public.inspection_item_results i
  left join public.remediation_summaries m on m.inspection_item_result_id = i.id
  where i.assessment_run_id = p_run_id and i.final_status = 'vulnerable'
    and (m.id is null or m.status = 'failed' or (m.status = 'completed' and coalesce(p_regenerate, false)));
  v_total := coalesce(array_length(v_targets, 1), 0);
  v_quota := private.llm_remaining_quota(v_tenant);

  foreach v_id in array coalesce(v_targets[1:v_quota], array[]::uuid[]) loop
    if private.enqueue_remediation_summary(v_tenant, v_id, v_user) then
      v_queued := v_queued + 1;
    end if;
  end loop;
  return jsonb_build_object('queued', v_queued, 'over_limit', greatest(v_total - v_quota, 0));
end;
$$;

revoke execute on function public.save_llm_settings(uuid, text, text, text, text, boolean, int) from public, anon, authenticated, service_role;
revoke execute on function public.request_remediation_summary(uuid) from public, anon, authenticated, service_role;
revoke execute on function public.request_run_remediation_summaries(uuid, boolean) from public, anon, authenticated, service_role;
grant execute on function public.save_llm_settings(uuid, text, text, text, text, boolean, int) to authenticated;
grant execute on function public.request_remediation_summary(uuid) to authenticated;
grant execute on function public.request_run_remediation_summaries(uuid, boolean) to authenticated;
