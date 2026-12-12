-- 웹 점검: 점검용 PC 의 실행기(러너)가 OWASP ZAP 관찰(passive) 스캔을 돌려 결과를 판정 초안으로 채운다.
--   - 스캔 요청에는 서면 승인 문서 번호·승인자·허용 시간대를 반드시 남기고, 요청 뒤에는 바꿀 수 없다.
--   - 실행기는 소유자가 발급한 토큰으로만 접근한다(DB 에는 SHA-256 값만 저장). 웹 서버가 service_role 로
--     runner_* 함수를 부르고, 함수가 토큰·작업 소유를 다시 확인한다.
--   - 결과는 import_web_tool_findings 와 같은 규칙으로 '도구 초안 — 확인 필요'가 된다(사람이 판정한 항목은 그대로).

-- ---------------------------------------------------------------------------
-- 실행기
-- ---------------------------------------------------------------------------
create table public.web_scan_runners (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  name varchar(100) not null check (char_length(btrim(name)) > 0),
  token_hash char(64) not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
  created_by uuid not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by uuid,
  last_seen_at timestamptz,
  constraint web_scan_runners_id_tenant unique (id, tenant_id),
  constraint web_scan_runners_created_by_fk foreign key (created_by, tenant_id) references public.users (id, tenant_id),
  constraint web_scan_runners_revoked_by_fk foreign key (revoked_by, tenant_id) references public.users (id, tenant_id),
  constraint web_scan_runners_revoke_pair check ((revoked_at is null) = (revoked_by is null))
);
create index web_scan_runners_tenant_idx on public.web_scan_runners (tenant_id);
create index web_scan_runners_created_by_idx on public.web_scan_runners (created_by, tenant_id);
create index web_scan_runners_revoked_by_idx on public.web_scan_runners (revoked_by, tenant_id);

alter table public.web_scan_runners enable row level security;
revoke all on table public.web_scan_runners from public, anon, authenticated, service_role;
-- 토큰 해시는 화면에 내주지 않는다
grant select (id, tenant_id, name, created_by, created_at, revoked_at, last_seen_at)
  on public.web_scan_runners to authenticated;
create policy web_scan_runners_select_owner on public.web_scan_runners
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));

-- ---------------------------------------------------------------------------
-- 스캔 작업
-- ---------------------------------------------------------------------------
create table public.web_scan_jobs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  assessment_run_id uuid not null,
  requested_by uuid not null,
  approval_doc_no varchar(100) not null check (char_length(btrim(approval_doc_no)) > 0),
  approver_name varchar(100) not null check (char_length(btrim(approver_name)) > 0),
  window_start timestamptz not null,
  window_end timestamptz not null,
  mode text not null default 'passive' check (mode = 'passive'),
  -- 요청 시점의 대상: [{"asset_id": "...", "url": "www.example.com/admin"}]
  targets jsonb not null check (jsonb_typeof(targets) = 'array' and jsonb_array_length(targets) between 1 and 200),
  status text not null default 'queued'
    check (status in ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'expired')),
  runner_id uuid,
  claimed_at timestamptz,
  finished_at timestamptz,
  cancelled_by uuid,
  error varchar(500),
  tool_version varchar(100),
  result_sha256 char(64) check (result_sha256 is null or result_sha256 ~ '^[0-9a-f]{64}$'),
  items_drafted int check (items_drafted is null or items_drafted >= 0),
  items_skipped_judged int check (items_skipped_judged is null or items_skipped_judged >= 0),
  created_at timestamptz not null default now(),
  constraint web_scan_jobs_window check (window_end > window_start and window_end - window_start <= interval '31 days'),
  constraint web_scan_jobs_run_fk foreign key (assessment_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint web_scan_jobs_requested_by_fk foreign key (requested_by, tenant_id) references public.users (id, tenant_id),
  constraint web_scan_jobs_cancelled_by_fk foreign key (cancelled_by, tenant_id) references public.users (id, tenant_id),
  constraint web_scan_jobs_runner_fk foreign key (runner_id, tenant_id) references public.web_scan_runners (id, tenant_id)
);
create index web_scan_jobs_run_idx on public.web_scan_jobs (assessment_run_id, tenant_id, created_at desc);
create index web_scan_jobs_queue_idx on public.web_scan_jobs (tenant_id, created_at) where status = 'queued';
create index web_scan_jobs_requested_by_idx on public.web_scan_jobs (requested_by, tenant_id);
create index web_scan_jobs_cancelled_by_idx on public.web_scan_jobs (cancelled_by, tenant_id);
create index web_scan_jobs_runner_idx on public.web_scan_jobs (runner_id, tenant_id);
-- 한 차수에 대기·실행 중인 스캔은 하나만
create unique index web_scan_jobs_one_active on public.web_scan_jobs (assessment_run_id)
  where status in ('queued', 'running');

alter table public.web_scan_jobs enable row level security;
revoke all on table public.web_scan_jobs from public, anon, authenticated, service_role;
grant select on public.web_scan_jobs to authenticated;
create policy web_scan_jobs_select_member on public.web_scan_jobs
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- 승인 근거·대상·시간대는 요청 뒤에 바꿀 수 없다(상태·결과 열만 함수가 바꾼다)
create function private.guard_web_scan_job_update() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if (new.id, new.tenant_id, new.assessment_run_id, new.requested_by, new.approval_doc_no, new.approver_name,
      new.window_start, new.window_end, new.mode, new.targets, new.created_at)
     is distinct from
     (old.id, old.tenant_id, old.assessment_run_id, old.requested_by, old.approval_doc_no, old.approver_name,
      old.window_start, old.window_end, old.mode, old.targets, old.created_at) then
    raise exception 'web_scan_jobs: 승인 근거·대상·시간대는 바꿀 수 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if old.status in ('succeeded', 'failed', 'cancelled', 'expired') then
    raise exception 'web_scan_jobs: 끝난 작업은 바꿀 수 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return new;
end;
$$;
revoke execute on function private.guard_web_scan_job_update() from public, anon, authenticated;
create trigger web_scan_jobs_guard
  before update on public.web_scan_jobs
  for each row execute function private.guard_web_scan_job_update();

-- 가져오기 이력에 스캔 작업 연결(손으로 올린 파일은 null)
alter table public.web_tool_imports add column scan_job_id uuid references public.web_scan_jobs (id) on delete set null;
create index web_tool_imports_scan_job_idx on public.web_tool_imports (scan_job_id);

-- ---------------------------------------------------------------------------
-- 도구 결과 반영(공통). 호출하는 쪽이 차수 잠금·권한·상태(입력 중)를 확인한 뒤 부른다.
-- ---------------------------------------------------------------------------
create function private.web_apply_tool_items(
  p_run public.assessment_runs,
  p_actor uuid,
  p_tool text,
  p_tool_version text,
  p_file_name text,
  p_file_sha256 text,
  p_stats jsonb,
  p_items jsonb,
  p_scan_job_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_result public.inspection_item_results%rowtype;
  v_asset uuid;
  v_code text;
  v_uris text[];
  v_params text[];
  v_issues text[];
  v_guide text;
  v_label text;
  v_drafted int := 0;
  v_skipped int := 0;
  v_seen uuid[] := '{}';
begin
  if p_tool is null or p_tool not in ('burp', 'zap') then
    raise exception '지원하지 않는 도구입니다' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(btrim(coalesce(p_file_name, ''))) not between 1 and 255
     or char_length(coalesce(p_tool_version, '')) > 100
     or coalesce(p_file_sha256, '') !~ '^[0-9a-f]{64}$' then
    raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(coalesce(p_stats, 'null')) <> 'object'
     or jsonb_typeof(coalesce(p_items, 'null')) <> 'array' or jsonb_array_length(p_items) > 4200 then
    raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  v_label := case p_tool when 'burp' then 'Burp Suite' else 'OWASP ZAP' end;

  for v_item in select value from jsonb_array_elements(p_items) loop
    if jsonb_typeof(v_item) <> 'object' then
      raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    v_asset := private.try_uuid(v_item ->> 'asset_id');
    v_code := v_item ->> 'item_code';
    v_uris := private.web_text_array(v_item -> 'uris', 200, 2000);
    v_params := private.web_text_array(v_item -> 'parameters', 200, 300);
    v_issues := private.web_text_array(v_item -> 'issues', 100, 300);
    if cardinality(v_issues) = 0 then
      raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;

    select i.* into v_result from public.inspection_item_results i
    where i.assessment_run_id = p_run.id and i.asset_id = v_asset and i.item_code = v_code
    for update;
    if v_result.id is null then
      raise exception '이 차수의 점검 대상이 아닌 항목이 있습니다' using errcode = 'invalid_parameter_value';
    end if;
    if v_result.id = any (v_seen) then
      raise exception '같은 항목이 두 번 들어 있습니다' using errcode = 'invalid_parameter_value';
    end if;
    v_seen := v_seen || v_result.id;

    -- 사람이 이미 판정한 항목은 그대로 둔다
    if v_result.judged_at is not null then
      v_skipped := v_skipped + 1;
      continue;
    end if;

    update public.inspection_item_results
    set auto_status = 'vulnerable', final_status = 'vulnerable', updated_at = now()
    where id = v_result.id;

    select g.remediation_guide into v_guide from public.compliance_guidelines g where g.item_code = v_code;
    insert into public.web_findings (result_id, tenant_id, assessment_run_id, uris, parameters, summary,
      remediation, note, tool_names, updated_by, updated_at)
    values (v_result.id, p_run.tenant_id, p_run.id,
      private.web_merge_lines('', v_uris, 4000),
      private.web_merge_lines('', v_params, 2000),
      private.web_merge_lines('', v_issues, 1000),
      left(coalesce(v_guide, ''), 2000),
      left(format('도구 초안(%s%s, %s) - 담당자 확인 필요', v_label,
        case when btrim(coalesce(p_tool_version, '')) = '' then '' else ' ' || btrim(p_tool_version) end,
        btrim(p_file_name)), 1000),
      array[p_tool], p_actor, now())
    on conflict (result_id) do update
      set uris = private.web_merge_lines(public.web_findings.uris, v_uris, 4000),
          parameters = private.web_merge_lines(public.web_findings.parameters, v_params, 2000),
          summary = private.web_merge_lines(public.web_findings.summary, v_issues, 1000),
          note = private.web_merge_lines(public.web_findings.note, array[excluded.note], 1000),
          tool_names = (select coalesce(array_agg(distinct t order by t), '{}')
                        from unnest(public.web_findings.tool_names || excluded.tool_names) t),
          updated_by = excluded.updated_by,
          updated_at = excluded.updated_at;
    v_drafted := v_drafted + 1;
  end loop;

  insert into public.web_tool_imports (tenant_id, assessment_run_id, imported_by, tool, tool_version, file_name,
    file_sha256, issues_total, issues_mapped, issues_unmapped, issues_out_of_scope, issues_filtered,
    items_drafted, items_skipped_judged, scan_job_id)
  values (p_run.tenant_id, p_run.id, p_actor, p_tool, left(btrim(coalesce(p_tool_version, '')), 100),
    btrim(p_file_name), p_file_sha256,
    case when (p_stats ->> 'total') ~ '^[0-9]{1,9}$' then (p_stats ->> 'total')::int else 0 end,
    case when (p_stats ->> 'mapped') ~ '^[0-9]{1,9}$' then (p_stats ->> 'mapped')::int else 0 end,
    case when (p_stats ->> 'unmapped') ~ '^[0-9]{1,9}$' then (p_stats ->> 'unmapped')::int else 0 end,
    case when (p_stats ->> 'out_of_scope') ~ '^[0-9]{1,9}$' then (p_stats ->> 'out_of_scope')::int else 0 end,
    case when (p_stats ->> 'filtered') ~ '^[0-9]{1,9}$' then (p_stats ->> 'filtered')::int else 0 end,
    v_drafted, v_skipped, p_scan_job_id);

  return jsonb_build_object('drafted', v_drafted, 'skipped_judged', v_skipped);
end;
$$;
revoke all on function private.web_apply_tool_items(public.assessment_runs, uuid, text, text, text, text, jsonb, jsonb, uuid)
  from public, anon, authenticated;

-- 화면에서 파일 올리기: 공통 함수를 쓰도록 바꾼다(동작은 같다)
create or replace function public.import_web_tool_findings(
  p_run_id uuid,
  p_tool text,
  p_tool_version text,
  p_file_name text,
  p_file_sha256 text,
  p_stats jsonb,
  p_items jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
  v_user uuid;
begin
  v_user := private.web_operator(v_run.tenant_id);
  if v_run.status <> 'parsing' then
    raise exception '점검을 완료한 차수에는 도구 결과를 가져올 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  return private.web_apply_tool_items(v_run, v_user, p_tool, p_tool_version, p_file_name, p_file_sha256,
    p_stats, p_items, null);
end;
$$;

-- ---------------------------------------------------------------------------
-- 실행기 발급·폐기(소유자). 토큰은 웹 서버가 만들고 SHA-256 값만 넘긴다.
-- ---------------------------------------------------------------------------
create function private.web_owner(p_tenant_id uuid)
returns uuid
language sql
stable
security definer
set search_path = ''
as $$
  select u.id from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
$$;
revoke all on function private.web_owner(uuid) from public, anon, authenticated;

create function public.create_web_scan_runner(p_tenant_id uuid, p_name text, p_token_hash text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := private.web_owner(p_tenant_id);
  v_name text := btrim(coalesce(p_name, ''));
  v_id uuid;
begin
  if v_user is null then
    raise exception '스캔 실행기는 소유자만 등록할 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(v_name) not between 1 and 100 or v_name ~ '[[:cntrl:]]' then
    raise exception '실행기 이름은 1~100자 한 줄로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if coalesce(p_token_hash, '') !~ '^[0-9a-f]{64}$' then
    raise exception '토큰 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if (select count(*) from public.web_scan_runners r where r.tenant_id = p_tenant_id and r.revoked_at is null) >= 10 then
    raise exception '사용 중인 실행기는 10개까지 둘 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;
  insert into public.web_scan_runners (tenant_id, name, token_hash, created_by)
  values (p_tenant_id, v_name, p_token_hash, v_user)
  returning id into v_id;
  return v_id;
end;
$$;

create function public.revoke_web_scan_runner(p_runner_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners%rowtype;
  v_user uuid;
begin
  select r.* into v_runner from public.web_scan_runners r where r.id = p_runner_id for update;
  v_user := case when v_runner.id is null then null else private.web_owner(v_runner.tenant_id) end;
  if v_user is null then
    raise exception '실행기가 없거나 폐기할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_runner.revoked_at is not null then
    return;
  end if;
  update public.web_scan_runners set revoked_at = now(), revoked_by = v_user where id = p_runner_id;
  -- 이 실행기가 돌리던 작업은 실패로 닫는다
  update public.web_scan_jobs
  set status = 'failed', finished_at = now(), error = '실행기가 폐기되었습니다'
  where runner_id = p_runner_id and status = 'running';
end;
$$;

-- ---------------------------------------------------------------------------
-- 스캔 요청·취소(입력 중인 웹 차수, 소유자·작업자)
-- ---------------------------------------------------------------------------
create function public.request_web_scan(
  p_run_id uuid,
  p_approval_doc_no text,
  p_approver_name text,
  p_window_start timestamptz,
  p_window_end timestamptz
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
  v_targets jsonb;
  v_id uuid;
begin
  v_user := private.web_operator(v_run.tenant_id);
  if v_run.status <> 'parsing' then
    raise exception '점검을 완료한 차수는 스캔할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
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
    window_start, window_end, targets)
  values (v_run.tenant_id, v_run.id, v_user, v_doc, v_approver, p_window_start, p_window_end, v_targets)
  returning id into v_id;
  return v_id;
end;
$$;

create function public.cancel_web_scan(p_job_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_job public.web_scan_jobs%rowtype;
  v_user uuid;
begin
  select j.* into v_job from public.web_scan_jobs j where j.id = p_job_id for update;
  v_user := case when v_job.id is null then null else private.web_operator(v_job.tenant_id) end;
  if v_user is null then
    raise exception '스캔 작업이 없거나 취소할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_job.status not in ('queued', 'running') then
    raise exception '이미 끝난 스캔입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  update public.web_scan_jobs
  set status = 'cancelled', cancelled_by = v_user, finished_at = now()
  where id = p_job_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 실행기 전용(웹 서버가 service_role 로 호출). 토큰 해시로 실행기를 확인한다.
-- ---------------------------------------------------------------------------
create function private.web_scan_runner_by_token(p_token_hash text)
returns public.web_scan_runners
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners%rowtype;
begin
  if coalesce(p_token_hash, '') ~ '^[0-9a-f]{64}$' then
    select r.* into v_runner from public.web_scan_runners r
    where r.token_hash = p_token_hash and r.revoked_at is null;
  end if;
  if v_runner.id is null then
    raise exception '실행기 토큰이 올바르지 않거나 폐기되었습니다' using errcode = 'insufficient_privilege';
  end if;
  update public.web_scan_runners set last_seen_at = now() where id = v_runner.id;
  return v_runner;
end;
$$;
revoke all on function private.web_scan_runner_by_token(text) from public, anon, authenticated;

-- 다음 작업 받기: 허용 시간대 안의 가장 오래된 대기 작업 하나. 없으면 {"job": null}
create function public.runner_claim_web_scan(p_token_hash text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners := private.web_scan_runner_by_token(p_token_hash);
  v_job public.web_scan_jobs%rowtype;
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
    'window_end', v_job.window_end,
    'urls', (select coalesce(jsonb_agg(t ->> 'url'), '[]') from jsonb_array_elements(v_job.targets) t)
  ));
end;
$$;

-- 실행 중인 작업 확인(결과를 받을 때 웹 서버가 대상 목록을 DB 에서 다시 읽는다)
create function private.web_scan_running_job(p_runner public.web_scan_runners, p_job_id uuid)
returns public.web_scan_jobs
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_job public.web_scan_jobs%rowtype;
begin
  select j.* into v_job from public.web_scan_jobs j
  where j.id = p_job_id and j.tenant_id = p_runner.tenant_id and j.runner_id = p_runner.id
  for update;
  if v_job.id is null then
    raise exception '이 실행기의 작업이 아닙니다' using errcode = 'insufficient_privilege';
  end if;
  return v_job;
end;
$$;
revoke all on function private.web_scan_running_job(public.web_scan_runners, uuid) from public, anon, authenticated;

create function public.runner_web_scan_targets(p_token_hash text, p_job_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners := private.web_scan_runner_by_token(p_token_hash);
  v_job public.web_scan_jobs := private.web_scan_running_job(v_runner, p_job_id);
begin
  return jsonb_build_object('status', v_job.status, 'targets', v_job.targets);
end;
$$;

-- 결과 보고: p_error 가 있으면 실패로 닫고, 없으면 결과를 판정 초안으로 반영한다.
-- 취소된 작업이면 결과를 버리고 {"status": "cancelled"} 를 돌려준다.
create function public.runner_finish_web_scan(
  p_token_hash text,
  p_job_id uuid,
  p_error text,
  p_tool_version text,
  p_file_name text,
  p_file_sha256 text,
  p_stats jsonb,
  p_items jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_runner public.web_scan_runners := private.web_scan_runner_by_token(p_token_hash);
  v_job public.web_scan_jobs := private.web_scan_running_job(v_runner, p_job_id);
  v_run public.assessment_runs%rowtype;
  v_out jsonb;
begin
  if v_job.status <> 'running' then
    return jsonb_build_object('status', v_job.status);
  end if;
  if nullif(btrim(coalesce(p_error, '')), '') is not null then
    update public.web_scan_jobs
    set status = 'failed', finished_at = now(), error = left(btrim(regexp_replace(p_error, '[[:cntrl:]]+', ' ', 'g')), 500)
    where id = v_job.id;
    return jsonb_build_object('status', 'failed');
  end if;

  select r.* into v_run from public.assessment_runs r where r.id = v_job.assessment_run_id for update;
  if v_run.status <> 'parsing' or v_run.deleted_at is not null then
    update public.web_scan_jobs
    set status = 'failed', finished_at = now(), error = '차수가 입력 중이 아니어서 결과를 반영하지 않았습니다'
    where id = v_job.id;
    return jsonb_build_object('status', 'failed');
  end if;

  v_out := private.web_apply_tool_items(v_run, v_job.requested_by, 'zap', p_tool_version, p_file_name,
    p_file_sha256, p_stats, p_items, v_job.id);
  update public.web_scan_jobs
  set status = 'succeeded', finished_at = now(), tool_version = left(btrim(coalesce(p_tool_version, '')), 100),
      result_sha256 = p_file_sha256, items_drafted = (v_out ->> 'drafted')::int,
      items_skipped_judged = (v_out ->> 'skipped_judged')::int
  where id = v_job.id;
  return jsonb_build_object('status', 'succeeded') || v_out;
end;
$$;

revoke all on function public.create_web_scan_runner(uuid, text, text), public.revoke_web_scan_runner(uuid),
  public.request_web_scan(uuid, text, text, timestamptz, timestamptz), public.cancel_web_scan(uuid)
  from public, anon;
grant execute on function public.create_web_scan_runner(uuid, text, text), public.revoke_web_scan_runner(uuid),
  public.request_web_scan(uuid, text, text, timestamptz, timestamptz), public.cancel_web_scan(uuid)
  to authenticated;
revoke all on function public.runner_claim_web_scan(text), public.runner_web_scan_targets(text, uuid),
  public.runner_finish_web_scan(text, uuid, text, text, text, text, jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.runner_claim_web_scan(text), public.runner_web_scan_targets(text, uuid),
  public.runner_finish_web_scan(text, uuid, text, text, text, text, jsonb, jsonb)
  to service_role;
