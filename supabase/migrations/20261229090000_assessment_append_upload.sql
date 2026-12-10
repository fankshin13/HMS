-- 기존 진단 차수에 결과 파일 추가 업로드.
-- 담당자마다 차수를 새로 만들지 않고, 분석이 끝난 차수에 서버를 더 올려 한 차수로 모은다.
--
-- 1) diagnostic_logs.processed_at: 워커가 판정을 마친 로그 표시. 추가된 로그만 다시 판정한다.
-- 2) assessment_run_appends: 추가 업로드 이력(누가·언제·몇 개) — 추가만 가능.
-- 3) append_assessment_upload: 검사 후 로그를 붙이고 차수를 다시 대기열(queued)에 넣는다.
--    · 이미 이 차수에 있는 서버, 더 나중 차수에 결과가 있는 서버는 받지 않는다
--      (조치 과제 동기화가 차수 등록 시각 순서를 기준으로 하기 때문).
--    · 만들어 둔 보고서는 내용이 달라지므로 바로 만료시키고 조판 기록을 지운다.
--    · 새 원본 로그가 생기므로 원본 파기 표시(raw_logs_purged_at)를 지워 다시 파기 대상이 되게 한다.

alter table public.diagnostic_logs add column processed_at timestamptz;

-- 이미 분석이 끝난(또는 실패한) 차수의 로그는 처리된 것으로 본다
update public.diagnostic_logs l
set processed_at = coalesce(r.completed_at, l.created_at)
from public.assessment_runs r
where r.id = l.assessment_run_id and r.status in ('completed', 'failed')
  and l.processed_at is null;

create table public.assessment_run_appends (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  assessment_run_id uuid not null,
  uploaded_by uuid not null,
  file_sha256 char(64) not null check (file_sha256 ~ '^[0-9a-f]{64}$'),
  log_count int not null check (log_count > 0),
  asset_count int not null check (asset_count >= 0),
  created_at timestamptz not null default now(),
  constraint assessment_run_appends_run_fk foreign key (assessment_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint assessment_run_appends_user_fk foreign key (uploaded_by, tenant_id)
    references public.users (id, tenant_id)
);
create index assessment_run_appends_run_idx on public.assessment_run_appends (assessment_run_id, created_at desc);
create index assessment_run_appends_tenant_idx on public.assessment_run_appends (tenant_id);
create index assessment_run_appends_user_idx on public.assessment_run_appends (uploaded_by, tenant_id);

alter table public.assessment_run_appends enable row level security;
revoke all on table public.assessment_run_appends from public, anon, authenticated, service_role;
grant select on public.assessment_run_appends to authenticated;
grant select on public.assessment_run_appends to service_role;
create policy assessment_run_appends_select_member on public.assessment_run_appends
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

create trigger assessment_run_appends_no_update_delete
  before update or delete on public.assessment_run_appends
  for each row execute function private.reject_audit_log_mutation();
create trigger assessment_run_appends_no_truncate
  before truncate on public.assessment_run_appends
  for each statement execute function private.reject_audit_log_mutation();

create function public.append_assessment_upload(
  p_run_id uuid,
  p_tenant_id uuid,
  p_sha256 text,
  p_logs jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_run public.assessment_runs%rowtype;
  v_prefix text := p_tenant_id::text || '/' || p_run_id::text || '/';
  v_log jsonb;
  v_asset_id uuid;
  v_host text;
  v_preview jsonb := '[]'::jsonb;
  v_quarantined int := 0;
  v_assets uuid[] := '{}';
  v_later text;
begin
  if not private.has_tenant_role(p_tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 파일을 업로드할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  if v_user is null then
    raise exception '진단 파일을 업로드할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then
    raise exception '파일 체크섬 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(p_logs) <> 'array' or jsonb_array_length(p_logs) = 0 or jsonb_array_length(p_logs) > 500 then
    raise exception '등록할 로그 파일은 1~500개여야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select r.* into v_run from public.assessment_runs r
  where r.id = p_run_id and r.tenant_id = p_tenant_id
  for update;
  if v_run.id is null then
    raise exception '진단 차수를 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
  if v_run.status <> 'completed' then
    raise exception '분석이 끝난 진단 차수에만 결과 파일을 추가할 수 있습니다'
      using errcode = 'object_not_in_prerequisite_state';
  end if;
  if exists (
    select 1 from public.report_jobs j
    where j.assessment_run_id = p_run_id and j.status in ('queued', 'rendering')
  ) then
    raise exception '보고서를 만드는 중에는 결과 파일을 추가할 수 없습니다. 보고서 생성이 끝난 뒤 다시 시도해 주세요.'
      using errcode = 'object_not_in_prerequisite_state';
  end if;

  -- 지금까지의 로그는 모두 판정을 마쳤다(차수 상태가 completed)
  update public.diagnostic_logs
  set processed_at = coalesce(processed_at, now())
  where assessment_run_id = p_run_id and processed_at is null;

  for v_log in select value from jsonb_array_elements(p_logs) loop
    -- 저장 경로는 반드시 이 테넌트·이 진단 차수 폴더 아래여야 한다
    if not starts_with(coalesce(v_log ->> 'storage_path', ''), v_prefix)
       or position('..' in v_log ->> 'storage_path') > 0 then
      raise exception '저장 경로가 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;

    v_asset_id := null;
    v_host := nullif(v_log ->> 'hostname', '');
    if v_host is not null then
      insert into public.assets (tenant_id, hostname, os_type, os_version)
      values (
        p_tenant_id,
        v_host,
        (v_log ->> 'os_type')::public.os_family,
        nullif(left(v_log ->> 'os_version', 100), '')
      )
      on conflict (tenant_id, hostname) do update
        set os_type = excluded.os_type,
            os_version = coalesce(excluded.os_version, public.assets.os_version)
      returning id into v_asset_id;

      if exists (
        select 1 from public.diagnostic_logs l
        where l.assessment_run_id = p_run_id and l.asset_id = v_asset_id and l.processed_at is not null
      ) then
        raise exception '%: 이미 이 진단 차수에 있는 서버입니다. 다시 진단한 결과라면 새 진단 차수로 올려 주세요.', v_host
          using errcode = 'invalid_parameter_value';
      end if;

      select r.title into v_later
      from public.inspection_item_results i
      join public.assessment_runs r on r.id = i.assessment_run_id
      where i.tenant_id = p_tenant_id and i.asset_id = v_asset_id
        and r.id <> p_run_id and r.created_at > v_run.created_at
      limit 1;
      if v_later is not null then
        raise exception '%: 이 차수보다 나중에 등록된 진단 차수에 결과가 있습니다. 새 진단 차수로 올려 주세요.', v_host
          using errcode = 'invalid_parameter_value';
      end if;

      if not v_asset_id = any (v_assets) then
        v_assets := v_assets || v_asset_id;
      end if;
    end if;

    if (v_log ->> 'parse_status') <> 'success' then
      v_quarantined := v_quarantined + 1;
    end if;

    insert into public.diagnostic_logs (
      tenant_id, assessment_run_id, asset_id, file_name, file_size_bytes, storage_path,
      parse_status, quarantined_error_lines, error_details
    ) values (
      p_tenant_id,
      p_run_id,
      v_asset_id,
      left(v_log ->> 'file_name', 255),
      (v_log ->> 'file_size_bytes')::bigint,
      v_log ->> 'storage_path',
      (v_log ->> 'parse_status')::public.parsing_status,
      coalesce((v_log ->> 'quarantined_error_lines')::int, 0),
      v_log -> 'error_details'
    );

    v_preview := v_preview || jsonb_build_object(
      'asset_id', v_asset_id,
      'hostname', v_log ->> 'hostname',
      'os_type', v_log ->> 'os_type',
      'detected_ip', v_log ->> 'detected_ip',
      'file_name', v_log ->> 'file_name',
      'parse_status', v_log ->> 'parse_status',
      'error_details', v_log -> 'error_details'
    );
  end loop;

  -- 만들어 둔 보고서는 추가 전 내용이므로 바로 만료(파일은 워커가 정리)하고 조판 기록을 지운다
  update public.generated_reports set expires_at = now()
  where assessment_run_id = p_run_id and expires_at > now();
  delete from public.report_jobs where assessment_run_id = p_run_id;

  update public.assessment_runs
  set status = 'queued',
      raw_logs_purged_at = null,
      total_assets = (
        select count(distinct l.asset_id) from public.diagnostic_logs l
        where l.assessment_run_id = p_run_id and l.asset_id is not null
      )
  where id = p_run_id;

  insert into public.assessment_run_appends (
    tenant_id, assessment_run_id, uploaded_by, file_sha256, log_count, asset_count
  ) values (
    p_tenant_id, p_run_id, v_user, p_sha256, jsonb_array_length(p_logs), coalesce(array_length(v_assets, 1), 0)
  );

  return jsonb_build_object(
    'assessment_run_id', p_run_id,
    'title', v_run.title,
    'status', 'queued',
    'total_assets', (select total_assets from public.assessment_runs where id = p_run_id),
    'quarantined_files', v_quarantined,
    'assets_preview', v_preview
  );
end;
$$;
revoke execute on function public.append_assessment_upload(uuid, uuid, text, jsonb)
  from public, anon, authenticated, service_role;
grant execute on function public.append_assessment_upload(uuid, uuid, text, jsonb)
  to authenticated;
