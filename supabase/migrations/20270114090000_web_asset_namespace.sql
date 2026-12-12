-- 웹 자산(URL)과 그 밖의 자산(서버·PC·DBMS·클라우드 등)의 이름 공간을 나눈다.
--   서버 호스트명이 서비스 도메인과 같은 경우(예: 서버 이름 = 웹 서비스 URL)에도 웹 진단 대상을
--   원래 URL 그대로 등록할 수 있게 한다.
--   - 유일 제약 uq_tenant_hostname(tenant_id, hostname) 을 부분 유일 인덱스 두 개로 바꾼다
--       웹 자산끼리 / 그 밖의 자산끼리 이름이 겹치지 않으면 된다
--   - 결과 파일 업로드·추가 업로드: on conflict 대상이 웹 이외 자산 인덱스가 되도록 지정
--       (지금까지는 결과 파일 호스트명이 웹 자산 URL 과 같으면 웹 자산을 서버로 바꿔 버릴 수 있었다)
--   - 자산 대장 가져오기·웹 자산 등록: 같은 종류(웹/그 밖) 안에서만 이름으로 찾는다
--   함수 본문은 각 최신 정의와 같고 위 부분만 다르다.

alter table public.assets drop constraint uq_tenant_hostname;
create unique index uq_tenant_hostname on public.assets (tenant_id, hostname) where os_type <> 'webapp';
create unique index uq_tenant_web_url on public.assets (tenant_id, hostname) where os_type = 'webapp';

create or replace function public.register_assessment_upload(
  p_run_id uuid,
  p_tenant_id uuid,
  p_title text,
  p_sha256 text,
  p_logs jsonb,
  p_allow_duplicate boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_title text := btrim(coalesce(p_title, ''));
  v_prefix text := p_tenant_id::text || '/' || p_run_id::text || '/';
  v_log jsonb;
  v_asset_id uuid;
  v_preview jsonb := '[]'::jsonb;
  v_duplicate uuid;
  v_quarantined int := 0;
begin
  if not private.has_tenant_role(p_tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '진단 파일을 업로드할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if length(v_title) = 0 or length(v_title) > 200 then
    raise exception '진단명은 1~200자여야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then
    raise exception '파일 체크섬 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(p_logs) <> 'array' or jsonb_array_length(p_logs) = 0 or jsonb_array_length(p_logs) > 500 then
    raise exception '등록할 로그 파일은 1~500개여야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select r.id into v_duplicate
  from public.assessment_runs r
  where r.tenant_id = p_tenant_id
    and r.raw_archive_sha256 = p_sha256
    and r.created_at > now() - interval '10 minutes'
  limit 1;
  if v_duplicate is not null and not coalesce(p_allow_duplicate, false) then
    raise exception '같은 파일이 10분 안에 이미 업로드되었습니다'
      using errcode = 'unique_violation', detail = v_duplicate::text;
  end if;

  insert into public.assessment_runs (id, tenant_id, title, status, raw_archive_sha256)
  values (p_run_id, p_tenant_id, v_title, 'queued', p_sha256);

  for v_log in select value from jsonb_array_elements(p_logs) loop
    -- 저장 경로는 반드시 이 테넌트·이 진단 차수 폴더 아래여야 한다
    if not starts_with(coalesce(v_log ->> 'storage_path', ''), v_prefix)
       or position('..' in v_log ->> 'storage_path') > 0 then
      raise exception '저장 경로가 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;

    v_asset_id := null;
    if nullif(v_log ->> 'hostname', '') is not null then
      insert into public.assets (tenant_id, hostname, os_type, os_version)
      values (
        p_tenant_id,
        v_log ->> 'hostname',
        (v_log ->> 'os_type')::public.os_family,
        nullif(left(v_log ->> 'os_version', 100), '')
      )
      on conflict (tenant_id, hostname) where os_type <> 'webapp' do update
        set os_type = excluded.os_type,
            os_version = coalesce(excluded.os_version, public.assets.os_version)
      returning id into v_asset_id;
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

  update public.assessment_runs
  set total_assets = (
    select count(distinct l.asset_id) from public.diagnostic_logs l
    where l.assessment_run_id = p_run_id and l.asset_id is not null
  )
  where id = p_run_id;

  return jsonb_build_object(
    'assessment_run_id', p_run_id,
    'title', v_title,
    'status', 'queued',
    'total_assets', (select total_assets from public.assessment_runs where id = p_run_id),
    'quarantined_files', v_quarantined,
    'assets_preview', v_preview
  );
end;
$$;

create or replace function public.append_assessment_upload(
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
      on conflict (tenant_id, hostname) where os_type <> 'webapp' do update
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

create or replace function public.import_asset_register(
  p_tenant_id uuid,
  p_kind text,
  p_rows jsonb,
  p_apply boolean,
  p_file_name text,
  p_sheet_name text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_row jsonb;
  v_rownum int;
  v_host text;
  v_ip text;
  v_os_text text;
  v_os public.os_family;
  v_c int;
  v_i int;
  v_a int;
  v_asset public.assets%rowtype;
  v_db_id uuid;
  v_found boolean;
  v_result int;
  v_seen text[] := '{}';
  v_inserted int := 0;
  v_updated int := 0;
  v_unchanged int := 0;
  v_skipped jsonb := '[]';
  v_warnings jsonb := '[]';
  v_rescore uuid[] := '{}';
  v_asset_id uuid;
  v_contact text[];
  v_linked uuid[] := '{}';
  v_link_note text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '자산 대장을 등록할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_kind is null or p_kind not in ('pc', 'server', 'dbms', 'webapp') then
    raise exception '대장 종류가 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) = 0 or jsonb_array_length(p_rows) > 3000 then
    raise exception '대장 행은 1~3000개여야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(btrim(coalesce(p_file_name, ''))) not between 1 and 255
     or char_length(btrim(coalesce(p_sheet_name, ''))) not between 1 and 100 then
    raise exception '파일·시트 이름이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;

  begin
    for v_row in select value from jsonb_array_elements(p_rows) loop
      v_rownum := coalesce(private.try_int(v_row ->> 'row'), 0);
      v_host := private.register_text(v_row -> 'hostname', 300);
      if v_host is null then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', null,
          'reason', case when p_kind = 'webapp' then 'URL 없음' else '호스트명 없음' end);
        continue;
      end if;
      -- 웹·앱 서비스: 호스트명 자리에 URL 이 온다(정규화해 자산 이름으로 쓴다)
      if p_kind = 'webapp' then
        if private.normalize_web_url(v_host) is null then
          v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', 'URL 형식 오류');
          continue;
        end if;
        v_host := private.normalize_web_url(v_host);
      end if;
      -- Windows 컴퓨터 이름은 한글을 쓸 수 있다(종류를 정한 뒤 다시 확인)
      if p_kind <> 'webapp' and v_host !~ '^[A-Za-z0-9가-힣][A-Za-z0-9가-힣._-]{0,254}$' then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', '호스트명 형식 오류');
        continue;
      end if;

      -- 자산 종류: PC는 고정, 서버는 운영체제 칸으로 판단(모르면 Linux)
      v_os := null;
      if p_kind = 'pc' then
        v_os := 'windows_pc';
      elsif p_kind = 'webapp' then
        v_os := 'webapp';
      elsif p_kind = 'server' then
        v_os_text := lower(coalesce(v_row ->> 'os_version', ''));
        v_os := case
          when v_os_text ~ 'window' then 'windows'
          when v_os_text ~ '\maix\M' then 'aix'
          when v_os_text ~ 'hp-?ux' then 'hpux'
          when v_os_text ~ 'solaris|sunos' then 'solaris'
          else 'linux'
        end;
      end if;
      if v_host ~ '[가-힣]' and v_os is distinct from 'windows' and v_os is distinct from 'windows_pc'
         and v_os is distinct from 'webapp' then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', '호스트명 형식 오류(한글은 Windows만)');
        continue;
      end if;
      if v_os in ('windows', 'windows_pc') then
        v_host := upper(v_host);
      end if;
      if lower(v_host) = any (v_seen) then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', v_host, 'reason', '파일 안에서 호스트명 중복');
        continue;
      end if;
      v_seen := v_seen || lower(v_host);

      v_ip := private.register_text(v_row -> 'ip', 45);
      if v_ip is not null and private.try_inet(v_ip) is null then
        v_warnings := v_warnings || jsonb_build_object('row', v_rownum, 'hostname', v_host, 'message', 'IP 형식이 올바르지 않아 비워 둠');
        v_ip := null;
      end if;
      v_c := private.try_int(v_row ->> 'c');
      v_i := private.try_int(v_row ->> 'i');
      v_a := private.try_int(v_row ->> 'a');
      if (v_c is not null and v_c not between 1 and 3) or (v_i is not null and v_i not between 1 and 3)
         or (v_a is not null and v_a not between 1 and 3) then
        v_warnings := v_warnings || jsonb_build_object('row', v_rownum, 'hostname', v_host, 'message', '중요도는 1~3점만 반영(범위 밖 값은 유지)');
        v_c := case when v_c between 1 and 3 then v_c end;
        v_i := case when v_i between 1 and 3 then v_i end;
        v_a := case when v_a between 1 and 3 then v_a end;
      end if;

      if p_kind = 'dbms' then
        -- DBMS 자산 이름은 '인스턴스@서버'(서버는 FQDN일 수 있음)
        v_found := false;
        for v_db_id in
          select a.id from public.assets a
          where a.tenant_id = p_tenant_id
            and a.os_type::text = any(private.dbms_os_types())
            and (lower(a.hostname) = lower(v_host)
                 or lower(split_part(a.hostname, '@', 2)) = lower(v_host)
                 or lower(split_part(split_part(a.hostname, '@', 2), '.', 1)) = lower(v_host))
          order by a.created_at
        loop
          v_found := true;
          v_result := private.register_update_asset(v_db_id, p_tenant_id, v_row, v_ip, v_c, v_i, v_a, true);
          if v_result = 0 then
            v_unchanged := v_unchanged + 1;
          else
            v_updated := v_updated + 1;
          end if;
          if v_result = 2 then
            v_rescore := v_rescore || v_db_id;
          end if;
        end loop;
        if not v_found then
          v_skipped := v_skipped || jsonb_build_object(
            'row', v_rownum, 'hostname', v_host, 'reason', '점검 결과로 등록된 DBMS 자산 없음'
          );
        end if;
        continue;
      end if;

      -- 웹 자산(URL)과 그 밖의 자산은 이름을 따로 쓴다: 같은 이름이어도 서로 찾지 않는다
      select a.* into v_asset from public.assets a
      where a.tenant_id = p_tenant_id and lower(a.hostname) = lower(v_host)
        and (a.os_type = 'webapp') = (p_kind = 'webapp')
      order by a.created_at limit 1
      for update;

      -- 서버: 같은 이름이 없으면 '서버명'과 '서버명.도메인'(FQDN)을 같은 서버로 본다(후보가 1대일 때만)
      v_link_note := null;
      if v_asset.id is null and p_kind = 'server' then
        select a.* into v_asset from public.assets a
        where a.tenant_id = p_tenant_id
          and a.os_type in ('linux', 'windows', 'aix', 'hpux', 'solaris')
          and lower(split_part(a.hostname, '.', 1)) = lower(split_part(v_host, '.', 1))
          and (select count(*) from public.assets b
               where b.tenant_id = p_tenant_id
                 and b.os_type in ('linux', 'windows', 'aix', 'hpux', 'solaris')
                 and lower(split_part(b.hostname, '.', 1)) = lower(split_part(v_host, '.', 1))) = 1
        for update;
        if v_asset.id is not null then
          v_link_note := format('이름이 다른 기존 서버(%s)와 연결', v_asset.hostname);
        end if;
      end if;

      -- 서버: 그래도 없으면 IP 가 같은 서버 자산 1대와 연결한다(대장에 별칭을 적은 경우)
      if v_asset.id is null and p_kind = 'server' and v_ip is not null then
        select a.* into v_asset from public.assets a
        where a.tenant_id = p_tenant_id
          and a.os_type in ('linux', 'windows', 'aix', 'hpux', 'solaris')
          and a.ip_address = v_ip
          and (select count(*) from public.assets b
               where b.tenant_id = p_tenant_id
                 and b.os_type in ('linux', 'windows', 'aix', 'hpux', 'solaris')
                 and b.ip_address = v_ip) = 1
        for update;
        if v_asset.id is not null then
          v_link_note := format('IP가 같은 기존 서버(%s)와 연결', v_asset.hostname);
        end if;
      end if;

      -- 이름·IP 로 연결한 결과 같은 자산이 파일 안에서 두 번 나오면 뒤 행은 건너뛴다
      if v_asset.id is not null and v_asset.id = any (v_linked) then
        v_skipped := v_skipped || jsonb_build_object(
          'row', v_rownum, 'hostname', v_host,
          'reason', format('앞 행과 같은 서버(%s)', v_asset.hostname)
        );
        continue;
      end if;
      if v_link_note is not null then
        v_warnings := v_warnings || jsonb_build_object('row', v_rownum, 'hostname', v_host, 'message', v_link_note);
      end if;

      -- 다른 종류(예: AWS 계정, DBMS, PC↔서버) 자산과 호스트명이 같으면 덮어쓰지 않는다
      if v_asset.id is not null
         and ((p_kind = 'pc' and v_asset.os_type <> 'windows_pc')
              or (p_kind = 'webapp' and v_asset.os_type <> 'webapp')
              or (p_kind = 'server' and v_asset.os_type not in ('linux', 'windows', 'aix', 'hpux', 'solaris'))) then
        v_skipped := v_skipped || jsonb_build_object(
          'row', v_rownum, 'hostname', v_host,
          'reason', format('다른 종류(%s) 자산과 호스트명 중복', v_asset.os_type)
        );
        continue;
      end if;

      if v_asset.id is null then
        insert into public.assets (
          tenant_id, hostname, ip_address, os_type, os_version, confidentiality_score, integrity_score,
          availability_score, asset_no, purpose, location, department, managing_department, security_grade,
          registered_at
        ) values (
          p_tenant_id, v_host, v_ip, v_os, private.register_text(v_row -> 'os_version', 100),
          coalesce(v_c, 2), coalesce(v_i, 2), coalesce(v_a, 2),
          private.register_text(v_row -> 'asset_no', 50), private.register_text(v_row -> 'purpose', 100),
          private.register_text(v_row -> 'location', 100), private.register_text(v_row -> 'department', 100),
          private.register_text(v_row -> 'managing_department', 100),
          private.register_text(v_row -> 'security_grade', 10), now()
        ) returning id into v_asset_id;
        v_contact := array[
          private.register_text(v_row -> 'user_name', 50), private.register_text(v_row -> 'user_title', 50),
          private.register_text(v_row -> 'manager_name', 50), private.register_text(v_row -> 'staff_name', 50)
        ];
        if array_to_string(v_contact, '') <> '' then
          insert into public.asset_contacts (asset_id, tenant_id, user_name, user_title, manager_name, staff_name)
          values (v_asset_id, p_tenant_id, v_contact[1], v_contact[2], v_contact[3], v_contact[4]);
        end if;
        v_inserted := v_inserted + 1;
      else
        v_linked := v_linked || v_asset.id;
        v_result := private.register_update_asset(v_asset.id, p_tenant_id, v_row, v_ip, v_c, v_i, v_a, false);
        if v_result = 0 then
          v_unchanged := v_unchanged + 1;
        else
          v_updated := v_updated + 1;
        end if;
        if v_result = 2 then
          v_rescore := v_rescore || v_asset.id;
        end if;
      end if;
    end loop;

    if not coalesce(p_apply, false) then
      -- 미리보기: 위 변경을 모두 되돌린다(계산 결과 변수는 남는다)
      raise exception using errcode = 'HMSPV', message = 'preview';
    end if;
  exception when sqlstate 'HMSPV' then
    v_rescore := '{}';
  end;

  if coalesce(p_apply, false) then
    if array_length(v_rescore, 1) is not null then
      perform private.recalculate_risk_scores(p_tenant_id, r) from unnest(v_rescore) r;
    end if;
    insert into public.asset_register_imports (
      tenant_id, imported_by, file_name, sheet_name, kind, os_type, inserted, updated, unchanged, skipped
    ) values (
      p_tenant_id, v_user, left(btrim(p_file_name), 255), left(btrim(p_sheet_name), 100), p_kind,
      case when p_kind = 'pc' then 'windows_pc'::public.os_family
           when p_kind = 'webapp' then 'webapp'::public.os_family end,
      v_inserted, v_updated, v_unchanged, jsonb_array_length(v_skipped)
    );
  end if;

  return jsonb_build_object(
    'applied', coalesce(p_apply, false),
    'inserted', v_inserted,
    'updated', v_updated,
    'unchanged', v_unchanged,
    'skipped', v_skipped,
    'warnings', v_warnings
  );
end;
$$;

create or replace function public.upsert_webapp_asset(p_tenant_id uuid, p_url text, p_ip text default null,
  p_service_name text default null)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := private.web_operator(p_tenant_id);
  v_url text := private.normalize_web_url(p_url);
  v_ip text := nullif(btrim(coalesce(p_ip, '')), '');
  v_name text := nullif(btrim(coalesce(p_service_name, '')), '');
  v_asset public.assets%rowtype;
begin
  if v_user is null then
    raise exception '웹 자산을 등록할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if v_url is null then
    raise exception 'URL 형식이 올바르지 않습니다(예: www.example.com/admin)' using errcode = 'invalid_parameter_value';
  end if;
  if v_ip is not null and (char_length(v_ip) > 45 or private.try_inet(v_ip) is null) then
    raise exception '공인 IP 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if v_name is not null and (char_length(v_name) > 100 or v_name ~ '[[:cntrl:]]') then
    raise exception '서비스명은 100자 이하, 한 줄이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  -- 서버 등 다른 종류 자산과 이름(URL)이 같아도 웹 자산은 따로 만든다
  select a.* into v_asset from public.assets a
  where a.tenant_id = p_tenant_id and lower(a.hostname) = lower(v_url) and a.os_type = 'webapp'
  for update;
  if v_asset.id is null then
    insert into public.assets (tenant_id, hostname, ip_address, os_type, purpose)
    values (p_tenant_id, v_url, v_ip, 'webapp', v_name)
    returning id into v_asset.id;
  elsif v_ip is not null or v_name is not null then
    update public.assets
    set ip_address = coalesce(v_ip, ip_address), purpose = coalesce(v_name, purpose), updated_at = now()
    where id = v_asset.id;
  end if;
  return v_asset.id;
end;
$$;
