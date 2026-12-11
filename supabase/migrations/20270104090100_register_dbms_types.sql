-- 자산 대장 DBMS 시트: DB 종류 목록을 private.dbms_os_types() 한 곳에서 관리한다.
-- 새 DBMS(Tibero 부터)를 넣을 때 대장 가져오기 함수를 다시 정의하지 않아도 되도록,
-- 앞으로 추가할 종류(altibase·db2·cubrid)도 글자로 미리 넣어 둔다(자산이 없으면 영향 없음).
-- 함수 본문은 20261228090000_register_hangul_hostname.sql 과 같고 DBMS 종류 조건만 바뀐다.

create or replace function private.dbms_os_types()
returns text[]
language sql
immutable
set search_path = ''
as $$
  select array['oracle', 'mssql', 'mysql', 'mariadb', 'postgresql', 'tibero', 'altibase', 'db2', 'cubrid']
$$;

revoke all on function private.dbms_os_types() from public;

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
  if p_kind is null or p_kind not in ('pc', 'server', 'dbms') then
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
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', null, 'reason', '호스트명 없음');
        continue;
      end if;
      -- Windows 컴퓨터 이름은 한글을 쓸 수 있다(종류를 정한 뒤 다시 확인)
      if v_host !~ '^[A-Za-z0-9가-힣][A-Za-z0-9가-힣._-]{0,254}$' then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', '호스트명 형식 오류');
        continue;
      end if;

      -- 자산 종류: PC는 고정, 서버는 운영체제 칸으로 판단(모르면 Linux)
      v_os := null;
      if p_kind = 'pc' then
        v_os := 'windows_pc';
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
      if v_host ~ '[가-힣]' and v_os is distinct from 'windows' and v_os is distinct from 'windows_pc' then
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

      select a.* into v_asset from public.assets a
      where a.tenant_id = p_tenant_id and lower(a.hostname) = lower(v_host)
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
      case when p_kind = 'pc' then 'windows_pc'::public.os_family end,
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
