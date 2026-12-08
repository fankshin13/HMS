-- 자산 대장 가져오기를 서버·DBMS 시트로 넓힌다.
--   pc     : Windows PC (기존 동작)
--   server : 행마다 운영체제 칸으로 종류를 정한다(Windows / AIX / HP-UX / Solaris, 그 밖은 Linux)
--   dbms   : 새로 만들지 않고, 점검 결과로 이미 생긴 DBMS 자산('인스턴스@서버')을 서버 이름으로 찾아 갱신한다.
--            DBMS 자산의 운영체제(제품 버전)는 바꾸지 않는다.

alter table public.asset_register_imports
  add column kind text not null default 'pc' check (kind in ('pc', 'server', 'dbms'));
alter table public.asset_register_imports alter column os_type drop not null;

-- 기존 자산 1건에 대장 값을 반영한다. 반환: 0 변경 없음, 1 변경, 2 변경 + 중요도 바뀜(위험도 재계산 필요)
create function private.register_update_asset(
  p_asset_id uuid,
  p_tenant_id uuid,
  p_row jsonb,
  p_ip text,
  p_c int,
  p_i int,
  p_a int,
  p_keep_os_version boolean
)
returns int
language plpgsql
set search_path = ''
as $$
declare
  v_old public.assets%rowtype;
  v_new public.assets%rowtype;
  v_contact text[];
  v_old_contact text[];
  v_has_contact boolean;
  v_contact_changed boolean;
begin
  select a.* into v_old from public.assets a where a.id = p_asset_id for update;

  update public.assets a set
    ip_address = coalesce(p_ip, a.ip_address),
    os_version = case when p_keep_os_version then a.os_version
                      else coalesce(private.register_text(p_row -> 'os_version', 100), a.os_version) end,
    confidentiality_score = coalesce(p_c, a.confidentiality_score),
    integrity_score = coalesce(p_i, a.integrity_score),
    availability_score = coalesce(p_a, a.availability_score),
    asset_no = private.register_text(p_row -> 'asset_no', 50),
    purpose = private.register_text(p_row -> 'purpose', 100),
    location = private.register_text(p_row -> 'location', 100),
    department = private.register_text(p_row -> 'department', 100),
    managing_department = private.register_text(p_row -> 'managing_department', 100),
    security_grade = private.register_text(p_row -> 'security_grade', 10),
    registered_at = now()
  where a.id = p_asset_id
  returning a.* into v_new;

  v_contact := array[
    private.register_text(p_row -> 'user_name', 50), private.register_text(p_row -> 'user_title', 50),
    private.register_text(p_row -> 'manager_name', 50), private.register_text(p_row -> 'staff_name', 50)
  ];
  select array[c.user_name, c.user_title, c.manager_name, c.staff_name] into v_old_contact
  from public.asset_contacts c where c.asset_id = p_asset_id;
  v_has_contact := array_to_string(v_contact, '') <> '';
  -- 담당자 행이 없고 대장에도 담당자가 없으면 빈 행을 만들지 않는다
  v_contact_changed := (v_old_contact is not null or v_has_contact) and v_old_contact is distinct from v_contact;
  if v_contact_changed then
    insert into public.asset_contacts as c (asset_id, tenant_id, user_name, user_title, manager_name, staff_name)
    values (p_asset_id, p_tenant_id, v_contact[1], v_contact[2], v_contact[3], v_contact[4])
    on conflict (asset_id) do update
      set user_name = excluded.user_name, user_title = excluded.user_title,
          manager_name = excluded.manager_name, staff_name = excluded.staff_name, updated_at = now();
  end if;

  if (v_old.confidentiality_score, v_old.integrity_score, v_old.availability_score)
     is distinct from (v_new.confidentiality_score, v_new.integrity_score, v_new.availability_score) then
    return 2;
  end if;
  if (v_old.ip_address, v_old.os_version, v_old.asset_no, v_old.purpose, v_old.location, v_old.department,
      v_old.managing_department, v_old.security_grade)
     is distinct from
     (v_new.ip_address, v_new.os_version, v_new.asset_no, v_new.purpose, v_new.location, v_new.department,
      v_new.managing_department, v_new.security_grade)
     or v_contact_changed then
    return 1;
  end if;
  return 0;
end;
$$;

revoke execute on function private.register_update_asset(uuid, uuid, jsonb, text, int, int, int, boolean)
  from public, anon, authenticated;

drop function public.import_asset_register(uuid, public.os_family, jsonb, boolean, text, text);

create function public.import_asset_register(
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
      if v_host !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' then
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
            and a.os_type in ('oracle', 'mssql', 'mysql', 'mariadb', 'postgresql')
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

revoke execute on function public.import_asset_register(uuid, text, jsonb, boolean, text, text)
  from public, anon, authenticated, service_role;
grant execute on function public.import_asset_register(uuid, text, jsonb, boolean, text, text) to authenticated;
