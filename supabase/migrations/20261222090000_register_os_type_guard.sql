-- 자산 대장 가져오기: 시트에서 고른 자산 종류와 다른 종류의 기존 자산은 덮어쓰지 않고 건너뛴다.
-- (예: PC 시트의 호스트명이 AWS 계정 자산의 이름과 같은 경우)

create or replace function public.import_asset_register(
  p_tenant_id uuid,
  p_os_type public.os_family,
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
  v_c int;
  v_i int;
  v_a int;
  v_asset public.assets%rowtype;
  v_new public.assets%rowtype;
  v_seen text[] := '{}';
  v_inserted int := 0;
  v_updated int := 0;
  v_unchanged int := 0;
  v_skipped jsonb := '[]';
  v_warnings jsonb := '[]';
  v_rescore uuid[] := '{}';
  v_contact_changed boolean;
  v_contact text[];
  v_old_contact text[];
  v_windows boolean := p_os_type in ('windows', 'windows_pc');
  v_asset_id uuid;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '자산 대장을 등록할 권한이 없습니다' using errcode = 'insufficient_privilege';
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
      if v_windows then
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

      select a.* into v_asset from public.assets a
      where a.tenant_id = p_tenant_id and lower(a.hostname) = lower(v_host)
      order by a.created_at limit 1
      for update;

      -- 다른 종류(예: AWS 계정, 서버) 자산과 호스트명이 같으면 덮어쓰지 않는다
      if v_asset.id is not null and v_asset.os_type <> p_os_type then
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
          p_tenant_id, v_host, v_ip, p_os_type, private.register_text(v_row -> 'os_version', 100),
          coalesce(v_c, 2), coalesce(v_i, 2), coalesce(v_a, 2),
          private.register_text(v_row -> 'asset_no', 50), private.register_text(v_row -> 'purpose', 100),
          private.register_text(v_row -> 'location', 100), private.register_text(v_row -> 'department', 100),
          private.register_text(v_row -> 'managing_department', 100),
          private.register_text(v_row -> 'security_grade', 10), now()
        ) returning id into v_asset_id;
        v_inserted := v_inserted + 1;
      else
        v_asset_id := v_asset.id;
        update public.assets a set
          ip_address = coalesce(v_ip, a.ip_address),
          os_version = coalesce(private.register_text(v_row -> 'os_version', 100), a.os_version),
          confidentiality_score = coalesce(v_c, a.confidentiality_score),
          integrity_score = coalesce(v_i, a.integrity_score),
          availability_score = coalesce(v_a, a.availability_score),
          asset_no = private.register_text(v_row -> 'asset_no', 50),
          purpose = private.register_text(v_row -> 'purpose', 100),
          location = private.register_text(v_row -> 'location', 100),
          department = private.register_text(v_row -> 'department', 100),
          managing_department = private.register_text(v_row -> 'managing_department', 100),
          security_grade = private.register_text(v_row -> 'security_grade', 10),
          registered_at = now()
        where a.id = v_asset.id
        returning a.* into v_new;
      end if;

      v_contact := array[
        private.register_text(v_row -> 'user_name', 50), private.register_text(v_row -> 'user_title', 50),
        private.register_text(v_row -> 'manager_name', 50), private.register_text(v_row -> 'staff_name', 50)
      ];
      select array[c.user_name, c.user_title, c.manager_name, c.staff_name] into v_old_contact
      from public.asset_contacts c where c.asset_id = v_asset_id;
      v_contact_changed := v_old_contact is distinct from v_contact;
      if v_contact_changed then
        insert into public.asset_contacts as c (asset_id, tenant_id, user_name, user_title, manager_name, staff_name)
        values (v_asset_id, p_tenant_id, v_contact[1], v_contact[2], v_contact[3], v_contact[4])
        on conflict (asset_id) do update
          set user_name = excluded.user_name, user_title = excluded.user_title,
              manager_name = excluded.manager_name, staff_name = excluded.staff_name, updated_at = now();
      end if;

      if v_asset.id is not null then
        if (v_asset.ip_address, v_asset.os_version, v_asset.confidentiality_score, v_asset.integrity_score,
            v_asset.availability_score, v_asset.asset_no, v_asset.purpose, v_asset.location, v_asset.department,
            v_asset.managing_department, v_asset.security_grade)
           is distinct from
           (v_new.ip_address, v_new.os_version, v_new.confidentiality_score, v_new.integrity_score,
            v_new.availability_score, v_new.asset_no, v_new.purpose, v_new.location, v_new.department,
            v_new.managing_department, v_new.security_grade)
           or v_contact_changed then
          v_updated := v_updated + 1;
        else
          v_unchanged := v_unchanged + 1;
        end if;
        if (v_asset.confidentiality_score, v_asset.integrity_score, v_asset.availability_score)
           is distinct from (v_new.confidentiality_score, v_new.integrity_score, v_new.availability_score) then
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
      tenant_id, imported_by, file_name, sheet_name, os_type, inserted, updated, unchanged, skipped
    ) values (
      p_tenant_id, v_user, left(btrim(p_file_name), 255), left(btrim(p_sheet_name), 100), p_os_type,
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
