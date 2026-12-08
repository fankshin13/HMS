-- 자산 대장 일괄 등록: 회사 정보자산 목록(엑셀)의 PC 시트 등을 올려 자산을 미리 등록하고
-- 부서·중요도·관리 정보를 한꺼번에 지정한다.
--   - 호스트명으로 기존 자산과 연결한다(대소문자 무시). 호스트명이 없는 행은 건너뛴다.
--   - Windows 계열은 컴퓨터 이름이 대문자로 수집되므로 새 자산은 대문자 호스트명으로 만든다.
--   - 대장이 기준 정보이므로 값이 비어 있으면 기존 값도 지운다(중요도는 비어 있으면 유지).
--   - 사용자·직책·관리자·담당자 이름은 asset_contacts 에 따로 두고 소유자·운영자만 읽는다.
--   - 등록할 때마다 asset_register_imports 에 누가·언제·몇 건을 바꿨는지 남긴다(추가만 가능).

alter table public.assets
  add column asset_no varchar(50),
  add column purpose varchar(100),
  add column location varchar(100),
  add column department varchar(100),
  add column managing_department varchar(100),
  add column security_grade varchar(10),
  add column registered_at timestamptz;

alter table public.assets
  add constraint assets_register_text_format check (
    (asset_no is null or (asset_no = btrim(asset_no) and asset_no <> ''))
    and (purpose is null or (purpose = btrim(purpose) and purpose <> ''))
    and (location is null or (location = btrim(location) and location <> ''))
    and (department is null or (department = btrim(department) and department <> ''))
    and (managing_department is null or (managing_department = btrim(managing_department) and managing_department <> ''))
    and (security_grade is null or (security_grade = btrim(security_grade) and security_grade <> ''))
  );
create index assets_tenant_department_idx on public.assets (tenant_id, department);
create index assets_tenant_lower_hostname_idx on public.assets (tenant_id, lower(hostname));

-- ---------------------------------------------------------------------------
-- 자산 담당자(개인정보): 소유자·운영자만 읽는다. 쓰기는 가져오기 함수만.
-- ---------------------------------------------------------------------------
create table public.asset_contacts (
  asset_id uuid primary key,
  tenant_id uuid not null,
  user_name varchar(50),
  user_title varchar(50),
  manager_name varchar(50),
  staff_name varchar(50),
  updated_at timestamptz not null default now(),
  constraint asset_contacts_asset_fk foreign key (asset_id, tenant_id)
    references public.assets (id, tenant_id) on delete cascade
);
create index asset_contacts_tenant_idx on public.asset_contacts (tenant_id);

alter table public.asset_contacts enable row level security;
revoke all on table public.asset_contacts from public, anon, authenticated, service_role;
grant select on public.asset_contacts to authenticated;
create policy asset_contacts_select_staff on public.asset_contacts
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner', 'operator']::public.user_role[])));

-- ---------------------------------------------------------------------------
-- 가져오기 이력 (소유자 읽기, 추가는 함수만, 수정 불가. 삭제는 워크스페이스 삭제 시에만)
-- ---------------------------------------------------------------------------
create table public.asset_register_imports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  imported_by uuid references public.users (id) on delete set null,
  file_name varchar(255) not null,
  sheet_name varchar(100) not null,
  os_type public.os_family not null,
  inserted int not null check (inserted >= 0),
  updated int not null check (updated >= 0),
  unchanged int not null check (unchanged >= 0),
  skipped int not null check (skipped >= 0),
  created_at timestamptz not null default now()
);
create index asset_register_imports_tenant_idx on public.asset_register_imports (tenant_id, created_at desc);
create index asset_register_imports_imported_by_idx on public.asset_register_imports (imported_by);

alter table public.asset_register_imports enable row level security;
revoke all on table public.asset_register_imports from public, anon, authenticated, service_role;
grant select on public.asset_register_imports to authenticated;
create policy asset_register_imports_select_owner on public.asset_register_imports
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));

create function private.reject_register_import_mutation() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'asset_register_imports is append-only: % is not allowed', tg_op
    using errcode = 'insufficient_privilege';
end;
$$;
revoke execute on function private.reject_register_import_mutation() from public, anon, authenticated;

create trigger asset_register_imports_append_only
  before update on public.asset_register_imports
  for each row execute function private.reject_register_import_mutation();

-- ---------------------------------------------------------------------------
-- 대장 가져오기 (소유자). p_apply = false 면 같은 계산을 한 뒤 되돌리고 결과만 돌려준다(미리보기).
-- p_rows: [{row, hostname, ip, os_version, asset_no, purpose, location, department,
--           managing_department, security_grade, user_name, user_title, manager_name, staff_name,
--           c, i, a}]
-- ---------------------------------------------------------------------------
create function private.register_text(p_value jsonb, p_max int)
returns text
language sql
immutable
set search_path = ''
as $$
  select left(nullif(regexp_replace(btrim(coalesce(p_value #>> '{}', '')), '\s+', ' ', 'g'), ''), p_max);
$$;

create function public.import_asset_register(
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

create function private.try_int(p_value text)
returns int
language plpgsql
immutable
set search_path = ''
as $$
begin
  return btrim(p_value)::numeric::int;
exception when others then
  return null;
end;
$$;

create function private.try_inet(p_value text)
returns inet
language plpgsql
immutable
set search_path = ''
as $$
begin
  return p_value::inet;
exception when others then
  return null;
end;
$$;

revoke execute on function private.register_text(jsonb, int) from public, anon, authenticated;
revoke execute on function private.try_int(text) from public, anon, authenticated;
revoke execute on function private.try_inet(text) from public, anon, authenticated;
revoke execute on function public.import_asset_register(uuid, public.os_family, jsonb, boolean, text, text)
  from public, anon, authenticated, service_role;
grant execute on function public.import_asset_register(uuid, public.os_family, jsonb, boolean, text, text)
  to authenticated;

-- ---------------------------------------------------------------------------
-- 자산 개요에 대장 정보(자산번호·사용부서) 추가. 그 밖의 동작은 20261213090000 과 같다.
-- ---------------------------------------------------------------------------
drop function public.get_asset_overview(uuid);

create function public.get_asset_overview(p_tenant_id uuid)
returns table (
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  label varchar,
  tags text[],
  os_type public.os_family,
  os_version varchar,
  confidentiality_score int,
  integrity_score int,
  availability_score int,
  last_assessed_at timestamptz,
  latest_run_id uuid,
  latest_run_title varchar,
  checks int,
  vulnerable int,
  critical int,
  max_risk_score numeric,
  asset_no varchar,
  department varchar
)
language sql
stable
security invoker
set search_path = ''
as $$
  with policy as (
    select coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical
  )
  select
    a.id, a.hostname, a.ip_address, a.label, a.tags, a.os_type, a.os_version,
    a.confidentiality_score, a.integrity_score, a.availability_score, a.last_assessed_at,
    latest.id, latest.title,
    coalesce(stats.checks, 0), coalesce(stats.vulnerable, 0), coalesce(stats.critical, 0),
    coalesce(stats.max_score, 0),
    a.asset_no, a.department
  from public.assets a
  cross join policy
  left join lateral (
    select r.id, r.title
    from public.assessment_runs r
    where r.tenant_id = a.tenant_id and r.status = 'completed'
      and exists (select 1 from public.inspection_item_results i where i.assessment_run_id = r.id and i.asset_id = a.id)
    order by r.created_at desc
    limit 1
  ) latest on true
  left join lateral (
    select
      count(*)::int as checks,
      count(*) filter (where i.final_status = 'vulnerable')::int as vulnerable,
      count(*) filter (where i.final_status = 'vulnerable' and i.calculated_risk_score >= policy.critical)::int as critical,
      max(i.calculated_risk_score) as max_score
    from public.inspection_item_results i
    where i.assessment_run_id = latest.id and i.asset_id = a.id
  ) stats on true
  where a.tenant_id = p_tenant_id
  order by coalesce(stats.max_score, 0) desc, a.hostname;
$$;

revoke execute on function public.get_asset_overview(uuid) from public, anon, authenticated, service_role;
grant execute on function public.get_asset_overview(uuid) to authenticated;
