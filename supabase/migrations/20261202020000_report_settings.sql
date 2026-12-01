-- 보고서 표기 설정: 표지·머리글·바닥글에 쓰는 회사명, 보안등급 문구, 표지 로고.
--   - 워크스페이스마다 1행. 구성원은 읽기, 변경은 소유자만(아래 함수 경유).
--   - 회사명을 비우면 워크스페이스 이름을 쓴다. 보안등급을 비우면 바닥글에 넣지 않는다.
--   - 로고는 PNG·JPEG, 256KB 이하. 파일 내용(서명 바이트)으로 형식을 판별한다(확장자·브라우저 값을 믿지 않음).

create table public.report_settings (
  tenant_id uuid primary key references public.tenants (id) on delete cascade,
  company_name varchar(100),
  classification varchar(30) not null default '대외비',
  logo bytea,
  logo_content_type varchar(20) check (logo_content_type in ('image/png', 'image/jpeg')),
  updated_by uuid references public.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  constraint report_settings_logo_pair check ((logo is null) = (logo_content_type is null)),
  constraint report_settings_logo_size check (logo is null or octet_length(logo) <= 262144)
);
create index report_settings_updated_by_idx on public.report_settings (updated_by);

alter table public.report_settings enable row level security;
revoke all on table public.report_settings from public, anon, authenticated, service_role;
grant select on public.report_settings to authenticated;
create policy report_settings_select_member on public.report_settings
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 회사명·보안등급 저장 (소유자)
-- ---------------------------------------------------------------------------
create function public.save_report_settings(
  p_tenant_id uuid,
  p_company_name text,
  p_classification text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_name text := nullif(btrim(coalesce(p_company_name, '')), '');
  v_class text := btrim(coalesce(p_classification, ''));
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '보고서 표기 설정을 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(coalesce(v_name, '')) > 100 or char_length(v_class) > 30 then
    raise exception '회사명은 100자, 보안등급은 30자 이하여야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if coalesce(v_name, '') ~ '[[:cntrl:]]' or v_class ~ '[[:cntrl:]]' then
    raise exception '줄바꿈·제어 문자는 쓸 수 없습니다' using errcode = 'invalid_parameter_value';
  end if;
  insert into public.report_settings (tenant_id, company_name, classification, updated_by, updated_at)
  values (p_tenant_id, v_name, v_class, v_user, now())
  on conflict (tenant_id) do update
    set company_name = excluded.company_name, classification = excluded.classification,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- 로고 저장·삭제 (소유자). p_logo_base64 가 null 이면 삭제
-- ---------------------------------------------------------------------------
create function public.set_report_logo(p_tenant_id uuid, p_logo_base64 text default null)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_logo bytea;
  v_type text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '보고서 표기 설정을 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_logo_base64 is not null then
    begin
      v_logo := decode(p_logo_base64, 'base64');
    exception when others then
      raise exception '로고 파일을 읽을 수 없습니다' using errcode = 'invalid_parameter_value';
    end;
    if octet_length(v_logo) > 262144 then
      raise exception '로고는 256KB 이하여야 합니다' using errcode = 'invalid_parameter_value';
    end if;
    v_type := case
      when substring(v_logo from 1 for 8) = '\x89504e470d0a1a0a'::bytea then 'image/png'
      when substring(v_logo from 1 for 3) = '\xffd8ff'::bytea then 'image/jpeg'
    end;
    if v_type is null then
      raise exception '로고는 PNG 또는 JPEG 파일만 쓸 수 있습니다' using errcode = 'invalid_parameter_value';
    end if;
  end if;
  insert into public.report_settings (tenant_id, logo, logo_content_type, updated_by, updated_at)
  values (p_tenant_id, v_logo, v_type, v_user, now())
  on conflict (tenant_id) do update
    set logo = excluded.logo, logo_content_type = excluded.logo_content_type,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at;
  return v_type;
end;
$$;

revoke execute on function public.save_report_settings(uuid, text, text) from public, anon, authenticated, service_role;
revoke execute on function public.set_report_logo(uuid, text) from public, anon, authenticated, service_role;
grant execute on function public.save_report_settings(uuid, text, text) to authenticated;
grant execute on function public.set_report_logo(uuid, text) to authenticated;
