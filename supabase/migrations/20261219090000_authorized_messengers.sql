-- 인가 메신저: 사용자 PC 진단(PC-06)에서 회사가 업무용으로 허용한 메신저 목록.
--   - 워크스페이스마다 여러 행. 구성원은 읽기, 추가·삭제는 소유자만(아래 함수 경유).
--   - 판정은 설치 프로그램 이름과 등록 이름을 영문 소문자·숫자·한글만 남겨 비교한다
--     (예: 'Teams' 는 MSTeams·MicrosoftTeams 에 일치). 그래서 이 기준으로 3자 이상이어야 한다.
--   - 다음 판정부터 반영된다(이미 판정한 결과는 그대로).

create table public.authorized_messengers (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  name varchar(60) not null,
  match_key varchar(60) not null,
  created_by uuid references public.users (id) on delete set null,
  created_at timestamptz not null default now(),
  constraint authorized_messengers_key_format check (match_key ~ '^[0-9a-z가-힣]{3,60}$'),
  constraint authorized_messengers_unique unique (tenant_id, match_key)
);
create index authorized_messengers_created_by_idx on public.authorized_messengers (created_by);

alter table public.authorized_messengers enable row level security;
revoke all on table public.authorized_messengers from public, anon, authenticated, service_role;
grant select on public.authorized_messengers to authenticated;
create policy authorized_messengers_select_member on public.authorized_messengers
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 추가 (소유자). 같은 비교 기준의 이름이 이미 있으면 거절
-- ---------------------------------------------------------------------------
create function public.add_authorized_messenger(p_tenant_id uuid, p_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_name text := btrim(coalesce(p_name, ''));
  v_key text := regexp_replace(lower(btrim(coalesce(p_name, ''))), '[^0-9a-z가-힣]', '', 'g');
  v_id uuid;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '인가 메신저를 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(v_name) > 60 or v_name ~ '[[:cntrl:]]' then
    raise exception '이름은 60자 이하, 한 줄이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(v_key) < 3 then
    raise exception '영문·숫자·한글 기준 3자 이상이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if (select count(*) from public.authorized_messengers m where m.tenant_id = p_tenant_id) >= 50 then
    raise exception '인가 메신저는 50개까지 등록할 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;
  insert into public.authorized_messengers (tenant_id, name, match_key, created_by)
  values (p_tenant_id, v_name, v_key, v_user)
  on conflict (tenant_id, match_key) do nothing
  returning id into v_id;
  if v_id is null then
    raise exception '이미 등록된 메신저입니다' using errcode = 'unique_violation';
  end if;
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 삭제 (소유자)
-- ---------------------------------------------------------------------------
create function public.remove_authorized_messenger(p_tenant_id uuid, p_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.users u
    where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
      and u.status = 'active' and u.role = 'owner'
  ) then
    raise exception '인가 메신저를 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  delete from public.authorized_messengers m where m.tenant_id = p_tenant_id and m.id = p_id;
end;
$$;

revoke execute on function public.add_authorized_messenger(uuid, text) from public, anon, authenticated, service_role;
revoke execute on function public.remove_authorized_messenger(uuid, uuid) from public, anon, authenticated, service_role;
grant execute on function public.add_authorized_messenger(uuid, text) to authenticated;
grant execute on function public.remove_authorized_messenger(uuid, uuid) to authenticated;
