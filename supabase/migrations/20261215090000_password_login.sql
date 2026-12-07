-- ID·비밀번호 로그인, 소유자 계정관리, 2차 인증(TOTP) 강제
--
-- 1) users: 로그인 아이디·연속 실패·잠금·비밀번호 변경일·변경 필요 여부. 기존 사용자는 이메일 앞부분을 아이디로 부여한다.
-- 2) 비밀번호 이력: 웹 서버가 비밀 키로 만든 HMAC 만 보관한다(평문은 DB 로 오지 않는다). 최근 4개 재사용 금지.
-- 3) 로그인·계정관리 함수: service_role(웹 서버) 전용. 호출자(소유자) 인증 ID 를 받아 함수 안에서 권한을 다시 확인하고
--    접속·작업 기록(access_logs)을 남긴다. 사용자 행은 이 함수들로만 바꾼다.
-- 4) 2차 인증 강제: PostgREST 요청 직전 검사(pre-request)와 Storage 제한 정책으로, 로그인한 사용자는
--    aal2(비밀번호 + OTP) 세션일 때만 데이터에 접근한다.
-- 5) 초대·매직 링크 함수 제거(계정은 소유자가 직접 만든다). 초대 표는 기록 보존을 위해 남긴다.

-- ---------------------------------------------------------------------------
-- 1) users 열
-- ---------------------------------------------------------------------------
alter table public.users
  add column username varchar(30),
  add column failed_login_count int not null default 0 check (failed_login_count >= 0),
  add column locked_at timestamptz,
  add column password_changed_at timestamptz,
  add column must_change_password boolean not null default true;

alter table public.users add constraint users_username_format
  check (username is null or username ~ '^[a-z][a-z0-9._-]{2,29}$');
create unique index users_username_key on public.users (username);

-- 기존 사용자: 이메일 앞부분(형식에 맞게 다듬고, 겹치면 숫자를 붙임)
do $$
declare
  r record;
  v_base text;
  v_name text;
  v_n int;
begin
  for r in select id, email from public.users where username is null order by created_at, id loop
    v_base := regexp_replace(lower(split_part(r.email, '@', 1)), '[^a-z0-9._-]', '', 'g');
    if v_base !~ '^[a-z]' then
      v_base := 'u' || v_base;
    end if;
    -- rpad 는 긴 문자열을 자르므로 3자 미만일 때만 채운다
    if length(v_base) < 3 then
      v_base := rpad(v_base, 3, '0');
    end if;
    v_base := left(v_base, 26);
    v_name := v_base;
    v_n := 1;
    while exists (select 1 from public.users where username = v_name) loop
      v_n := v_n + 1;
      v_name := v_base || v_n;
    end loop;
    update public.users set username = v_name where id = r.id;
  end loop;
end;
$$;

-- 사용자 행은 계정관리 함수로만 바꾼다(소유자의 직접 쓰기 회수)
revoke insert, update, delete on public.users from authenticated;
drop policy if exists users_insert_owner on public.users;
drop policy if exists users_update_owner on public.users;
drop policy if exists users_delete_owner on public.users;

-- ---------------------------------------------------------------------------
-- 2) 기록 종류: 로그인 실패, 계정관리
-- ---------------------------------------------------------------------------
alter table public.access_logs drop constraint access_logs_event_check;
alter table public.access_logs add constraint access_logs_event_check
  check (event in ('login', 'report_download', 'audit_export', 'evidence_download', 'remediation_report',
    'access_review', 'login_failed', 'account'));

-- ---------------------------------------------------------------------------
-- 3) 비밀번호 이력(HMAC)
-- ---------------------------------------------------------------------------
create table private.password_history (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.users (id) on delete cascade,
  password_hmac char(64) not null check (password_hmac ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default clock_timestamp()
);
create index password_history_user_idx on private.password_history (user_id, created_at desc);
revoke all on private.password_history from public, anon, authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 4) 공용 도우미
-- ---------------------------------------------------------------------------
create function private.role_label(p_role public.user_role)
returns text
language sql
immutable
set search_path = ''
as $$
  select case p_role when 'owner' then '소유자' when 'operator' then '작업자' when 'viewer' then '열람자'
         else p_role::text end;
$$;

create function private.clean_ip(p_ip text)
returns text
language plpgsql
immutable
set search_path = ''
as $$
begin
  return host(nullif(btrim(coalesce(p_ip, '')), '')::inet);
exception when others then
  return null;
end;
$$;

-- 호출자가 활성 소유자인지 확인하고 그 사용자 행을 돌려준다
create function private.account_owner(p_actor uuid)
returns public.users
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_owner public.users;
begin
  select * into v_owner from public.users u
  where p_actor is not null and u.auth_user_id = p_actor and u.status = 'active' and u.role = 'owner'
  order by u.created_at limit 1;
  if v_owner.id is null then
    raise exception '계정관리는 워크스페이스 소유자만 할 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  return v_owner;
end;
$$;

-- 소유자와 같은 워크스페이스의 대상 계정
create function private.account_target(p_owner public.users, p_user_id uuid)
returns public.users
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_user public.users;
begin
  select * into v_user from public.users u where u.id = p_user_id and u.tenant_id = p_owner.tenant_id;
  if v_user.id is null then
    raise exception '계정을 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
  return v_user;
end;
$$;

create function private.log_account(p_owner public.users, p_detail text)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.access_logs (tenant_id, user_id, event, detail)
  values (p_owner.tenant_id, p_owner.id, 'account', left(p_detail, 500));
$$;

create function private.account_label(p_user public.users)
returns text
language sql
immutable
set search_path = ''
as $$
  select coalesce(p_user.username, '-') || '(' || p_user.name || ')';
$$;

-- 남는 활성 소유자 수(대상 제외)
create function private.other_active_owners(p_tenant_id uuid, p_user_id uuid)
returns int
language sql
stable
security definer
set search_path = ''
as $$
  select count(*)::int from public.users u
  where u.tenant_id = p_tenant_id and u.id <> p_user_id and u.status = 'active' and u.role = 'owner';
$$;

create function private.check_account_fields(p_name text, p_email text)
returns void
language plpgsql
immutable
set search_path = ''
as $$
begin
  if p_name is null or length(btrim(p_name)) = 0 or length(btrim(p_name)) > 100 then
    raise exception '이름은 1~100자로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if p_email is null or length(p_email) > 255 or p_email !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then
    raise exception '이메일 주소 형식을 확인해 주세요' using errcode = 'invalid_parameter_value';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- 5) 로그인(웹 서버 전용)
-- ---------------------------------------------------------------------------
-- 아이디로 로그인 대상 확인. 없으면 0행(존재 여부는 화면에 알리지 않는다).
create function public.login_lookup(p_username text)
returns table (user_id uuid, auth_user_id uuid, email text, status public.user_status, locked boolean)
language sql
stable
security definer
set search_path = ''
as $$
  select u.id, u.auth_user_id, u.email::text, u.status, u.locked_at is not null
  from public.users u
  where u.username = lower(btrim(p_username)) and u.auth_user_id is not null
  order by u.created_at
  limit 1;
$$;

-- 비밀번호 확인 결과 반영: 실패는 누적(5회면 잠금)하고 기록, 성공은 연속 실패 횟수만 초기화
create function public.record_login_attempt(
  p_user_id uuid,
  p_success boolean,
  p_ip text default null,
  p_user_agent text default null
)
returns table (failed_count int, locked boolean)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user public.users;
begin
  if p_success then
    update public.users u set failed_login_count = 0 where u.id = p_user_id and u.locked_at is null
    returning * into v_user;
  else
    update public.users u
    set failed_login_count = u.failed_login_count + 1,
        locked_at = case when u.failed_login_count + 1 >= 5 then coalesce(u.locked_at, now()) else u.locked_at end
    where u.id = p_user_id
    returning * into v_user;
    if v_user.id is not null then
      insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
      values (v_user.tenant_id, v_user.id, 'login_failed',
        case when v_user.locked_at is not null and v_user.failed_login_count >= 5
          then '비밀번호 ' || v_user.failed_login_count || '회 연속 오류 — 계정 잠김'
          else '비밀번호 오류(연속 ' || v_user.failed_login_count || '회)' end,
        private.clean_ip(p_ip), left(p_user_agent, 300));
    end if;
  end if;
  if v_user.id is null then
    select * into v_user from public.users u where u.id = p_user_id;
  end if;
  return query select coalesce(v_user.failed_login_count, 0), v_user.locked_at is not null;
end;
$$;

-- 2차 인증까지 마친 로그인 기록(접속 기록·권한 검토의 마지막 로그인으로 쓰인다)
create function public.record_login_success(p_auth_user_id uuid, p_ip text default null, p_user_agent text default null)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
  select u.tenant_id, u.id, 'login', '아이디·비밀번호·2차 인증 로그인', private.clean_ip(p_ip), left(p_user_agent, 300)
  from public.users u
  where u.auth_user_id = p_auth_user_id and u.status = 'active';
$$;

-- 최근 4개 비밀번호와 같은지
create function public.password_reused(p_auth_user_id uuid, p_hmac text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.users u
    cross join lateral (
      select h.password_hmac from private.password_history h
      where h.user_id = u.id order by h.created_at desc, h.id desc limit 4
    ) recent
    where u.auth_user_id = p_auth_user_id and recent.password_hmac = lower(p_hmac)
  );
$$;

-- 본인 비밀번호 변경 완료: 이력 추가(최근 4개만 보관), 변경일 갱신, 변경 필요·잠금 해제
create function public.record_password_change(p_auth_user_id uuid, p_hmac text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user public.users;
begin
  if p_hmac is null or lower(p_hmac) !~ '^[0-9a-f]{64}$' then
    raise exception '비밀번호 이력 값이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  for v_user in select * from public.users u where u.auth_user_id = p_auth_user_id loop
    insert into private.password_history (user_id, password_hmac) values (v_user.id, lower(p_hmac));
    delete from private.password_history h
    where h.user_id = v_user.id
      and h.id not in (
        select k.id from private.password_history k where k.user_id = v_user.id
        order by k.created_at desc, k.id desc limit 4
      );
    update public.users u
    set password_changed_at = now(), must_change_password = false, failed_login_count = 0, locked_at = null
    where u.id = v_user.id;
    insert into public.access_logs (tenant_id, user_id, event, detail)
    values (v_user.tenant_id, v_user.id, 'account', '본인 비밀번호 변경');
  end loop;
  if v_user.id is null then
    raise exception '계정을 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- 6) 계정관리(웹 서버 전용, 소유자 확인)
-- ---------------------------------------------------------------------------
create function public.get_accounts(p_actor uuid)
returns table (
  id uuid,
  username text,
  name text,
  email text,
  role public.user_role,
  status public.user_status,
  locked boolean,
  failed_login_count int,
  must_change_password boolean,
  password_changed_at timestamptz,
  mfa_enabled boolean,
  last_login_at timestamptz,
  created_at timestamptz,
  is_self boolean
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
begin
  return query
  select u.id, u.username::text, u.name::text, u.email::text, u.role, u.status, u.locked_at is not null,
    u.failed_login_count, u.must_change_password, u.password_changed_at,
    exists (
      select 1 from auth.mfa_factors f
      where f.user_id = u.auth_user_id and f.status::text = 'verified'
    ),
    (select max(a.created_at) from public.access_logs a where a.user_id = u.id and a.event = 'login'),
    u.created_at, u.id = v_owner.id
  from public.users u
  where u.tenant_id = v_owner.tenant_id and u.status <> 'invited'
  order by (u.status = 'active') desc, u.role, u.username;
end;
$$;

-- 1단계: 사용자 행 생성(아직 로그인 계정 없음). 웹 서버가 Auth 계정을 만든 뒤 account_link 로 연결한다.
create function public.account_create(
  p_actor uuid,
  p_username text,
  p_name text,
  p_email text,
  p_role public.user_role
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_username text := lower(btrim(coalesce(p_username, '')));
  v_email text := lower(btrim(coalesce(p_email, '')));
  v_id uuid;
begin
  if v_username !~ '^[a-z][a-z0-9._-]{2,29}$' then
    raise exception '아이디는 영문 소문자로 시작하는 3~30자(영문 소문자·숫자·.·_·-)로 입력해 주세요'
      using errcode = 'invalid_parameter_value';
  end if;
  perform private.check_account_fields(p_name, v_email);
  if p_role is null then
    raise exception '권한을 선택해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if exists (select 1 from public.users u where u.username = v_username) then
    raise exception '이미 사용 중인 아이디입니다' using errcode = 'unique_violation';
  end if;
  if exists (select 1 from public.users u where u.tenant_id = v_owner.tenant_id and u.email = v_email) then
    raise exception '이미 등록된 이메일입니다' using errcode = 'unique_violation';
  end if;
  insert into public.users (tenant_id, email, name, role, status, username, must_change_password)
  values (v_owner.tenant_id, v_email, btrim(p_name), p_role, 'invited', v_username, true)
  returning id into v_id;
  return v_id;
end;
$$;

-- 2단계: Auth 계정 연결 → 활성(첫 로그인 때 비밀번호 변경·2차 인증 등록)
create function public.account_link(p_actor uuid, p_user_id uuid, p_auth_user_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.status <> 'invited' or v_user.auth_user_id is not null or p_auth_user_id is null then
    raise exception '연결할 수 없는 계정입니다' using errcode = 'invalid_parameter_value';
  end if;
  update public.users u
  set auth_user_id = p_auth_user_id, status = 'active', must_change_password = true,
      password_changed_at = null, failed_login_count = 0, locked_at = null
  where u.id = v_user.id;
  perform private.log_account(v_owner,
    '계정 생성: ' || private.account_label(v_user) || ', 권한 ' || private.role_label(v_user.role));
end;
$$;

-- Auth 계정 생성이 실패하면 1단계 행을 지운다
create function public.account_discard(p_actor uuid, p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.status = 'invited' and v_user.auth_user_id is null then
    delete from public.users u where u.id = v_user.id;
  end if;
end;
$$;

-- 이름·이메일·권한 변경. 돌려주는 값: Auth 계정 ID(이메일이 바뀌면 웹 서버가 Auth 이메일도 바꾼다)
create function public.account_update(
  p_actor uuid,
  p_user_id uuid,
  p_name text,
  p_email text,
  p_role public.user_role
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
  v_email text := lower(btrim(coalesce(p_email, '')));
  v_changes text[] := '{}';
begin
  perform private.check_account_fields(p_name, v_email);
  if p_role is null then
    raise exception '권한을 선택해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_user.role = 'owner' and p_role <> 'owner' then
    if v_user.id = v_owner.id then
      raise exception '본인의 소유자 권한은 낮출 수 없습니다' using errcode = 'check_violation';
    end if;
    if private.other_active_owners(v_owner.tenant_id, v_user.id) = 0 then
      raise exception '마지막 소유자의 권한은 낮출 수 없습니다' using errcode = 'check_violation';
    end if;
  end if;
  if v_email <> v_user.email and exists (
    select 1 from public.users u where u.tenant_id = v_owner.tenant_id and u.email = v_email
  ) then
    raise exception '이미 등록된 이메일입니다' using errcode = 'unique_violation';
  end if;

  if btrim(p_name) <> v_user.name then v_changes := v_changes || ('이름 ' || v_user.name || ' → ' || btrim(p_name)); end if;
  if v_email <> v_user.email then v_changes := v_changes || '이메일 변경'::text; end if;
  if p_role <> v_user.role then
    v_changes := v_changes || ('권한 ' || private.role_label(v_user.role) || ' → ' || private.role_label(p_role));
  end if;
  if cardinality(v_changes) = 0 then
    return v_user.auth_user_id;
  end if;

  update public.users u set name = btrim(p_name), email = v_email, role = p_role where u.id = v_user.id;
  perform private.log_account(v_owner,
    '계정 수정: ' || private.account_label(v_user) || ' — ' || array_to_string(v_changes, ', '));
  return v_user.auth_user_id;
end;
$$;

-- 비밀번호 초기화(임시 비밀번호는 웹 서버가 Auth 에 설정): 다음 로그인 때 변경 강제, 잠금 해제
create function public.account_reset_password(p_actor uuid, p_user_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.id = v_owner.id then
    raise exception '본인 비밀번호는 내 계정 화면에서 바꿔 주세요' using errcode = 'check_violation';
  end if;
  if v_user.auth_user_id is null or v_user.status <> 'active' then
    raise exception '활성 계정만 비밀번호를 초기화할 수 있습니다' using errcode = 'check_violation';
  end if;
  update public.users u
  set must_change_password = true, failed_login_count = 0, locked_at = null
  where u.id = v_user.id;
  perform private.log_account(v_owner, '비밀번호 초기화(임시 비밀번호 발급): ' || private.account_label(v_user));
  return v_user.auth_user_id;
end;
$$;

create function public.account_unlock(p_actor uuid, p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.locked_at is null and v_user.failed_login_count = 0 then
    return;
  end if;
  update public.users u set failed_login_count = 0, locked_at = null where u.id = v_user.id;
  perform private.log_account(v_owner, '잠금 해제: ' || private.account_label(v_user));
end;
$$;

-- 정지·재개. 돌려주는 값: Auth 계정 ID(웹 서버가 Auth 로그인도 막거나 푼다)
create function public.account_set_active(p_actor uuid, p_user_id uuid, p_active boolean)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.id = v_owner.id then
    raise exception '본인 계정은 정지할 수 없습니다' using errcode = 'check_violation';
  end if;
  if v_user.auth_user_id is null or v_user.status = 'invited' then
    raise exception '생성이 끝나지 않은 계정입니다' using errcode = 'check_violation';
  end if;
  if p_active then
    if v_user.status = 'active' then return v_user.auth_user_id; end if;
    update public.users u set status = 'active', failed_login_count = 0, locked_at = null where u.id = v_user.id;
    perform private.log_account(v_owner, '계정 재개: ' || private.account_label(v_user));
  else
    if v_user.status = 'suspended' then return v_user.auth_user_id; end if;
    if v_user.role = 'owner' and private.other_active_owners(v_owner.tenant_id, v_user.id) = 0 then
      raise exception '마지막 소유자는 정지할 수 없습니다' using errcode = 'check_violation';
    end if;
    update public.users u set status = 'suspended' where u.id = v_user.id;
    perform private.log_account(v_owner, '계정 정지: ' || private.account_label(v_user));
  end if;
  return v_user.auth_user_id;
end;
$$;

-- 2차 인증 초기화(분실): 웹 서버가 Auth 의 OTP 등록을 지운다. 다음 로그인 때 다시 등록한다.
create function public.account_reset_mfa(p_actor uuid, p_user_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner public.users := private.account_owner(p_actor);
  v_user public.users := private.account_target(v_owner, p_user_id);
begin
  if v_user.id = v_owner.id then
    raise exception '본인 2차 인증은 다른 소유자가 초기화해야 합니다' using errcode = 'check_violation';
  end if;
  if v_user.auth_user_id is null then
    raise exception '생성이 끝나지 않은 계정입니다' using errcode = 'check_violation';
  end if;
  perform private.log_account(v_owner, '2차 인증 초기화: ' || private.account_label(v_user));
  return v_user.auth_user_id;
end;
$$;

-- 권한: 전부 웹 서버(service_role) 전용
do $$
declare
  f text;
begin
  foreach f in array array[
    'public.login_lookup(text)',
    'public.record_login_attempt(uuid, boolean, text, text)',
    'public.record_login_success(uuid, text, text)',
    'public.password_reused(uuid, text)',
    'public.record_password_change(uuid, text)',
    'public.get_accounts(uuid)',
    'public.account_create(uuid, text, text, text, public.user_role)',
    'public.account_link(uuid, uuid, uuid)',
    'public.account_discard(uuid, uuid)',
    'public.account_update(uuid, uuid, text, text, public.user_role)',
    'public.account_reset_password(uuid, uuid)',
    'public.account_unlock(uuid, uuid)',
    'public.account_set_active(uuid, uuid, boolean)',
    'public.account_reset_mfa(uuid, uuid)'
  ] loop
    execute format('revoke execute on function %s from public, anon, authenticated', f);
    execute format('grant execute on function %s to service_role', f);
  end loop;
  foreach f in array array[
    'private.role_label(public.user_role)',
    'private.clean_ip(text)',
    'private.account_owner(uuid)',
    'private.account_target(public.users, uuid)',
    'private.log_account(public.users, text)',
    'private.account_label(public.users)',
    'private.other_active_owners(uuid, uuid)',
    'private.check_account_fields(text, text)'
  ] loop
    execute format('revoke execute on function %s from public, anon, authenticated', f);
    execute format('grant execute on function %s to service_role', f);
  end loop;
end;
$$;

-- ---------------------------------------------------------------------------
-- 7) 초대·매직 링크 함수 제거
-- ---------------------------------------------------------------------------
drop function if exists public.create_invitation(uuid, text, text, public.user_role, text, int);
drop function if exists public.revoke_invitation(uuid);
drop function if exists public.inspect_invitation(text);
drop function if exists public.accept_invitation(text);

-- ---------------------------------------------------------------------------
-- 8) 2차 인증 강제
-- ---------------------------------------------------------------------------
-- PostgREST 가 모든 API 요청 직전에 부른다. 로그인 사용자(authenticated)는 aal2 세션만 통과.
-- 웹 서버의 service_role 과 비로그인(anon) 요청은 그대로 둔다(anon 은 테이블 권한이 없다).
create function private.check_request()
returns void
language plpgsql
stable
set search_path = ''
as $$
begin
  if current_user = 'authenticated'
    and coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'aal', '') <> 'aal2' then
    raise exception '2차 인증(OTP)까지 마친 로그인이 필요합니다'
      using errcode = 'insufficient_privilege', hint = 'mfa_required';
  end if;
end;
$$;
grant usage on schema private to anon;
revoke execute on function private.check_request() from public;
grant execute on function private.check_request() to anon, authenticated, service_role;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'authenticator') then
    execute 'alter role authenticator set pgrst.db_pre_request = ''private.check_request''';
  end if;
end;
$$;
notify pgrst, 'reload config';

-- Storage(원본 로그·보고서·증빙 파일)도 aal2 세션만
create policy objects_require_mfa on storage.objects
  as restrictive
  for all
  to authenticated
  using (coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'aal', '') = 'aal2')
  with check (coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'aal', '') = 'aal2');
