-- 계정 보안 보강 (ISMS-P 2.5.x)
-- 1) 장기 미사용 계정 자동 잠금: 90일 넘게 로그인하지 않은 활성 계정을 매일 잠근다(마지막 소유자는 제외).
--    잠금 사유(연속 실패·장기 미사용)를 구분하고, 소유자가 풀면 그 시점부터 다시 90일을 센다.
-- 2) 즉시 접속 차단: 정지·잠금·비밀번호 초기화·2차 인증 초기화 때 그 사용자의 로그인 세션을 지운다.
--    PostgREST 요청 전 검사가 지워진 세션의 요청을 거부하므로 기존 접속이 바로 끊긴다.
-- 3) 이전 접속 정보: 로그인 완료 기록이 직전 로그인 일시·IP 와 그 뒤 실패 횟수를 돌려준다.

alter table public.users
  add column lock_reason text check (lock_reason in ('failed_attempts', 'inactive')),
  add column unlocked_at timestamptz;
update public.users set lock_reason = 'failed_attempts' where locked_at is not null;
alter table public.users add constraint users_lock_reason_matches
  check ((locked_at is null) = (lock_reason is null));

-- ---------------------------------------------------------------------------
-- 세션 삭제
-- ---------------------------------------------------------------------------
create function private.revoke_sessions(p_auth_user_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  delete from auth.sessions s where p_auth_user_id is not null and s.user_id = p_auth_user_id;
$$;
revoke execute on function private.revoke_sessions(uuid) from public, anon, authenticated;

-- 사용자 행이 바뀌어 더는 접속하면 안 될 때 세션을 지운다
create function private.revoke_sessions_on_user_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.auth_user_id is not null and (
    (old.status = 'active' and new.status <> 'active')
    or (old.locked_at is null and new.locked_at is not null)
    or (not old.must_change_password and new.must_change_password)
  ) then
    perform private.revoke_sessions(new.auth_user_id);
  end if;
  return null;
end;
$$;
create trigger users_revoke_sessions
  after update of status, locked_at, must_change_password on public.users
  for each row execute function private.revoke_sessions_on_user_change();

-- 세션이 아직 살아 있는지(auth.sessions 는 정의자 권한으로만 읽는다)
create function private.session_alive(p_session_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (select 1 from auth.sessions s where s.id = p_session_id);
$$;
revoke execute on function private.session_alive(uuid) from public;
grant execute on function private.session_alive(uuid) to authenticated;

-- 요청 전 검사: aal2 + 세션이 아직 살아 있는지(정지·잠금으로 지워졌으면 즉시 거부).
-- 호출 역할(current_user)을 봐야 하므로 이 함수는 호출자 권한으로 둔다.
create or replace function private.check_request()
returns void
language plpgsql
stable
set search_path = ''
as $$
declare
  v_claims jsonb;
  v_session uuid;
begin
  if current_user <> 'authenticated' then
    return;
  end if;
  v_claims := coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb, '{}'::jsonb);
  if coalesce(v_claims ->> 'aal', '') <> 'aal2' then
    raise exception '2차 인증(OTP)까지 마친 로그인이 필요합니다'
      using errcode = 'insufficient_privilege', hint = 'mfa_required';
  end if;
  v_session := nullif(v_claims ->> 'session_id', '')::uuid;
  if v_session is not null and not private.session_alive(v_session) then
    raise exception '로그인이 만료되었습니다. 다시 로그인해 주세요'
      using errcode = 'insufficient_privilege', hint = 'session_revoked';
  end if;
end;
$$;
revoke execute on function private.check_request() from public;
grant execute on function private.check_request() to anon, authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 잠금 사유를 남기도록 로그인·계정관리 함수 갱신
-- ---------------------------------------------------------------------------
drop function public.login_lookup(text);
create function public.login_lookup(p_username text)
returns table (
  user_id uuid, auth_user_id uuid, email text, status public.user_status, locked boolean, lock_reason text
)
language sql
stable
security definer
set search_path = ''
as $$
  select u.id, u.auth_user_id, u.email::text, u.status, u.locked_at is not null, u.lock_reason
  from public.users u
  where u.username = lower(btrim(p_username)) and u.auth_user_id is not null
  order by u.created_at
  limit 1;
$$;

create or replace function public.record_login_attempt(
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
        locked_at = case when u.failed_login_count + 1 >= 5 then coalesce(u.locked_at, now()) else u.locked_at end,
        lock_reason = case when u.locked_at is null and u.failed_login_count + 1 >= 5 then 'failed_attempts'
                      else u.lock_reason end
    where u.id = p_user_id
    returning * into v_user;
    if v_user.id is not null then
      insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
      values (v_user.tenant_id, v_user.id, 'login_failed',
        case when v_user.lock_reason = 'failed_attempts' and v_user.failed_login_count >= 5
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

-- 로그인 완료 기록 + 직전 로그인 정보(일시·IP)와 그 뒤 로그인 실패 횟수
drop function public.record_login_success(uuid, text, text);
create function public.record_login_success(p_auth_user_id uuid, p_ip text default null, p_user_agent text default null)
returns table (previous_at timestamptz, previous_ip text, failed_since int)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user public.users;
  v_prev_at timestamptz;
  v_prev_ip text;
  v_failed int;
begin
  select * into v_user from public.users u
  where u.auth_user_id = p_auth_user_id and u.status = 'active'
  order by u.created_at limit 1;
  if v_user.id is null then
    return;
  end if;
  select a.created_at, a.ip_address::text into v_prev_at, v_prev_ip
  from public.access_logs a
  where a.user_id = v_user.id and a.event = 'login'
  order by a.created_at desc limit 1;
  select count(*)::int into v_failed
  from public.access_logs a
  where a.user_id = v_user.id and a.event = 'login_failed'
    and (v_prev_at is null or a.created_at > v_prev_at);

  insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
  values (v_user.tenant_id, v_user.id, 'login', '아이디·비밀번호·2차 인증 로그인',
    private.clean_ip(p_ip), left(p_user_agent, 300));
  return query select v_prev_at, v_prev_ip, v_failed;
end;
$$;

create or replace function public.record_password_change(p_auth_user_id uuid, p_hmac text)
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
    set password_changed_at = now(), must_change_password = false, failed_login_count = 0,
        locked_at = null, lock_reason = null
    where u.id = v_user.id;
    insert into public.access_logs (tenant_id, user_id, event, detail)
    values (v_user.tenant_id, v_user.id, 'account', '본인 비밀번호 변경');
  end loop;
  if v_user.id is null then
    raise exception '계정을 찾을 수 없습니다' using errcode = 'no_data_found';
  end if;
end;
$$;

drop function public.get_accounts(uuid);
create function public.get_accounts(p_actor uuid)
returns table (
  id uuid,
  username text,
  name text,
  email text,
  role public.user_role,
  status public.user_status,
  locked boolean,
  lock_reason text,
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
    u.lock_reason, u.failed_login_count, u.must_change_password, u.password_changed_at,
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

create or replace function public.account_reset_password(p_actor uuid, p_user_id uuid)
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
  set must_change_password = true, failed_login_count = 0, locked_at = null, lock_reason = null,
      unlocked_at = now()
  where u.id = v_user.id;
  -- 이미 변경 필요 상태였어도 기존 접속은 끊는다
  perform private.revoke_sessions(v_user.auth_user_id);
  perform private.log_account(v_owner, '비밀번호 초기화(임시 비밀번호 발급): ' || private.account_label(v_user));
  return v_user.auth_user_id;
end;
$$;

create or replace function public.account_unlock(p_actor uuid, p_user_id uuid)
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
  update public.users u
  set failed_login_count = 0, locked_at = null, lock_reason = null, unlocked_at = now()
  where u.id = v_user.id;
  perform private.log_account(v_owner, '잠금 해제: ' || private.account_label(v_user)
    || case v_user.lock_reason when 'inactive' then '(장기 미사용)' when 'failed_attempts' then '(연속 실패)' else '' end);
end;
$$;

create or replace function public.account_set_active(p_actor uuid, p_user_id uuid, p_active boolean)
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
    update public.users u
    set status = 'active', failed_login_count = 0, locked_at = null, lock_reason = null, unlocked_at = now()
    where u.id = v_user.id;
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

create or replace function public.account_reset_mfa(p_actor uuid, p_user_id uuid)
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
  -- 분실한 휴대폰으로 이미 로그인된 접속도 끊는다
  perform private.revoke_sessions(v_user.auth_user_id);
  perform private.log_account(v_owner, '2차 인증 초기화: ' || private.account_label(v_user));
  return v_user.auth_user_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 장기 미사용 계정 자동 잠금
-- ---------------------------------------------------------------------------
-- 마지막 활동 = 마지막 로그인·계정 생성·잠금 해제(재개·비밀번호 초기화 포함) 중 가장 늦은 때
create function private.lock_inactive_accounts(p_days int default 90)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  r record;
  v_count int := 0;
begin
  for r in
    select u.id, u.tenant_id, u.role, u.username, u.name
    from public.users u
    where u.status = 'active' and u.locked_at is null and u.auth_user_id is not null
      and greatest(
        u.created_at,
        coalesce(u.unlocked_at, '-infinity'::timestamptz),
        coalesce((select max(a.created_at) from public.access_logs a
                  where a.user_id = u.id and a.event = 'login'), '-infinity'::timestamptz)
      ) < now() - make_interval(days => p_days)
    order by u.created_at
  loop
    -- 워크스페이스를 관리할 소유자가 한 명도 남지 않게 되면 잠그지 않는다
    if r.role = 'owner' and not exists (
      select 1 from public.users o
      where o.tenant_id = r.tenant_id and o.id <> r.id and o.role = 'owner'
        and o.status = 'active' and o.locked_at is null
    ) then
      continue;
    end if;
    update public.users u set locked_at = now(), lock_reason = 'inactive' where u.id = r.id;
    insert into public.access_logs (tenant_id, user_id, event, detail)
    values (r.tenant_id, r.id, 'account',
      '장기 미사용(' || p_days || '일) 자동 잠금: ' || coalesce(r.username, '-') || '(' || r.name || ')');
    v_count := v_count + 1;
  end loop;
  return v_count;
end;
$$;
revoke execute on function private.lock_inactive_accounts(int) from public, anon, authenticated, service_role;

do $$
declare
  f text;
begin
  foreach f in array array[
    'public.login_lookup(text)',
    'public.record_login_success(uuid, text, text)',
    'public.get_accounts(uuid)'
  ] loop
    execute format('revoke execute on function %s from public, anon, authenticated', f);
    execute format('grant execute on function %s to service_role', f);
  end loop;
end;
$$;

-- 매일 00:20 UTC(= 09:20 한국 시간)
do $do$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('hms-lock-inactive-accounts', '20 0 * * *', 'select private.lock_inactive_accounts()');
  else
    raise notice 'pg_cron 이 없어 장기 미사용 잠금 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;

notify pgrst, 'reload config';
