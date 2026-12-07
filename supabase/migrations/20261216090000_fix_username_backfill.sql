-- 기존 사용자 아이디 보정: 20261215090000 의 자동 부여가 rpad 때문에 이메일 앞부분을 3자로 잘랐다.
-- 잘린 값 그대로인 아이디만 이메일 @ 앞부분 전체로 바꾸고(겹치면 숫자를 붙임), 계정관리 기록을 남긴다.
-- 소유자가 직접 정한 아이디·이미 맞는 아이디는 건드리지 않는다.
do $$
declare
  r record;
  v_raw text;
  v_base text;
  v_name text;
  v_n int;
begin
  for r in select id, tenant_id, email, username from public.users where username is not null order by created_at, id loop
    v_raw := regexp_replace(lower(split_part(r.email, '@', 1)), '[^a-z0-9._-]', '', 'g');
    if v_raw !~ '^[a-z]' then
      v_raw := 'u' || v_raw;
    end if;
    -- 3자 이하이면 잘린 것이 아니다
    continue when length(v_raw) <= 3 or r.username <> left(v_raw, 3);
    v_base := left(v_raw, 26);
    v_name := left(v_raw, 30);
    v_n := 1;
    while exists (select 1 from public.users where username = v_name and id <> r.id) loop
      v_n := v_n + 1;
      v_name := v_base || v_n;
    end loop;
    update public.users set username = v_name where id = r.id;
    insert into public.access_logs (tenant_id, user_id, event, detail)
    values (r.tenant_id, r.id, 'account', '아이디 보정: ' || r.username || ' → ' || v_name);
  end loop;
end;
$$;
