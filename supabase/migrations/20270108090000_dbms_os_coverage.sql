-- DBMS 자산의 OS 진단 누락 경고.
-- DB 종류에 따라 비밀번호 정책 등은 서버 OS 진단에서만 판정되므로(예: DB2 의 D-03·05·08·09),
-- DBMS 자산마다 같은 서버의 OS 자산(Linux·Windows 서버·AIX·HP-UX·Solaris)과 그 진단 기록이 있는지 본다.
-- 같은 서버: IP 가 같거나(빈 값 제외) 서버 이름이 같다. DBMS 자산 이름은 '인스턴스@서버' 이므로 @ 뒤를
-- 서버 이름으로 쓰고(@ 가 없으면 이름 전체), 대소문자를 무시하고 도메인 앞부분(첫 점 앞)끼리 비교한다.
-- 일치하는 OS 자산이 여럿이면 가장 최근에 진단한 것을 쓴다.
-- DB 종류 목록은 private.dbms_os_types() 와 같다(호출자 권한 함수라 private 함수를 부를 수 없어 글자로 둔다,
-- 두 목록이 같은지는 DB 테스트가 확인한다).

create function public.get_dbms_os_coverage(p_tenant_id uuid)
returns table (
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  os_type text,
  os_asset_id uuid,
  os_hostname varchar,
  os_type_matched text,
  os_last_assessed_at timestamptz,
  coverage_status text
)
language sql
stable
security invoker
set search_path = ''
as $$
  select d.id, d.hostname, d.ip_address, d.os_type::text,
    o.id, o.hostname, o.os_type::text, o.last_assessed_at,
    case when o.id is null then 'no_os_asset'
         when o.last_assessed_at is null then 'os_never_assessed'
         else 'ok' end
  from (
    select a.*,
      lower(split_part(btrim(case when strpos(a.hostname, '@') > 0
                                  then split_part(a.hostname, '@', 2) else a.hostname end), '.', 1))
        as server_short
    from public.assets a
    where a.tenant_id = p_tenant_id
      and a.os_type::text = any (array['oracle', 'mssql', 'mysql', 'mariadb', 'postgresql',
                                       'tibero', 'altibase', 'db2', 'cubrid'])
  ) d
  left join lateral (
    select s.id, s.hostname, s.os_type, s.last_assessed_at
    from public.assets s
    where s.tenant_id = d.tenant_id
      and s.os_type::text = any (array['linux', 'windows', 'aix', 'hpux', 'solaris'])
      and (
        (nullif(btrim(d.ip_address), '') is not null and btrim(s.ip_address) = btrim(d.ip_address))
        or (d.server_short <> ''
            and lower(split_part(btrim(s.hostname), '.', 1)) = d.server_short)
      )
    order by s.last_assessed_at desc nulls last, s.hostname
    limit 1
  ) o on true
  order by case when o.id is null then 0 when o.last_assessed_at is null then 1 else 2 end,
    d.hostname;
$$;

revoke execute on function public.get_dbms_os_coverage(uuid) from public, anon, authenticated, service_role;
grant execute on function public.get_dbms_os_coverage(uuid) to authenticated;
