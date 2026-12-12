-- 자산 대장 '웹·앱 서비스' 시트(공인 IP / URL): 대장 종류 webapp 을 추가한다.
--   - URL 을 정규화(private.normalize_web_url)해 웹 자산(os_type webapp)의 이름으로 쓴다.
--   - 같은 URL 의 웹 자산이 있으면 갱신하고, 다른 종류 자산과 이름이 같으면 건너뛴다.
-- 함수 본문은 20270104090100_register_dbms_types.sql 과 같고 webapp 처리만 더한다.
-- 접속·작업 기록의 대장 종류 표시에 '웹·앱'을 더한다(get_audit_trail 은 20270110090000 과 같고 이 한 줄만 다르다).

alter table public.asset_register_imports drop constraint asset_register_imports_kind_check;
alter table public.asset_register_imports
  add constraint asset_register_imports_kind_check check (kind in ('pc', 'server', 'dbms', 'webapp'));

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
  if p_kind is null or p_kind not in ('pc', 'server', 'dbms', 'webapp') then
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
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', null,
          'reason', case when p_kind = 'webapp' then 'URL 없음' else '호스트명 없음' end);
        continue;
      end if;
      -- 웹·앱 서비스: 호스트명 자리에 URL 이 온다(정규화해 자산 이름으로 쓴다)
      if p_kind = 'webapp' then
        if private.normalize_web_url(v_host) is null then
          v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', 'URL 형식 오류');
          continue;
        end if;
        v_host := private.normalize_web_url(v_host);
      end if;
      -- Windows 컴퓨터 이름은 한글을 쓸 수 있다(종류를 정한 뒤 다시 확인)
      if p_kind <> 'webapp' and v_host !~ '^[A-Za-z0-9가-힣][A-Za-z0-9가-힣._-]{0,254}$' then
        v_skipped := v_skipped || jsonb_build_object('row', v_rownum, 'hostname', left(v_host, 60), 'reason', '호스트명 형식 오류');
        continue;
      end if;

      -- 자산 종류: PC는 고정, 서버는 운영체제 칸으로 판단(모르면 Linux)
      v_os := null;
      if p_kind = 'pc' then
        v_os := 'windows_pc';
      elsif p_kind = 'webapp' then
        v_os := 'webapp';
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
      if v_host ~ '[가-힣]' and v_os is distinct from 'windows' and v_os is distinct from 'windows_pc'
         and v_os is distinct from 'webapp' then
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
              or (p_kind = 'webapp' and v_asset.os_type <> 'webapp')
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
      case when p_kind = 'pc' then 'windows_pc'::public.os_family
           when p_kind = 'webapp' then 'webapp'::public.os_family end,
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

create or replace function public.get_audit_trail(p_tenant_id uuid, p_from timestamp with time zone, p_to timestamp with time zone, p_category text DEFAULT NULL::text, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS TABLE(occurred_at timestamp with time zone, category text, actor_name text, actor_email text, target text, detail text, ip_address text, total bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
  if not private.has_tenant_role(p_tenant_id, array['owner']::public.user_role[]) then
    raise exception '접속·작업 기록은 워크스페이스 소유자만 볼 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_from is null or p_to is null or p_to < p_from then
    raise exception '조회 기간을 확인해 주세요' using errcode = 'invalid_parameter_value';
  end if;

  return query
  with trail as (
    select a.created_at as at, a.event::text as cat, u.name::text as who, u.email::text as mail,
      coalesce(r.title, '')::text as tgt, coalesce(a.detail, '')::text as what, a.ip_address::text as ip
    from public.access_logs a
    join public.users u on u.id = a.user_id
    left join public.assessment_runs r on r.id = a.run_id
    where a.tenant_id = p_tenant_id and a.created_at between p_from and p_to
    union all
    select p.created_at, 'raw_purge', coalesce(u.name, '시스템(보존 기한 자동 파기)'), coalesce(u.email, ''),
      coalesce(r.title, ''),
      '원본 로그 ' || p.purged_log_count || '개 파기' || case when p.purged_reports then ', 보고서 포함' else '' end,
      null
    from public.purge_audit_logs p
    left join public.users u on u.id = p.actor_user_id
    left join public.assessment_runs r on r.id = p.assessment_run_id
    where p.tenant_id = p_tenant_id and p.created_at between p_from and p_to
    union all
    select o.created_at, 'item_override', u.name, u.email,
      coalesce(public.asset_display_name(s), '') || ' ' || i.item_code,
      private.item_status_label(o.previous_status) || ' → ' || private.item_status_label(o.new_status)
        || ' / 사유: ' || left(o.override_reason, 300),
      null
    from public.override_audit_logs o
    join public.users u on u.id = o.actor_user_id
    join public.inspection_item_results i on i.id = o.inspection_item_result_id
    left join public.assets s on s.id = i.asset_id
    where o.tenant_id = p_tenant_id and o.created_at between p_from and p_to
    union all
    select e.created_at, 'remediation', u.name, u.email,
      coalesce(public.asset_display_name(s), '') || ' ' || t.item_code,
      coalesce(e.detail, e.event),
      null
    from public.remediation_events e
    join public.users u on u.id = e.actor_user_id
    join public.remediation_tasks t on t.id = e.task_id
    left join public.assets s on s.id = t.asset_id
    where e.tenant_id = p_tenant_id and e.actor_user_id is not null and e.created_at between p_from and p_to
    union all
    select d.created_at, 'run_delete', u.name, u.email,
      coalesce(r.title, ''),
      '판정 ' || d.result_count || '건·결과 파일 ' || d.log_count || '개 제외, 조치 과제 '
        || d.repointed_task_count || '건 재반영, 묶음 ' || d.removed_bundle_count || '개에서 빠짐'
        || ' / 사유: ' || left(d.reason, 300),
      null
    from public.assessment_run_deletions d
    join public.users u on u.id = d.actor_user_id
    left join public.assessment_runs r on r.id = d.assessment_run_id
    where d.tenant_id = p_tenant_id and d.created_at between p_from and p_to
    union all
    select m.created_at, 'asset_merge', coalesce(u.name, '(탈퇴한 사용자)'), coalesce(u.email, ''),
      m.source_hostname || ' → ' || m.target_hostname,
      '판정 ' || m.results_moved || '건·결과 파일 ' || m.logs_moved || '개 이동, 조치 과제 '
        || m.tasks_moved || '건 이동·' || m.tasks_merged || '건 합침',
      null
    from public.asset_merges m
    left join public.users u on u.id = m.merged_by
    where m.tenant_id = p_tenant_id and m.created_at between p_from and p_to
    union all
    select ap.created_at, 'run_append', u.name, u.email,
      coalesce(r.title, ''),
      '결과 파일 ' || ap.log_count || '개(자산 ' || ap.asset_count || '대) 추가',
      null
    from public.assessment_run_appends ap
    join public.users u on u.id = ap.uploaded_by
    left join public.assessment_runs r on r.id = ap.assessment_run_id
    where ap.tenant_id = p_tenant_id and ap.created_at between p_from and p_to
    union all
    select g.created_at, 'asset_import', coalesce(u.name, '(탈퇴한 사용자)'), coalesce(u.email, ''),
      g.file_name || case when g.sheet_name <> '' then ' [' || g.sheet_name || ']' else '' end,
      case g.kind when 'pc' then 'PC' when 'server' then '서버' when 'dbms' then 'DBMS' when 'webapp' then '웹·앱' else g.kind end
        || ' 대장: 새로 ' || g.inserted || '건, 변경 ' || g.updated || '건, 그대로 ' || g.unchanged
        || '건, 건너뜀 ' || g.skipped || '건',
      null
    from public.asset_register_imports g
    left join public.users u on u.id = g.imported_by
    where g.tenant_id = p_tenant_id and g.created_at between p_from and p_to
    union all
    select c.created_at, 'config_change', u.name, u.email,
      c.target_label,
      private.config_change_detail(c.target, c.action, c.before_value, c.after_value),
      null
    from public.config_change_logs c
    join public.users u on u.id = c.actor_user_id
    where c.tenant_id = p_tenant_id and c.created_at between p_from and p_to
  )
  select t.at, t.cat, t.who, t.mail, t.tgt, t.what, t.ip, count(*) over ()
  from trail t
  where p_category is null or t.cat = p_category
  order by t.at desc
  limit least(greatest(p_limit, 1), 50000) offset greatest(p_offset, 0);
end;
$function$;
