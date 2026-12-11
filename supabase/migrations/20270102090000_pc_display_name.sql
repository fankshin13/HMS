-- PC 표시 이름: 자산번호가 있는 PC(windows_pc)는 화면·보고서·알림에 실제 컴퓨터 이름 대신 자산번호를 보인다.
-- 컴퓨터 이름에 사용자 실명이 들어간 경우가 있어서다. 실제 컴퓨터 이름(hostname)은 결과 파일·대장 매칭에만 쓰고 그대로 둔다.
-- 다른 자산 종류와 자산번호가 없는 PC 는 지금처럼 hostname 을 보인다.

create function public.asset_display_name(a public.assets)
returns text
language sql
immutable
set search_path = ''
as $$
  select case when a.os_type = 'windows_pc' and nullif(btrim(a.asset_no), '') is not null
              then btrim(a.asset_no)::text
              else a.hostname::text end;
$$;
comment on function public.asset_display_name(public.assets) is
  '화면·보고서용 자산 이름. PostgREST 계산 열로 assets(hostname:asset_display_name) 처럼 쓴다';
revoke execute on function public.asset_display_name(public.assets) from public, anon;
grant execute on function public.asset_display_name(public.assets) to authenticated, service_role;

-- remediation_task_label: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION private.remediation_task_label(p_task_id uuid)
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select public.asset_display_name(a) || coalesce(' (' || a.ip_address || ')', '') || ' / ' || t.item_code || ' ' || g.name
  from public.remediation_tasks t
  join public.assets a on a.id = t.asset_id
  join public.compliance_guidelines g on g.item_code = t.item_code
  where t.id = p_task_id;
$function$;

-- enqueue_remediation_reminders: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION private.enqueue_remediation_reminders(p_today date DEFAULT ((now() AT TIME ZONE 'Asia/Seoul'::text))::date)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_assignee record;
  v_lines text;
  v_more int;
  v_count int := 0;
begin
  for v_assignee in
    select u.id as user_id, u.tenant_id, u.email, u.name,
      array_agg(t.id) filter (where t.due_date >= p_today) as soon_ids,
      array_agg(t.id) filter (where t.due_date < p_today) as overdue_ids
    from public.remediation_tasks t
    join public.users u on u.id = t.assignee_user_id and u.tenant_id = t.tenant_id
    where t.status in ('open', 'in_progress', 'fixed_pending')
      and u.status = 'active' and u.role in ('owner', 'operator')
      and (
        (t.due_date between p_today and p_today + 3 and t.due_soon_notified_for is distinct from t.due_date)
        or (t.due_date < p_today and (t.overdue_notified_at is null or t.overdue_notified_at <= now() - interval '7 days'))
      )
    group by u.id, u.tenant_id, u.email, u.name
  loop
    -- 30건이 넘으면 앞의 30건(기한 빠른 순)만 적고 나머지는 건수로
    select string_agg(line, chr(10) order by ord) filter (where ord <= 30), greatest(count(*) - 30, 0)::int
      into v_lines, v_more
    from (
      select row_number() over (order by t.due_date, t.risk_score desc) as ord,
        '- ' || public.asset_display_name(a) || coalesce(' (' || a.ip_address || ')', '') || ' / ' || t.item_code || ' ' || g.name
          || ' / 기한 ' || t.due_date
          || case when t.due_date < p_today then ' (' || (p_today - t.due_date) || '일 초과)'
                  when t.due_date = p_today then ' (오늘까지)'
                  else ' (D-' || (t.due_date - p_today) || ')' end as line
      from public.remediation_tasks t
      join public.assets a on a.id = t.asset_id
      join public.compliance_guidelines g on g.item_code = t.item_code
      where t.id = any(coalesce(v_assignee.soon_ids, '{}') || coalesce(v_assignee.overdue_ids, '{}'))
    ) lines;

    insert into private.alert_outbox (tenant_id, kind, recipient, subject, body)
    values (
      v_assignee.tenant_id, 'remediation_due', lower(v_assignee.email),
      '[HMS 취약점 진단] 조치 기한 알림: 기한 임박 ' || coalesce(cardinality(v_assignee.soon_ids), 0)
        || '건, 기한 초과 ' || coalesce(cardinality(v_assignee.overdue_ids), 0) || '건',
      v_assignee.name || ' 님이 담당하는 조치 과제 중 기한이 다가왔거나 지난 항목입니다.' || chr(10) || chr(10)
        || v_lines
        || case when v_more > 0 then chr(10) || '외 ' || v_more || '건' else '' end || chr(10) || chr(10)
        || '확인: ' || private.app_link('/remediation?assignee=me') || chr(10)
        || '조치를 마치면 상태를 "조치 완료(확인 대기)"로 바꿔 주세요. 다음 진단에서 양호로 확인되면 완료됩니다.' || chr(10)
        || '기한 3일 전에 한 번, 기한이 지나면 일주일마다 알려 드립니다.'
    );

    update public.remediation_tasks
    set due_soon_notified_for = due_date
    where id = any(coalesce(v_assignee.soon_ids, '{}'));
    update public.remediation_tasks
    set overdue_notified_at = now()
    where id = any(coalesce(v_assignee.overdue_ids, '{}'));
    v_count := v_count + 1;
  end loop;
  return v_count;
end;
$function$;

-- bundle_assets: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.bundle_assets(p_bundle_id uuid)
 RETURNS TABLE(asset_id uuid, hostname character varying, run_id uuid, run_title character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  select distinct on (x.asset_id) x.asset_id, public.asset_display_name(a)::varchar, x.run_id, r.title
  from (
    select distinct i.asset_id, i.assessment_run_id as run_id
    from public.bundle_results(p_bundle_id) i
  ) x
  join public.assets a on a.id = x.asset_id
  join public.assessment_runs r on r.id = x.run_id
  order by x.asset_id;
$function$;

-- compare_assessment_runs: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.compare_assessment_runs(p_base_run_id uuid, p_target_run_id uuid)
 RETURNS TABLE(change text, asset_id uuid, hostname character varying, ip_address character varying, item_code character varying, item_name character varying, risk_level compliance_risk_level, base_status item_status, target_status item_status, base_score numeric, target_score numeric)
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with runs as (
    select b.tenant_id
    from public.assessment_runs b
    join public.assessment_runs t on t.id = p_target_run_id and t.tenant_id = b.tenant_id
    where b.id = p_base_run_id and b.id <> t.id
  ),
  base as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score
    from public.inspection_item_results i
    where i.assessment_run_id = p_base_run_id and exists (select 1 from runs)
  ),
  target as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score
    from public.inspection_item_results i
    where i.assessment_run_id = p_target_run_id and exists (select 1 from runs)
  ),
  paired as (
    select coalesce(t.asset_id, b.asset_id) as asset_id,
      coalesce(t.item_code, b.item_code) as item_code,
      b.final_status as base_status, t.final_status as target_status,
      b.calculated_risk_score as base_score, t.calculated_risk_score as target_score,
      case
        when b.final_status = 'vulnerable' and t.final_status = 'vulnerable' then 'still_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'good' then 'improved'
        when b.final_status in ('good', 'na') and t.final_status = 'vulnerable' then 'regressed'
        when b.asset_id is null and t.final_status = 'vulnerable' then 'new_vulnerable'
        when b.final_status = 'vulnerable' and (t.asset_id is null or t.final_status = 'na') then 'not_assessed'
      end as change
    from base b
    full join target t on t.asset_id = b.asset_id and t.item_code = b.item_code
  )
  select p.change, p.asset_id, public.asset_display_name(a)::varchar, a.ip_address, p.item_code, g.name, g.risk_level,
    p.base_status, p.target_status, p.base_score, p.target_score
  from paired p
  join public.assets a on a.id = p.asset_id
  join public.compliance_guidelines g on g.item_code = p.item_code
  where p.change is not null
  order by
    case p.change when 'regressed' then 1 when 'new_vulnerable' then 2 when 'still_vulnerable' then 3
                  when 'improved' then 4 else 5 end,
    coalesce(p.target_score, p.base_score) desc, public.asset_display_name(a), p.item_code;
$function$;

-- compare_bundle: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.compare_bundle(p_bundle_id uuid)
 RETURNS TABLE(change text, asset_id uuid, hostname character varying, ip_address character varying, item_code character varying, item_name character varying, risk_level compliance_risk_level, base_status item_status, target_status item_status, base_score numeric, target_score numeric, base_run_id uuid, base_run_title character varying, base_run_created_at timestamp with time zone)
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with target as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, i.assessment_run_id,
      r.created_at as run_created_at, i.tenant_id
    from public.bundle_results(p_bundle_id) i
    join public.assessment_runs r on r.id = i.assessment_run_id
  ),
  target_assets as (
    select distinct asset_id, assessment_run_id, run_created_at, tenant_id from target
  ),
  base_runs as (
    select ta.asset_id,
      (select b.id from public.assessment_runs b
       where b.tenant_id = ta.tenant_id and b.status = 'completed' and b.created_at < ta.run_created_at
         and b.deleted_at is null
         and exists (select 1 from public.inspection_item_results bi
                     where bi.assessment_run_id = b.id and bi.asset_id = ta.asset_id)
       order by b.created_at desc, b.id desc limit 1) as base_run_id
    from target_assets ta
  ),
  base as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, i.assessment_run_id
    from base_runs br
    join public.inspection_item_results i on i.assessment_run_id = br.base_run_id and i.asset_id = br.asset_id
  ),
  paired as (
    select t.asset_id, t.item_code,
      b.final_status as base_status, t.final_status as target_status,
      b.calculated_risk_score as base_score, t.calculated_risk_score as target_score,
      br.base_run_id,
      case
        when b.final_status = 'vulnerable' and t.final_status = 'vulnerable' then 'still_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'good' then 'improved'
        when b.final_status in ('good', 'na') and t.final_status = 'vulnerable' then 'regressed'
        when b.asset_id is null and t.final_status = 'vulnerable' then 'new_vulnerable'
        when b.final_status = 'vulnerable' and t.final_status = 'na' then 'not_assessed'
      end as change
    from target t
    join base_runs br on br.asset_id = t.asset_id
    left join base b on b.asset_id = t.asset_id and b.item_code = t.item_code
    union all
    -- 직전에는 취약이었는데 이번 차수에 항목 결과가 없는 경우
    select b.asset_id, b.item_code, b.final_status, null, b.calculated_risk_score, null,
      b.assessment_run_id, 'not_assessed'
    from base b
    where b.final_status = 'vulnerable'
      and not exists (select 1 from target t where t.asset_id = b.asset_id and t.item_code = b.item_code)
  )
  select p.change, p.asset_id, public.asset_display_name(a)::varchar, a.ip_address, p.item_code, g.name, g.risk_level,
    p.base_status, p.target_status, p.base_score, p.target_score,
    p.base_run_id, br.title, br.created_at
  from paired p
  join public.assets a on a.id = p.asset_id
  join public.compliance_guidelines g on g.item_code = p.item_code
  left join public.assessment_runs br on br.id = p.base_run_id
  where p.change is not null
  order by
    case p.change when 'regressed' then 1 when 'new_vulnerable' then 2 when 'still_vulnerable' then 3
                  when 'improved' then 4 else 5 end,
    coalesce(p.target_score, p.base_score) desc, public.asset_display_name(a), p.item_code;
$function$;

-- get_assessment_schedule: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.get_assessment_schedule(p_tenant_id uuid, p_today date DEFAULT NULL::date)
 RETURNS TABLE(asset_id uuid, hostname character varying, ip_address character varying, importance integer, interval_months integer, interval_source text, last_assessed_on date, next_due_on date, days_left integer, schedule_status text)
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with today as (
    select coalesce(p_today, (now() at time zone 'Asia/Seoul')::date) as d
  ), policy as (
    select coalesce(p.high_min_importance, 7) as high_min, coalesce(p.low_max_importance, 4) as low_max,
      coalesce(p.high_months, 3) as high_m, coalesce(p.medium_months, 6) as medium_m,
      coalesce(p.low_months, 12) as low_m
    from (select 1) one
    left join public.assessment_schedule_policies p on p.tenant_id = p_tenant_id
  ), base as (
    select a.id, public.asset_display_name(a)::varchar as hostname, a.ip_address, a.schedule_excluded,
      (a.confidentiality_score + a.integrity_score + a.availability_score) as imp,
      a.schedule_interval_months,
      (a.last_assessed_at at time zone 'Asia/Seoul')::date as last_on
    from public.assets a
    where a.tenant_id = p_tenant_id
  ), calc as (
    select b.*,
      coalesce(b.schedule_interval_months::int,
        case when b.imp >= p.high_min then p.high_m when b.imp <= p.low_max then p.low_m else p.medium_m end)
        as months,
      case when b.schedule_interval_months is not null then 'override'
           when b.imp >= p.high_min then 'high' when b.imp <= p.low_max then 'low' else 'medium' end as source
    from base b cross join policy p
  )
  select c.id, c.hostname, c.ip_address, c.imp, c.months, c.source, c.last_on,
    (c.last_on + make_interval(months => c.months))::date as next_on,
    ((c.last_on + make_interval(months => c.months))::date - t.d)::int as days_left,
    case when c.schedule_excluded then 'excluded'
         when c.last_on is null then 'never'
         when (c.last_on + make_interval(months => c.months))::date < t.d then 'overdue'
         when (c.last_on + make_interval(months => c.months))::date
              < (date_trunc('month', t.d) + interval '1 month')::date then 'this_month'
         else 'upcoming' end
  from calc c cross join today t
  order by
    case when c.schedule_excluded then 4 when c.last_on is null then 0 else 1 end,
    (c.last_on + make_interval(months => c.months))::date nulls first, c.hostname;
$function$;

-- get_asset_overview: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.get_asset_overview(p_tenant_id uuid)
 RETURNS TABLE(asset_id uuid, hostname character varying, ip_address character varying, label character varying, tags text[], os_type os_family, os_version character varying, confidentiality_score integer, integrity_score integer, availability_score integer, last_assessed_at timestamp with time zone, latest_run_id uuid, latest_run_title character varying, checks integer, vulnerable integer, critical integer, max_risk_score numeric, asset_no character varying, department character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with policy as (
    select coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical
  )
  select
    a.id, public.asset_display_name(a)::varchar, a.ip_address, a.label, a.tags, a.os_type, a.os_version,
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
  order by coalesce(stats.max_score, 0) desc, public.asset_display_name(a);
$function$;

-- get_audit_trail: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.get_audit_trail(p_tenant_id uuid, p_from timestamp with time zone, p_to timestamp with time zone, p_category text DEFAULT NULL::text, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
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
      case g.kind when 'pc' then 'PC' when 'server' then '서버' when 'dbms' then 'DBMS' else g.kind end
        || ' 대장: 새로 ' || g.inserted || '건, 변경 ' || g.updated || '건, 그대로 ' || g.unchanged
        || '건, 건너뜀 ' || g.skipped || '건',
      null
    from public.asset_register_imports g
    left join public.users u on u.id = g.imported_by
    where g.tenant_id = p_tenant_id and g.created_at between p_from and p_to
  )
  select t.at, t.cat, t.who, t.mail, t.tgt, t.what, t.ip, count(*) over ()
  from trail t
  where p_category is null or t.cat = p_category
  order by t.at desc
  limit least(greatest(p_limit, 1), 50000) offset greatest(p_offset, 0);
end;
$function$;

-- get_dashboard_summary: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.get_dashboard_summary(p_tenant_id uuid)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with policy as (
    select
      coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical,
      coalesce((select p.warning_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 8) as warning
  ),
  completed as (
    select r.id, r.title, r.created_at, r.completed_at, r.total_assets
    from public.assessment_runs r
    where r.tenant_id = p_tenant_id and r.status = 'completed'
  ),
  latest as (select * from completed order by created_at desc limit 1),
  latest_items as (
    select i.*, g.category
    from public.inspection_item_results i
    join latest l on l.id = i.assessment_run_id
    join public.compliance_guidelines g on g.item_code = i.item_code
  )
  select jsonb_build_object(
    'asset_count', (select count(*) from public.assets a where a.tenant_id = p_tenant_id),
    'run_count', (select count(*) from public.assessment_runs r where r.tenant_id = p_tenant_id),
    'in_progress_count', (
      select count(*) from public.assessment_runs r
      where r.tenant_id = p_tenant_id and r.status in ('queued', 'parsing', 'scoring')
    ),
    'critical_threshold', (select critical from policy),
    'warning_threshold', (select warning from policy),
    'latest', (
      select jsonb_build_object(
        'id', l.id, 'title', l.title, 'created_at', l.created_at, 'total_assets', l.total_assets,
        'checks', (select count(*) from latest_items),
        'good', (select count(*) from latest_items where final_status = 'good'),
        'vulnerable', (select count(*) from latest_items where final_status = 'vulnerable'),
        'na', (select count(*) from latest_items where final_status = 'na'),
        'critical', (select count(*) from latest_items, policy where final_status = 'vulnerable' and calculated_risk_score >= policy.critical),
        'warning', (select count(*) from latest_items, policy where final_status = 'vulnerable' and calculated_risk_score >= policy.warning and calculated_risk_score < policy.critical),
        'caution', (select count(*) from latest_items, policy where final_status = 'vulnerable' and calculated_risk_score < policy.warning)
      )
      from latest l
    ),
    'trend', coalesce((
      select jsonb_agg(t order by t.created_at)
      from (
        select c.id, c.title, c.created_at,
          (select count(*) from public.inspection_item_results i where i.assessment_run_id = c.id and i.final_status = 'good') as good,
          (select count(*) from public.inspection_item_results i where i.assessment_run_id = c.id and i.final_status = 'vulnerable') as vulnerable
        from completed c
        order by c.created_at desc
        limit 8
      ) t
    ), '[]'::jsonb),
    'top_assets', coalesce((
      select jsonb_agg(t order by t.score_sum desc, t.hostname)
      from (
        select a.id as asset_id, public.asset_display_name(a) as hostname,
          count(*) filter (where li.final_status = 'vulnerable') as vulnerable,
          count(*) filter (where li.final_status = 'vulnerable' and li.calculated_risk_score >= (select critical from policy)) as critical,
          sum(li.calculated_risk_score) as score_sum
        from latest_items li
        join public.assets a on a.id = li.asset_id
        group by a.id
        having count(*) filter (where li.final_status = 'vulnerable') > 0
        order by sum(li.calculated_risk_score) desc, public.asset_display_name(a)
        limit 5
      ) t
    ), '[]'::jsonb),
    'categories', coalesce((
      select jsonb_agg(t order by t.category)
      from (
        select li.category::text as category,
          count(*) as checks,
          count(*) filter (where li.final_status = 'vulnerable') as vulnerable,
          count(*) filter (where li.final_status = 'good') as good
        from latest_items li
        group by li.category
      ) t
    ), '[]'::jsonb)
  );
$function$;

-- get_pc_overview: 이름 표시만 바꾼다(그 밖은 그대로)
CREATE OR REPLACE FUNCTION public.get_pc_overview(p_tenant_id uuid, p_since timestamp with time zone, p_department text DEFAULT NULL::text, p_item text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  with policy as (
    select coalesce(
      (select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15
    ) as critical
  ),
  pcs as (
    select a.id, public.asset_display_name(a)::varchar as hostname, a.label, a.department, a.asset_no, a.registered_at
    from public.assets a
    where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc'
      and (p_department is null or coalesce(a.department, '') = p_department)
  ),
  latest as (
    select p.id as asset_id, r.id as run_id, r.created_at as assessed_at
    from pcs p
    cross join lateral (
      select r.id, r.created_at
      from public.assessment_runs r
      where r.tenant_id = p_tenant_id and r.status = 'completed' and r.created_at >= p_since
        and exists (
          select 1 from public.inspection_item_results i
          where i.assessment_run_id = r.id and i.asset_id = p.id
        )
      order by r.created_at desc
      limit 1
    ) r
  ),
  res as (
    select i.asset_id, i.item_code, i.final_status, i.calculated_risk_score, l.run_id, l.assessed_at
    from latest l
    join public.inspection_item_results i on i.assessment_run_id = l.run_id and i.asset_id = l.asset_id
  ),
  per_pc as (
    select p.id, p.hostname, p.label, p.department, p.asset_no, p.registered_at,
      l.run_id, l.assessed_at,
      count(r.item_code) filter (where r.final_status = 'vulnerable')::int as vulnerable,
      count(r.item_code) filter (where r.final_status = 'good')::int as good,
      count(r.item_code) filter (
        where r.final_status = 'vulnerable' and r.calculated_risk_score >= (select critical from policy)
      )::int as critical,
      coalesce(max(r.calculated_risk_score), 0) as max_score
    from pcs p
    left join latest l on l.asset_id = p.id
    left join res r on r.asset_id = p.id
    group by p.id, p.hostname, p.label, p.department, p.asset_no, p.registered_at, l.run_id, l.assessed_at
  )
  select jsonb_build_object(
    'summary', (
      select jsonb_build_object(
        'pcs', count(*),
        'registered', count(*) filter (where registered_at is not null),
        'assessed', count(*) filter (where run_id is not null),
        'missing', count(*) filter (where registered_at is not null and run_id is null),
        'vulnerable_pcs', count(*) filter (where vulnerable > 0),
        'good_items', coalesce(sum(good), 0),
        'vulnerable_items', coalesce(sum(vulnerable), 0)
      )
      from per_pc
    ),
    'departments', coalesce((
      select jsonb_agg(d order by d ->> 'department')
      from (
        select jsonb_build_object(
          'department', coalesce(department, ''),
          'pcs', count(*),
          'assessed', count(*) filter (where run_id is not null),
          'missing', count(*) filter (where registered_at is not null and run_id is null),
          'vulnerable_pcs', count(*) filter (where vulnerable > 0),
          'good_items', coalesce(sum(good), 0),
          'vulnerable_items', coalesce(sum(vulnerable), 0)
        ) as d
        from per_pc
        group by coalesce(department, '')
      ) x
    ), '[]'::jsonb),
    'items', coalesce((
      select jsonb_agg(jsonb_build_object(
        'item_code', g.item_code,
        'name', g.name,
        'risk_level', g.risk_level,
        'vulnerable', coalesce(c.vulnerable, 0),
        'good', coalesce(c.good, 0),
        'na', coalesce(c.na, 0)
      ) order by g.item_code)
      from public.compliance_guidelines g
      left join (
        select item_code,
          count(*) filter (where final_status = 'vulnerable')::int as vulnerable,
          count(*) filter (where final_status = 'good')::int as good,
          count(*) filter (where final_status = 'na')::int as na
        from res
        group by item_code
      ) c on c.item_code = g.item_code
      where g.item_code like 'PC-%'
    ), '[]'::jsonb),
    'top', coalesce((
      select jsonb_agg(t order by (t ->> 'vulnerable')::int desc, (t ->> 'max_score')::numeric desc, t ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', id, 'hostname', hostname, 'label', label, 'department', department,
          'run_id', run_id, 'vulnerable', vulnerable, 'critical', critical, 'max_score', max_score
        ) as t
        from per_pc
        where vulnerable > 0
        order by vulnerable desc, max_score desc, hostname
        limit 20
      ) x
    ), '[]'::jsonb),
    'missing', coalesce((
      select jsonb_agg(m order by m ->> 'department', m ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', p.id, 'hostname', p.hostname, 'department', p.department, 'asset_no', p.asset_no,
          'user_name', c.user_name
        ) as m
        from per_pc p
        left join public.asset_contacts c on c.asset_id = p.id
        where p.registered_at is not null and p.run_id is null
        order by p.department, p.hostname
        limit 500
      ) x
    ), '[]'::jsonb),
    'item_assets', case when p_item is null then '[]'::jsonb else coalesce((
      select jsonb_agg(v order by v ->> 'department', v ->> 'hostname')
      from (
        select jsonb_build_object(
          'asset_id', p.id, 'hostname', p.hostname, 'label', p.label, 'department', p.department,
          'run_id', r.run_id, 'risk_score', r.calculated_risk_score
        ) as v
        from res r
        join pcs p on p.id = r.asset_id
        where r.item_code = p_item and r.final_status = 'vulnerable'
        limit 1000
      ) x
    ), '[]'::jsonb) end,
    'department_names', coalesce((
      select jsonb_agg(distinct coalesce(a.department, ''))
      from public.assets a
      where a.tenant_id = p_tenant_id and a.os_type = 'windows_pc'
    ), '[]'::jsonb)
  );
$function$;
