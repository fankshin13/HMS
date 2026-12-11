-- 감사 기록 확장: 진단 차수 삭제·자산 합치기·추가 업로드·자산 대장 가져오기를 통합 조회에 넣고,
-- 진단 목록에서 삭제된 차수를 볼 수 있게 한다(구성원 누구나 조회).

-- ---------------------------------------------------------------------------
-- 통합 조회(소유자 전용). 기존 4가지 출처에 4가지를 더한다(서명·반환형은 그대로).
-- 추가 종류: run_delete | asset_merge | run_append | asset_import
-- ---------------------------------------------------------------------------
create or replace function public.get_audit_trail(
  p_tenant_id uuid,
  p_from timestamptz,
  p_to timestamptz,
  p_category text default null,
  p_limit int default 50,
  p_offset int default 0
)
returns table (
  occurred_at timestamptz,
  category text,
  actor_name text,
  actor_email text,
  target text,
  detail text,
  ip_address text,
  total bigint
)
language plpgsql
stable
security definer
set search_path = ''
as $$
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
      coalesce(s.hostname, '') || ' ' || i.item_code,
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
      coalesce(s.hostname, '') || ' ' || t.item_code,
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
$$;

revoke execute on function public.get_audit_trail(uuid, timestamptz, timestamptz, text, int, int)
  from public, anon, authenticated, service_role;
grant execute on function public.get_audit_trail(uuid, timestamptz, timestamptz, text, int, int) to authenticated;

-- ---------------------------------------------------------------------------
-- 삭제된 진단 차수 목록. 삭제된 차수는 RLS 로 가려지므로 security definer 로 제목을 함께 돌려준다.
-- 구성원(소유자·운영자·조회자) 누구나 볼 수 있다. 최신 삭제순.
-- ---------------------------------------------------------------------------
create function public.list_deleted_runs(p_tenant_id uuid, p_limit int default 50, p_offset int default 0)
returns table (
  run_id uuid,
  title text,
  run_created_at timestamptz,
  deleted_at timestamptz,
  deleted_by_name text,
  reason text,
  result_count integer,
  log_count integer,
  repointed_task_count integer,
  removed_bundle_count integer,
  total bigint
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not private.is_tenant_member(p_tenant_id) then
    raise exception '워크스페이스 구성원만 볼 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  return query
  select r.id, r.title::text, r.created_at, d.created_at, u.name::text, d.reason::text,
    d.result_count, d.log_count, d.repointed_task_count, d.removed_bundle_count, count(*) over ()
  from public.assessment_run_deletions d
  join public.assessment_runs r on r.id = d.assessment_run_id
  join public.users u on u.id = d.actor_user_id
  where d.tenant_id = p_tenant_id
  order by d.created_at desc
  limit least(greatest(p_limit, 1), 500) offset greatest(p_offset, 0);
end;
$$;
revoke execute on function public.list_deleted_runs(uuid, int, int) from public, anon, authenticated, service_role;
grant execute on function public.list_deleted_runs(uuid, int, int) to authenticated;
