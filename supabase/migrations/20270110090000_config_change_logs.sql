-- 위험 점수·진단 일정에 영향을 주는 설정 변경의 전·후 값을 남긴다(ISMS-P 2.9.4 로그 관리).
-- 대상: 위험도 정책, 진단 주기 정책, 자산 중요도(기밀성·무결성·가용성), 인가 메신저 추가·삭제.
-- 기록은 추가만 가능하고 수정·삭제·비우기는 막는다(다른 감사 기록과 같은 트리거).
-- 값이 그대로면 남기지 않는다. 정책을 처음 저장할 때 '전' 값은 기본값이다.
-- 소유자 화면 '접속·작업 기록'에 '정책·설정 변경'(config_change)으로 함께 보인다.

create table public.config_change_logs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  actor_user_id uuid not null,
  target text not null check (target in ('risk_policy', 'schedule_policy', 'asset_importance', 'authorized_messenger')),
  action text not null check (action in ('update', 'add', 'remove')),
  target_id uuid,
  target_label text not null default '' check (char_length(target_label) <= 300),
  before_value jsonb,
  after_value jsonb,
  created_at timestamptz not null default clock_timestamp(),
  constraint config_change_logs_actor_fk foreign key (actor_user_id, tenant_id)
    references public.users (id, tenant_id)
);
create index config_change_logs_tenant_time_idx on public.config_change_logs (tenant_id, created_at desc);
create index config_change_logs_actor_idx on public.config_change_logs (actor_user_id, tenant_id);
create trigger config_change_logs_no_update_delete
  before update or delete on public.config_change_logs
  for each row execute function private.reject_audit_log_mutation();
create trigger config_change_logs_no_truncate
  before truncate on public.config_change_logs
  for each statement execute function private.reject_audit_log_mutation();

alter table public.config_change_logs enable row level security;
revoke all on table public.config_change_logs from public, anon, authenticated, service_role;
grant select on public.config_change_logs to authenticated;
create policy config_change_logs_select_owner on public.config_change_logs
  for select to authenticated
  using ((select private.has_tenant_role(tenant_id, array['owner']::public.user_role[])));

-- 기록 한 줄을 남긴다(값이 같으면 남기지 않음). 함수 안에서만 부른다.
create function private.log_config_change(
  p_tenant_id uuid, p_actor uuid, p_target text, p_action text,
  p_target_id uuid, p_target_label text, p_before jsonb, p_after jsonb
) returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.config_change_logs (tenant_id, actor_user_id, target, action, target_id, target_label,
    before_value, after_value)
  select p_tenant_id, p_actor, p_target, p_action, p_target_id, left(coalesce(p_target_label, ''), 300),
    p_before, p_after
  where p_before is distinct from p_after;
$$;
revoke all on function private.log_config_change(uuid, uuid, text, text, uuid, text, jsonb, jsonb) from public;

-- 화면 표시용 문장: 바뀐 값만 "이름 전→후" 로 나열한다.
create function private.config_change_detail(p_target text, p_action text, p_before jsonb, p_after jsonb)
returns text
language sql
immutable
set search_path = ''
as $$
  select case
    when p_action = 'add' then '추가: ' || coalesce(p_after ->> 'name', '')
    when p_action = 'remove' then '삭제: ' || coalesce(p_before ->> 'name', '')
    else coalesce((
      select string_agg(f.label || ' ' || coalesce(p_before ->> f.key, '-') || '→' || coalesce(p_after ->> f.key, '-'),
                        ', ' order by f.ord)
      from (values
        ('risk_policy', 'confidentiality_weight', '기밀성 가중치', 1),
        ('risk_policy', 'integrity_weight', '무결성 가중치', 2),
        ('risk_policy', 'availability_weight', '가용성 가중치', 3),
        ('risk_policy', 'critical_threshold', '긴급 기준', 4),
        ('risk_policy', 'warning_threshold', '경고 기준', 5),
        ('schedule_policy', 'high_min_importance', '높음 하한', 1),
        ('schedule_policy', 'low_max_importance', '낮음 상한', 2),
        ('schedule_policy', 'high_months', '높음 주기(개월)', 3),
        ('schedule_policy', 'medium_months', '보통 주기(개월)', 4),
        ('schedule_policy', 'low_months', '낮음 주기(개월)', 5),
        ('asset_importance', 'confidentiality_score', '기밀성', 1),
        ('asset_importance', 'integrity_score', '무결성', 2),
        ('asset_importance', 'availability_score', '가용성', 3)
      ) as f (target, key, label, ord)
      where f.target = p_target and (p_before -> f.key) is distinct from (p_after -> f.key)
    ), '')
  end;
$$;
revoke all on function private.config_change_detail(text, text, jsonb, jsonb) from public;

create or replace function public.save_risk_policy(p_tenant_id uuid, p_confidentiality_weight numeric, p_integrity_weight numeric, p_availability_weight numeric, p_critical_threshold integer, p_warning_threshold integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_count int;
  v_actor uuid;
  v_before jsonb;
  v_after jsonb;
begin
  if (select auth.uid()) is null
     or not private.has_tenant_role(p_tenant_id, array['owner']::public.user_role[]) then
    raise exception '위험도 정책을 변경할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if coalesce(p_confidentiality_weight, 0) not between 0.50 and 3.00
     or coalesce(p_integrity_weight, 0) not between 0.50 and 3.00
     or coalesce(p_availability_weight, 0) not between 0.50 and 3.00 then
    raise exception '가중치는 0.50~3.00 이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if p_warning_threshold is null or p_critical_threshold is null
     or p_warning_threshold < 1 or p_critical_threshold <= p_warning_threshold or p_critical_threshold > 81 then
    raise exception '등급 기준은 1 ≤ 경고 < 긴급 ≤ 81 이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select u.id into v_actor from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  select coalesce(
    (select jsonb_build_object('confidentiality_weight', p.confidentiality_weight, 'integrity_weight', p.integrity_weight,
       'availability_weight', p.availability_weight, 'critical_threshold', p.critical_threshold,
       'warning_threshold', p.warning_threshold)
     from public.risk_scoring_policies p where p.tenant_id = p_tenant_id for update),
    jsonb_build_object('confidentiality_weight', 1.00, 'integrity_weight', 1.00, 'availability_weight', 1.00,
      'critical_threshold', 15, 'warning_threshold', 8))
  into v_before;

  insert into public.risk_scoring_policies (
    tenant_id, confidentiality_weight, integrity_weight, availability_weight, critical_threshold, warning_threshold
  ) values (
    p_tenant_id, round(p_confidentiality_weight, 2), round(p_integrity_weight, 2), round(p_availability_weight, 2),
    p_critical_threshold, p_warning_threshold
  )
  on conflict (tenant_id) do update
  set confidentiality_weight = excluded.confidentiality_weight,
      integrity_weight = excluded.integrity_weight,
      availability_weight = excluded.availability_weight,
      critical_threshold = excluded.critical_threshold,
      warning_threshold = excluded.warning_threshold
  returning jsonb_build_object('confidentiality_weight', confidentiality_weight, 'integrity_weight', integrity_weight,
    'availability_weight', availability_weight, 'critical_threshold', critical_threshold,
    'warning_threshold', warning_threshold)
  into v_after;
  perform private.log_config_change(p_tenant_id, v_actor, 'risk_policy', 'update', null, '위험도 정책',
    v_before, v_after);

  v_count := private.recalculate_risk_scores(p_tenant_id, null);
  return jsonb_build_object('tenant_id', p_tenant_id, 'recalculated_items', v_count);
end;
$function$;

create or replace function public.save_schedule_policy(p_tenant_id uuid, p_high_min_importance integer, p_low_max_importance integer, p_high_months integer, p_medium_months integer, p_low_months integer)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_user uuid;
  v_before jsonb;
  v_after jsonb;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '진단 주기는 워크스페이스 소유자만 바꿀 수 있습니다' using errcode = 'insufficient_privilege';
  end if;
  if p_high_min_importance is null or p_low_max_importance is null
     or p_high_min_importance not between 4 and 9 or p_low_max_importance not between 3 and 8
     or p_low_max_importance >= p_high_min_importance then
    raise exception '중요도 구간은 3 ≤ 낮음 상한 < 높음 하한 ≤ 9 이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  if coalesce(p_high_months, 0) not between 1 and 24 or coalesce(p_medium_months, 0) not between 1 and 24
     or coalesce(p_low_months, 0) not between 1 and 24 then
    raise exception '주기는 1~24개월이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;
  select coalesce(
    (select jsonb_build_object('high_min_importance', p.high_min_importance, 'low_max_importance', p.low_max_importance,
       'high_months', p.high_months, 'medium_months', p.medium_months, 'low_months', p.low_months)
     from public.assessment_schedule_policies p where p.tenant_id = p_tenant_id for update),
    jsonb_build_object('high_min_importance', 7, 'low_max_importance', 4, 'high_months', 3, 'medium_months', 6,
      'low_months', 12))
  into v_before;
  insert into public.assessment_schedule_policies (tenant_id, high_min_importance, low_max_importance,
    high_months, medium_months, low_months, updated_by, updated_at)
  values (p_tenant_id, p_high_min_importance, p_low_max_importance, p_high_months, p_medium_months,
    p_low_months, v_user, now())
  on conflict (tenant_id) do update
    set high_min_importance = excluded.high_min_importance, low_max_importance = excluded.low_max_importance,
        high_months = excluded.high_months, medium_months = excluded.medium_months,
        low_months = excluded.low_months, updated_by = excluded.updated_by, updated_at = excluded.updated_at
  returning jsonb_build_object('high_min_importance', high_min_importance, 'low_max_importance', low_max_importance,
    'high_months', high_months, 'medium_months', medium_months, 'low_months', low_months)
  into v_after;
  perform private.log_config_change(p_tenant_id, v_user, 'schedule_policy', 'update', null, '진단 주기 정책',
    v_before, v_after);
end;
$function$;

create or replace function public.update_asset_importance(p_asset_id uuid, p_confidentiality integer, p_integrity integer, p_availability integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_asset public.assets%rowtype;
  v_count int;
  v_actor uuid;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select a.* into v_asset from public.assets a where a.id = p_asset_id for update;
  if v_asset.id is null
     or not private.has_tenant_role(v_asset.tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '자산이 없거나 중요도를 변경할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if coalesce(p_confidentiality, 0) not between 1 and 3
     or coalesce(p_integrity, 0) not between 1 and 3
     or coalesce(p_availability, 0) not between 1 and 3 then
    raise exception '기밀성·무결성·가용성은 1~3점이어야 합니다' using errcode = 'invalid_parameter_value';
  end if;

  select u.id into v_actor from public.users u
  where u.tenant_id = v_asset.tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  perform private.log_config_change(v_asset.tenant_id, v_actor, 'asset_importance', 'update', v_asset.id,
    public.asset_display_name(v_asset),
    jsonb_build_object('confidentiality_score', v_asset.confidentiality_score,
      'integrity_score', v_asset.integrity_score, 'availability_score', v_asset.availability_score),
    jsonb_build_object('confidentiality_score', p_confidentiality,
      'integrity_score', p_integrity, 'availability_score', p_availability));

  update public.assets
  set confidentiality_score = p_confidentiality, integrity_score = p_integrity, availability_score = p_availability
  where id = p_asset_id;
  v_count := private.recalculate_risk_scores(v_asset.tenant_id, p_asset_id);

  return jsonb_build_object(
    'asset_id', p_asset_id,
    'confidentiality_score', p_confidentiality,
    'integrity_score', p_integrity,
    'availability_score', p_availability,
    'recalculated_items', v_count
  );
end;
$function$;

create or replace function public.add_authorized_messenger(p_tenant_id uuid, p_name text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
  perform private.log_config_change(p_tenant_id, v_user, 'authorized_messenger', 'add', v_id, v_name,
    null, jsonb_build_object('name', v_name));
  return v_id;
end;
$function$;

create or replace function public.remove_authorized_messenger(p_tenant_id uuid, p_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_user uuid;
  v_name text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception '인가 메신저를 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  delete from public.authorized_messengers m where m.tenant_id = p_tenant_id and m.id = p_id
  returning m.name into v_name;
  if v_name is not null then
    perform private.log_config_change(p_tenant_id, v_user, 'authorized_messenger', 'remove', p_id, v_name,
      jsonb_build_object('name', v_name), null);
  end if;
end;
$function$;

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
      case g.kind when 'pc' then 'PC' when 'server' then '서버' when 'dbms' then 'DBMS' else g.kind end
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
