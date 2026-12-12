-- 웹 점검: Burp Suite·OWASP ZAP 결과(XML)로 판정 초안 채우기.
--   파일은 브라우저에서 읽어 항목(WA-01~21)·URL 별로 묶은 결과만 보낸다(원본 파일은 저장하지 않는다).
--   가져온 항목은 '취약' 초안 + 발견 내용으로 채우되 judged_at 은 비워 둔다(= 도구 초안, 확인 필요).
--   사람이 판정을 저장(save_web_finding)해야 판정한 것이 되고, 그 전에는 점검을 완료할 수 없다.
--   이미 사람이 판정한 항목은 건드리지 않는다. 도구가 찾지 못한 항목은 미점검으로 남는다(미탐지 ≠ 양호).

-- 발견 내용의 출처 도구(빈 배열 = 사람이 직접 입력)
alter table public.web_findings
  add column tool_names text[] not null default '{}'
    check (tool_names <@ array['burp', 'zap']::text[]);

-- 가져오기 이력(추가만, 수정 불가)
create table public.web_tool_imports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  assessment_run_id uuid not null,
  imported_by uuid,
  tool text not null check (tool in ('burp', 'zap')),
  tool_version varchar(100) not null default '',
  file_name varchar(255) not null,
  file_sha256 char(64) not null check (file_sha256 ~ '^[0-9a-f]{64}$'),
  issues_total int not null check (issues_total >= 0),
  issues_mapped int not null check (issues_mapped >= 0),
  issues_unmapped int not null check (issues_unmapped >= 0),
  issues_out_of_scope int not null check (issues_out_of_scope >= 0),
  issues_filtered int not null check (issues_filtered >= 0),
  items_drafted int not null check (items_drafted >= 0),
  items_skipped_judged int not null check (items_skipped_judged >= 0),
  created_at timestamptz not null default now(),
  constraint web_tool_imports_run_fk foreign key (assessment_run_id, tenant_id)
    references public.assessment_runs (id, tenant_id) on delete cascade,
  constraint web_tool_imports_user_fk foreign key (imported_by, tenant_id) references public.users (id, tenant_id)
);
create index web_tool_imports_run_idx on public.web_tool_imports (assessment_run_id, tenant_id, created_at desc);
create index web_tool_imports_tenant_idx on public.web_tool_imports (tenant_id);
create index web_tool_imports_user_idx on public.web_tool_imports (imported_by, tenant_id);

alter table public.web_tool_imports enable row level security;
revoke all on table public.web_tool_imports from public, anon, authenticated, service_role;
grant select on public.web_tool_imports to authenticated;
create policy web_tool_imports_select_member on public.web_tool_imports
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

create function private.reject_web_tool_import_mutation() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'web_tool_imports is append-only: % is not allowed', tg_op
    using errcode = 'insufficient_privilege';
end;
$$;
revoke execute on function private.reject_web_tool_import_mutation() from public, anon, authenticated;

create trigger web_tool_imports_append_only
  before update on public.web_tool_imports
  for each row execute function private.reject_web_tool_import_mutation();

-- 줄 단위 합치기: 기존 줄 뒤에 새 줄을 겹치지 않게 붙이고, p_max 자를 넘으면 그 줄부터 버린다.
create function private.web_merge_lines(p_old text, p_new text[], p_max int)
returns text
language plpgsql
immutable
set search_path = ''
as $$
declare
  v_lines text[] := '{}';
  v_line text;
  v_out text := '';
begin
  foreach v_line in array coalesce(string_to_array(coalesce(p_old, ''), E'\n'), '{}') || coalesce(p_new, '{}') loop
    v_line := btrim(regexp_replace(coalesce(v_line, ''), '[\r\n\t]+', ' ', 'g'));
    continue when v_line = '' or v_line = any (v_lines);
    exit when char_length(v_out) + char_length(v_line) + (case when v_out = '' then 0 else 1 end) > p_max;
    v_lines := v_lines || v_line;
    v_out := case when v_out = '' then v_line else v_out || E'\n' || v_line end;
  end loop;
  return v_out;
end;
$$;
revoke all on function private.web_merge_lines(text, text[], int) from public, anon, authenticated;

-- 문자열 배열(jsonb) 검증: 배열이고, 항목은 문자열·최대 p_len 자, 최대 p_count 개
create function private.web_text_array(p_value jsonb, p_count int, p_len int)
returns text[]
language plpgsql
immutable
set search_path = ''
as $$
declare
  v_out text[] := '{}';
  v_item jsonb;
begin
  if p_value is null or p_value = 'null'::jsonb then
    return v_out;
  end if;
  if jsonb_typeof(p_value) <> 'array' or jsonb_array_length(p_value) > p_count then
    raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  for v_item in select value from jsonb_array_elements(p_value) loop
    if jsonb_typeof(v_item) <> 'string' or char_length(v_item #>> '{}') > p_len then
      raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    v_out := v_out || (v_item #>> '{}');
  end loop;
  return v_out;
end;
$$;
revoke all on function private.web_text_array(jsonb, int, int) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 도구 결과 가져오기(입력 중인 웹 차수, 소유자·작업자).
--   p_items: [{asset_id, item_code, uris: [..], parameters: [..], issues: ["Burp Suite: SQL injection (높음·확실)", ..]}]
--   p_stats: {total, mapped, unmapped, out_of_scope, filtered} (브라우저에서 센 값, 이력용)
--   돌려주는 값: {drafted, skipped_judged}
-- ---------------------------------------------------------------------------
create function public.import_web_tool_findings(
  p_run_id uuid,
  p_tool text,
  p_tool_version text,
  p_file_name text,
  p_file_sha256 text,
  p_stats jsonb,
  p_items jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
  v_user uuid;
  v_item jsonb;
  v_result public.inspection_item_results%rowtype;
  v_asset uuid;
  v_code text;
  v_uris text[];
  v_params text[];
  v_issues text[];
  v_guide text;
  v_label text;
  v_drafted int := 0;
  v_skipped int := 0;
  v_seen uuid[] := '{}';
begin
  v_user := private.web_operator(v_run.tenant_id);
  if v_run.status <> 'parsing' then
    raise exception '점검을 완료한 차수에는 도구 결과를 가져올 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if p_tool is null or p_tool not in ('burp', 'zap') then
    raise exception '지원하지 않는 도구입니다' using errcode = 'invalid_parameter_value';
  end if;
  if char_length(btrim(coalesce(p_file_name, ''))) not between 1 and 255
     or char_length(coalesce(p_tool_version, '')) > 100
     or coalesce(p_file_sha256, '') !~ '^[0-9a-f]{64}$' then
    raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(coalesce(p_stats, 'null')) <> 'object'
     or jsonb_typeof(coalesce(p_items, 'null')) <> 'array' or jsonb_array_length(p_items) > 4200 then
    raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
  end if;
  v_label := case p_tool when 'burp' then 'Burp Suite' else 'OWASP ZAP' end;

  for v_item in select value from jsonb_array_elements(p_items) loop
    if jsonb_typeof(v_item) <> 'object' then
      raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    v_asset := private.try_uuid(v_item ->> 'asset_id');
    v_code := v_item ->> 'item_code';
    v_uris := private.web_text_array(v_item -> 'uris', 200, 2000);
    v_params := private.web_text_array(v_item -> 'parameters', 200, 300);
    v_issues := private.web_text_array(v_item -> 'issues', 100, 300);
    if cardinality(v_issues) = 0 then
      raise exception '가져온 결과 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;

    select i.* into v_result from public.inspection_item_results i
    where i.assessment_run_id = v_run.id and i.asset_id = v_asset and i.item_code = v_code
    for update;
    if v_result.id is null then
      raise exception '이 차수의 점검 대상이 아닌 항목이 있습니다' using errcode = 'invalid_parameter_value';
    end if;
    if v_result.id = any (v_seen) then
      raise exception '같은 항목이 두 번 들어 있습니다' using errcode = 'invalid_parameter_value';
    end if;
    v_seen := v_seen || v_result.id;

    -- 사람이 이미 판정한 항목은 그대로 둔다
    if v_result.judged_at is not null then
      v_skipped := v_skipped + 1;
      continue;
    end if;

    update public.inspection_item_results
    set auto_status = 'vulnerable', final_status = 'vulnerable', updated_at = now()
    where id = v_result.id;

    select g.remediation_guide into v_guide from public.compliance_guidelines g where g.item_code = v_code;
    insert into public.web_findings (result_id, tenant_id, assessment_run_id, uris, parameters, summary,
      remediation, note, tool_names, updated_by, updated_at)
    values (v_result.id, v_run.tenant_id, v_run.id,
      private.web_merge_lines('', v_uris, 4000),
      private.web_merge_lines('', v_params, 2000),
      private.web_merge_lines('', v_issues, 1000),
      left(coalesce(v_guide, ''), 2000),
      left(format('도구 초안(%s%s, %s) - 담당자 확인 필요', v_label,
        case when btrim(coalesce(p_tool_version, '')) = '' then '' else ' ' || btrim(p_tool_version) end,
        btrim(p_file_name)), 1000),
      array[p_tool], v_user, now())
    on conflict (result_id) do update
      set uris = private.web_merge_lines(public.web_findings.uris, v_uris, 4000),
          parameters = private.web_merge_lines(public.web_findings.parameters, v_params, 2000),
          summary = private.web_merge_lines(public.web_findings.summary, v_issues, 1000),
          note = private.web_merge_lines(public.web_findings.note, array[excluded.note], 1000),
          tool_names = (select coalesce(array_agg(distinct t order by t), '{}')
                        from unnest(public.web_findings.tool_names || excluded.tool_names) t),
          updated_by = excluded.updated_by,
          updated_at = excluded.updated_at;
    v_drafted := v_drafted + 1;
  end loop;

  insert into public.web_tool_imports (tenant_id, assessment_run_id, imported_by, tool, tool_version, file_name,
    file_sha256, issues_total, issues_mapped, issues_unmapped, issues_out_of_scope, issues_filtered,
    items_drafted, items_skipped_judged)
  values (v_run.tenant_id, v_run.id, v_user, p_tool, left(btrim(coalesce(p_tool_version, '')), 100),
    btrim(p_file_name), p_file_sha256,
    case when (p_stats ->> 'total') ~ '^[0-9]{1,9}$' then (p_stats ->> 'total')::int else 0 end,
    case when (p_stats ->> 'mapped') ~ '^[0-9]{1,9}$' then (p_stats ->> 'mapped')::int else 0 end,
    case when (p_stats ->> 'unmapped') ~ '^[0-9]{1,9}$' then (p_stats ->> 'unmapped')::int else 0 end,
    case when (p_stats ->> 'out_of_scope') ~ '^[0-9]{1,9}$' then (p_stats ->> 'out_of_scope')::int else 0 end,
    case when (p_stats ->> 'filtered') ~ '^[0-9]{1,9}$' then (p_stats ->> 'filtered')::int else 0 end,
    v_drafted, v_skipped);

  return jsonb_build_object('drafted', v_drafted, 'skipped_judged', v_skipped);
end;
$$;
revoke all on function public.import_web_tool_findings(uuid, text, text, text, text, jsonb, jsonb) from public, anon;
grant execute on function public.import_web_tool_findings(uuid, text, text, text, text, jsonb, jsonb) to authenticated;
