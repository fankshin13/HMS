-- 웹 취약점 점검: '미점검' 상태와 전 항목 판정 의무화.
--   지금까지는 항목이 '양호'로 시작하고 판정 없이도 완료할 수 있어, 점검하지 않은 항목이 보고서에 '양호'로 나갈 수 있었다.
--   inspection_item_results.judged_at 이 비어 있으면 '미점검'이다(웹 차수에서만 쓴다). final_status 'good' 은 입력 중 자리 표시일 뿐이다.
--   save_web_finding 이 판정 시각·판정자를 남기고, complete_web_assessment 는 미점검 항목이 하나라도 있으면 막는다.
--   item_status 열거형은 바꾸지 않는다(서버·DB 등 다른 진단 흐름에 영향이 없도록).

alter table public.inspection_item_results
  add column judged_at timestamptz,
  add column judged_by uuid,
  add constraint inspection_item_results_judged_by_fk
    foreign key (judged_by, tenant_id) references public.users (id, tenant_id);

comment on column public.inspection_item_results.judged_at is
  '웹 점검에서 사람이 판정한 시각. 비어 있으면 미점검. 웹 이외 진단은 쓰지 않는다.';

-- 기존 데이터: 완료한 웹 차수는 판정을 마친 것으로 본다(당시 규칙). 입력 중인 차수는 양호(기본값)만 미점검으로 되돌리고,
-- 사람이 직접 고른 것이 분명한 취약·해당없음은 판정한 것으로 남긴다.
update public.inspection_item_results i
set judged_at = coalesce(r.completed_at, i.updated_at)
from public.assessment_runs r
where r.id = i.assessment_run_id and r.kind = 'web'
  and (r.status = 'completed' or i.final_status <> 'good');

-- 차수 생성(create_web_assessment)·대상 추가(set_web_assessment_target)는 judged_at 을 넣지 않으므로 그대로 미점검으로 들어간다.

-- 판정 저장: 입력 중에 판정을 고르면 판정 시각·판정자를 남긴다.
create or replace function public.save_web_finding(
  p_result_id uuid,
  p_status public.item_status,
  p_page_menu text default '',
  p_uris text default '',
  p_parameters text default '',
  p_summary text default '',
  p_remediation text default '',
  p_note text default '',
  p_steps jsonb default '[]'
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_result public.inspection_item_results%rowtype;
  v_run public.assessment_runs%rowtype;
  v_user uuid;
  v_step jsonb;
  v_ord int := 0;
  v_desc text;
  v_path text;
  v_parts text[];
begin
  select i.* into v_result from public.inspection_item_results i where i.id = p_result_id for update;
  if v_result.id is null then
    raise exception '점검 항목이 없거나 수정할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  v_run := private.web_draft_run(v_result.assessment_run_id);
  v_user := private.web_operator(v_run.tenant_id);
  if p_status is null then
    raise exception '판정을 골라 주세요' using errcode = 'invalid_parameter_value';
  end if;
  if v_run.status = 'parsing' then
    update public.inspection_item_results
    set auto_status = p_status, final_status = p_status, judged_at = now(), judged_by = v_user, updated_at = now()
    where id = p_result_id;
  elsif v_run.status = 'completed' then
    if p_status <> v_result.final_status then
      raise exception '점검을 완료한 차수의 판정은 ''판정 변경''으로 바꿔 주세요' using errcode = 'object_not_in_prerequisite_state';
    end if;
  else
    raise exception '지금은 웹 진단 결과를 수정할 수 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;

  if p_status <> 'vulnerable' then
    delete from public.web_findings where result_id = p_result_id;
    return;
  end if;

  if char_length(coalesce(p_page_menu, '')) > 300 or char_length(coalesce(p_uris, '')) > 4000
     or char_length(coalesce(p_parameters, '')) > 2000 or char_length(coalesce(p_summary, '')) > 1000
     or char_length(coalesce(p_remediation, '')) > 2000 or char_length(coalesce(p_note, '')) > 1000 then
    raise exception '입력 길이를 확인해 주세요(내용 요약 1000자, 해결 방안 2000자 등)' using errcode = 'invalid_parameter_value';
  end if;
  if jsonb_typeof(coalesce(p_steps, '[]')) <> 'array' or jsonb_array_length(coalesce(p_steps, '[]')) > 30 then
    raise exception '재현 절차는 30단계까지 입력할 수 있습니다' using errcode = 'invalid_parameter_value';
  end if;

  insert into public.web_findings (result_id, tenant_id, assessment_run_id, page_menu, uris, parameters, summary,
    remediation, note, updated_by, updated_at)
  values (p_result_id, v_run.tenant_id, v_run.id, btrim(coalesce(p_page_menu, '')), btrim(coalesce(p_uris, '')),
    btrim(coalesce(p_parameters, '')), btrim(coalesce(p_summary, '')), btrim(coalesce(p_remediation, '')),
    btrim(coalesce(p_note, '')), v_user, now())
  on conflict (result_id) do update
    set page_menu = excluded.page_menu, uris = excluded.uris, parameters = excluded.parameters,
        summary = excluded.summary, remediation = excluded.remediation, note = excluded.note,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at;

  delete from public.web_finding_steps where result_id = p_result_id;
  for v_step in select value from jsonb_array_elements(coalesce(p_steps, '[]')) loop
    v_ord := v_ord + 1;
    v_desc := btrim(coalesce(v_step ->> 'description', ''));
    v_path := nullif(btrim(coalesce(v_step ->> 'image_path', '')), '');
    if char_length(v_desc) not between 1 and 1000 then
      raise exception '재현 절차 %단계의 설명을 1~1000자로 입력해 주세요', v_ord using errcode = 'invalid_parameter_value';
    end if;
    if v_path is not null then
      v_parts := string_to_array(v_path, '/');
      if cardinality(v_parts) <> 3 or v_parts[1] <> v_run.tenant_id::text or v_parts[2] <> v_run.id::text
         or v_parts[3] !~ '^[0-9a-f-]{36}\.(png|jpg)$' or private.try_uuid(split_part(v_parts[3], '.', 1)) is null then
        raise exception '재현 절차 %단계의 화면 캡처 경로가 올바르지 않습니다', v_ord using errcode = 'invalid_parameter_value';
      end if;
      if not exists (select 1 from storage.objects o where o.bucket_id = 'web-findings' and o.name = v_path) then
        raise exception '재현 절차 %단계의 화면 캡처가 저장소에 없습니다', v_ord using errcode = 'invalid_parameter_value';
      end if;
    end if;
    insert into public.web_finding_steps (tenant_id, result_id, ord, description, image_path)
    values (v_run.tenant_id, p_result_id, v_ord, v_desc, v_path);
  end loop;
end;
$$;

-- 점검 완료: 미점검 항목이 있으면 건수와 함께 막는다.
create or replace function public.complete_web_assessment(p_run_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_run public.assessment_runs := private.web_draft_run(p_run_id);
  v_missing int;
  v_unjudged int;
  v_vulnerable int;
begin
  if v_run.status <> 'parsing' then
    raise exception '이미 점검을 완료한 차수입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if not exists (select 1 from public.inspection_item_results i where i.assessment_run_id = v_run.id) then
    raise exception '점검 대상 URL 이 없습니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  -- 21개 항목을 모두 판정해야 완료할 수 있다(미점검 남김 금지: 도구 미탐지 ≠ 양호)
  select count(*) into v_unjudged
  from public.inspection_item_results i
  where i.assessment_run_id = v_run.id and i.judged_at is null;
  if v_unjudged > 0 then
    raise exception '판정하지 않은(미점검) 항목이 %건 있습니다', v_unjudged using errcode = 'invalid_parameter_value';
  end if;
  select count(*) into v_missing
  from public.inspection_item_results i
  left join public.web_findings f on f.result_id = i.id
  where i.assessment_run_id = v_run.id and i.final_status = 'vulnerable'
    and coalesce(btrim(f.summary), '') = '';
  if v_missing > 0 then
    raise exception '내용 요약이 없는 취약 항목이 %건 있습니다', v_missing using errcode = 'invalid_parameter_value';
  end if;

  perform private.recalculate_risk_scores_for_run(v_run.id);
  select count(*) into v_vulnerable
  from public.inspection_item_results i where i.assessment_run_id = v_run.id and i.final_status = 'vulnerable';

  update public.assets a
  set last_assessed_at = now()
  where a.id in (select distinct i.asset_id from public.inspection_item_results i where i.assessment_run_id = v_run.id);
  update public.assessment_runs
  set status = 'completed', completed_at = now(), vulnerable_items_count = v_vulnerable, updated_at = now()
  where id = v_run.id;
  return jsonb_build_object('run_id', v_run.id, 'vulnerable_items', v_vulnerable);
end;
$$;
