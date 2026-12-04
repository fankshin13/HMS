-- 자산 라벨·태그: IP 가 없는 자산(클라우드 계정 등)도 사람이 알아볼 수 있게 이름 1개와 태그 여러 개를 붙인다.
-- 라벨은 자산 목록·대시보드·보고서에 "라벨 (호스트명)" 으로 표시하고, 태그는 검색·필터에 쓴다.

alter table public.assets
  add column label varchar(100),
  add column tags text[] not null default '{}';

-- 저장 형식 보장: 라벨은 앞뒤 공백 없는 1~100자, 태그는 20개 이하·각 1~50자·쉼표 없음·앞뒤 공백 없음
create function private.valid_asset_tags(p_tags text[])
returns boolean
language sql
immutable
set search_path = ''
as $$
  select coalesce(array_length(p_tags, 1), 0) <= 20
    and not exists (
      select 1 from unnest(p_tags) t
      where t is null or char_length(t) not between 1 and 50 or t <> btrim(t) or position(',' in t) > 0
    );
$$;

alter table public.assets
  add constraint assets_label_format check (label is null or (char_length(label) between 1 and 100 and label = btrim(label))),
  add constraint assets_tags_format check (private.valid_asset_tags(tags));

-- ---------------------------------------------------------------------------
-- 라벨·태그 변경 (owner/operator). 빈 라벨은 지우고, 태그는 공백 정리·대소문자 무시 중복 제거 후 저장한다.
-- ---------------------------------------------------------------------------
create function public.update_asset_label(p_asset_id uuid, p_label text, p_tags text[])
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_asset public.assets%rowtype;
  v_label text := nullif(btrim(coalesce(p_label, '')), '');
  v_tags text[];
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  select a.* into v_asset from public.assets a where a.id = p_asset_id for update;
  if v_asset.id is null
     or not private.has_tenant_role(v_asset.tenant_id, array['owner', 'operator']::public.user_role[]) then
    raise exception '자산이 없거나 라벨을 변경할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;

  if v_label is not null and char_length(v_label) > 100 then
    raise exception '라벨은 100자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;

  select coalesce(array_agg(tag order by first_pos), '{}') into v_tags
  from (
    select (array_agg(t.tag order by t.pos))[1] as tag, min(t.pos) as first_pos
    from (
      select regexp_replace(btrim(raw), '\s+', ' ', 'g') as tag, pos
      from unnest(coalesce(p_tags, '{}')) with ordinality as u(raw, pos)
    ) t
    where t.tag <> ''
    group by lower(t.tag)
  ) d;

  if not private.valid_asset_tags(v_tags) then
    raise exception '태그는 20개 이하, 각 50자 이하로 입력해 주세요(쉼표로 구분)' using errcode = 'invalid_parameter_value';
  end if;

  update public.assets set label = v_label, tags = v_tags, updated_at = now() where id = p_asset_id;
  return jsonb_build_object('asset_id', p_asset_id, 'label', v_label, 'tags', to_jsonb(v_tags));
end;
$$;

revoke execute on function public.update_asset_label(uuid, text, text[]) from public, anon, authenticated, service_role;
grant execute on function public.update_asset_label(uuid, text, text[]) to authenticated;

-- ---------------------------------------------------------------------------
-- 자산 개요에 라벨·태그 추가 (반환 형식이 바뀌므로 다시 만든다). 그 밖의 동작은 20261130090000 과 같다.
-- ---------------------------------------------------------------------------
drop function public.get_asset_overview(uuid);

create function public.get_asset_overview(p_tenant_id uuid)
returns table (
  asset_id uuid,
  hostname varchar,
  ip_address varchar,
  label varchar,
  tags text[],
  os_type public.os_family,
  os_version varchar,
  confidentiality_score int,
  integrity_score int,
  availability_score int,
  last_assessed_at timestamptz,
  latest_run_id uuid,
  latest_run_title varchar,
  checks int,
  vulnerable int,
  critical int,
  max_risk_score numeric
)
language sql
stable
security invoker
set search_path = ''
as $$
  with policy as (
    select coalesce((select p.critical_threshold from public.risk_scoring_policies p where p.tenant_id = p_tenant_id), 15) as critical
  )
  select
    a.id, a.hostname, a.ip_address, a.label, a.tags, a.os_type, a.os_version,
    a.confidentiality_score, a.integrity_score, a.availability_score, a.last_assessed_at,
    latest.id, latest.title,
    coalesce(stats.checks, 0), coalesce(stats.vulnerable, 0), coalesce(stats.critical, 0),
    coalesce(stats.max_score, 0)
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
  order by coalesce(stats.max_score, 0) desc, a.hostname;
$$;

revoke execute on function public.get_asset_overview(uuid) from public, anon, authenticated, service_role;
grant execute on function public.get_asset_overview(uuid) to authenticated;
