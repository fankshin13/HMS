-- ISMS-P 인증기준 연계(1차): 기술적 취약점 진단 결과를 ISMS-P 통제항목별 이행 현황으로 묶는다.
--   - isms_controls        : 진단으로 증명할 수 있는 기술 통제항목(2.5~2.11 중 20개, 전역 참조표)
--   - isms_default_mappings: KISA 진단 항목(U·W·D·WEB·N 221개) → 통제항목 기본 대응표(전역)
--   - isms_tenant_mappings : 워크스페이스별 대응 수정(소유자). 행이 있으면 그 항목은 기본 대응 대신 이 값을 쓴다.
--   - isms_mapping_events  : 대응표 변경 이력(추가만, 수정·삭제 불가) — 심사 시 "대응 기준 변경 근거"
--   - 2.11.2(취약점 점검 및 조치)는 항목 대응이 아니라 진단 차수 전체와 조치 이행(기한 초과)으로 판단한다.

create table public.isms_controls (
  code varchar(10) primary key,
  domain varchar(60) not null,
  name varchar(60) not null,
  description varchar(300) not null,
  sort_order int not null unique
);

create table public.isms_default_mappings (
  item_code varchar(20) not null references public.compliance_guidelines (item_code) on delete cascade,
  control_code varchar(10) not null references public.isms_controls (code) on delete cascade,
  primary key (item_code, control_code)
);
create index isms_default_mappings_control_idx on public.isms_default_mappings (control_code);

create table public.isms_tenant_mappings (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  item_code varchar(20) not null references public.compliance_guidelines (item_code) on delete cascade,
  control_codes varchar(10)[] not null,
  updated_by uuid,
  updated_at timestamptz not null default now(),
  primary key (tenant_id, item_code),
  constraint isms_tenant_mappings_size check (cardinality(control_codes) <= 5),
  constraint isms_tenant_mappings_user_fk foreign key (updated_by, tenant_id)
    references public.users (id, tenant_id) on delete set null (updated_by)
);
create index isms_tenant_mappings_item_idx on public.isms_tenant_mappings (item_code);
create index isms_tenant_mappings_user_idx on public.isms_tenant_mappings (updated_by, tenant_id);

create table public.isms_mapping_events (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  item_code varchar(20) not null references public.compliance_guidelines (item_code) on delete cascade,
  before_codes varchar(10)[] not null,
  after_codes varchar(10)[] not null,
  is_default boolean not null,
  changed_by uuid not null,
  created_at timestamptz not null default clock_timestamp(),
  constraint isms_mapping_events_user_fk foreign key (changed_by, tenant_id)
    references public.users (id, tenant_id)
);
create index isms_mapping_events_tenant_time_idx on public.isms_mapping_events (tenant_id, created_at desc);
create index isms_mapping_events_item_idx on public.isms_mapping_events (item_code);
create index isms_mapping_events_user_idx on public.isms_mapping_events (changed_by, tenant_id);
create trigger isms_mapping_events_no_update_delete
  before update or delete on public.isms_mapping_events
  for each row execute function private.reject_audit_log_mutation();
create trigger isms_mapping_events_no_truncate
  before truncate on public.isms_mapping_events
  for each statement execute function private.reject_audit_log_mutation();

alter table public.isms_controls enable row level security;
alter table public.isms_default_mappings enable row level security;
alter table public.isms_tenant_mappings enable row level security;
alter table public.isms_mapping_events enable row level security;
revoke all on table public.isms_controls, public.isms_default_mappings, public.isms_tenant_mappings,
  public.isms_mapping_events from public, anon, authenticated, service_role;
grant select on public.isms_controls, public.isms_default_mappings, public.isms_tenant_mappings,
  public.isms_mapping_events to authenticated;
grant select on public.isms_controls, public.isms_default_mappings, public.isms_tenant_mappings to service_role;
create policy isms_controls_read on public.isms_controls for select to authenticated, service_role using (true);
create policy isms_default_mappings_read on public.isms_default_mappings
  for select to authenticated, service_role using (true);
create policy isms_tenant_mappings_select_member on public.isms_tenant_mappings
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));
create policy isms_tenant_mappings_service on public.isms_tenant_mappings
  for select to service_role using (true);
create policy isms_mapping_events_select_member on public.isms_mapping_events
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- ---------------------------------------------------------------------------
-- 워크스페이스에 적용되는 대응표(수정분이 있으면 수정분, 없으면 기본)
-- ---------------------------------------------------------------------------
create function public.isms_effective_mappings(p_tenant_id uuid)
returns table (item_code varchar, control_code varchar, is_default boolean)
language sql
stable
security invoker
set search_path = ''
as $$
  select d.item_code, d.control_code, true
  from public.isms_default_mappings d
  where not exists (
    select 1 from public.isms_tenant_mappings t where t.tenant_id = p_tenant_id and t.item_code = d.item_code
  )
  union all
  select t.item_code, c.code, false
  from public.isms_tenant_mappings t
  cross join lateral unnest(t.control_codes) as u(code)
  join public.isms_controls c on c.code = u.code
  where t.tenant_id = p_tenant_id;
$$;

-- ---------------------------------------------------------------------------
-- 대응 수정(소유자). p_reset 이거나 선택이 기본과 같으면 기본으로 되돌린다. 빈 배열은 "연계 안 함".
-- ---------------------------------------------------------------------------
create function public.set_isms_mapping(
  p_tenant_id uuid,
  p_item_code text,
  p_control_codes text[] default '{}',
  p_reset boolean default false
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid;
  v_default varchar(10)[];
  v_before varchar(10)[];
  v_after varchar(10)[];
  v_unknown text;
begin
  select u.id into v_user from public.users u
  where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
    and u.status = 'active' and u.role = 'owner';
  if v_user is null then
    raise exception 'ISMS-P 대응표를 바꿀 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if not exists (select 1 from public.compliance_guidelines g where g.item_code = p_item_code) then
    raise exception '없는 진단 항목입니다: %', p_item_code using errcode = 'invalid_parameter_value';
  end if;
  if p_control_codes is null and not p_reset then
    raise exception '통제항목 목록이 필요합니다' using errcode = 'invalid_parameter_value';
  end if;
  if not p_reset then
    select u.code into v_unknown from unnest(p_control_codes) as u(code)
    where not exists (select 1 from public.isms_controls c where c.code = u.code) limit 1;
    if v_unknown is not null then
      raise exception '없는 통제항목입니다: %', v_unknown using errcode = 'invalid_parameter_value';
    end if;
    if cardinality(p_control_codes) > 5 then
      raise exception '한 항목에 통제항목은 5개까지 연결할 수 있습니다' using errcode = 'invalid_parameter_value';
    end if;
  end if;

  select coalesce(array_agg(d.control_code order by d.control_code), '{}') into v_default
  from public.isms_default_mappings d where d.item_code = p_item_code;
  select coalesce(
    (select array(select unnest(t.control_codes) order by 1) from public.isms_tenant_mappings t
     where t.tenant_id = p_tenant_id and t.item_code = p_item_code),
    v_default) into v_before;
  v_after := case when p_reset then v_default
                  else array(select distinct u.code from unnest(p_control_codes) as u(code) order by 1) end;

  if v_after = v_default then
    delete from public.isms_tenant_mappings t where t.tenant_id = p_tenant_id and t.item_code = p_item_code;
  else
    insert into public.isms_tenant_mappings (tenant_id, item_code, control_codes, updated_by, updated_at)
    values (p_tenant_id, p_item_code, v_after, v_user, now())
    on conflict (tenant_id, item_code) do update
      set control_codes = excluded.control_codes, updated_by = excluded.updated_by, updated_at = excluded.updated_at;
  end if;

  if v_before is distinct from v_after then
    insert into public.isms_mapping_events (tenant_id, item_code, before_codes, after_codes, is_default, changed_by)
    values (p_tenant_id, p_item_code, v_before, v_after, v_after = v_default, v_user);
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- 진단 차수의 통제항목별 이행 현황
--   이행: 취약 없음(승인된 위험 수용은 이행으로 봄) / 부분이행: 양호·수용과 취약이 섞임
--   미이행: 판정된 항목이 모두 취약 / 해당없음: 연결된 판정 항목이 없거나 모두 해당없음
--   2.11.2: 진단 차수 전체 판정 + 조치 기한을 넘긴 미조치 과제가 없으면 이행, 있으면 부분이행
-- ---------------------------------------------------------------------------
create function public.isms_control_status(p_run_id uuid)
returns table (
  control_code varchar, domain varchar, name varchar, description varchar, sort_order int,
  item_count int, good_count int, vulnerable_count int, accepted_count int, na_count int,
  overdue_count int, status text
)
language sql
stable
security invoker
set search_path = ''
as $$
  with run as (
    select r.id, r.tenant_id from public.assessment_runs r where r.id = p_run_id
  ),
  results as (
    select r.item_code, r.final_status,
      (t.status = 'risk_accepted') as accepted,
      (t.status in ('open', 'in_progress') and t.due_date < (now() at time zone 'Asia/Seoul')::date) as overdue
    from public.inspection_item_results r
    join run on r.assessment_run_id = run.id
    left join public.remediation_tasks t
      on t.tenant_id = r.tenant_id and t.asset_id = r.asset_id and t.item_code = r.item_code
  ),
  mapped as (
    select m.control_code, res.*
    from run
    cross join lateral public.isms_effective_mappings(run.tenant_id) m
    join results res on res.item_code = m.item_code
  ),
  counts as (
    select control_code,
      count(*)::int as item_count,
      count(*) filter (where final_status = 'good')::int as good_count,
      count(*) filter (where final_status = 'vulnerable' and not coalesce(accepted, false))::int as vulnerable_count,
      count(*) filter (where final_status = 'vulnerable' and coalesce(accepted, false))::int as accepted_count,
      count(*) filter (where final_status = 'na')::int as na_count,
      count(*) filter (where final_status = 'vulnerable' and coalesce(overdue, false))::int as overdue_count
    from mapped group by control_code
    union all
    select '2.11.2',
      count(*)::int,
      count(*) filter (where final_status = 'good')::int,
      count(*) filter (where final_status = 'vulnerable' and not coalesce(accepted, false))::int,
      count(*) filter (where final_status = 'vulnerable' and coalesce(accepted, false))::int,
      count(*) filter (where final_status = 'na')::int,
      count(*) filter (where final_status = 'vulnerable' and coalesce(overdue, false))::int
    from results
  )
  select c.code, c.domain, c.name, c.description, c.sort_order,
    coalesce(k.item_count, 0), coalesce(k.good_count, 0), coalesce(k.vulnerable_count, 0),
    coalesce(k.accepted_count, 0), coalesce(k.na_count, 0), coalesce(k.overdue_count, 0),
    case
      when coalesce(k.item_count, 0) = coalesce(k.na_count, 0) then 'not_applicable'
      when c.code = '2.11.2' then case when k.overdue_count > 0 then 'partial' else 'compliant' end
      when k.vulnerable_count = 0 then 'compliant'
      when k.good_count + k.accepted_count = 0 then 'noncompliant'
      else 'partial'
    end
  from public.isms_controls c
  left join counts k on k.control_code = c.code
  where exists (select 1 from run)
  order by c.sort_order;
$$;

revoke execute on function public.isms_effective_mappings(uuid) from public, anon;
revoke execute on function public.set_isms_mapping(uuid, text, text[], boolean) from public, anon, authenticated, service_role;
revoke execute on function public.isms_control_status(uuid) from public, anon;
grant execute on function public.isms_effective_mappings(uuid) to authenticated, service_role;
grant execute on function public.set_isms_mapping(uuid, text, text[], boolean) to authenticated;
grant execute on function public.isms_control_status(uuid) to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 참조 데이터: 통제항목(ISMS-P 인증기준 2.5~2.11 중 기술적 진단으로 증명 가능한 항목)과 기본 대응표
-- ---------------------------------------------------------------------------
insert into public.isms_controls (code, domain, name, description, sort_order) values
  ('2.5.1', '2.5 인증 및 권한관리', '사용자 계정 관리', '정보시스템 사용자 계정을 등록·변경·삭제 절차에 따라 관리하고 불필요한 계정을 제거', 1),
  ('2.5.2', '2.5 인증 및 권한관리', '사용자 식별', '사용자별로 유일한 식별자를 부여하고 공용 계정 사용을 제한', 2),
  ('2.5.3', '2.5 인증 및 권한관리', '사용자 인증', '안전한 인증 절차와 로그인 실패 시 접근 제한 등 인증 통제 적용', 3),
  ('2.5.4', '2.5 인증 및 권한관리', '비밀번호 관리', '비밀번호 작성 규칙·변경 주기 등 안전한 비밀번호 관리 절차 적용', 4),
  ('2.5.5', '2.5 인증 및 권한관리', '특수 계정 및 권한 관리', '관리자 등 특수 권한 계정을 최소한으로 부여하고 별도로 통제', 5),
  ('2.6.1', '2.6 접근통제', '네트워크 접근', '네트워크 영역 분리와 접근 통제, 네트워크 장비의 안전한 관리', 6),
  ('2.6.2', '2.6 접근통제', '정보시스템 접근', '서버 등 정보시스템 접근 통제, 불필요한 서비스·포트 제거, 세션 제한', 7),
  ('2.6.4', '2.6 접근통제', '데이터베이스 접근', '데이터베이스 접근 권한·접속 경로 통제', 8),
  ('2.6.6', '2.6 접근통제', '원격접근 통제', '원격 접속은 허용된 경로·안전한 프로토콜로 제한', 9),
  ('2.7.1', '2.7 암호화 적용', '암호정책 적용', '비밀번호 등 중요 정보 저장·전송 시 안전한 암호 알고리즘 적용', 10),
  ('2.9.4', '2.9 시스템 및 서비스 운영관리', '로그 및 접속기록 관리', '로그 기록 대상·보존 기간을 정하고 안전하게 보관', 11),
  ('2.9.6', '2.9 시스템 및 서비스 운영관리', '시간 동기화', '정보시스템 시각을 표준 시각으로 동기화', 12),
  ('2.10.1', '2.10 시스템 및 서비스 보안관리', '보안시스템 운영', '방화벽 등 보안시스템의 정책·운영 관리', 13),
  ('2.10.3', '2.10 시스템 및 서비스 보안관리', '공개서버 보안', '웹 서버 등 외부 공개 서버의 보안 설정과 정보 노출 방지', 14),
  ('2.10.5', '2.10 시스템 및 서비스 보안관리', '정보전송 보안', '중요 정보 전송 시 안전한 전송 방식(암호화 채널) 적용', 15),
  ('2.10.6', '2.10 시스템 및 서비스 보안관리', '업무용 단말기기 보안', '단말·서버 화면 잠금 등 단말 보안 통제', 16),
  ('2.10.7', '2.10 시스템 및 서비스 보안관리', '보조저장매체 관리', '이동식 매체 사용 통제', 17),
  ('2.10.8', '2.10 시스템 및 서비스 보안관리', '패치관리', '운영체제·소프트웨어 보안 패치를 주기적으로 적용', 18),
  ('2.10.9', '2.10 시스템 및 서비스 보안관리', '악성코드 통제', '백신 설치·최신화 등 악성코드 예방·탐지', 19),
  ('2.11.2', '2.11 사고 예방 및 대응', '취약점 점검 및 조치', '정기적으로 기술적 취약점을 점검하고 발견된 취약점을 조치', 20);

insert into public.isms_default_mappings (item_code, control_code) values
  ('D-01', '2.5.4'),
  ('D-01', '2.5.1'),
  ('D-02', '2.5.1'),
  ('D-03', '2.5.4'),
  ('D-04', '2.5.5'),
  ('D-04', '2.6.4'),
  ('D-05', '2.5.4'),
  ('D-06', '2.5.2'),
  ('D-07', '2.5.5'),
  ('D-07', '2.6.2'),
  ('D-08', '2.7.1'),
  ('D-09', '2.5.3'),
  ('D-10', '2.6.4'),
  ('D-10', '2.6.6'),
  ('D-11', '2.6.4'),
  ('D-11', '2.5.5'),
  ('D-12', '2.6.4'),
  ('D-12', '2.5.4'),
  ('D-13', '2.6.4'),
  ('D-14', '2.6.4'),
  ('D-14', '2.6.2'),
  ('D-15', '2.6.4'),
  ('D-15', '2.6.2'),
  ('D-16', '2.5.3'),
  ('D-16', '2.6.4'),
  ('D-17', '2.6.4'),
  ('D-17', '2.5.5'),
  ('D-18', '2.6.4'),
  ('D-18', '2.5.5'),
  ('D-19', '2.5.3'),
  ('D-19', '2.6.4'),
  ('D-20', '2.6.4'),
  ('D-20', '2.5.5'),
  ('D-21', '2.6.4'),
  ('D-21', '2.5.5'),
  ('D-22', '2.6.4'),
  ('D-23', '2.6.4'),
  ('D-23', '2.5.5'),
  ('D-24', '2.6.4'),
  ('D-24', '2.5.5'),
  ('D-25', '2.10.8'),
  ('D-26', '2.9.4'),
  ('D-26', '2.6.4'),
  ('N-01', '2.5.4'),
  ('N-01', '2.6.1'),
  ('N-02', '2.5.4'),
  ('N-02', '2.6.1'),
  ('N-03', '2.7.1'),
  ('N-03', '2.5.4'),
  ('N-04', '2.5.3'),
  ('N-04', '2.6.1'),
  ('N-05', '2.5.5'),
  ('N-05', '2.6.1'),
  ('N-06', '2.6.6'),
  ('N-06', '2.6.1'),
  ('N-07', '2.6.1'),
  ('N-08', '2.6.6'),
  ('N-08', '2.10.5'),
  ('N-09', '2.6.1'),
  ('N-10', '2.6.1'),
  ('N-11', '2.9.4'),
  ('N-11', '2.6.1'),
  ('N-12', '2.10.8'),
  ('N-13', '2.9.4'),
  ('N-14', '2.9.4'),
  ('N-14', '2.6.1'),
  ('N-15', '2.9.6'),
  ('N-16', '2.9.4'),
  ('N-17', '2.6.1'),
  ('N-18', '2.6.1'),
  ('N-19', '2.6.1'),
  ('N-20', '2.6.1'),
  ('N-21', '2.6.1'),
  ('N-22', '2.6.1'),
  ('N-22', '2.10.1'),
  ('N-23', '2.6.1'),
  ('N-23', '2.10.1'),
  ('N-24', '2.6.1'),
  ('N-25', '2.6.1'),
  ('N-26', '2.6.1'),
  ('N-27', '2.6.1'),
  ('N-28', '2.6.1'),
  ('N-29', '2.6.1'),
  ('N-30', '2.6.1'),
  ('N-31', '2.6.1'),
  ('N-32', '2.6.1'),
  ('N-33', '2.6.1'),
  ('N-34', '2.6.1'),
  ('N-35', '2.6.1'),
  ('N-36', '2.6.1'),
  ('N-37', '2.6.1'),
  ('N-38', '2.6.1'),
  ('U-01', '2.5.5'),
  ('U-01', '2.6.6'),
  ('U-02', '2.5.4'),
  ('U-03', '2.5.3'),
  ('U-04', '2.5.4'),
  ('U-04', '2.7.1'),
  ('U-05', '2.5.5'),
  ('U-06', '2.5.5'),
  ('U-07', '2.5.1'),
  ('U-08', '2.5.5'),
  ('U-09', '2.5.2'),
  ('U-10', '2.5.2'),
  ('U-11', '2.5.1'),
  ('U-12', '2.6.2'),
  ('U-13', '2.7.1'),
  ('U-13', '2.5.4'),
  ('U-14', '2.6.2'),
  ('U-15', '2.6.2'),
  ('U-16', '2.6.2'),
  ('U-17', '2.6.2'),
  ('U-18', '2.6.2'),
  ('U-19', '2.6.2'),
  ('U-20', '2.6.2'),
  ('U-21', '2.9.4'),
  ('U-21', '2.6.2'),
  ('U-22', '2.6.2'),
  ('U-23', '2.6.2'),
  ('U-24', '2.6.2'),
  ('U-25', '2.6.2'),
  ('U-26', '2.6.2'),
  ('U-27', '2.5.3'),
  ('U-27', '2.6.6'),
  ('U-28', '2.6.2'),
  ('U-28', '2.6.6'),
  ('U-29', '2.6.2'),
  ('U-30', '2.6.2'),
  ('U-31', '2.6.2'),
  ('U-32', '2.6.2'),
  ('U-33', '2.6.2'),
  ('U-34', '2.6.2'),
  ('U-35', '2.6.2'),
  ('U-36', '2.6.2'),
  ('U-37', '2.6.2'),
  ('U-38', '2.6.2'),
  ('U-39', '2.6.2'),
  ('U-40', '2.6.2'),
  ('U-41', '2.6.2'),
  ('U-42', '2.6.2'),
  ('U-43', '2.6.2'),
  ('U-44', '2.6.2'),
  ('U-45', '2.10.8'),
  ('U-45', '2.6.2'),
  ('U-46', '2.6.2'),
  ('U-47', '2.6.2'),
  ('U-48', '2.6.2'),
  ('U-49', '2.10.8'),
  ('U-49', '2.6.2'),
  ('U-50', '2.6.2'),
  ('U-51', '2.6.2'),
  ('U-52', '2.6.6'),
  ('U-52', '2.10.5'),
  ('U-53', '2.6.2'),
  ('U-54', '2.6.6'),
  ('U-54', '2.10.5'),
  ('U-55', '2.6.2'),
  ('U-56', '2.6.2'),
  ('U-57', '2.6.2'),
  ('U-58', '2.6.2'),
  ('U-58', '2.6.1'),
  ('U-59', '2.6.2'),
  ('U-59', '2.6.1'),
  ('U-60', '2.6.2'),
  ('U-60', '2.6.1'),
  ('U-61', '2.6.2'),
  ('U-61', '2.6.1'),
  ('U-62', '2.6.2'),
  ('U-63', '2.5.5'),
  ('U-64', '2.10.8'),
  ('U-65', '2.9.6'),
  ('U-66', '2.9.4'),
  ('U-67', '2.9.4'),
  ('W-01', '2.5.5'),
  ('W-02', '2.5.1'),
  ('W-03', '2.5.1'),
  ('W-04', '2.5.3'),
  ('W-05', '2.7.1'),
  ('W-05', '2.5.4'),
  ('W-06', '2.5.5'),
  ('W-07', '2.6.2'),
  ('W-08', '2.5.3'),
  ('W-09', '2.5.4'),
  ('W-10', '2.5.3'),
  ('W-11', '2.5.3'),
  ('W-12', '2.6.2'),
  ('W-13', '2.5.4'),
  ('W-13', '2.5.3'),
  ('W-14', '2.6.6'),
  ('W-14', '2.5.5'),
  ('W-15', '2.7.1'),
  ('W-16', '2.6.2'),
  ('W-17', '2.6.2'),
  ('W-18', '2.6.2'),
  ('W-19', '2.6.2'),
  ('W-20', '2.6.2'),
  ('W-21', '2.6.6'),
  ('W-21', '2.10.5'),
  ('W-22', '2.6.2'),
  ('W-23', '2.6.2'),
  ('W-24', '2.6.2'),
  ('W-25', '2.6.2'),
  ('W-26', '2.6.2'),
  ('W-27', '2.10.8'),
  ('W-28', '2.6.6'),
  ('W-28', '2.10.5'),
  ('W-29', '2.6.2'),
  ('W-29', '2.6.1'),
  ('W-30', '2.6.2'),
  ('W-30', '2.6.1'),
  ('W-31', '2.6.2'),
  ('W-31', '2.6.1'),
  ('W-32', '2.6.2'),
  ('W-33', '2.10.3'),
  ('W-34', '2.6.6'),
  ('W-34', '2.10.5'),
  ('W-35', '2.6.2'),
  ('W-36', '2.6.2'),
  ('W-36', '2.6.6'),
  ('W-37', '2.6.2'),
  ('W-38', '2.10.8'),
  ('W-39', '2.10.9'),
  ('W-40', '2.9.4'),
  ('W-41', '2.9.6'),
  ('W-42', '2.9.4'),
  ('W-43', '2.9.4'),
  ('W-44', '2.6.2'),
  ('W-45', '2.10.9'),
  ('W-46', '2.6.2'),
  ('W-47', '2.10.6'),
  ('W-48', '2.6.2'),
  ('W-49', '2.6.2'),
  ('W-50', '2.9.4'),
  ('W-51', '2.6.2'),
  ('W-52', '2.6.2'),
  ('W-53', '2.10.7'),
  ('W-54', '2.6.2'),
  ('W-55', '2.6.2'),
  ('W-56', '2.6.2'),
  ('W-57', '2.6.2'),
  ('W-58', '2.6.2'),
  ('W-59', '2.5.3'),
  ('W-59', '2.7.1'),
  ('W-60', '2.10.5'),
  ('W-60', '2.7.1'),
  ('W-61', '2.6.2'),
  ('W-62', '2.6.2'),
  ('W-63', '2.9.6'),
  ('W-64', '2.10.1'),
  ('W-64', '2.6.2'),
  ('WEB-01', '2.5.5'),
  ('WEB-01', '2.10.3'),
  ('WEB-02', '2.5.4'),
  ('WEB-03', '2.5.4'),
  ('WEB-03', '2.10.3'),
  ('WEB-04', '2.10.3'),
  ('WEB-05', '2.10.3'),
  ('WEB-06', '2.10.3'),
  ('WEB-07', '2.10.3'),
  ('WEB-08', '2.10.3'),
  ('WEB-09', '2.5.5'),
  ('WEB-09', '2.10.3'),
  ('WEB-10', '2.10.3'),
  ('WEB-11', '2.10.3'),
  ('WEB-12', '2.10.3'),
  ('WEB-13', '2.10.3'),
  ('WEB-14', '2.10.3'),
  ('WEB-15', '2.10.3'),
  ('WEB-16', '2.10.3'),
  ('WEB-17', '2.10.3'),
  ('WEB-18', '2.10.3'),
  ('WEB-19', '2.10.3'),
  ('WEB-20', '2.10.5'),
  ('WEB-20', '2.7.1'),
  ('WEB-21', '2.10.5'),
  ('WEB-21', '2.7.1'),
  ('WEB-22', '2.10.3'),
  ('WEB-23', '2.7.1'),
  ('WEB-24', '2.10.3'),
  ('WEB-25', '2.10.8'),
  ('WEB-26', '2.9.4'),
  ('WEB-26', '2.10.3');
