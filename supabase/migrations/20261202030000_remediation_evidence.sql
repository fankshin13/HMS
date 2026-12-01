-- 조치 증빙: 조치 과제마다 증빙 파일(PNG·JPEG·PDF·TXT, 10MB, 유효 5개까지)이나 조치 설명을 남긴다.
--   - 첨부는 선택 사항. 소유자·작업자가 올리고, 구성원 전체(열람자 포함)가 본다.
--   - 기록·파일은 지울 수 없다(최소 3년 보관, 자동 삭제 없음). 잘못 올린 것은 '무효' 표시(사유 필수)만 한다.
--   - 첨부·무효 처리는 remediation_events 에, 다운로드는 access_logs 에 남아 접속·작업 기록에서 조회된다.
-- 저장 경로: remediation-evidence/<tenant_id>/<task_id>/<evidence_id>.<확장자>

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'remediation-evidence', 'remediation-evidence', false, 10485760,
  array['image/png', 'image/jpeg', 'application/pdf', 'text/plain']
)
on conflict (id) do nothing;

-- 올리기: 소유자·작업자, 경로의 과제가 같은 워크스페이스 것일 때만. 덮어쓰기·삭제 정책은 두지 않는다.
create policy remediation_evidence_insert_operator on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'remediation-evidence'
    and (select private.has_tenant_role(
      private.try_uuid((storage.foldername(name))[1]),
      array['owner', 'operator']::public.user_role[]
    ))
    and exists (
      select 1 from public.remediation_tasks t
      where t.id = private.try_uuid((storage.foldername(name))[2])
        and t.tenant_id = private.try_uuid((storage.foldername(name))[1])
    )
  );

create policy remediation_evidence_select_member on storage.objects
  for select to authenticated
  using (
    bucket_id = 'remediation-evidence'
    and (select private.is_tenant_member(private.try_uuid((storage.foldername(name))[1])))
  );

-- ---------------------------------------------------------------------------
-- 증빙 기록
-- ---------------------------------------------------------------------------
create table public.remediation_evidence (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete restrict,
  task_id uuid not null,
  storage_path text unique,
  file_name varchar(200),
  content_type varchar(30) check (content_type in ('image/png', 'image/jpeg', 'application/pdf', 'text/plain')),
  size_bytes int check (size_bytes between 1 and 10485760),
  sha256 char(64) check (sha256 ~ '^[0-9a-f]{64}$'),
  note varchar(1000),
  uploaded_by uuid not null,
  created_at timestamptz not null default clock_timestamp(),
  voided_at timestamptz,
  voided_by uuid,
  void_reason varchar(500),
  constraint remediation_evidence_task_fk foreign key (task_id, tenant_id)
    references public.remediation_tasks (id, tenant_id) on delete restrict,
  constraint remediation_evidence_uploader_fk foreign key (uploaded_by, tenant_id)
    references public.users (id, tenant_id),
  constraint remediation_evidence_voider_fk foreign key (voided_by, tenant_id)
    references public.users (id, tenant_id),
  constraint remediation_evidence_file_complete check (
    (storage_path is null and file_name is null and content_type is null and size_bytes is null and sha256 is null)
    or (storage_path is not null and file_name is not null and content_type is not null
        and size_bytes is not null and sha256 is not null)
  ),
  constraint remediation_evidence_has_content check (storage_path is not null or note is not null),
  constraint remediation_evidence_void_complete check (
    (voided_at is null and voided_by is null and void_reason is null)
    or (voided_at is not null and voided_by is not null and void_reason is not null)
  )
);
create index remediation_evidence_task_idx on public.remediation_evidence (task_id, tenant_id, created_at);
create index remediation_evidence_tenant_idx on public.remediation_evidence (tenant_id);
create index remediation_evidence_uploader_idx on public.remediation_evidence (uploaded_by, tenant_id);
create index remediation_evidence_voider_idx on public.remediation_evidence (voided_by, tenant_id);

-- 삭제·비우기 금지, 수정은 '무효 표시'(빈 칸 → 채움)만 허용
create function private.guard_remediation_evidence() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op <> 'UPDATE' then
    raise exception 'remediation_evidence is append-only: % is not allowed', tg_op
      using errcode = 'insufficient_privilege';
  end if;
  if old.voided_at is not null
     or (new.id, new.tenant_id, new.task_id, new.storage_path, new.file_name, new.content_type,
         new.size_bytes, new.sha256, new.note, new.uploaded_by, new.created_at)
        is distinct from
        (old.id, old.tenant_id, old.task_id, old.storage_path, old.file_name, old.content_type,
         old.size_bytes, old.sha256, old.note, old.uploaded_by, old.created_at) then
    raise exception '증빙은 수정할 수 없습니다(무효 표시만 가능)' using errcode = 'insufficient_privilege';
  end if;
  return new;
end;
$$;

create trigger remediation_evidence_guard
  before update or delete on public.remediation_evidence
  for each row execute function private.guard_remediation_evidence();
create trigger remediation_evidence_no_truncate
  before truncate on public.remediation_evidence
  for each statement execute function private.guard_remediation_evidence();

alter table public.remediation_evidence enable row level security;
revoke all on table public.remediation_evidence from public, anon, authenticated, service_role;
grant select on public.remediation_evidence to authenticated;
create policy remediation_evidence_select_member on public.remediation_evidence
  for select to authenticated using ((select private.is_tenant_member(tenant_id)));

-- 과제 이력·접속 기록 종류 추가
alter table public.remediation_events drop constraint remediation_events_event_check;
alter table public.remediation_events add constraint remediation_events_event_check
  check (event in ('created', 'reopened', 'verified', 'updated', 'risk_accepted', 'evidence_added', 'evidence_voided'));
alter table public.access_logs drop constraint access_logs_event_check;
alter table public.access_logs add constraint access_logs_event_check
  check (event in ('login', 'report_download', 'audit_export', 'evidence_download'));

-- ---------------------------------------------------------------------------
-- 증빙 등록 (소유자·작업자). 파일은 웹 서버가 저장소에 먼저 올리고 경로·해시를 넘긴다.
-- 파일 없이 설명만 남길 수도 있다(5자 이상).
-- ---------------------------------------------------------------------------
create function public.register_remediation_evidence(
  p_task_id uuid,
  p_note text default null,
  p_storage_path text default null,
  p_file_name text default null,
  p_content_type text default null,
  p_sha256 text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_task public.remediation_tasks%rowtype;
  v_actor public.users%rowtype;
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
  v_name text := nullif(btrim(coalesce(p_file_name, '')), '');
  v_id uuid := gen_random_uuid();
  v_size bigint;
  v_parts text[];
  v_ext text;
begin
  select t.* into v_task from public.remediation_tasks t where t.id = p_task_id for update;
  select u.* into v_actor from public.users u
  where v_task.id is not null and u.tenant_id = v_task.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active' and u.role in ('owner', 'operator');
  if v_actor.id is null then
    raise exception '조치 과제가 없거나 증빙을 올릴 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  if char_length(coalesce(v_note, '')) > 1000 then
    raise exception '설명은 1000자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;

  if p_storage_path is null then
    if v_note is null or char_length(v_note) < 5 then
      raise exception '파일을 첨부하거나 조치 내용을 5자 이상 입력해 주세요' using errcode = 'invalid_parameter_value';
    end if;
  else
    -- <tenant>/<task>/<evidence_id>.<ext> 형식, 확장자와 형식이 맞아야 한다
    v_parts := string_to_array(p_storage_path, '/');
    v_ext := case p_content_type when 'image/png' then 'png' when 'image/jpeg' then 'jpg'
                  when 'application/pdf' then 'pdf' when 'text/plain' then 'txt' end;
    if cardinality(v_parts) <> 3 or v_parts[1] <> v_task.tenant_id::text or v_parts[2] <> v_task.id::text
       or v_parts[3] !~ '^[0-9a-f-]{36}\.(png|jpg|pdf|txt)$'
       or private.try_uuid(split_part(v_parts[3], '.', 1)) is null
       or v_ext is null or split_part(v_parts[3], '.', 2) <> v_ext then
      raise exception '증빙 파일 경로나 형식이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    if v_name is null or char_length(v_name) > 200 or v_name ~ '[[:cntrl:]/\\]' then
      raise exception '파일 이름이 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    if coalesce(p_sha256, '') !~ '^[0-9a-f]{64}$' then
      raise exception '파일 해시가 올바르지 않습니다' using errcode = 'invalid_parameter_value';
    end if;
    select coalesce((o.metadata ->> 'size')::bigint, 0) into v_size
    from storage.objects o
    where o.bucket_id = 'remediation-evidence' and o.name = p_storage_path;
    if v_size is null then
      raise exception '저장소에 증빙 파일이 없습니다' using errcode = 'invalid_parameter_value';
    end if;
    if v_size < 1 or v_size > 10485760 then
      raise exception '증빙 파일은 10MB 이하여야 합니다' using errcode = 'invalid_parameter_value';
    end if;
    if (select count(*) from public.remediation_evidence e
        where e.task_id = p_task_id and e.storage_path is not null and e.voided_at is null) >= 5 then
      raise exception '과제 하나에 증빙 파일은 5개까지 올릴 수 있습니다(무효 처리한 파일 제외)'
        using errcode = 'invalid_parameter_value';
    end if;
    v_id := private.try_uuid(split_part(v_parts[3], '.', 1));
  end if;

  insert into public.remediation_evidence (id, tenant_id, task_id, storage_path, file_name, content_type,
    size_bytes, sha256, note, uploaded_by)
  values (v_id, v_task.tenant_id, p_task_id, p_storage_path, v_name,
    case when p_storage_path is not null then p_content_type end,
    v_size, case when p_storage_path is not null then p_sha256 end, v_note, v_actor.id);

  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, from_status, to_status, detail)
  values (v_task.tenant_id, p_task_id, v_actor.id, 'evidence_added', v_task.status, v_task.status,
    left('증빙 첨부: ' || coalesce(v_name || ' (' || pg_catalog.pg_size_pretty(v_size) || ')', '설명만')
      || coalesce(' / ' || v_note, ''), 1000));
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 무효 표시 (올린 사람 또는 소유자). 파일·기록은 그대로 남는다.
-- ---------------------------------------------------------------------------
create function public.void_remediation_evidence(p_evidence_id uuid, p_reason text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ev public.remediation_evidence%rowtype;
  v_actor public.users%rowtype;
  v_reason text := nullif(btrim(coalesce(p_reason, '')), '');
begin
  select e.* into v_ev from public.remediation_evidence e where e.id = p_evidence_id for update;
  select u.* into v_actor from public.users u
  where v_ev.id is not null and u.tenant_id = v_ev.tenant_id
    and u.auth_user_id = (select auth.uid()) and u.status = 'active'
    and (u.role = 'owner' or (u.role = 'operator' and u.id = v_ev.uploaded_by));
  if v_actor.id is null then
    raise exception '증빙이 없거나 무효 처리할 권한이 없습니다(올린 사람 또는 소유자만)'
      using errcode = 'insufficient_privilege';
  end if;
  if v_ev.voided_at is not null then
    raise exception '이미 무효 처리된 증빙입니다' using errcode = 'object_not_in_prerequisite_state';
  end if;
  if v_reason is null or char_length(v_reason) < 5 or char_length(v_reason) > 500 then
    raise exception '무효 사유를 5자 이상 500자 이하로 입력해 주세요' using errcode = 'invalid_parameter_value';
  end if;
  update public.remediation_evidence
  set voided_at = clock_timestamp(), voided_by = v_actor.id, void_reason = v_reason
  where id = p_evidence_id;
  insert into public.remediation_events (tenant_id, task_id, actor_user_id, event, detail)
  values (v_ev.tenant_id, v_ev.task_id, v_actor.id, 'evidence_voided',
    left('증빙 무효: ' || coalesce(v_ev.file_name, '설명') || ' / 사유: ' || v_reason, 1000));
end;
$$;

-- ---------------------------------------------------------------------------
-- 접속 기록: 증빙 다운로드(구성원). 나머지는 20261201050000 과 같다.
-- ---------------------------------------------------------------------------
create or replace function public.record_access_event(
  p_event text,
  p_tenant_id uuid default null,
  p_run_id uuid default null,
  p_detail text default null,
  p_ip text default null,
  p_user_agent text default null
)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ip text;
  v_count int;
  v_tenant uuid;
begin
  if (select auth.uid()) is null then
    raise exception '로그인이 필요합니다' using errcode = 'insufficient_privilege';
  end if;
  begin
    v_ip := host(nullif(btrim(coalesce(p_ip, '')), '')::inet);
  exception when others then
    v_ip := null;
  end;

  if p_event = 'login' then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'login', '매직 링크 로그인', v_ip, left(p_user_agent, 300)
    from public.users u
    where u.auth_user_id = (select auth.uid()) and u.status = 'active';
  elsif p_event = 'report_download' then
    select r.tenant_id into v_tenant from public.assessment_runs r where r.id = p_run_id;
    insert into public.access_logs (tenant_id, user_id, event, run_id, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'report_download', p_run_id, left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where v_tenant is not null and u.tenant_id = v_tenant
      and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  elsif p_event = 'audit_export' then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'audit_export', left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid())
      and u.status = 'active' and u.role = 'owner';
  elsif p_event = 'evidence_download' then
    insert into public.access_logs (tenant_id, user_id, event, detail, ip_address, user_agent)
    select u.tenant_id, u.id, 'evidence_download', left(p_detail, 500), v_ip, left(p_user_agent, 300)
    from public.users u
    where u.tenant_id = p_tenant_id and u.auth_user_id = (select auth.uid()) and u.status = 'active';
  else
    raise exception '알 수 없는 기록 종류입니다' using errcode = 'invalid_parameter_value';
  end if;
  get diagnostics v_count = row_count;
  if v_count = 0 and p_event <> 'login' then
    raise exception '기록할 권한이 없습니다' using errcode = 'insufficient_privilege';
  end if;
  return v_count;
end;
$$;

revoke execute on function public.register_remediation_evidence(uuid, text, text, text, text, text)
  from public, anon, authenticated, service_role;
revoke execute on function public.void_remediation_evidence(uuid, text) from public, anon, authenticated, service_role;
revoke execute on function private.guard_remediation_evidence() from public, anon, authenticated, service_role;
grant execute on function public.register_remediation_evidence(uuid, text, text, text, text, text) to authenticated;
grant execute on function public.void_remediation_evidence(uuid, text) to authenticated;
