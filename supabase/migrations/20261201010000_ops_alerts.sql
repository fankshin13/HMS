-- 운영 장애 알림: 분석 실패·보고서 생성 실패·워커 중단을 소유자·작업자에게 메일로 알린다.
--
-- 구조
--   1) 실패 감지: assessment_runs / report_jobs 가 failed 로 바뀌면 트리거가 발송 대기열(outbox)에 쌓는다.
--   2) 워커 중단 감지: 워커가 1분마다 worker_heartbeats 를 갱신하고, 예약 작업이 5분마다 확인한다.
--      10분 넘게 갱신이 없으면 '중단' 1건, 다시 갱신되면 '복구' 1건을 보낸다(같은 장애는 한 번만).
--   3) 발송: 예약 작업이 1분마다 대기열을 Resend API 로 보낸다(pg_net). API 키는 Vault 의
--      'resend_alert_api_key' 에만 둔다. 워커·웹 앱에는 메일 키가 없다.
-- 모든 객체는 private 스키마(API 비노출)에 둔다.

create table private.alert_settings (
  key text primary key check (key in ('app_url', 'alert_from')),
  value text not null
);

create table private.worker_heartbeats (
  worker_id text primary key,
  last_seen timestamptz not null default now(),
  version text
);

create table private.alert_outbox (
  id bigint generated always as identity primary key,
  tenant_id uuid references public.tenants (id) on delete cascade, -- null 이면 플랫폼 알림(전체 워크스페이스)
  kind text not null check (kind in ('run_failed', 'report_failed', 'worker_down', 'worker_recovered', 'test')),
  ref_id uuid,
  subject text not null,
  body text not null,
  created_at timestamptz not null default now(),
  attempts int not null default 0,
  sent_at timestamptz,
  request_ids bigint[],
  last_error text
);
create index alert_outbox_pending_idx on private.alert_outbox (created_at) where sent_at is null;
create index alert_outbox_tenant_idx on private.alert_outbox (tenant_id);

create table private.platform_alert_state (
  name text primary key check (name in ('worker_down')),
  opened_at timestamptz not null default now()
);

revoke all on private.alert_settings, private.worker_heartbeats, private.alert_outbox,
  private.platform_alert_state from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 받는 사람: 해당 워크스페이스의 활성 소유자·작업자 (tenant 가 null 이면 모든 워크스페이스)
-- ---------------------------------------------------------------------------
create function private.alert_recipients(p_tenant_id uuid)
returns text[]
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(array_agg(distinct lower(u.email) order by lower(u.email)), '{}')
  from public.users u
  where u.status = 'active'
    and u.role in ('owner', 'operator')
    and (p_tenant_id is null or u.tenant_id = p_tenant_id);
$$;

create function private.app_link(p_path text)
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(rtrim((select s.value from private.alert_settings s where s.key = 'app_url'), '/') || p_path, '');
$$;

-- ---------------------------------------------------------------------------
-- 실패 감지 트리거
-- ---------------------------------------------------------------------------
create function private.enqueue_run_failed_alert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.status = 'failed' and old.status is distinct from 'failed' then
    insert into private.alert_outbox (tenant_id, kind, ref_id, subject, body)
    values (
      new.tenant_id, 'run_failed', new.id,
      '[HMS 취약점 진단] 진단 분석 실패: ' || left(new.title, 80),
      '진단 차수 「' || left(new.title, 200) || '」의 분석이 실패했습니다.' || chr(10)
        || '시각: ' || to_char(now() at time zone 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') || ' (한국 시간)' || chr(10)
        || '확인: ' || private.app_link('/assessments/' || new.id) || chr(10) || chr(10)
        || '같은 결과 파일을 새 진단 차수로 다시 업로드해 주세요. 계속 실패하면 운영 담당자에게 알려 주세요.'
    );
  end if;
  return new;
end;
$$;

create trigger assessment_runs_failed_alert
  after update of status on public.assessment_runs
  for each row execute function private.enqueue_run_failed_alert();

create function private.enqueue_report_failed_alert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_title text;
begin
  if new.status = 'failed' and (tg_op = 'INSERT' or old.status is distinct from 'failed') then
    select r.title into v_title from public.assessment_runs r where r.id = new.assessment_run_id;
    insert into private.alert_outbox (tenant_id, kind, ref_id, subject, body)
    values (
      new.tenant_id, 'report_failed', new.assessment_run_id,
      '[HMS 취약점 진단] 보고서 생성 실패: ' || left(coalesce(v_title, ''), 80),
      '진단 차수 「' || left(coalesce(v_title, ''), 200) || '」의 보고서 생성이 실패했습니다.' || chr(10)
        || '오류: ' || left(coalesce(new.error_message, '알 수 없음'), 300) || chr(10)
        || '시각: ' || to_char(now() at time zone 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') || ' (한국 시간)' || chr(10)
        || '확인: ' || private.app_link('/assessments/' || new.assessment_run_id || '/reports') || chr(10) || chr(10)
        || '보고서 화면에서 "조판 재시도"를 눌러 주세요. 판정 결과는 그대로 남아 있습니다.'
    );
  end if;
  return new;
end;
$$;

create trigger report_jobs_failed_alert
  after insert or update of status on public.report_jobs
  for each row execute function private.enqueue_report_failed_alert();

-- ---------------------------------------------------------------------------
-- 워커 중단 감시 (예약 작업이 5분마다 호출). 반환: ok | down | still_down | recovered | unknown
-- ---------------------------------------------------------------------------
create function private.check_worker_heartbeat(p_stale interval default interval '10 minutes')
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_last timestamptz;
  v_open timestamptz;
begin
  select max(h.last_seen) into v_last from private.worker_heartbeats h;
  if v_last is null then
    return 'unknown'; -- 아직 한 번도 신호를 받지 못함(배포 전)
  end if;
  select s.opened_at into v_open from private.platform_alert_state s where s.name = 'worker_down' for update;

  if v_last < now() - p_stale then
    if v_open is not null then
      return 'still_down';
    end if;
    insert into private.platform_alert_state (name, opened_at) values ('worker_down', now());
    insert into private.alert_outbox (tenant_id, kind, subject, body)
    values (
      null, 'worker_down',
      '[HMS 취약점 진단] 진단 워커 응답 없음',
      '진단 워커가 ' || to_char(v_last at time zone 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') || ' (한국 시간) 이후 응답하지 않습니다.' || chr(10)
        || '그동안 업로드한 결과 파일의 분석과 보고서 생성이 대기 상태로 남습니다(데이터는 보존됨).' || chr(10) || chr(10)
        || '운영 담당자는 Fly 대시보드의 hmva-worker 상태와 로그(Live Logs)를 확인해 주세요.' || chr(10)
        || '복구되면 안내 메일을 다시 보냅니다.'
    );
    return 'down';
  end if;

  if v_open is not null then
    delete from private.platform_alert_state where name = 'worker_down';
    insert into private.alert_outbox (tenant_id, kind, subject, body)
    values (
      null, 'worker_recovered',
      '[HMS 취약점 진단] 진단 워커 복구됨',
      '진단 워커가 다시 동작합니다(중단 감지: ' || to_char(v_open at time zone 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') || ', 복구 확인: '
        || to_char(now() at time zone 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') || ' 한국 시간).' || chr(10)
        || '대기 중이던 분석과 보고서 생성은 순서대로 처리됩니다.'
    );
    return 'recovered';
  end if;
  return 'ok';
end;
$$;

-- ---------------------------------------------------------------------------
-- 발송 (예약 작업이 1분마다 호출). Resend API 키는 Vault 'resend_alert_api_key'.
-- 키·발신 주소가 없으면 아무것도 보내지 않고 대기열에 남긴다. 반환: 이번에 보낸 알림 수.
-- ---------------------------------------------------------------------------
create function private.send_pending_alerts(p_limit int default 20)
returns int
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key text;
  v_from text := (select s.value from private.alert_settings s where s.key = 'alert_from');
  v_alert record;
  v_recipients text[];
  v_to text;
  v_ids bigint[];
  v_req bigint;
  v_count int := 0;
  v_vault name;
  v_net name;
begin
  -- vault·net 은 Supabase 에만 있다. 스키마 이름을 실행 시점에 조회해 써서 로컬 정적 검사와 분리한다
  select n.nspname into v_vault from pg_catalog.pg_namespace n where n.nspname = 'vault';
  select n.nspname into v_net from pg_catalog.pg_namespace n where n.nspname = 'net';
  if v_vault is null or v_net is null then
    return 0;
  end if;
  execute format('select decrypted_secret from %I.decrypted_secrets where name = $1 limit 1', v_vault)
    into v_key using 'resend_alert_api_key';
  if v_key is null or v_from is null then
    return 0;
  end if;

  for v_alert in
    select o.* from private.alert_outbox o
    where o.sent_at is null and o.attempts < 5
    order by o.created_at
    limit p_limit
    for update skip locked
  loop
    v_recipients := private.alert_recipients(v_alert.tenant_id);
    if cardinality(v_recipients) = 0 then
      update private.alert_outbox set sent_at = now(), last_error = 'no_recipients' where id = v_alert.id;
      continue;
    end if;
    v_ids := '{}';
    begin
      -- 받는 사람끼리 주소가 보이지 않도록 한 명씩 보낸다
      foreach v_to in array v_recipients loop
        execute format('select %I.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := 10000)',
            v_net)
          into strict v_req
          using 'https://api.resend.com/emails',
            jsonb_build_object('from', v_from, 'to', jsonb_build_array(v_to),
              'subject', v_alert.subject, 'text', v_alert.body),
            jsonb_build_object('Content-Type', 'application/json', 'Authorization', 'Bearer ' || v_key);
        v_ids := v_ids || v_req;
      end loop;
      update private.alert_outbox
      set sent_at = now(), attempts = attempts + 1, request_ids = v_ids, last_error = null
      where id = v_alert.id;
      v_count := v_count + 1;
    exception when others then
      update private.alert_outbox
      set attempts = attempts + 1, last_error = left(sqlerrm, 300)
      where id = v_alert.id;
    end;
  end loop;
  return v_count;
end;
$$;

revoke execute on function private.alert_recipients(uuid), private.app_link(text),
  private.check_worker_heartbeat(interval), private.send_pending_alerts(int)
  from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 예약 작업 등록 (pg_cron·pg_net 을 쓸 수 있는 환경에서만. 로컬 테스트 DB 에서는 건너뛴다)
-- ---------------------------------------------------------------------------
do $do$
begin
  if exists (select 1 from pg_available_extensions where name = 'pg_cron')
     and exists (select 1 from pg_available_extensions where name = 'pg_net') then
    create extension if not exists pg_net with schema extensions;
    create extension if not exists pg_cron with schema pg_catalog;
    perform cron.schedule('hms-check-worker-heartbeat', '*/5 * * * *', 'select private.check_worker_heartbeat()');
    perform cron.schedule('hms-send-alerts', '* * * * *', 'select private.send_pending_alerts()');
  else
    raise notice 'pg_cron/pg_net 이 없어 알림 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;
