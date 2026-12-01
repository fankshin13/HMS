-- 조치 기한 알림: 담당자에게 기한 3일 전 1회, 기한이 지나면 주 1회 메일을 보낸다.
--   - 담당자별로 하루 한 통으로 묶는다(오전 9시, 한국 시간). 담당자가 없는 과제는 대상이 아니다.
--   - 진행 중 상태(미조치·조치 중·확인 대기)만 대상. 완료·위험 수용은 보내지 않는다.
--   - 기한을 바꾸면 새 기한 기준으로 다시 3일 전 알림이 간다.
--   - 발송은 기존 알림 대기열(private.alert_outbox)과 발송 작업을 그대로 쓴다(받는 사람 지정 칸 추가).

alter table public.remediation_tasks
  add column due_soon_notified_for date,          -- 3일 전 알림을 보낸 기한(기한이 바뀌면 다시 보냄)
  add column overdue_notified_at timestamptz;     -- 마지막 기한 초과 알림 시각(7일마다)

alter table private.alert_outbox add column recipient text; -- 지정하면 이 주소에만 보낸다
alter table private.alert_outbox drop constraint alert_outbox_kind_check;
alter table private.alert_outbox add constraint alert_outbox_kind_check
  check (kind in ('run_failed', 'report_failed', 'worker_down', 'worker_recovered', 'test', 'remediation_due'));

-- ---------------------------------------------------------------------------
-- 알림 만들기 (예약 작업이 매일 09:00 KST 에 호출). 반환: 대기열에 넣은 메일 수
-- ---------------------------------------------------------------------------
create function private.enqueue_remediation_reminders(
  p_today date default (now() at time zone 'Asia/Seoul')::date
)
returns int
language plpgsql
security definer
set search_path = ''
as $$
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
        '- ' || a.hostname || coalesce(' (' || a.ip_address || ')', '') || ' / ' || t.item_code || ' ' || g.name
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
$$;

revoke execute on function private.enqueue_remediation_reminders(date) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 발송 함수: recipient 가 있으면 그 주소에만 보낸다(그 밖은 20261201010000 과 같다)
-- ---------------------------------------------------------------------------
create or replace function private.send_pending_alerts(p_limit int default 20)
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
    v_recipients := case when v_alert.recipient is not null then array[v_alert.recipient]
                         else private.alert_recipients(v_alert.tenant_id) end;
    if cardinality(v_recipients) = 0 then
      update private.alert_outbox set sent_at = now(), last_error = 'no_recipients' where id = v_alert.id;
      continue;
    end if;
    v_ids := '{}';
    begin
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

-- 매일 00:00 UTC(= 09:00 한국 시간)
do $do$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('hms-remediation-reminders', '0 0 * * *', 'select private.enqueue_remediation_reminders()');
  else
    raise notice 'pg_cron 이 없어 조치 기한 알림 예약 작업을 등록하지 않습니다';
  end if;
end
$do$;
