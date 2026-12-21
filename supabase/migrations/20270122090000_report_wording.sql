-- 사용자에게 보이는 보고서 문구: "조판" → "생성" (보고서 생성 실패 알림 메일의 버튼 이름을 화면과 맞춘다).
-- 본문은 20261201010000_ops_alerts.sql 과 같고 마지막 안내 문구만 바뀐다.
create or replace function private.enqueue_report_failed_alert()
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
        || '보고서 화면에서 "생성 재시도"를 눌러 주세요. 판정 결과는 그대로 남아 있습니다.'
    );
  end if;
  return new;
end;
$$;
