-- 결과 파일을 만든 점검 스크립트 버전(머리말 VERSION=). 워커가 파싱할 때 채운다.
-- 예전 버전으로 계속 실행하는 것을 화면에서 알아챌 수 있게 한다. 이 기능 이전 업로드는 null(정보 없음).
alter table public.diagnostic_logs
  add column script_version varchar(20) check (script_version ~ '^[0-9]+(\.[0-9]+){0,3}$');
