-- DBMS 3단계: Altibase 자산 종류 추가(기준표 D-01~D-26 은 1단계에서 적재됨).
-- 대장 가져오기의 DBMS 종류 목록(private.dbms_os_types)에는 20270104090100 에서 이미 들어 있다.
alter type public.os_family add value if not exists 'altibase';
