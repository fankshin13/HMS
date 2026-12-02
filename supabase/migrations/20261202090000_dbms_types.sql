-- DBMS 진단 지원(1단계: Oracle·MSSQL): 자산 종류와 KISA DBMS 분야 추가.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표 적재(20261202090100)와 나눈다.
alter type public.os_family add value if not exists 'oracle';
alter type public.os_family add value if not exists 'mssql';
alter type public.compliance_category add value if not exists 'access_management';
alter type public.compliance_category add value if not exists 'option_management';
