-- 보안 장비 진단 지원(FortiGate·Palo Alto 방화벽): 자산 종류 추가.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표 적재(20261208090100)와 나눈다.
alter type public.os_family add value if not exists 'fortigate';
alter type public.os_family add value if not exists 'paloalto';
