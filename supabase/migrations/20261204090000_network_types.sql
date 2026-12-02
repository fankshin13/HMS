-- 네트워크 장비 진단 지원(Cisco IOS 부터): 자산 종류와 KISA 네트워크 장비 '기능 관리' 분야 추가.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표 적재(20261204090100)와 나눈다.
alter type public.os_family add value if not exists 'cisco';
alter type public.compliance_category add value if not exists 'function_management';
