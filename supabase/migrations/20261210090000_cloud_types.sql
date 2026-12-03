-- 클라우드 진단 지원(AWS 먼저): 자산 종류와 KISA 클라우드 분야 추가.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표 적재(20261210090100)와 나눈다.
alter type public.os_family add value if not exists 'aws';
-- KISA 클라우드 분야: 2. 권한 관리, 3. 가상 리소스 관리, 4. 운영 관리 (1. 계정 관리는 기존 값)
alter type public.compliance_category add value if not exists 'privilege_management';
alter type public.compliance_category add value if not exists 'virtual_resource_management';
alter type public.compliance_category add value if not exists 'operation_management';
