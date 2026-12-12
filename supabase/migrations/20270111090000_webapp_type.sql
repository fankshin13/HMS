-- 웹 애플리케이션(URL) 취약점 진단: 자산 종류 'webapp'과 기준 분류 'web_application'을 추가한다.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표·진단 구조(20270111090100)와 나눈다.
alter type public.os_family add value if not exists 'webapp';
alter type public.compliance_category add value if not exists 'web_application';
