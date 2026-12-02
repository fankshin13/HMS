-- 웹 서비스 진단 지원: 웹서버·WAS 자산 종류 추가(Apache 부터, 이후 Tomcat·IIS·JEUS·WebtoB).
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 기준표 적재(20261203090100)와 나눈다.
alter type public.os_family add value if not exists 'apache';
alter type public.os_family add value if not exists 'tomcat';
alter type public.os_family add value if not exists 'iis';
alter type public.os_family add value if not exists 'jeus';
alter type public.os_family add value if not exists 'webtob';
