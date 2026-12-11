-- DBMS 3단계: Tibero 자산 종류 추가(기준표 D-01~D-26 은 1단계에서 적재됨).
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 대장 함수 수정(20270104090100)과 나눈다.
alter type public.os_family add value if not exists 'tibero';
