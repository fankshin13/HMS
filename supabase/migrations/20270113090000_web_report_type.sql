-- 웹 취약점 진단 결과보고서: 보고서 유형 'web' 을 추가한다.
-- 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 조판 요청 함수 수정(20270113090100)과 나눈다.
alter type public.report_type add value if not exists 'web';
