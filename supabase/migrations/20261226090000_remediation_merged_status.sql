-- 자산 합치기: 두 자산에 같은 항목 과제가 있으면 없어질 자산의 과제를 '통합됨'으로 보관한다.
-- 열거형 값 추가는 같은 트랜잭션에서 바로 쓸 수 없어 별도 파일로 둔다.
alter type public.remediation_status add value if not exists 'merged';
