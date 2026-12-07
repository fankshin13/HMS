-- 진단 대상에 사용자 PC(Windows 10·11)를 추가한다. 기준표(PC-01~PC-18)는 다음 마이그레이션에서 적재한다.
-- enum 값은 추가한 트랜잭션 안에서 쓸 수 없으므로 별도 파일로 둔다.
alter type public.os_family add value if not exists 'windows_pc';
