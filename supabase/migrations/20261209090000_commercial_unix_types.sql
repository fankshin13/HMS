-- 상용 Unix(AIX·HP-UX·Solaris) 진단 지원: 자산 종류 추가.
-- 기준표는 Linux 와 같은 KISA Unix 서버 항목(U-01~U-67)과 ISMS-P 대응을 그대로 쓴다.
alter type public.os_family add value if not exists 'aix';
alter type public.os_family add value if not exists 'hpux';
alter type public.os_family add value if not exists 'solaris';
