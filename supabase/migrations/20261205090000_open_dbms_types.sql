-- DBMS 2단계: MySQL·MariaDB·PostgreSQL 자산 종류 추가(기준표 D-01~D-26 은 1단계에서 적재됨).
alter type public.os_family add value if not exists 'mysql';
alter type public.os_family add value if not exists 'mariadb';
alter type public.os_family add value if not exists 'postgresql';
