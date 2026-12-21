-- Supabase 내부 역할 비밀번호(설치마다 POSTGRES_PASSWORD 로 설정). DB 를 처음 만들 때 한 번만 실행된다.
-- 출처: supabase/supabase docker/volumes/db/roles.sql (Apache-2.0). Edge Functions 를 쓰지 않으므로 supabase_functions_admin 은 뺐다.
\set pgpass `echo "$POSTGRES_PASSWORD"`

ALTER USER authenticator WITH PASSWORD :'pgpass';
ALTER USER pgbouncer WITH PASSWORD :'pgpass';
ALTER USER supabase_auth_admin WITH PASSWORD :'pgpass';
ALTER USER supabase_storage_admin WITH PASSWORD :'pgpass';
