-- 로그인 토큰 만료 시간. 출처: supabase/supabase docker/volumes/db/jwt.sql (Apache-2.0)
\set jwt_exp `echo "$JWT_EXP"`

ALTER DATABASE postgres SET "app.settings.jwt_exp" TO :'jwt_exp';
