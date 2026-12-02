-- =============================================================================
-- 시스템 취약점 진단 - Oracle 표준 점검 스크립트
--   대상: Oracle Database 12c R2 이상(19c 권장), Unix/Linux DB 서버
--   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
--
-- 이 스크립트는 읽기 전용입니다. SELECT 조회와 파일 목록·설정 내용 확인만 하며 DB·OS 설정을 바꾸지 않습니다.
-- 비밀번호·해시 등 비밀 값은 수집하지 않습니다(계정 이름·상태·정책 값만).
--
-- 실행(oracle 계정으로 DB 서버에서, 결과를 파일로 저장):
--   sqlplus -S "/ as sysdba" @kisa_check_oracle.sql > ORACLE_$(hostname)_$(date +%Y%m%d%H%M%S).txt
-- 여러 인스턴스가 있으면 ORACLE_SID 를 바꿔 인스턴스마다 실행합니다.
-- SCRIPT_VERSION=1.0.0
-- =============================================================================
whenever sqlerror continue
set echo off feedback off heading off pagesize 0 linesize 32767 long 100000
set trimout on trimspool on verify off tab off define off serveroutput off

select '[START] OS=Oracle HOSTNAME=' || regexp_replace(instance_name, '[^A-Za-z0-9._-]', '_')
       || '@' || regexp_replace(host_name, '[^A-Za-z0-9._-]', '_')
       || ' DATE=' || to_char(sysdate, 'YYYY-MM-DD"T"HH24:MI:SS')
       || ' SCRIPT=kisa_check_oracle.sql VERSION=1.0.0'
from v$instance;
select '[INFO] DB_VERSION=' || version from v$instance;
select '[INFO] INSTANCE=' || instance_name from v$instance;

-- 계정 판단에 쓰는 기준: Oracle 이 관리하는 기본 계정(ORACLE_MAINTAINED='Y')과 그 밖의 계정

prompt ==== D-01 BEGIN ====
prompt $ dba_users_with_defpwd (초기 비밀번호 그대로인 계정)
select 'DEFPWD_USER=' || d.username || ' STATUS=' || replace(u.account_status, ' ', '_')
from dba_users_with_defpwd d join dba_users u on u.username = d.username
order by d.username;
prompt ==== D-01 END ====

prompt ==== D-02 BEGIN ====
prompt $ dba_users (계정 상태·마지막 로그인)
select 'USER=' || username || ' STATUS=' || replace(account_status, ' ', '_')
       || ' MAINTAINED=' || oracle_maintained
       || ' LAST_LOGIN=' || nvl(to_char(last_login, 'YYYY-MM-DD'), 'NONE')
       || ' CREATED=' || to_char(created, 'YYYY-MM-DD')
from dba_users
order by username;
prompt ==== D-02 END ====

prompt ==== D-03 BEGIN ====
prompt $ dba_profiles (비밀번호 사용 기간·복잡도)
select 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || replace(limit, ' ', '_')
from dba_profiles
where resource_name in ('PASSWORD_LIFE_TIME', 'PASSWORD_VERIFY_FUNCTION')
  and (profile = 'DEFAULT'
       or profile in (select profile from dba_users where account_status = 'OPEN'))
order by profile, resource_name;
prompt ==== D-03 END ====

prompt ==== D-04 BEGIN ====
prompt $ dba_role_privs·v$pwfile_users (관리자 권한 보유 계정)
select 'GRANTEE=' || p.grantee || ' ROLE=' || p.granted_role
       || ' MAINTAINED=' || nvl(u.oracle_maintained, nvl(r.oracle_maintained, 'N'))
from dba_role_privs p
left join dba_users u on u.username = p.grantee
left join dba_roles r on r.role = p.grantee
where p.granted_role in ('DBA', 'IMP_FULL_DATABASE', 'EXP_FULL_DATABASE', 'DATAPUMP_IMP_FULL_DATABASE')
order by p.granted_role, p.grantee;
select 'PWFILE_USER=' || username || ' SYSDBA=' || sysdba || ' SYSOPER=' || sysoper from v$pwfile_users
order by username;
prompt ==== D-04 END ====

prompt ==== D-05 BEGIN ====
prompt $ dba_profiles (비밀번호 재사용 제한)
select 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || replace(limit, ' ', '_')
from dba_profiles
where resource_name in ('PASSWORD_REUSE_TIME', 'PASSWORD_REUSE_MAX')
  and (profile = 'DEFAULT'
       or profile in (select profile from dba_users where account_status = 'OPEN'))
order by profile, resource_name;
prompt ==== D-05 END ====

prompt ==== D-06 BEGIN ====
prompt $ dba_users (사용 중인 일반 계정 — 공용 계정 여부는 담당자 확인)
select 'USER=' || username || ' LAST_LOGIN=' || nvl(to_char(last_login, 'YYYY-MM-DD'), 'NONE')
from dba_users
where account_status = 'OPEN' and oracle_maintained = 'N'
order by username;
prompt ==== D-06 END ====

prompt ==== D-07 BEGIN ====
prompt $ ps -eo user,args (DB·리스너 구동 계정)
host ps -eo user,args 2>&1 | grep -E '[o]ra_pmon_|[t]nslsnr' | awk '{print "PROCESS_USER=" $1 " CMD=" $2}'
prompt ==== D-07 END ====

prompt ==== D-08 BEGIN ====
prompt $ dba_users.password_versions (비밀번호 해시 알고리즘)
select 'USER=' || username || ' VERSIONS=' || nvl(replace(trim(password_versions), ' ', '_'), 'NONE')
from dba_users
where account_status = 'OPEN' and authentication_type = 'PASSWORD'
order by username;
prompt $ sqlnet.ora ALLOWED_LOGON_VERSION
host grep -i 'ALLOWED_LOGON_VERSION' "${TNS_ADMIN:-$ORACLE_HOME/network/admin}/sqlnet.ora" 2>/dev/null | sed 's/^/SQLNET: /' || true
prompt ==== D-08 END ====

prompt ==== D-09 BEGIN ====
prompt $ dba_profiles (로그인 실패 잠금)
select 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || replace(limit, ' ', '_')
from dba_profiles
where resource_name = 'FAILED_LOGIN_ATTEMPTS'
  and (profile = 'DEFAULT'
       or profile in (select profile from dba_users where account_status = 'OPEN'))
order by profile;
prompt ==== D-09 END ====

prompt ==== D-10 BEGIN ====
prompt $ sqlnet.ora TCP.VALIDNODE_CHECKING·TCP.INVITED_NODES
host f="${TNS_ADMIN:-$ORACLE_HOME/network/admin}/sqlnet.ora"; if [ -f "$f" ]; then grep -iE '^[[:space:]]*TCP\.(VALIDNODE_CHECKING|INVITED_NODES|EXCLUDED_NODES)' "$f" | sed 's/^/SQLNET: /'; echo "SQLNET_FILE=FOUND"; else echo "SQLNET_FILE=NOT_FOUND"; fi
prompt ==== D-10 END ====

prompt ==== D-11 BEGIN ====
prompt $ 시스템 테이블·딕셔너리 조회 권한(Oracle 관리 계정·역할 제외)
select 'GRANTEE=' || grantee || ' PRIV=' || replace(privilege, ' ', '_')
from dba_sys_privs
where privilege in ('SELECT ANY DICTIONARY', 'SELECT ANY TABLE')
  and grantee not in (select username from dba_users where oracle_maintained = 'Y')
  and grantee not in (select role from dba_roles where oracle_maintained = 'Y')
order by grantee;
select 'GRANTEE=' || grantee || ' OBJECT=SYS.' || table_name || ' PRIV=' || privilege
from dba_tab_privs
where owner = 'SYS'
  and table_name in ('USER$', 'LINK$', 'AUD$', 'DEFAULT_PWD$', 'ENC$', 'PROXY_DATA$', 'PROXY_ROLE_DATA$',
                     'USER_HISTORY$', 'XS$VERIFIERS', 'CDB_LOCAL_ADMINAUTH$', 'PDB_SYNC$')
  and grantee not in (select username from dba_users where oracle_maintained = 'Y')
  and grantee not in (select role from dba_roles where oracle_maintained = 'Y')
order by grantee, table_name;
prompt ==== D-11 END ====

prompt ==== D-12 BEGIN ====
prompt $ v$instance.version (12c R2 이후 리스너 비밀번호 미지원)
select 'DB_VERSION=' || version from v$instance;
host f="${TNS_ADMIN:-$ORACLE_HOME/network/admin}/listener.ora"; if [ -f "$f" ]; then grep -iE '^[[:space:]]*PASSWORDS_' "$f" | sed 's/=.*/= (값 생략)/; s/^/LISTENER: /'; fi
prompt ==== D-12 END ====

prompt ==== D-13 BEGIN ====
prompt NOT_APPLICABLE=ODBC/OLE-DB 데이터 소스 점검은 Windows OS 대상(Oracle 서버 점검 제외)
prompt ==== D-13 END ====

prompt ==== D-14 BEGIN ====
prompt $ ls -l 주요 설정·비밀번호 파일
host for f in "$ORACLE_HOME"/dbs/init*.ora "$ORACLE_HOME"/dbs/spfile*.ora "$ORACLE_HOME"/dbs/orapw* "${TNS_ADMIN:-$ORACLE_HOME/network/admin}"/listener.ora "${TNS_ADMIN:-$ORACLE_HOME/network/admin}"/sqlnet.ora "${TNS_ADMIN:-$ORACLE_HOME/network/admin}"/tnsnames.ora; do [ -e "$f" ] && ls -l "$f" | awk '{print "FILE_PERM=" $1 " OWNER=" $3 " GROUP=" $4 " PATH=" $NF}'; done; true
prompt ==== D-14 END ====

prompt ==== D-15 BEGIN ====
prompt $ listener.ora ADMIN_RESTRICTIONS·리스너 로그 권한
host f="${TNS_ADMIN:-$ORACLE_HOME/network/admin}/listener.ora"; if [ -f "$f" ]; then grep -iE '^[[:space:]]*ADMIN_RESTRICTIONS_' "$f" | sed 's/^/LISTENER: /'; ls -l "$f" | awk '{print "FILE_PERM=" $1 " PATH=" $NF}'; echo "LISTENER_FILE=FOUND"; else echo "LISTENER_FILE=NOT_FOUND"; fi
host d="$ORACLE_BASE/diag/tnslsnr"; [ -d "$d" ] && find "$d" -maxdepth 4 -type d \( -name trace -o -name alert \) -exec ls -ld {} \; 2>/dev/null | awk '{print "LOG_DIR_PERM=" $1 " PATH=" $NF}'; true
prompt ==== D-15 END ====

prompt ==== D-16 BEGIN ====
prompt NOT_APPLICABLE=Windows 인증 모드는 MSSQL 대상
prompt ==== D-16 END ====

prompt ==== D-17 BEGIN ====
prompt $ 감사 테이블 접근 권한(Oracle 관리 계정·역할 제외)
select 'GRANTEE=' || grantee || ' OBJECT=' || owner || '.' || table_name || ' PRIV=' || privilege
from dba_tab_privs
where ((owner = 'SYS' and table_name in ('AUD$', 'FGA_LOG$')) or owner = 'AUDSYS')
  and grantee not in (select username from dba_users where oracle_maintained = 'Y')
  and grantee not in (select role from dba_roles where oracle_maintained = 'Y')
order by grantee, table_name;
select 'GRANTEE=' || grantee || ' ROLE=' || granted_role
from dba_role_privs
where granted_role in ('AUDIT_ADMIN', 'AUDIT_VIEWER', 'DELETE_CATALOG_ROLE')
  and grantee not in (select username from dba_users where oracle_maintained = 'Y')
  and grantee not in (select role from dba_roles where oracle_maintained = 'Y')
order by grantee;
prompt ==== D-17 END ====

prompt ==== D-18 BEGIN ====
prompt $ PUBLIC 에 부여된 역할
select 'PUBLIC_ROLE=' || granted_role from dba_role_privs where grantee = 'PUBLIC' order by granted_role;
prompt ==== D-18 END ====

prompt ==== D-19 BEGIN ====
prompt $ v$parameter os_roles·remote_os_authent·remote_os_roles
select 'PARAM=' || upper(name) || ' VALUE=' || upper(nvl(value, 'FALSE'))
from v$parameter
where name in ('os_roles', 'remote_os_authent', 'remote_os_roles')
order by name;
prompt ==== D-19 END ====

prompt ==== D-20 BEGIN ====
prompt $ dba_objects (Oracle 관리 계정이 아닌 객체 소유자 — 인가 여부는 담당자 확인)
select 'OWNER=' || owner || ' OBJECTS=' || count(*)
from dba_objects
where owner not in (select username from dba_users where oracle_maintained = 'Y')
  and owner <> 'PUBLIC'
group by owner
order by owner;
prompt ==== D-20 END ====

prompt ==== D-21 BEGIN ====
prompt $ GRANT OPTION 을 역할이 아닌 계정에 직접 부여한 객체 권한
select 'GRANTEE=' || p.grantee || ' OBJECT=' || p.owner || '.' || p.table_name || ' PRIV=' || p.privilege
from dba_tab_privs p
where p.grantable = 'YES'
  and p.grantee <> p.owner
  and p.grantee in (select username from dba_users where oracle_maintained = 'N')
order by p.grantee, p.table_name
fetch first 200 rows only;
prompt ==== D-21 END ====

prompt ==== D-22 BEGIN ====
prompt $ v$parameter resource_limit
select 'PARAM=RESOURCE_LIMIT VALUE=' || upper(value) from v$parameter where name = 'resource_limit';
prompt ==== D-22 END ====

prompt ==== D-23 BEGIN ====
prompt NOT_APPLICABLE=xp_cmdshell 은 MSSQL 대상
prompt ==== D-23 END ====

prompt ==== D-24 BEGIN ====
prompt NOT_APPLICABLE=Registry Procedure 는 MSSQL 대상
prompt ==== D-24 END ====

prompt ==== D-25 BEGIN ====
prompt $ 버전·적용된 패치(Release Update)
select 'DB_VERSION=' || version from v$instance;
select 'PATCH=' || to_char(action_time, 'YYYY-MM-DD') || ' STATUS=' || status
       || ' DESC=' || regexp_replace(substr(description, 1, 120), '\s+', '_')
from (select action_time, status, description from dba_registry_sqlpatch
      where action = 'APPLY' order by action_time desc)
where rownum <= 5;
prompt ==== D-25 END ====

prompt ==== D-26 BEGIN ====
prompt $ 감사 설정(통합 감사 정책·audit_trail)
select 'UNIFIED_AUDITING=' || upper(value) from v$option where parameter = 'Unified Auditing';
select 'PARAM=AUDIT_TRAIL VALUE=' || upper(value) from v$parameter where name = 'audit_trail';
select 'ENABLED_POLICY=' || policy_name || ' SUCCESS=' || success || ' FAILURE=' || failure
from audit_unified_enabled_policies
order by policy_name;
prompt ==== D-26 END ====

prompt [END]
exit
