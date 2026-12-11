#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Tibero 표준 점검 스크립트 (Linux·Unix)
#   대상: Tibero 6 FS07 이상, Tibero 7
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 딕셔너리 뷰 SELECT 와 설정 파일(.tip)·파일 권한·프로세스 확인만 하며
# DB·OS 설정을 바꾸지 않습니다. 비밀번호·해시는 수집하지 않습니다(계정 이름·상태·정책 값만).
#
# 실행(DB 서버에서 Tibero 설치 OS 계정으로, TB_HOME·TB_SID 환경 변수가 잡힌 상태):
#   bash kisa_check_tibero.sh
#   DB 관리자 계정(기본 SYS)과 비밀번호를 한 번 묻습니다. 비밀번호는 명령줄에 남지 않도록 표준 입력으로 넘깁니다.
#   인스턴스가 여러 개면 TB_SID 를 바꿔 인스턴스마다 실행합니다: TB_SID=tibero2 bash kisa_check_tibero.sh
# 결과: 현재 디렉터리에 <호스트명>_tibero_<인스턴스>_<일시>.txt
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"

if [ -z "${TB_HOME:-}" ] || [ -z "${TB_SID:-}" ]; then
  echo "TB_HOME·TB_SID 환경 변수가 없습니다. Tibero 설치 OS 계정으로 로그인해 실행하세요." >&2
  exit 1
fi
TBSQL="$(command -v tbsql || true)"
[ -z "$TBSQL" ] && [ -x "$TB_HOME/client/bin/tbsql" ] && TBSQL="$TB_HOME/client/bin/tbsql"
if [ -z "$TBSQL" ]; then
  echo "tbsql 을 찾지 못했습니다(\$TB_HOME/client/bin)." >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
fi

SID_SAFE="$(printf '%s' "$TB_SID" | tr -c 'A-Za-z0-9._-' '_')"
OUT="${HOST}_tibero_${SID_SAFE}_${STAMP}.txt"
TIP="$TB_HOME/config/$TB_SID.tip"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

read -r -p "DB 관리자 계정 [SYS]: " DBUSER
read -r -s -p "비밀번호: " DBPASS
echo
DBUSER="${DBUSER:-SYS}"

# tbsql 실행: 접속 명령(비밀번호 포함)은 표준 입력으로만 넘긴다
run_sql() {
  { printf 'CONN %s/"%s"\n' "$DBUSER" "$DBPASS"; cat "$1"; printf '\nEXIT\n'; } | "$TBSQL" -s 2>&1
}

printf "SELECT 'KISA_CONNECTED' FROM DUAL;\n" >"$WORK/ping.sql"
if ! run_sql "$WORK/ping.sql" | grep -q 'KISA_CONNECTED'; then
  echo "DB 에 접속하지 못했습니다(계정·비밀번호·TB_SID 확인)." >&2
  exit 1
fi

# tip 파라미터 값(대소문자 무시, 주석 제외, 마지막 값)
tip_param() {
  [ -r "$TIP" ] || return 0
  grep -iE "^[[:space:]]*$1[[:space:]]*=" "$TIP" | tail -n 1 | sed 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*#.*$//; s/"//g; s/[[:space:]]*$//'
}
perm() {
  if [ -e "$1" ]; then ls -ld "$1" | awk '{print "FILE_PERM=" $1 " OWNER=" $3 " GROUP=" $4 " PATH=" $NF}'; fi
}
na() { printf "SELECT 'NOT_APPLICABLE=%s' FROM DUAL;\n" "$1"; }
mark() { printf "SELECT '==== %s %s ====' FROM DUAL;\n" "$1" "$2"; }

# 판정 기준 계정: Tibero 설치 시 만들어지는 시스템·예제 계정
SYSTEM_USERS="'SYS','SYSCAT','SYSGIS','OUTLN','TIBERO','TIBERO1','PUBLIC'"

cat >"$WORK/check.sql" <<EOF
SET HEADING OFF
SET FEEDBACK OFF
SET PAGESIZE 0
SET LINESIZE 32767
SET TRIMOUT ON
SET ECHO OFF
$(mark D-01 BEGIN)
SELECT 'DEFAULT_USER=' || username || ' STATUS=' || REPLACE(account_status, ' ', '_')
FROM dba_users WHERE username IN ('SYS', 'SYSCAT', 'SYSGIS', 'OUTLN', 'TIBERO', 'TIBERO1') ORDER BY username;
$(mark D-01 END)
$(mark D-02 BEGIN)
SELECT 'USER=' || username || ' STATUS=' || REPLACE(account_status, ' ', '_')
       || ' CREATED=' || TO_CHAR(created, 'YYYY-MM-DD')
       || ' SYSTEM=' || CASE WHEN username IN ($SYSTEM_USERS) THEN 'Y' ELSE 'N' END
FROM dba_users ORDER BY username;
$(mark D-02 END)
$(mark D-03 BEGIN)
SELECT 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || REPLACE(limit, ' ', '_')
FROM dba_profiles
WHERE resource_name IN ('PASSWORD_LIFE_TIME', 'PASSWORD_VERIFY_FUNCTION')
  AND (profile = 'DEFAULT' OR profile IN (SELECT profile FROM dba_users WHERE account_status = 'OPEN'))
ORDER BY profile, resource_name;
$(mark D-03 END)
$(mark D-04 BEGIN)
SELECT 'GRANTEE=' || grantee || ' ROLE=' || granted_role
       || ' MAINTAINED=' || CASE WHEN grantee IN ($SYSTEM_USERS) AND grantee NOT IN ('TIBERO', 'TIBERO1') THEN 'Y' ELSE 'N' END
FROM dba_role_privs WHERE granted_role = 'DBA' ORDER BY grantee;
$(mark D-04 END)
$(mark D-05 BEGIN)
SELECT 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || REPLACE(limit, ' ', '_')
FROM dba_profiles
WHERE resource_name IN ('PASSWORD_REUSE_TIME', 'PASSWORD_REUSE_MAX')
  AND (profile = 'DEFAULT' OR profile IN (SELECT profile FROM dba_users WHERE account_status = 'OPEN'))
ORDER BY profile, resource_name;
$(mark D-05 END)
$(mark D-06 BEGIN)
SELECT 'USER=' || username FROM dba_users
WHERE account_status = 'OPEN' AND username NOT IN ($SYSTEM_USERS) ORDER BY username;
$(mark D-06 END)
$(mark D-07 BEGIN)
$(mark D-07 END)
$(mark D-08 BEGIN)
$(mark D-08 END)
$(mark D-09 BEGIN)
SELECT 'PROFILE=' || profile || ' RESOURCE=' || resource_name || ' LIMIT=' || REPLACE(limit, ' ', '_')
FROM dba_profiles
WHERE resource_name = 'FAILED_LOGIN_ATTEMPTS'
  AND (profile = 'DEFAULT' OR profile IN (SELECT profile FROM dba_users WHERE account_status = 'OPEN'))
ORDER BY profile;
$(mark D-09 END)
$(mark D-10 BEGIN)
$(mark D-10 END)
$(mark D-11 BEGIN)
SELECT 'GRANTEE=' || grantee || ' PRIV=' || REPLACE(privilege, ' ', '_')
FROM dba_sys_privs
WHERE privilege IN ('SELECT ANY DICTIONARY', 'SELECT ANY TABLE')
  AND grantee NOT IN ($SYSTEM_USERS) AND grantee NOT IN ('DBA')
ORDER BY grantee;
SELECT 'GRANTEE=' || grantee || ' OBJECT=' || owner || '.' || table_name || ' PRIV=' || privilege
FROM dba_tab_privs
WHERE owner = 'SYS' AND table_name LIKE '\_DD\_%' ESCAPE '\\'
  AND grantee NOT IN ($SYSTEM_USERS) AND grantee NOT IN ('DBA')
ORDER BY grantee, table_name;
$(mark D-11 END)
$(mark D-12 BEGIN)
$(na "리스너 비밀번호는 Oracle 대상(Tibero 리스너는 DB 서버 프로세스에 포함)")
$(mark D-12 END)
$(mark D-13 BEGIN)
$(na "ODBC/OLE-DB 데이터 소스 점검은 Windows OS 대상")
$(mark D-13 END)
$(mark D-14 BEGIN)
$(mark D-14 END)
$(mark D-15 BEGIN)
$(na "리스너 로그·trace 파일 점검은 Oracle 리스너(listener.ora) 대상")
$(mark D-15 END)
$(mark D-16 BEGIN)
$(na "Windows 인증 모드는 MSSQL 대상")
$(mark D-16 END)
$(mark D-17 BEGIN)
SELECT 'GRANTEE=' || grantee || ' OBJECT=' || owner || '.' || table_name || ' PRIV=' || privilege
FROM dba_tab_privs
WHERE owner = 'SYS' AND (table_name LIKE '%AUD%')
  AND grantee NOT IN ($SYSTEM_USERS) AND grantee NOT IN ('DBA')
ORDER BY grantee, table_name;
$(mark D-17 END)
$(mark D-18 BEGIN)
SELECT 'PUBLIC_ROLE=' || granted_role FROM dba_role_privs WHERE grantee = 'PUBLIC' ORDER BY granted_role;
$(mark D-18 END)
$(mark D-19 BEGIN)
$(na "OS_ROLES·REMOTE_OS_AUTHENT·REMOTE_OS_ROLES 는 Oracle 파라미터")
$(mark D-19 END)
$(mark D-20 BEGIN)
SELECT 'OWNER=' || owner || ' OBJECTS=' || COUNT(*)
FROM dba_objects WHERE owner NOT IN ($SYSTEM_USERS)
GROUP BY owner ORDER BY owner;
$(mark D-20 END)
$(mark D-21 BEGIN)
SELECT 'GRANTEE=' || grantee || ' OBJECT=' || owner || '.' || table_name || ' PRIV=' || privilege
FROM (SELECT grantee, owner, table_name, privilege FROM dba_tab_privs
      WHERE grantable = 'YES' AND grantee <> owner
        AND grantee IN (SELECT username FROM dba_users WHERE username NOT IN ($SYSTEM_USERS))
      ORDER BY grantee, table_name)
WHERE ROWNUM <= 200;
$(mark D-21 END)
$(mark D-22 BEGIN)
$(na "RESOURCE_LIMIT 은 Oracle 파라미터")
$(mark D-22 END)
$(mark D-23 BEGIN)
$(na "xp_cmdshell 은 MSSQL 대상")
$(mark D-23 END)
$(mark D-24 BEGIN)
$(na "Registry Procedure 는 MSSQL 대상")
$(mark D-24 END)
$(mark D-25 BEGIN)
SELECT 'VERSION_ROW=' || name || ' VALUE=' || REPLACE(value, ' ', '_') FROM v\$version;
$(mark D-25 END)
$(mark D-26 BEGIN)
SELECT 'STMT_AUDIT=' || REPLACE(audit_option, ' ', '_') FROM dba_stmt_audit_opts WHERE ROWNUM <= 50;
SELECT 'PRIV_AUDIT=' || REPLACE(privilege, ' ', '_') FROM dba_priv_audit_opts WHERE ROWNUM <= 50;
$(mark D-26 END)
EOF

run_sql "$WORK/check.sql" | sed 's/[[:space:]]*$//' >"$WORK/sql.out"

# --- OS 에서 모으는 값(구간 끝에 덧붙임) ---
{
  printf '$ ps -eo user,args (tbsvr·리스너 구동 계정)\n'
  ps -eo user,args 2>/dev/null | grep -E '[t]bsvr|[t]blistener' | awk '{print "PROCESS_USER=" $1 " CMD=" $2}' | sort -u
} >"$WORK/D-07"
{
  printf '$ Tibero 버전(비밀번호 해시 방식은 제품 버전으로 판단)\n'
  "$TB_HOME/bin/tbboot" -version 2>/dev/null | head -n 3 | sed 's/[[:space:]]\{1,\}/_/g; s/^/TBBOOT_VERSION=/'
} >"$WORK/D-08"
{
  printf '$ %s (LSNR_INVITED_IP·LSNR_INVITED_IP_FILE·LSNR_DENIED_IP)\n' "$TB_SID.tip"
  if [ -r "$TIP" ]; then
    echo "TIP_FILE=FOUND"
    for p in LSNR_INVITED_IP LSNR_INVITED_IP_FILE LSNR_DENIED_IP LISTENER_PORT; do
      v="$(tip_param "$p")"
      [ -n "$v" ] && printf 'TIP_PARAM=%s VALUE=%s\n' "$p" "$(printf '%s' "$v" | tr -d ' ')"
    done
    f="$(tip_param LSNR_INVITED_IP_FILE)"
    if [ -n "$f" ] && [ -r "$f" ]; then
      grep -vE '^[[:space:]]*(#|$)' "$f" | head -n 50 | tr -d ' ' | sed 's/^/INVITED_IP_ENTRY=/'
    fi
  else
    echo "TIP_FILE=NOT_FOUND"
  fi
} >"$WORK/D-10"
{
  printf '$ ls -l 주요 설정·접속 정보 파일\n'
  perm "$TIP"
  perm "$TB_HOME/client/config/tbdsn.tbr"
  perm "$TB_HOME/config"
  for f in "$TB_HOME"/config/*.tip "$TB_HOME"/config/psm_commands; do [ "$f" != "$TIP" ] && perm "$f"; done
  f="$(tip_param LSNR_INVITED_IP_FILE)"; [ -n "$f" ] && perm "$f"
  true
} >"$WORK/D-14"
{
  printf '$ %s (AUDIT_TRAIL·AUDIT_SYS_OPERATIONS)\n' "$TB_SID.tip"
  for p in AUDIT_TRAIL AUDIT_SYS_OPERATIONS AUDIT_FILE_DEST; do
    v="$(tip_param "$p")"
    [ -n "$v" ] && printf 'TIP_PARAM=%s VALUE=%s\n' "$p" "$(printf '%s' "$v" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
  done
  true
} >"$WORK/D-26"

{
  printf '[START] OS=Tibero HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_tibero VERSION=%s\n' \
    "$SID_SAFE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  v="$(grep -E '^VERSION_ROW=PRODUCT_MAJOR ' "$WORK/sql.out" | head -n 1 | sed 's/.*VALUE=//')"
  [ -z "$v" ] && v="$(grep -oE 'Tibero_?[0-9]+' "$WORK/D-08" | head -n 1 | grep -oE '[0-9]+$')"
  printf '[INFO] DB_VERSION=%s\n' "${v:-unknown}"
  printf '[INFO] INSTANCE=%s\n' "$SID_SAFE"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi
  # SQL 결과에서 구간만 남기고, D-02 계정에는 이름을 가리기 전의 테스트·임시 이름 여부(TESTLIKE)를 붙인다
  awk -v work="$WORK" '
    /^==== D-[0-9][0-9] BEGIN ====$/ { inside = 1; code = $2; print; next }
    /^==== D-[0-9][0-9] END ====$/ {
      file = work "/" code
      while ((getline line < file) > 0) print line
      close(file)
      print; print ""; inside = 0; next
    }
    inside && code == "D-02" && /^USER=/ {
      split($1, kv, "="); name = tolower(kv[2])
      flag = (name ~ /(^|[-_.])(test|temp|tmp|sample|demo)/) ? 1 : 0
      print $0 " TESTLIKE=" flag; next
    }
    inside { print }
  ' "$WORK/sql.out"
  echo "[END]"
} >"$OUT"
unset DBPASS

echo "완료: $OUT"
echo "이 파일을 HMS 진단 업로드 화면에 올리세요(업로드 전 계정 이름·IP 는 브라우저에서 가려집니다)."
