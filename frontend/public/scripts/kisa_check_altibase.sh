#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Altibase 표준 점검 스크립트 (Linux·Unix)
#   대상: Altibase 7.1 이상(7.1·7.2·7.3)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 메타 테이블(SYSTEM_.SYS_*)·성능 뷰(V$*) SELECT 와
# altibase.properties·파일 권한·프로세스 확인만 하며 DB·OS 설정을 바꾸지 않습니다.
# 비밀번호·해시는 수집하지 않습니다(계정 이름·상태·정책 값만).
#
# 실행(DB 서버에서 Altibase 설치 OS 계정으로, ALTIBASE_HOME 환경 변수가 잡힌 상태):
#   bash kisa_check_altibase.sh
#   DB 관리자 계정(기본 SYS)과 비밀번호를 한 번 묻습니다. 비밀번호는 명령줄(ps)에 남지 않도록
#   iSQL 을 /NOLOG 로 띄우고 표준 입력의 CONNECT 문으로만 넘깁니다.
#   포트가 기본값(altibase.properties 의 PORT_NO)이 아니면: ALTIBASE_PORT_NO=20300 bash kisa_check_altibase.sh
# 결과: 현재 디렉터리에 <호스트명>_altibase_<DB이름>_<일시>.txt
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"

if [ -z "${ALTIBASE_HOME:-}" ]; then
  echo "ALTIBASE_HOME 환경 변수가 없습니다. Altibase 설치 OS 계정으로 로그인해 실행하세요." >&2
  exit 1
fi
ISQL="$(command -v isql || true)"
[ -z "$ISQL" ] && [ -x "$ALTIBASE_HOME/bin/isql" ] && ISQL="$ALTIBASE_HOME/bin/isql"
if [ -z "$ISQL" ]; then
  echo "isql 을 찾지 못했습니다(\$ALTIBASE_HOME/bin)." >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
fi

PROPS="$ALTIBASE_HOME/conf/altibase.properties"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# altibase.properties 값(대소문자 무시, 주석 제외). 여러 줄이면 모두(ACCESS_LIST)
prop_all() {
  [ -r "$PROPS" ] || return 0
  grep -iE "^[[:space:]]*$1[[:space:]]*=" "$PROPS" | sed 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*#.*$//; s/"//g; s/[[:space:]]*$//'
}
prop() { prop_all "$1" | tail -n 1; }

DB_NAME="$(prop DB_NAME)"
DB_SAFE="$(printf '%s' "${DB_NAME:-altibase}" | tr -c 'A-Za-z0-9._-' '_')"
OUT="${HOST}_altibase_${DB_SAFE}_${STAMP}.txt"

read -r -p "DB 관리자 계정 [SYS]: " DBUSER
read -r -s -p "비밀번호: " DBPASS
echo
DBUSER="${DBUSER:-SYS}"

# iSQL 실행: /NOLOG 로 띄우고 접속 명령(비밀번호 포함)은 표준 입력으로만 넘긴다
run_sql() {
  { printf 'CONNECT %s/%s;\n' "$DBUSER" "$DBPASS"; cat "$1"; printf '\nQUIT\n'; } |
    "$ISQL" -s localhost -silent /NOLOG 2>&1
}

printf "SELECT 'KISA_CONNECTED' FROM DUAL;\n" >"$WORK/ping.sql"
if ! run_sql "$WORK/ping.sql" | grep -q "^\(iSQL> \)*KISA_CONNECTED"; then
  echo "DB 에 접속하지 못했습니다(계정·비밀번호·포트 확인)." >&2
  exit 1
fi

perm() {
  if [ -e "$1" ]; then ls -ld "$1" | awk '{print "FILE_PERM=" $1 " OWNER=" $3 " GROUP=" $4 " PATH=" $NF}'; fi
}
na() { printf "SELECT 'NOT_APPLICABLE=%s' FROM DUAL;\n" "$1"; }
mark() { printf "SELECT '==== %s %s ====' FROM DUAL;\n" "$1" "$2"; }

# 판정 기준 계정: 설치 시 만들어지는 시스템 계정(SYS 관리자, SYSTEM_ 메타 테이블 소유자)
SYSTEM_USERS="'SYS','SYSTEM_'"
U="SYSTEM_.SYS_USERS_"
# 일반 사용자(역할 제외)·열린 계정 조건
OPEN_USER="user_type = 'U' AND account_lock = 'N'"
uname_of() { printf "(SELECT user_name FROM %s x WHERE x.user_id = %s)" "$U" "$1"; }
# 객체 이름: 테이블·뷰·시퀀스는 SYS_TABLES_, 그 밖(프로시저 등)은 객체 번호
obj_of() { printf "NVL((SELECT table_name FROM SYSTEM_.SYS_TABLES_ y WHERE y.table_id = %s), 'OBJ_' || TO_CHAR(%s))" "$1" "$1"; }

cat >"$WORK/check.sql" <<EOF
SET HEADING OFF;
SET FEEDBACK OFF;
SET PAGESIZE 0;
SET LINESIZE 200;
SET TIMING OFF;
$(mark D-01 BEGIN)
SELECT 'DEFAULT_USER=' || user_name || ' STATUS=' || CASE account_lock WHEN 'L' THEN 'LOCKED' ELSE 'OPEN' END
FROM $U WHERE user_name IN ($SYSTEM_USERS) ORDER BY user_name;
SELECT 'PROPERTY=' || name || ' VALUE=' || value1 FROM V\$PROPERTY WHERE name = 'REMOTE_SYSDBA_ENABLE';
$(mark D-01 END)
$(mark D-02 BEGIN)
SELECT 'USER=' || user_name || ' STATUS=' || CASE account_lock WHEN 'L' THEN 'LOCKED' ELSE 'OPEN' END
       || ' CREATED=' || TO_CHAR(created, 'YYYY-MM-DD')
       || ' SYSTEM=' || CASE WHEN user_name IN ($SYSTEM_USERS) THEN 'Y' ELSE 'N' END
FROM $U WHERE user_type = 'U' ORDER BY user_name;
$(mark D-02 END)
$(mark D-03 BEGIN)
SELECT 'USER=' || user_name || ' LIMIT_FLAG=' || password_limit_flag
       || ' LIFE_TIME=' || TO_CHAR(password_life_time)
       || ' VERIFY=' || NVL(password_verify_function, 'NULL')
FROM $U WHERE $OPEN_USER AND user_name NOT IN ($SYSTEM_USERS) ORDER BY user_name;
$(mark D-03 END)
$(mark D-04 BEGIN)
SELECT 'GRANTEE=' || $(uname_of g.grantee_id) || ' PRIV=' || REPLACE(p.priv_name, ' ', '_')
FROM SYSTEM_.SYS_GRANT_SYSTEM_ g, SYSTEM_.SYS_PRIVILEGES_ p
WHERE g.priv_id = p.priv_id
  AND (p.priv_name LIKE '%ANY%' OR p.priv_name IN ('ALTER SYSTEM', 'ALTER DATABASE', 'DROP DATABASE',
       'CREATE USER', 'ALTER USER', 'DROP USER', 'GRANT ANY PRIVILEGES', 'SYSDBA'))
  AND g.grantee_id NOT IN (SELECT user_id FROM $U WHERE user_name IN ($SYSTEM_USERS))
ORDER BY 1;
$(mark D-04 END)
$(mark D-05 BEGIN)
SELECT 'USER=' || user_name || ' LIMIT_FLAG=' || password_limit_flag
       || ' REUSE_TIME=' || TO_CHAR(password_reuse_time) || ' REUSE_MAX=' || TO_CHAR(password_reuse_max)
FROM $U WHERE $OPEN_USER AND user_name NOT IN ($SYSTEM_USERS) ORDER BY user_name;
$(mark D-05 END)
$(mark D-06 BEGIN)
SELECT 'USER=' || user_name FROM $U
WHERE $OPEN_USER AND user_name NOT IN ($SYSTEM_USERS) ORDER BY user_name;
$(mark D-06 END)
$(mark D-07 BEGIN)
$(mark D-07 END)
$(mark D-08 BEGIN)
$(mark D-08 END)
$(mark D-09 BEGIN)
SELECT 'USER=' || user_name || ' LIMIT_FLAG=' || password_limit_flag
       || ' FAILED_LOGIN_ATTEMPTS=' || TO_CHAR(failed_login_attempts)
FROM $U WHERE $OPEN_USER AND user_name NOT IN ($SYSTEM_USERS) ORDER BY user_name;
$(mark D-09 END)
$(mark D-10 BEGIN)
$(mark D-10 END)
$(mark D-11 BEGIN)
SELECT 'GRANTEE=' || $(uname_of g.grantee_id) || ' PRIV=' || REPLACE(p.priv_name, ' ', '_')
FROM SYSTEM_.SYS_GRANT_SYSTEM_ g, SYSTEM_.SYS_PRIVILEGES_ p
WHERE g.priv_id = p.priv_id AND p.priv_name IN ('SELECT ANY TABLE', 'SELECT ANY DICTIONARY')
  AND g.grantee_id NOT IN (SELECT user_id FROM $U WHERE user_name IN ($SYSTEM_USERS))
ORDER BY 1;
$(mark D-11 END)
$(mark D-12 BEGIN)
$(na "리스너 비밀번호는 Oracle 대상(Altibase 는 리스너가 서버 프로세스에 포함)")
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
$(mark D-17 END)
$(mark D-18 BEGIN)
SELECT 'PUBLIC_GRANT=1 OBJECT=' || $(uname_of g.user_id) || '.' || $(obj_of g.obj_id) || ' PRIV=' || REPLACE(p.priv_name, ' ', '_')
FROM SYSTEM_.SYS_GRANT_OBJECT_ g, SYSTEM_.SYS_PRIVILEGES_ p
WHERE g.priv_id = p.priv_id AND g.grantee_id = 0
  AND g.user_id NOT IN (SELECT user_id FROM $U WHERE user_name IN ($SYSTEM_USERS))
ORDER BY 1;
$(mark D-18 END)
$(mark D-19 BEGIN)
$(na "OS_ROLES·REMOTE_OS_AUTHENT·REMOTE_OS_ROLES 는 Oracle 파라미터(Altibase 는 OS 인증 없음)")
$(mark D-19 END)
$(mark D-20 BEGIN)
SELECT 'OWNER=' || u.user_name || ' OBJECTS=' || TO_CHAR(COUNT(*))
FROM SYSTEM_.SYS_TABLES_ t, $U u
WHERE t.user_id = u.user_id AND u.user_name NOT IN ($SYSTEM_USERS)
GROUP BY u.user_name ORDER BY u.user_name;
$(mark D-20 END)
$(mark D-21 BEGIN)
SELECT 'GRANTEE=' || $(uname_of g.grantee_id) || ' OBJECT=' || $(uname_of g.user_id) || '.' || $(obj_of g.obj_id)
       || ' PRIV=' || REPLACE(p.priv_name, ' ', '_')
FROM SYSTEM_.SYS_GRANT_OBJECT_ g, SYSTEM_.SYS_PRIVILEGES_ p
WHERE g.priv_id = p.priv_id AND g.with_grant_option = 1 AND g.grantee_id <> g.user_id
  AND g.grantee_id IN (SELECT user_id FROM $U WHERE user_type = 'U' AND user_name NOT IN ($SYSTEM_USERS))
ORDER BY 1
LIMIT 200;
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
SELECT 'PRODUCT_VERSION=' || product_version || ' PRODUCT_TIME=' || REPLACE(product_time, ' ', '_') FROM V\$VERSION;
$(mark D-25 END)
$(mark D-26 BEGIN)
SELECT 'AUDIT_STARTED=' || TO_CHAR(is_started) FROM SYSTEM_.SYS_AUDIT_;
SELECT 'AUDIT_OPTIONS=' || TO_CHAR(COUNT(*)) FROM SYSTEM_.SYS_AUDIT_OPTS_;
$(mark D-26 END)
EOF

# iSQL 출력에서 프롬프트(iSQL>)를 떼고 결과 줄(구간 표시·KEY=값)과 오류([ERR-…])만 남긴다
run_sql "$WORK/check.sql" | sed 's/^\(iSQL> \)*//; s/[[:space:]]*$//' |
  grep -E '^(==== D-[0-9]{2} (BEGIN|END) ====|[A-Z_]+=|\[ERR-)' >"$WORK/sql.out"

# --- OS 에서 모으는 값(구간 끝에 덧붙임) ---
{
  printf '$ ps -eo user,args (altibase 서버 프로세스 구동 계정)\n'
  ps -eo user,args 2>/dev/null | awk '$2 ~ /(^|\/)altibase$/ {print "PROCESS_USER=" $1 " CMD=altibase"}' | sort -u
} >"$WORK/D-07"
{
  printf '$ altibase -v (비밀번호 해시 방식은 제품 버전으로 판단)\n'
  "$ALTIBASE_HOME/bin/altibase" -v 2>/dev/null | head -n 2 | sed 's/[[:space:]]\{1,\}/_/g; s/^/ALTIBASE_VERSION=/'
  true
} >"$WORK/D-08"
{
  printf '$ altibase.properties (ACCESS_LIST·ACCESS_LIST_FILE)\n'
  if [ -r "$PROPS" ]; then
    echo "PROPERTIES_FILE=FOUND"
    prop_all ACCESS_LIST | tr -d ' ' | sed 's/^/ACCESS_LIST=/'
    f="$(prop ACCESS_LIST_FILE)"
    if [ -n "$f" ]; then
      printf 'ACCESS_LIST_FILE=%s\n' "$(printf '%s' "$f" | tr -d ' ')"
      if [ -r "$f" ]; then
        grep -vE '^[[:space:]]*(#|$)' "$f" | head -n 200 | tr -d ' ' | sed 's/^/ACCESS_LIST_ENTRY=/'
      else
        echo "ACCESS_LIST_FILE_READ=FAIL"
      fi
    fi
  else
    echo "PROPERTIES_FILE=NOT_FOUND"
  fi
} >"$WORK/D-10"
AUDIT_DIR="$(prop AUDIT_LOG_DIR)"
[ -z "$AUDIT_DIR" ] && AUDIT_DIR="$ALTIBASE_HOME/audit"
{
  printf '$ ls -l 주요 설정·접속 정보 파일\n'
  perm "$PROPS"
  perm "$ALTIBASE_HOME/conf"
  perm "$ALTIBASE_HOME/conf/license"
  perm "$ALTIBASE_HOME/bin/altibase"
  perm "$ALTIBASE_HOME/bin/isql"
  f="$(prop ACCESS_LIST_FILE)"; [ -n "$f" ] && perm "$f"
  true
} >"$WORK/D-14"
{
  printf '$ ls -ld 감사 로그 디렉터리(AUDIT_LOG_DIR)\n'
  perm "$AUDIT_DIR"
  true
} >"$WORK/D-17"
{
  printf '$ altibase.properties (AUDIT_OUTPUT_METHOD·AUDIT_LOG_DIR)\n'
  v="$(prop AUDIT_OUTPUT_METHOD)"; [ -n "$v" ] && printf 'PROPERTY=AUDIT_OUTPUT_METHOD VALUE=%s\n' "$(printf '%s' "$v" | tr -d ' ')"
  true
} >"$WORK/D-26"

{
  printf '[START] OS=Altibase HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_altibase VERSION=%s\n' \
    "$DB_SAFE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  v="$(grep -E '^PRODUCT_VERSION=' "$WORK/sql.out" | head -n 1 | sed 's/^PRODUCT_VERSION=//; s/ .*//')"
  printf '[INFO] DB_VERSION=%s\n' "${v:-unknown}"
  printf '[INFO] INSTANCE=%s\n' "$DB_SAFE"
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
