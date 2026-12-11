#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - CUBRID 표준 점검 스크립트 (Linux)
#   대상: CUBRID 10.2·11.x
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 카탈로그 뷰(db_user·db_auth·db_class) SELECT 와
# cubrid.conf·cubrid_broker.conf·접근 허용 IP 파일·파일 권한·프로세스 확인만 하며 설정을 바꾸지 않습니다.
#
# 실행(DB 서버에서 CUBRID 설치 OS 계정으로, CUBRID·CUBRID_DATABASES 환경 변수가 잡힌 상태):
#   bash kisa_check_cubrid.sh demodb       # 점검할 데이터베이스 이름(DB 마다 실행)
#   DBA 비밀번호를 한 번 묻습니다. csql 은 일괄 실행에서 비밀번호를 -p 옵션으로만 받으므로,
#   점검이 도는 몇 초 동안 같은 서버의 다른 OS 사용자가 ps 로 볼 수 있습니다(실행 후 즉시 사라짐).
#   DBA 가 비밀번호 없이 접속되는지(D-01)는 빈 비밀번호로 한 번 접속해 확인합니다.
# 결과: 현재 디렉터리에 <호스트명>_cubrid_<DB이름>_<일시>.txt
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"

if [ -z "${CUBRID:-}" ]; then
  echo "CUBRID 환경 변수가 없습니다. CUBRID 설치 OS 계정으로 로그인해 실행하세요(cubrid.sh)." >&2
  exit 1
fi
CSQL="$(command -v csql || true)"
[ -z "$CSQL" ] && [ -x "$CUBRID/bin/csql" ] && CSQL="$CUBRID/bin/csql"
if [ -z "$CSQL" ]; then
  echo "csql 을 찾지 못했습니다(\$CUBRID/bin)." >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
fi

DB="${1:-}"
if [ -z "$DB" ]; then
  echo "점검할 데이터베이스 이름을 지정하세요: bash $0 <DB이름>" >&2
  exit 1
fi
DB_SAFE="$(printf '%s' "$DB" | tr -c 'A-Za-z0-9._-' '_')"
OUT="${HOST}_cubrid_${DB_SAFE}_${STAMP}.txt"
CONF="$CUBRID/conf/cubrid.conf"
BROKER_CONF="$CUBRID/conf/cubrid_broker.conf"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# D-01: DBA 가 빈 비밀번호로 접속되는지 한 번 확인한다(조회 1건, 변경 없음)
DBA_EMPTY=0
if "$CSQL" -C -u dba -p "" -t -N -c "SELECT 'KISA_CONNECTED' FROM db_root" "$DB@localhost" 2>/dev/null | grep -q KISA_CONNECTED; then
  DBA_EMPTY=1
  DBPASS=""
else
  read -r -s -p "DBA 비밀번호: " DBPASS
  echo
fi

run_sql() {
  "$CSQL" -C -u dba -p "$DBPASS" -t -N -e -i "$1" "$DB@localhost" 2>&1
}
printf "SELECT 'KISA_CONNECTED' FROM db_root;\n" >"$WORK/ping.sql"
if ! run_sql "$WORK/ping.sql" | grep -q KISA_CONNECTED; then
  echo "DB 에 접속하지 못했습니다(DB 이름·DBA 비밀번호·서버 구동 확인)." >&2
  exit 1
fi

# 설정 파일 값(대소문자 무시, 주석 제외, 마지막 값)
conf_value() {
  [ -r "$1" ] || return 0
  grep -iE "^[[:space:]]*$2[[:space:]]*=" "$1" | tail -n 1 | sed 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*#.*$//; s/"//g; s/[[:space:]]*$//'
}
expand_path() { printf '%s' "$1" | sed "s#\\\$CUBRID#$CUBRID#g; s#\\\${CUBRID}#$CUBRID#g"; }
perm() {
  if [ -e "$1" ]; then ls -ld "$1" | awk '{print "FILE_PERM=" $1 " OWNER=" $3 " GROUP=" $4 " PATH=" $NF}'; fi
}
mark() { printf "SELECT '==== %s %s ====' FROM db_root;\n" "$1" "$2"; }
na() { printf "SELECT 'NOT_APPLICABLE=%s' FROM db_root;\n" "$1"; }
manual() { printf "SELECT 'FEATURE=%s' FROM db_root;\n" "$1"; }

cat >"$WORK/check.sql" <<EOF
$(mark D-01 BEGIN)
$(mark D-01 END)
$(mark D-02 BEGIN)
SELECT 'USER=' || name || ' STATUS=OPEN SYSTEM=' || CASE WHEN name IN ('DBA', 'PUBLIC') THEN 'Y' ELSE 'N' END
FROM db_user ORDER BY name;
$(mark D-02 END)
$(mark D-03 BEGIN)
$(manual "NO_PASSWORD_POLICY")
$(mark D-03 END)
$(mark D-04 BEGIN)
SELECT 'GRANTEE=' || name FROM db_user WHERE name <> 'DBA' AND {'DBA'} SUBSETEQ groups ORDER BY name;
$(mark D-04 END)
$(mark D-05 BEGIN)
$(manual "NO_PASSWORD_REUSE_POLICY")
$(mark D-05 END)
$(mark D-06 BEGIN)
SELECT 'USER=' || name FROM db_user WHERE name NOT IN ('DBA', 'PUBLIC') ORDER BY name;
$(mark D-06 END)
$(mark D-07 BEGIN)
$(mark D-07 END)
$(mark D-08 BEGIN)
$(mark D-08 END)
$(mark D-09 BEGIN)
$(manual "NO_LOGIN_FAILURE_LOCK")
$(mark D-09 END)
$(mark D-10 BEGIN)
$(mark D-10 END)
$(mark D-11 BEGIN)
SELECT 'GRANTEE=' || grantee_name || ' OBJECT=' || owner_name || '.' || object_name || ' PRIV=' || auth_type
FROM db_auth
WHERE object_name LIKE '\\_db\\_%' ESCAPE '\\' AND grantee_name NOT IN ('DBA')
ORDER BY 1 LIMIT 50;
$(mark D-11 END)
$(mark D-12 BEGIN)
$(na "리스너 비밀번호는 Oracle 대상(CUBRID 브로커는 별도 비밀번호 없음)")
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
SELECT 'PUBLIC_GRANT=1 OBJECT=' || owner_name || '.' || object_name || ' PRIV=' || auth_type
FROM db_auth WHERE grantee_name = 'PUBLIC' AND owner_name <> 'DBA'
ORDER BY 1 LIMIT 50;
$(mark D-18 END)
$(mark D-19 BEGIN)
$(na "OS_ROLES·REMOTE_OS_AUTHENT·REMOTE_OS_ROLES 는 Oracle 파라미터(CUBRID 는 OS 인증 없음)")
$(mark D-19 END)
$(mark D-20 BEGIN)
SELECT 'OWNER=' || owner_name || ' OBJECTS=' || CAST(COUNT(*) AS VARCHAR)
FROM db_class WHERE is_system_class = 'NO' AND owner_name NOT IN ('DBA', 'PUBLIC')
GROUP BY owner_name ORDER BY owner_name;
$(mark D-20 END)
$(mark D-21 BEGIN)
SELECT 'GRANTEE=' || grantee_name || ' OBJECT=' || owner_name || '.' || object_name || ' PRIV=' || auth_type
FROM db_auth WHERE is_grantable = 'YES' AND grantee_name NOT IN ('DBA', 'PUBLIC') AND grantee_name <> owner_name
ORDER BY 1 LIMIT 200;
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
SELECT 'DB_VERSION=' || VERSION() FROM db_root;
$(mark D-25 END)
$(mark D-26 BEGIN)
$(mark D-26 END)
EOF

# 결과 행(구간 표시·KEY=값)과 오류(ERROR:)만 남긴다. 문자열 결과의 작은따옴표를 벗긴다
run_sql "$WORK/check.sql" | sed "s/[[:space:]]*\$//; s/^[[:space:]]*//; s/^'\\(.*\\)'\$/\\1/" |
  grep -E '^(==== D-[0-9]{2} (BEGIN|END) ====|[A-Z_]+=|ERROR:)' >"$WORK/sql.out"

# --- OS·설정 파일에서 모으는 값(구간 끝에 덧붙임) ---
{
  printf '$ csql -u dba -p "" (DBA 빈 비밀번호 접속 여부)\n'
  printf 'DBA_EMPTY_PASSWORD=%s\n' "$DBA_EMPTY"
} >"$WORK/D-01"
{
  printf '$ ps -eo user,args (cub_server·cub_broker 구동 계정)\n'
  ps -eo user,args 2>/dev/null | awk '$2 ~ /(^|\/)cub_(server|broker|master)$/ {n = split($2, p, "/"); print "PROCESS_USER=" $1 " CMD=" p[n]}' | sort -u
} >"$WORK/D-07"
{
  printf '$ cubrid_rel (비밀번호 해시 방식은 제품 버전으로 판단)\n'
  "$CUBRID/bin/cubrid_rel" 2>/dev/null | grep -m 1 -oE 'CUBRID [0-9]+(\.[0-9]+)+ \([0-9.]+' | tr -d '(' | tr ' ' '_' | sed 's/^/ENGINE_RELEASE=/'
  true
} >"$WORK/D-08"
ACL_FILE="$(expand_path "$(conf_value "$CONF" access_ip_control_file)")"
BROKER_ACL="$(expand_path "$(conf_value "$BROKER_CONF" ACCESS_CONTROL_FILE)")"
{
  printf '$ cubrid.conf (access_ip_control) · cubrid_broker.conf (ACCESS_CONTROL)\n'
  if [ -r "$CONF" ]; then
    printf 'SERVER_PARAM=access_ip_control VALUE=%s\n' "$(conf_value "$CONF" access_ip_control | tr '[:upper:]' '[:lower:]')"
    if [ -n "$ACL_FILE" ]; then
      printf 'SERVER_PARAM=access_ip_control_file VALUE=%s\n' "$(printf '%s' "$ACL_FILE" | tr -d ' ')"
      if [ -r "$ACL_FILE" ]; then
        # 이 DB 의 [@DB] 구간에 적힌 허용 IP
        awk -v db="[@$DB]" 'tolower($0) == tolower(db) { on = 1; next } /^\[@/ { on = 0 } on && $0 !~ /^[[:space:]]*(#|$)/ { gsub(/[[:space:]]/, ""); print "SERVER_ALLOW_IP=" $0 }' "$ACL_FILE" | head -n 200
      else
        echo "SERVER_ACL_FILE_READ=FAIL"
      fi
    fi
  else
    echo "CONF_FILE=NOT_FOUND"
  fi
  if [ -r "$BROKER_CONF" ]; then
    printf 'BROKER_PARAM=ACCESS_CONTROL VALUE=%s\n' "$(conf_value "$BROKER_CONF" ACCESS_CONTROL | tr '[:lower:]' '[:upper:]')"
    v="$(conf_value "$BROKER_CONF" ACCESS_CONTROL_DEFAULT_POLICY | tr '[:lower:]' '[:upper:]')"
    [ -n "$v" ] && printf 'BROKER_PARAM=ACCESS_CONTROL_DEFAULT_POLICY VALUE=%s\n' "$v"
    if [ -n "$BROKER_ACL" ] && [ -r "$BROKER_ACL" ]; then
      printf 'BROKER_ACL_ENTRIES=%s\n' "$(grep -cvE '^[[:space:]]*(#|$|\[)' "$BROKER_ACL")"
    fi
  fi
  true
} >"$WORK/D-10"
DB_DIR="$(awk -v db="$DB" '$1 == db {print $2}' "${CUBRID_DATABASES:-$CUBRID/databases}/databases.txt" 2>/dev/null | head -n 1)"
{
  printf '$ ls -l 설정·접근 제어·DB 위치 파일\n'
  perm "$CONF"
  perm "$BROKER_CONF"
  perm "$CUBRID/conf/cubrid_ha.conf"
  perm "${CUBRID_DATABASES:-$CUBRID/databases}/databases.txt"
  [ -n "$ACL_FILE" ] && perm "$ACL_FILE"
  [ -n "$BROKER_ACL" ] && perm "$BROKER_ACL"
  [ -n "$DB_DIR" ] && perm "$DB_DIR"
  true
} >"$WORK/D-14"
SQL_LOG_DIR="$(expand_path "$(conf_value "$BROKER_CONF" LOG_DIR)")"
[ -z "$SQL_LOG_DIR" ] && SQL_LOG_DIR="log/broker/sql_log"
case "$SQL_LOG_DIR" in /*) ;; *) SQL_LOG_DIR="$CUBRID/$SQL_LOG_DIR" ;; esac
{
  printf '$ ls -ld 브로커 SQL 로그 디렉터리(LOG_DIR)\n'
  perm "$SQL_LOG_DIR"
  true
} >"$WORK/D-17"
{
  printf '$ cubrid_broker.conf (브로커별 SQL_LOG — CUBRID 는 별도 감사 기능 대신 SQL 로그로 기록)\n'
  if [ -r "$BROKER_CONF" ]; then
    awk '/^\[%/ { b = $0; gsub(/[][%]/, "", b) }
         tolower($0) ~ /^[[:space:]]*sql_log[[:space:]]*=/ { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*#.*$/, "", v); print "BROKER_SQL_LOG=" b " VALUE=" toupper(v) }' "$BROKER_CONF"
  else
    echo "BROKER_CONF=NOT_FOUND"
  fi
} >"$WORK/D-26"

{
  printf '[START] OS=CUBRID HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_cubrid VERSION=%s\n' \
    "$DB_SAFE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  v="$(sed -n 's/^DB_VERSION=//p' "$WORK/sql.out" | head -n 1)"
  [ -z "$v" ] && v="$(sed -n 's/^ENGINE_RELEASE=CUBRID_[0-9.]*_//p' "$WORK/D-08")"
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
