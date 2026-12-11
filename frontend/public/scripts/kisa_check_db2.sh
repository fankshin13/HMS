#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Db2 표준 점검 스크립트 (Linux·Unix, Db2 LUW)
#   대상: Db2 11.5·12.1 (Linux·AIX 등 Unix)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 카탈로그 뷰(SYSCAT.*)·관리 뷰 SELECT 와 인스턴스·DB 설정 조회
# (get dbm cfg·get db cfg·db2audit describe), 파일 권한·프로세스 확인만 하며 설정을 바꾸지 않습니다.
# 비밀번호를 묻지 않습니다: 인스턴스 소유 OS 계정의 로컬 접속(암묵적 인증)으로 조회합니다.
#
# 실행(DB 서버에서 인스턴스 소유 OS 계정으로, 예: db2inst1):
#   bash kisa_check_db2.sh SAMPLE          # 점검할 데이터베이스 이름
#   DB 가 여러 개면 DB 마다 실행합니다. 이름을 빼면 로컬 DB 가 하나일 때 그 DB 를 씁니다.
# 결과: 현재 디렉터리에 <호스트명>_db2_<DB이름>_<일시>.txt
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
ME="$(id -un 2>/dev/null || whoami)"
INST_HOME="${INSTHOME:-$HOME}"
SQLLIB="$INST_HOME/sqllib"

if ! command -v db2 >/dev/null 2>&1 && [ -r "$SQLLIB/db2profile" ]; then
  # shellcheck disable=SC1091
  . "$SQLLIB/db2profile"
fi
if ! command -v db2 >/dev/null 2>&1; then
  echo "db2 명령을 찾지 못했습니다. 인스턴스 소유 OS 계정으로 로그인해 실행하세요(~/sqllib/db2profile)." >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
fi

DB="${1:-}"
if [ -z "$DB" ]; then
  # 로컬 DB(Directory entry type = Indirect)가 하나면 그 DB 를 쓴다
  mapfile -t DBS < <(db2 list db directory 2>/dev/null | awk '
    /Database alias/ { alias = $NF }
    /Directory entry type/ && $NF == "Indirect" { print alias }')
  if [ "${#DBS[@]}" -eq 1 ]; then
    DB="${DBS[0]}"
  else
    echo "점검할 데이터베이스 이름을 지정하세요: bash $0 <DB이름> (로컬 DB: ${DBS[*]:-없음})" >&2
    exit 1
  fi
fi
DB_SAFE="$(printf '%s' "$DB" | tr -c 'A-Za-z0-9._-' '_')"
OUT="${HOST}_db2_${DB_SAFE}_${STAMP}.txt"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
trap 'db2 connect reset >/dev/null 2>&1; db2 terminate >/dev/null 2>&1; rm -rf "$WORK"' EXIT

if ! db2 connect to "$DB" >"$WORK/connect.out" 2>&1; then
  echo "데이터베이스 $DB 에 접속하지 못했습니다(인스턴스 소유 계정·DB 이름 확인):" >&2
  grep -E '^SQL[0-9]+' "$WORK/connect.out" | head -n 1 >&2
  exit 1
fi

perm() {
  if [ -e "$1" ]; then ls -ld "$1" | awk '{print "FILE_PERM=" $1 " OWNER=" $3 " GROUP=" $4 " PATH=" $NF}'; fi
}
mark() { printf "VALUES '==== %s %s ====';\n" "$1" "$2"; }
na() { printf "VALUES 'NOT_APPLICABLE=%s';\n" "$1"; }
# 설정 출력 "설명 (NAME) = 값" → "CFG=NAME VALUE=값"(값의 공백은 _)
cfg_lines() {
  sed -n 's/^.*(\([A-Z0-9_]*\)) = *\(.*\)$/\1 \2/p' | while read -r name value; do
    printf '%s=%s VALUE=%s\n' "$1" "$name" "$(printf '%s' "$value" | sed 's/[[:space:]]*$//; s/[[:space:]]\{1,\}/_/g')"
  done
}

db2 get dbm cfg 2>/dev/null | cfg_lines DBM_CFG >"$WORK/dbm.cfg"
db2 get db cfg for "$DB" >"$WORK/db.raw" 2>/dev/null
cfg_lines DB_CFG <"$WORK/db.raw" >"$WORK/db.cfg"
# "Restrict access = NO" 줄에는 괄호 속 이름이 없다
sed -n 's/^[[:space:]]*Restrict access[[:space:]]*=[[:space:]]*\([A-Z]*\).*/DB_CFG=RESTRICT_ACCESS VALUE=\1/p' "$WORK/db.raw" >>"$WORK/db.cfg"
dbm() { grep -E "^DBM_CFG=($1) " "$WORK/dbm.cfg"; }

# 판정 기준 계정: Db2 내부 권한 ID 와 인스턴스 소유 계정(DB 생성 시 DBADM·SECADM 자동 부여)
OWNER_UC="$(printf '%s' "$ME" | tr '[:lower:]' '[:upper:]')"
SYSTEM_IDS="'SYSIBM','SYSIBMINTERNAL','SYSIBMADM','SYSDEBUG','SYSPROC','SYSFUN','SYSTOOLS','PUBLIC','$OWNER_UC'"

cat >"$WORK/check.sql" <<EOF
$(mark D-01 BEGIN)
$(mark D-01 END)
$(mark D-02 BEGIN)
SELECT 'USER=' || RTRIM(grantee) || ' STATUS=OPEN SYSTEM='
       || CASE WHEN RTRIM(grantee) IN ($SYSTEM_IDS) THEN 'Y' ELSE 'N' END
FROM (SELECT grantee FROM SYSCAT.DBAUTH WHERE granteetype = 'U'
      UNION SELECT grantee FROM SYSCAT.TABAUTH WHERE granteetype = 'U') u
ORDER BY 1;
$(mark D-02 END)
$(mark D-03 BEGIN)
$(na "Db2 는 비밀번호를 OS·LDAP 에서 관리 — 사용 기간·복잡도는 Unix 서버 진단(U-항목)에서 판정")
$(mark D-03 END)
$(mark D-04 BEGIN)
SELECT 'GRANTEE=' || RTRIM(grantee) || ' TYPE=' || granteetype || ' AUTH='
       || CASE WHEN dbadmauth = 'Y' THEN 'DBADM,' ELSE '' END
       || CASE WHEN securityadmauth = 'Y' THEN 'SECADM,' ELSE '' END
       || CASE WHEN accessctrlauth = 'Y' THEN 'ACCESSCTRL,' ELSE '' END
       || CASE WHEN dataaccessauth = 'Y' THEN 'DATAACCESS,' ELSE '' END
FROM SYSCAT.DBAUTH
WHERE (dbadmauth = 'Y' OR securityadmauth = 'Y' OR accessctrlauth = 'Y' OR dataaccessauth = 'Y')
  AND RTRIM(grantee) NOT IN ($SYSTEM_IDS)
ORDER BY 1;
$(mark D-04 END)
$(mark D-05 BEGIN)
$(na "Db2 는 비밀번호를 OS·LDAP 에서 관리 — 재사용 제한은 Unix 서버 진단(U-항목)에서 판정")
$(mark D-05 END)
$(mark D-06 BEGIN)
SELECT 'USER=' || RTRIM(grantee) FROM SYSCAT.DBAUTH
WHERE granteetype = 'U' AND connectauth = 'Y' AND RTRIM(grantee) NOT IN ($SYSTEM_IDS) ORDER BY 1;
$(mark D-06 END)
$(mark D-07 BEGIN)
$(mark D-07 END)
$(mark D-08 BEGIN)
$(na "Db2 는 비밀번호를 저장하지 않음(OS·LDAP 인증) — 해시 방식은 Unix 서버 진단(U-항목)에서 판정")
$(mark D-08 END)
$(mark D-09 BEGIN)
$(na "Db2 는 비밀번호를 OS·LDAP 에서 관리 — 로그인 실패 잠금은 Unix 서버 진단(U-항목)에서 판정")
$(mark D-09 END)
$(mark D-10 BEGIN)
$(mark D-10 END)
$(mark D-11 BEGIN)
SELECT 'CATALOG_PUBLIC_SELECT=' || RTRIM(CHAR(COUNT(*))) FROM SYSCAT.TABAUTH
WHERE grantee = 'PUBLIC' AND tabschema IN ('SYSCAT', 'SYSIBM', 'SYSSTAT') AND selectauth IN ('Y', 'G');
SELECT 'GRANTEE=' || RTRIM(grantee) || ' OBJECT=' || RTRIM(tabschema) || '.' || RTRIM(tabname)
FROM SYSCAT.TABAUTH
WHERE tabschema IN ('SYSCAT', 'SYSIBM', 'SYSSTAT') AND selectauth IN ('Y', 'G')
  AND RTRIM(grantee) NOT IN ($SYSTEM_IDS)
ORDER BY 1 FETCH FIRST 50 ROWS ONLY;
$(mark D-11 END)
$(mark D-12 BEGIN)
$(na "리스너 비밀번호는 Oracle 대상(Db2 는 인스턴스가 직접 접속을 받음)")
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
SELECT 'PUBLIC_AUTH=' || a FROM (
  SELECT 'CONNECT' a FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND connectauth = 'Y'
  UNION ALL SELECT 'CREATETAB' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND createtabauth = 'Y'
  UNION ALL SELECT 'BINDADD' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND bindaddauth = 'Y'
  UNION ALL SELECT 'IMPLICIT_SCHEMA' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND implschemaauth = 'Y'
  UNION ALL SELECT 'CREATE_EXTERNAL_ROUTINE' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND externalroutineauth = 'Y'
  UNION ALL SELECT 'CREATE_NOT_FENCED_ROUTINE' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND nofenceauth = 'Y'
  UNION ALL SELECT 'LOAD' FROM SYSCAT.DBAUTH WHERE grantee = 'PUBLIC' AND loadauth = 'Y'
) p ORDER BY 1;
$(mark D-18 END)
$(mark D-19 BEGIN)
$(mark D-19 END)
$(mark D-20 BEGIN)
SELECT 'OWNER=' || RTRIM(owner) || ' OBJECTS=' || RTRIM(CHAR(COUNT(*)))
FROM SYSCAT.TABLES
WHERE ownertype = 'U' AND tabschema NOT LIKE 'SYS%' AND RTRIM(owner) NOT IN ($SYSTEM_IDS)
GROUP BY owner ORDER BY 1;
$(mark D-20 END)
$(mark D-21 BEGIN)
SELECT 'GRANTEE=' || RTRIM(grantee) || ' OBJECT=' || RTRIM(tabschema) || '.' || RTRIM(tabname)
FROM SYSCAT.TABAUTH
WHERE granteetype = 'U' AND RTRIM(grantee) NOT IN ($SYSTEM_IDS) AND tabschema NOT LIKE 'SYS%'
  AND 'G' IN (alterauth, deleteauth, indexauth, insertauth, refauth, selectauth, updateauth)
ORDER BY 1 FETCH FIRST 200 ROWS ONLY;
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
SELECT 'SERVICE_LEVEL=' || REPLACE(RTRIM(service_level), ' ', '_') || ' FIXPACK=' || RTRIM(CHAR(fixpack_num))
FROM SYSIBMADM.ENV_INST_INFO;
$(mark D-25 END)
$(mark D-26 BEGIN)
SELECT 'AUDIT_POLICIES=' || RTRIM(CHAR(COUNT(*))) FROM SYSCAT.AUDITUSE;
$(mark D-26 END)
EOF

# 결과 행(구간 표시·KEY=값)과 오류(SQLnnnnN·DB2nnnnE)만 남긴다
db2 -x -t -f "$WORK/check.sql" 2>&1 | sed 's/[[:space:]]*$//; s/^[[:space:]]*//' |
  grep -E '^(==== D-[0-9]{2} (BEGIN|END) ====|[A-Z_]+=|SQL[0-9]{4,5}[NC] |DB2[0-9]{4,5}[EN] )' >"$WORK/sql.out"

# --- OS·인스턴스 설정에서 모으는 값(구간 끝에 덧붙임) ---
FENCED="$( [ -e "$SQLLIB/adm/.fenced" ] && ls -ld "$SQLLIB/adm/.fenced" | awk '{print $3}')"
{
  printf '$ Db2 설치 OS 계정(인스턴스 소유·fenced·DAS) — 비밀번호는 OS 계정으로 관리\n'
  printf 'ACCOUNT=%s KIND=INSTANCE_OWNER\n' "$ME"
  [ -n "$FENCED" ] && printf 'ACCOUNT=%s KIND=FENCED_USER\n' "$FENCED"
  getent passwd dasusr1 >/dev/null 2>&1 && printf 'ACCOUNT=dasusr1 KIND=DAS_USER\n'
  true
} >"$WORK/D-01"
{
  printf '$ get dbm cfg (SYSADM·SYSCTRL·SYSMAINT·SYSMON 그룹)\n'
  dbm 'SYSADM_GROUP|SYSCTRL_GROUP|SYSMAINT_GROUP|SYSMON_GROUP'
  true
} >"$WORK/D-04"
{
  printf '$ ps -eo user,args (db2sysc 엔진 프로세스 구동 계정)\n'
  ps -eo user,args 2>/dev/null | awk '$2 ~ /(^|\/)db2sysc$/ {print "PROCESS_USER=" $1 " CMD=db2sysc"}' | sort -u
} >"$WORK/D-07"
{
  printf '$ db2set DB2COMM·get dbm cfg SVCENAME (원격 접속 통신 설정)\n'
  v="$(db2set DB2COMM 2>/dev/null | head -n 1 | tr -d ' ')"
  printf 'COMM_PROTOCOLS=%s\n' "${v:-NONE}"
  dbm 'SVCENAME|SSL_SVCENAME'
  true
} >"$WORK/D-10"
{
  printf '$ get db cfg (RESTRICT_ACCESS: RESTRICTIVE 로 만든 DB 여부)\n'
  grep -E '^DB_CFG=RESTRICT_ACCESS ' "$WORK/db.cfg"
  true
} >"$WORK/D-11"
{
  printf '$ ls -l 인스턴스 설정·접속 정보 파일\n'
  perm "$SQLLIB"
  for f in db2nodes.cfg db2profile userprofile cfg/db2cli.ini cfg/db2dsdriver.cfg security; do perm "$SQLLIB/$f"; done
  true
} >"$WORK/D-14"
db2audit describe >"$WORK/audit.out" 2>&1 || true
audit_path() { sed -n "s/^$1:[[:space:]]*\"\\(.*\\)\"[[:space:]]*$/\\1/p" "$WORK/audit.out" | sed 's/[[:space:]]*$//' | head -n 1; }
{
  printf '$ db2audit describe (감사 데이터·보관 경로) 와 ls -ld\n'
  d="$(audit_path 'Audit Data Path')"
  perm "${d:-$SQLLIB/security/auditdata}"
  a="$(audit_path 'Audit Archive Path')"
  [ -n "$a" ] && perm "$a"
  true
} >"$WORK/D-17"
{
  printf '$ get dbm cfg (AUTHENTICATION·SRVCON_AUTH·TRUST_ALLCLNTS·TRUST_CLNTAUTH)\n'
  dbm 'AUTHENTICATION|SRVCON_AUTH|TRUST_ALLCLNTS|TRUST_CLNTAUTH'
  true
} >"$WORK/D-19"
{
  printf '$ db2level\n'
  db2level 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | sed 's/^/ENGINE_LEVEL=/'
  true
} >"$WORK/D-25"
{
  printf '$ db2audit describe (인스턴스 감사 시작 여부·범주별 기록)\n'
  v="$(sed -n 's/^Audit active:[[:space:]]*"\([A-Z]*\)[[:space:]]*".*/\1/p' "$WORK/audit.out" | head -n 1)"
  printf 'AUDIT_ACTIVE=%s\n' "${v:-UNKNOWN}"
  sed -n 's/^Log \(.*\) events:[[:space:]]*"\([A-Z]*\)[[:space:]]*".*/\1 \2/p' "$WORK/audit.out" |
    while read -r line; do
      printf 'AUDIT_CATEGORY=%s VALUE=%s\n' "$(printf '%s' "${line% *}" | tr ' ' '_' | tr '[:lower:]' '[:upper:]')" "${line##* }"
    done
  true
} >"$WORK/D-26"

{
  printf '[START] OS=DB2 HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_db2 VERSION=%s\n' \
    "$DB_SAFE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  v="$(grep -oE '^SERVICE_LEVEL=[^ ]*' "$WORK/sql.out" | head -n 1 | grep -oE '[0-9]+(\.[0-9]+)+')"
  [ -z "$v" ] && v="$(sed -n 's/^ENGINE_LEVEL=v//p' "$WORK/D-25")"
  printf '[INFO] DB_VERSION=%s\n' "${v:-unknown}"
  printf '[INFO] INSTANCE=%s\n' "${DB2INSTANCE:-$ME}"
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

echo "완료: $OUT"
echo "이 파일을 HMS 진단 업로드 화면에 올리세요(업로드 전 계정 이름·IP 는 브라우저에서 가려집니다)."
