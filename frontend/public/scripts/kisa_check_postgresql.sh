#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - PostgreSQL 표준 점검 스크립트 (Linux)
#   대상: PostgreSQL 14 이상
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 역할·권한·설정을 조회만 하고 바꾸지 않으며, 주요 설정 파일 권한과
# 접속 제어(pg_hba.conf) 규칙을 함께 모아 현재 디렉터리에 <호스트명>_postgresql_<일시>.txt 로 저장합니다.
# 비밀번호 해시는 수집하지 않습니다(저장 방식 SCRAM·MD5 여부만 남김).
#
# 실행(DB 서버에서): sudo bash kisa_check_postgresql.sh
#   postgres OS 계정의 peer 인증으로 접속합니다(비밀번호 불필요).
#   포트가 다르거나 인스턴스가 여러 개면 포트와 이름을 지정합니다: sudo bash kisa_check_postgresql.sh 5433 pg2
# SCRIPT_VERSION=1.1.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.1.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
PORT="${1:-5432}"
INSTANCE="${2:-postgresql}"
PGUSER_OS="${KISA_PG_OS_USER:-postgres}"

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo bash $0" >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1
fi
PSQL="$(command -v psql || true)"
if [ -z "$PSQL" ]; then
  echo "psql 클라이언트를 찾지 못했습니다." >&2
  exit 1
fi
cd /tmp || exit 1
q() { su -s /bin/sh "$PGUSER_OS" -c "\"$PSQL\" -X -q -A -t -p $PORT -d postgres -c \"\$0\"" "$1" 2>&1 | head -n 300; }
if ! q 'SELECT 1' | grep -qx 1; then
  echo "PostgreSQL 에 접속하지 못했습니다($PGUSER_OS 계정 peer 인증, 포트 $PORT)." >&2
  exit 1
fi

VERSION="$(q 'SHOW server_version' | head -n 1)"
setting() { q "SELECT setting FROM pg_settings WHERE name = '$1'" | head -n 1; }
DATA_DIR="$(setting data_directory)"
HBA_FILE="$(setting hba_file)"
IDENT_FILE="$(setting ident_file)"
CONFIG_FILE="$(setting config_file)"
LOG_DIR="$(setting log_directory)"
case "$LOG_DIR" in /*) ;; "") ;; *) LOG_DIR="$DATA_DIR/$LOG_DIR" ;; esac

perm() {
  if [ -e "$1" ]; then stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a' "$1"; else printf 'MISSING=%s\n' "$1"; fi
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
# pg_hba.conf 활성 규칙(주석 제외): "HBA=<type> DB=<db> USER=<user> ADDR=<주소> METHOD=<방식>"
hba() {
  [ -r "$HBA_FILE" ] || { printf 'MISSING=%s\n' "$HBA_FILE"; return; }
  sed 's/#.*//' "$HBA_FILE" | awk 'NF >= 3 {
    if ($1 == "local") printf "HBA=%s DB=%s USER=%s ADDR=- METHOD=%s\n", $1, $2, $3, $4;
    else if ($4 ~ /\//) printf "HBA=%s DB=%s USER=%s ADDR=%s METHOD=%s\n", $1, $2, $3, $4, $5;
    else printf "HBA=%s DB=%s USER=%s ADDR=%s/%s METHOD=%s\n", $1, $2, $3, $4, $5, $6 }'
}
ROLES="SELECT 'ROLE=' || rolname || ' CAN_LOGIN=' || rolcanlogin::int || ' SUPER=' || rolsuper::int
  || ' CREATEROLE=' || rolcreaterole::int || ' CREATEDB=' || rolcreatedb::int || ' REPLICATION=' || rolreplication::int
  || ' BYPASSRLS=' || rolbypassrls::int
  || ' PASSWORD=' || CASE WHEN rolpassword IS NULL THEN 'NONE' WHEN rolpassword LIKE 'SCRAM-SHA-256$%' THEN 'SCRAM-SHA-256'
                          WHEN rolpassword LIKE 'md5%' THEN 'MD5' ELSE 'OTHER' END
  || ' VALID_UNTIL=' || COALESCE(to_char(rolvaliduntil, 'YYYY-MM-DD'), 'NONE')
  FROM pg_authid WHERE rolname NOT LIKE 'pg\\_%' ORDER BY rolname"

collect() {
  printf '[START] OS=PostgreSQL HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_postgresql VERSION=%s\n' \
    "$INSTANCE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=PostgreSQL %s\n' "$VERSION"
  printf '[INFO] DATA_DIRECTORY=%s\n' "$DATA_DIR"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi

  begin "D-01" # 기본 계정 비밀번호·trust 인증
  printf '$ pg_authid(비밀번호 저장 방식만), pg_hba.conf 활성 규칙\n'
  q "$ROLES"
  hba
  end "D-01"

  begin "D-02" # 불필요 계정
  printf '$ 로그인 가능한 역할\n'
  # TESTLIKE: 업로드 전 이름을 가려도 테스트·임시 역할을 판정할 수 있게 남기는 표시
  q "SELECT 'LOGIN_ROLE=' || rolname || ' VALID_UNTIL=' || COALESCE(to_char(rolvaliduntil, 'YYYY-MM-DD'), 'NONE')
            || ' TESTLIKE=' || (rolname ~* '(^|[-_.])(test|temp|tmp|sample|demo)')::int
     FROM pg_roles WHERE rolcanlogin ORDER BY rolname"
  end "D-02"

  begin "D-03" # 비밀번호 복잡도·사용 기간
  printf '$ shared_preload_libraries(passwordcheck·credcheck), 역할 유효 기간\n'
  q "SELECT 'PRELOAD=' || replace(setting, ' ', '') FROM pg_settings WHERE name = 'shared_preload_libraries'"
  q "$ROLES" | grep 'CAN_LOGIN=1'
  end "D-03"

  begin "D-04" # 관리자 권한
  printf '$ 관리 권한(SUPERUSER·CREATEROLE·REPLICATION·BYPASSRLS) 보유 역할\n'
  q "$ROLES" | grep -E 'SUPER=1|CREATEROLE=1|REPLICATION=1|BYPASSRLS=1'
  end "D-04"

  begin "D-05"; na "비밀번호 재사용 제한은 Oracle·Altibase·Tibero 대상"; end "D-05"

  begin "D-06" # 공용 계정
  printf '$ 로그인 가능한 역할(공용 계정 여부는 담당자 확인)\n'
  q "SELECT 'USER=' || rolname FROM pg_roles WHERE rolcanlogin ORDER BY rolname"
  end "D-06"

  begin "D-07"; na "root 권한 구동 점검 대상에 PostgreSQL 은 포함되지 않음(root 로는 기동 불가)"; end "D-07"

  begin "D-08" # 비밀번호 암호화
  printf '$ password_encryption, 역할별 저장 방식\n'
  q "SELECT 'PASSWORD_ENCRYPTION=' || setting FROM pg_settings WHERE name = 'password_encryption'"
  q "$ROLES" | grep -v 'PASSWORD=NONE'
  end "D-08"

  begin "D-09"; na "로그인 실패 잠금은 Oracle·Altibase·Tibero 대상"; end "D-09"

  begin "D-10" # 원격 접속 제한
  printf '$ listen_addresses, pg_hba.conf host 규칙\n'
  q "SELECT 'LISTEN_ADDRESSES=' || replace(setting, ' ', '') FROM pg_settings WHERE name = 'listen_addresses'"
  hba | grep -v '^HBA=local'
  end "D-10"

  begin "D-11" # 시스템 카탈로그 권한
  printf '$ pg_catalog·information_schema 객체에 대한 직접 권한(PUBLIC·기본 역할 제외)\n'
  q "SELECT DISTINCT 'GRANTEE=' || grantee || ' OBJECT=' || table_schema || '.' || table_name || ' PRIV=' || privilege_type
     FROM information_schema.role_table_grants
     WHERE table_schema IN ('pg_catalog', 'information_schema') AND grantee NOT IN ('PUBLIC', 'postgres')
       AND grantee NOT LIKE 'pg\\_%' LIMIT 50"
  end "D-11"

  for code in 12 13; do begin "D-$code"; na "Oracle·Windows 대상 항목"; end "D-$code"; done

  begin "D-14" # 주요 파일 권한
  printf '$ stat postgresql.conf·pg_hba.conf·pg_ident.conf·데이터 디렉터리·.psql_history·로그\n'
  perm "$CONFIG_FILE"
  perm "$HBA_FILE"
  perm "$IDENT_FILE"
  perm "$DATA_DIR"
  for h in "$(getent passwd "$PGUSER_OS" | cut -d: -f6)" /root; do
    [ -n "$h" ] && [ -e "$h/.psql_history" ] && perm "$h/.psql_history"
  done
  if [ -n "$LOG_DIR" ] && [ -d "$LOG_DIR" ]; then
    perm "$LOG_DIR"
    find "$LOG_DIR" -maxdepth 1 -type f 2>/dev/null | head -n 10 | while IFS= read -r f; do perm "$f"; done
  fi
  end "D-14"

  for code in 15 16 17 18 19; do begin "D-$code"; na "Oracle·MSSQL 등 대상 항목"; end "D-$code"; done

  begin "D-20" # 객체 소유자
  printf '$ 수퍼유저가 아닌 역할이 소유한 객체(시스템 스키마 제외)\n'
  for db in $(q "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1"); do
    su -s /bin/sh "$PGUSER_OS" -c "\"$PSQL\" -X -q -A -t -p $PORT -d \"\$0\" -c \"\$1\"" "$db" \
      "SELECT 'OWNER=' || r.rolname || ' DB=' || current_database() || ' OBJECTS=' || count(*)
       FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE NOT r.rolsuper AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_%'
       GROUP BY r.rolname" 2>&1 | head -n 20
  done
  end "D-20"

  begin "D-21"; na "GRANT OPTION 점검 대상에 PostgreSQL 은 포함되지 않음(가이드 기준)"; end "D-21"
  for code in 22 23 24; do begin "D-$code"; na "Oracle·MSSQL 대상 항목"; end "D-$code"; done

  begin "D-25"; printf '$ SHOW server_version\nVERSION=PostgreSQL %s\n' "$VERSION"
  (rpm -qa 'postgresql*server*' 2>/dev/null; dpkg-query -W -f='${Package} ${Version}\n' 'postgresql-[0-9]*' 2>/dev/null) |
    grep -E ' [0-9]' | sed 's/^/PACKAGE=/' | head -n 3
  end "D-25"

  begin "D-26" # 감사 기록
  printf '$ logging_collector·log_connections·log_disconnections·log_statement·pgaudit\n'
  q "SELECT 'SETTING=' || name || ' VALUE=' || replace(setting, ' ', '') FROM pg_settings
     WHERE name IN ('logging_collector', 'log_connections', 'log_disconnections', 'log_statement', 'shared_preload_libraries')"
  end "D-26"

  echo "[END]"
}

OUT="${HOST}_postgresql_${STAMP}.txt"
umask 077
collect >"$OLDPWD/$OUT" 2>&1
chmod 600 "$OLDPWD/$OUT"
echo "점검이 끝났습니다. 결과 파일: $OLDPWD/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
