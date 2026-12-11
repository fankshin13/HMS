#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - MySQL·MariaDB 표준 점검 스크립트 (Linux)
#   대상: MySQL 8.0 이상, MariaDB 10.6 이상
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (DBMS D-01~D-26)
#
# 이 스크립트는 읽기 전용입니다. 계정·권한·변수를 조회(SELECT·SHOW)만 하고 설정을 바꾸지 않으며,
# 설정 파일 권한과 mysqld 구동 계정을 함께 모아 현재 디렉터리에 <호스트명>_mysql_<일시>.txt 로 저장합니다.
# 비밀번호 해시는 수집하지 않습니다(비어 있는지와 인증 방식만 남김).
#
# 실행(DB 서버에서): sudo bash kisa_check_mysql.sh
#   root 의 소켓(OS) 인증으로 접속하고, 안 되면 DB 관리자 계정 비밀번호를 한 번 묻습니다
#   (임시 접속 설정 파일은 권한 600 으로 만들고 끝나면 지웁니다).
#   인스턴스가 여러 개면 소켓과 이름을 지정합니다: sudo bash kisa_check_mysql.sh /run/mysqld/mysqld2.sock db2
# SCRIPT_VERSION=1.2.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.2.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
SOCKET="${1:-}"
INSTANCE="${2:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo bash $0" >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1
fi

CLIENT="$(command -v mysql || command -v mariadb || true)"
if [ -z "$CLIENT" ]; then
  echo "mysql(또는 mariadb) 클라이언트를 찾지 못했습니다." >&2
  exit 1
fi
AUTH=(--protocol=socket -u root)
[ -n "$SOCKET" ] && AUTH+=(--socket="$SOCKET")
DEFAULTS=""
cleanup() { [ -n "$DEFAULTS" ] && rm -f "$DEFAULTS"; }
trap cleanup EXIT

if ! "$CLIENT" "${AUTH[@]}" -N -B -e "SELECT 1" >/dev/null 2>&1; then
  read -r -p "DB 관리자 계정 [root]: " DBUSER
  read -r -s -p "비밀번호: " DBPASS
  echo
  DEFAULTS="$(mktemp)"
  chmod 600 "$DEFAULTS"
  printf '[client]\nuser=%s\npassword=%s\n' "${DBUSER:-root}" "$DBPASS" >"$DEFAULTS"
  unset DBPASS
  AUTH=(--defaults-extra-file="$DEFAULTS")
  [ -n "$SOCKET" ] && AUTH+=(--socket="$SOCKET")
  if ! "$CLIENT" "${AUTH[@]}" -N -B -e "SELECT 1" >/dev/null 2>&1; then
    echo "DB 에 접속하지 못했습니다." >&2
    exit 1
  fi
fi
q() { "$CLIENT" "${AUTH[@]}" -N -B -e "$1" 2>&1 | head -n 300; }

VERSION="$(q 'SELECT VERSION()' | head -n 1)"
case "$VERSION" in *MariaDB*) FLAVOR="MariaDB"; NAME="mariadb" ;; *) FLAVOR="MySQL"; NAME="mysql" ;; esac
INSTANCE="${INSTANCE:-$NAME}"
DATADIR="$(q 'SELECT @@datadir' | head -n 1)"

perm() {
  if [ -e "$1" ]; then stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a' "$1"; else printf 'MISSING=%s\n' "$1"; fi
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }

# 계정 목록: 비밀번호 해시 대신 비어 있음 여부만. TESTLIKE 는 업로드 전 이름을 가려도 테스트·임시 계정을
# 판정할 수 있게 남기는 표시다. MariaDB 10.4+ 는 계정 속성이 mysql.global_priv(JSON)에 있다.
if [ "$FLAVOR" = "MariaDB" ]; then
  ACCOUNTS="SELECT CONCAT('ACCOUNT=', IF(User = '', '(anonymous)', User), '@', Host,
    ' PLUGIN=', IFNULL(JSON_VALUE(Priv, '$.plugin'), 'mysql_native_password'),
    ' SOCKET_AUTH=', IF(Priv LIKE '%unix_socket%', 1, 0),
    ' EMPTY_PASSWORD=', IF(IFNULL(JSON_VALUE(Priv, '$.authentication_string'), '') = '' AND Priv NOT LIKE '%unix_socket%', 1, 0),
    ' LOCKED=', IF(IFNULL(JSON_VALUE(Priv, '$.account_locked'), 'false') = 'true', 'Y', 'N'),
    ' TESTLIKE=', IF(LOWER(User) REGEXP '(^|[-_.])(test|temp|tmp|sample|demo)', 1, 0))
  FROM mysql.global_priv WHERE IFNULL(JSON_VALUE(Priv, '$.is_role'), 'false') <> 'true' ORDER BY User, Host"
  # 역할(PUBLIC 등, 10.11+)은 로그인할 수 없으므로 계정 점검에서 뺀다
  ACTIVE="IFNULL(JSON_VALUE(Priv, '$.account_locked'), 'false') <> 'true' AND IFNULL(JSON_VALUE(Priv, '$.is_role'), 'false') <> 'true'"
  ACTIVE_FROM="mysql.global_priv"
else
  ACCOUNTS="SELECT CONCAT('ACCOUNT=', IF(user = '', '(anonymous)', user), '@', host,
    ' PLUGIN=', IFNULL(plugin, ''),
    ' SOCKET_AUTH=', IF(plugin = 'auth_socket', 1, 0),
    ' EMPTY_PASSWORD=', IF(IFNULL(authentication_string, '') = '' AND IFNULL(plugin, '') <> 'auth_socket', 1, 0),
    ' LOCKED=', IFNULL(account_locked, 'N'),
    ' TESTLIKE=', IF(LOWER(user) REGEXP '(^|[-_.])(test|temp|tmp|sample|demo)', 1, 0))
  FROM mysql.user ORDER BY user, host"
  # MySQL 역할(CREATE ROLE)은 잠긴 계정으로 만들어지므로 잠금 여부로 뺀다
  ACTIVE="IFNULL(account_locked, 'N') <> 'Y'"
  ACTIVE_FROM="mysql.user"
fi

collect() {
  printf '[START] OS=%s HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_mysql VERSION=%s\n' \
    "$FLAVOR" "$INSTANCE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=%s %s\n' "$FLAVOR" "$VERSION"
  printf '[INFO] DATADIR=%s\n' "$DATADIR"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi

  begin "D-01" # 기본 계정 비밀번호
  printf '$ mysql.user (계정·인증 방식·비밀번호 비어 있음 여부)\n'
  q "$ACCOUNTS"
  end "D-01"

  begin "D-02" # 불필요 계정·test DB
  printf '$ mysql.user, SHOW DATABASES LIKE test\n'
  q "$ACCOUNTS"
  q "SHOW DATABASES LIKE 'test%'" | sed 's/^/TEST_DATABASE=/'
  end "D-02"

  begin "D-03" # 비밀번호 복잡도·사용 기간
  printf '$ SHOW VARIABLES (validate_password·simple_password_check·cracklib·default_password_lifetime)\n'
  q "SHOW GLOBAL VARIABLES WHERE Variable_name LIKE 'validate_password%' OR Variable_name LIKE 'simple_password_check%'
     OR Variable_name LIKE 'cracklib%' OR Variable_name = 'default_password_lifetime'" |
    awk -F'\t' 'NF >= 1 && $1 != "" {v = $2; gsub(/ /, "_", v); printf "VAR=%s VALUE=%s\n", $1, v}'
  q "SELECT CONCAT('PLUGIN=', PLUGIN_NAME, ' STATUS=', PLUGIN_STATUS) FROM information_schema.PLUGINS
     WHERE PLUGIN_NAME IN ('validate_password', 'simple_password_check', 'cracklib_password_check')"
  q "SELECT CONCAT('COMPONENT=', component_urn) FROM mysql.component" 2>/dev/null | grep '^COMPONENT=' || true
  end "D-03"

  begin "D-04" # 관리자 권한(SUPER)
  printf '$ information_schema.USER_PRIVILEGES SUPER\n'
  q "SELECT CONCAT('GRANTEE=', REPLACE(GRANTEE, '''', ''), ' PRIV=', PRIVILEGE_TYPE) FROM information_schema.USER_PRIVILEGES
     WHERE PRIVILEGE_TYPE IN ('SUPER', 'SYSTEM_VARIABLES_ADMIN', 'CONNECTION_ADMIN') ORDER BY GRANTEE"
  end "D-04"

  begin "D-05"; na "비밀번호 재사용 제한은 Oracle·Altibase·Tibero 대상"; end "D-05"

  begin "D-06" # 공용 계정
  printf '$ 잠기지 않은 계정(공용 계정 여부는 담당자 확인)\n'
  q "SELECT CONCAT('USER=', IF(User = '', '(anonymous)', User), '@', Host) FROM $ACTIVE_FROM WHERE $ACTIVE ORDER BY User"
  end "D-06"

  begin "D-07" # 구동 계정
  printf '$ ps (mysqld·mariadbd 구동 계정), 설정 파일 [mysqld] user\n'
  ps -eo user:32=,pid=,comm= 2>/dev/null | awk '$3 == "mysqld" || $3 == "mariadbd" {printf "PROCESS_USER=%s PID=%s NAME=%s\n", $1, $2, $3}'
  for f in /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf.d/*.cnf; do
    [ -f "$f" ] && grep -E '^[[:space:]]*user[[:space:]]*=' "$f" | sed "s#^[[:space:]]*#CONF_USER=#; s#\$# FILE=$f#"
  done
  end "D-07"

  begin "D-08" # 비밀번호 암호화 알고리즘(인증 플러그인)
  printf '$ mysql.user 인증 플러그인\n'
  q "$ACCOUNTS"
  q "SELECT CONCAT('DEFAULT_AUTH=', @@default_authentication_plugin)" 2>/dev/null | grep '^DEFAULT_AUTH=' || true
  end "D-08"

  begin "D-09"; na "로그인 실패 잠금은 Oracle·Altibase·Tibero 대상"; end "D-09"

  begin "D-10" # 원격 접속 제한
  printf '$ 모든 호스트(%%) 허용 계정, bind_address\n'
  q "SELECT CONCAT('ANY_HOST=', IF(User='', '(anonymous)', User), '@', Host) FROM $ACTIVE_FROM
     WHERE Host IN ('%', '', '%.%', '%.%.%.%') AND $ACTIVE"
  q "SELECT CONCAT('BIND_ADDRESS=', IFNULL(@@bind_address, '*'))" 2>/dev/null | grep '^BIND' || true
  q "SELECT CONCAT('SKIP_NETWORKING=', @@skip_networking)" 2>/dev/null | grep '^SKIP' || true
  end "D-10"

  begin "D-11" # 시스템 테이블(mysql 스키마) 접근
  printf '$ 전역·mysql 스키마 데이터 권한(관리 계정 제외)\n'
  q "SELECT CONCAT('GRANTEE=', REPLACE(GRANTEE, '''', ''), ' SCOPE=GLOBAL PRIV=', PRIVILEGE_TYPE) FROM information_schema.USER_PRIVILEGES
     WHERE PRIVILEGE_TYPE IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE') ORDER BY GRANTEE"
  q "SELECT CONCAT('GRANTEE=', REPLACE(GRANTEE, '''', ''), ' SCOPE=mysql PRIV=', PRIVILEGE_TYPE) FROM information_schema.SCHEMA_PRIVILEGES
     WHERE TABLE_SCHEMA = 'mysql' ORDER BY GRANTEE"
  end "D-11"

  begin "D-12"; na "리스너 비밀번호는 Oracle 대상"; end "D-12"
  begin "D-13"; na "ODBC/OLE-DB 점검은 Windows 대상"; end "D-13"

  begin "D-14" # 설정 파일 권한
  printf '$ stat my.cnf 등 설정 파일·데이터 디렉터리\n'
  for f in /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/debian.cnf /root/.my.cnf /etc/mysql/conf.d/*.cnf \
    /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf.d/*.cnf; do
    [ -f "$f" ] && perm "$f"
  done
  [ -n "$DATADIR" ] && perm "$DATADIR"
  end "D-14"

  for code in 15 16 17 18 19 20; do
    begin "D-$code"; na "Oracle·MSSQL 등 대상 항목(MySQL·MariaDB 점검 대상 아님)"; end "D-$code"
  done

  begin "D-21" # GRANT OPTION
  printf '$ mysql.user grant_priv = Y\n'
  q "SELECT CONCAT('GRANT_OPTION=', user, '@', host) FROM mysql.user WHERE grant_priv = 'Y' ORDER BY user"
  end "D-21"

  for code in 22 23 24; do
    begin "D-$code"; na "Oracle·MSSQL 대상 항목"; end "D-$code"
  done

  begin "D-25"; printf '$ SELECT VERSION()\nVERSION=%s %s\n' "$FLAVOR" "$VERSION"
  (rpm -qa 'mysql*server*' 'mariadb*server*' 2>/dev/null; dpkg-query -W -f='${Package} ${Version}\n' 'mysql-server*' 'mariadb-server*' 2>/dev/null) |
    grep -E 'server[^ ]* [0-9]' | sed 's/^/PACKAGE=/' | head -n 3
  end "D-25"

  begin "D-26"; na "감사 기록 점검 대상에 MySQL 은 포함되지 않음(가이드 기준)"; end "D-26"

  echo "[END]"
}

OUT="${HOST}_${NAME}_${STAMP}.txt"
umask 077
collect >"$OUT" 2>&1
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
