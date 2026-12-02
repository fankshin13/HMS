#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Apache HTTP Server 표준 점검 스크립트
#   대상: Apache httpd 2.4 (RHEL 계열 httpd · Ubuntu/Debian apache2 · 소스 설치 /usr/local/apache2 등)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸지 않고 판정에 필요한 근거(설정 지시자·파일 권한·프로세스 계정)만
# 모아 현재 디렉터리에 <호스트명>_apache_<일시>.txt 파일로 저장합니다. 비밀번호 등 비밀 값은 수집하지 않습니다.
#
# 실행: sudo bash kisa_check_apache.sh
#   실행 중인 httpd/apache2 프로세스에서 설치 경로·설정 파일을 자동으로 찾습니다.
#   찾지 못하거나 인스턴스가 여러 개면 실행 파일을 지정합니다:
#     sudo bash kisa_check_apache.sh /app/apache/bin/httpd [인스턴스이름]
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
MAX_LINES=300

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo bash $0" >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1
fi

# ---- 실행 파일·설정 위치 찾기 -------------------------------------------------
BIN="${1:-}"
INSTANCE="${2:-apache}"
PID=""
if [ -z "$BIN" ]; then
  PID="$(pgrep -o -x httpd 2>/dev/null || pgrep -o -x apache2 2>/dev/null || true)"
  [ -n "$PID" ] && BIN="$(readlink -f "/proc/$PID/exe" 2>/dev/null || true)"
fi
if [ -z "$BIN" ]; then
  BIN="$(command -v httpd 2>/dev/null || command -v apache2 2>/dev/null || true)"
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "실행 중인 Apache 를 찾지 못했습니다. 실행 파일을 지정하세요: sudo bash $0 /경로/bin/httpd" >&2
  exit 1
fi
[ -z "$PID" ] && PID="$(pgrep -o -f "^$BIN" 2>/dev/null || true)"

# 실행 중인 프로세스의 -d(ServerRoot)·-f(설정 파일) 인자를 그대로 쓴다
ARGS=()
if [ -n "$PID" ] && [ -r "/proc/$PID/cmdline" ]; then
  mapfile -d '' CMDLINE <"/proc/$PID/cmdline"
  for ((i = 1; i < ${#CMDLINE[@]}; i++)); do
    case "${CMDLINE[$i]}" in
      -d | -f) ARGS+=("${CMDLINE[$i]}" "${CMDLINE[$((i + 1))]:-}"); i=$((i + 1)) ;;
    esac
  done
fi

# Ubuntu/Debian apache2 는 envvars 를 읽어야 실행 정보(-V·-M)를 낼 수 있다
BIN_DIR="$(dirname "$BIN")"
ENVVARS=""
for f in "$BIN_DIR/envvars" /etc/apache2/envvars; do
  [ -f "$f" ] && ENVVARS="$f" && break
done
httpd_cmd() {
  if [ -n "$ENVVARS" ]; then
    (set +u -a; . "$ENVVARS" >/dev/null 2>&1; set +a; "$BIN" "${ARGS[@]}" "$@")
  else
    "$BIN" "${ARGS[@]}" "$@"
  fi
}

V_INFO="$(httpd_cmd -V 2>/dev/null)"
VERSION="$(printf '%s\n' "$V_INFO" | sed -n 's/^Server version: *//p' | head -n 1)"
SERVER_ROOT="$(printf '%s\n' "$V_INFO" | sed -n 's/^ *-D HTTPD_ROOT="\(.*\)"/\1/p' | head -n 1)"
MAIN_CONF="$(printf '%s\n' "$V_INFO" | sed -n 's/^ *-D SERVER_CONFIG_FILE="\(.*\)"/\1/p' | head -n 1)"
for ((i = 0; i < ${#ARGS[@]}; i += 2)); do
  [ "${ARGS[$i]}" = "-d" ] && SERVER_ROOT="${ARGS[$((i + 1))]}"
  [ "${ARGS[$i]}" = "-f" ] && MAIN_CONF="${ARGS[$((i + 1))]}"
done
case "$MAIN_CONF" in /*) ;; *) MAIN_CONF="$SERVER_ROOT/$MAIN_CONF" ;; esac

# 설정 파일 목록: 실제로 읽히는 Include 파일까지 (2.4 의 DUMP_INCLUDES)
CONF_FILES="$(httpd_cmd -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^ *([^)]*) *//p' | sort -u)"
[ -z "$CONF_FILES" ] && CONF_FILES="$MAIN_CONF"
MODULES="$(httpd_cmd -M 2>/dev/null | sed -n 's/^ *\([a-z0-9_]*_module\).*/\1/p')"

# 지시자 줄을 "파일:줄: 내용" 으로 남긴다(주석 제외). 변수는 envvars 값으로 바꾼다.
expand_vars() {
  if [ -n "$ENVVARS" ]; then
    (set +u -a; . "$ENVVARS" >/dev/null 2>&1; set +a
      while IFS= read -r line; do
        while [[ "$line" =~ \$\{([A-Z_]+)\} ]]; do
          line="${line//\$\{${BASH_REMATCH[1]}\}/${!BASH_REMATCH[1]:-}}"
        done
        printf '%s\n' "$line"
      done)
  else
    cat
  fi
}
directive() {
  local pattern="$1"
  printf '$ grep -niE "^\\s*(%s)" <설정 파일>\n' "$pattern"
  local f
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    grep -niE "^[[:space:]]*(${pattern})([[:space:]]|>|\$)" "$f" 2>/dev/null |
      sed -E "s#^([0-9]+):[[:space:]]*#CONF=${f}:\\1 #"
  done <<<"$CONF_FILES" | expand_vars | head -n "$MAX_LINES"
}
modules() {
  printf '$ %s -M (해당 모듈)\n' "$(basename "$BIN")"
  if [ -z "$MODULES" ]; then
    # 설정 오류 등으로 모듈 목록을 못 읽으면 '미사용'으로 오판하지 않도록 따로 표시한다
    printf 'MODULE_LIST=UNAVAILABLE\n'
    return
  fi
  local m
  for m in "$@"; do
    if printf '%s\n' "$MODULES" | grep -qx "$m"; then
      printf 'MODULE=%s LOADED=1\n' "$m"
    else
      printf 'MODULE=%s LOADED=0\n' "$m"
    fi
  done
}
perm() {
  local p="$1"
  if [ -e "$p" ]; then
    stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a TYPE=%F' "$p" | sed 's/TYPE=regular file/TYPE=file/; s/TYPE=directory/TYPE=dir/; s/TYPE=regular empty file/TYPE=file/'
  else
    printf 'MISSING=%s\n' "$p"
  fi
}
abs_path() {
  case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$SERVER_ROOT" "$1" ;; esac
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }

collect() {
  printf '[START] OS=Apache HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_apache VERSION=%s\n' \
    "$INSTANCE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=%s\n' "${VERSION:-unknown}"
  printf '[INFO] BINARY=%s\n' "$BIN"
  printf '[INFO] SERVER_ROOT=%s\n' "$SERVER_ROOT"
  printf '[INFO] MAIN_CONF=%s\n' "$MAIN_CONF"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi
  printf '[INFO] CONF_FILE=%s\n' $CONF_FILES
  httpd_cmd -t 2>&1 | grep -v AH00558 | head -n 5 | sed 's/^/[INFO] CONFIG_TEST=/' 

  begin "WEB-01"; na "기본 관리자 계정 점검은 Tomcat·JEUS 대상(Apache 는 관리자 콘솔 없음)"; end "WEB-01"
  begin "WEB-02"; na "관리자 비밀번호 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-02"
  begin "WEB-03"; na "비밀번호 파일 권한 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-03"

  begin "WEB-04" # 디렉터리 리스팅
  modules autoindex_module
  directive "Options"
  end "WEB-04"

  begin "WEB-05" # CGI 실행 제한
  modules cgi_module cgid_module
  directive "Options|ScriptAlias|ScriptAliasMatch|AddHandler|SetHandler"
  end "WEB-05"

  begin "WEB-06" # 상위 디렉터리 접근 제한(AllowOverride)
  directive "AllowOverride|<Directory"
  end "WEB-06"

  begin "WEB-07" # 기본 매뉴얼·샘플
  printf '$ ls 기본 매뉴얼 경로\n'
  for p in "$SERVER_ROOT/manual" "$SERVER_ROOT/htdocs/manual" /var/www/manual /var/www/html/manual \
    /usr/share/httpd/manual /usr/share/doc/apache2-doc/manual /usr/share/apache2/manual; do
    [ -e "$p" ] && printf 'EXISTS=%s\n' "$p"
  done
  directive "Alias|AliasMatch"
  end "WEB-07"

  begin "WEB-08" # 업로드·다운로드 용량 제한
  directive "LimitRequestBody|LimitXMLRequestBody"
  end "WEB-08"

  begin "WEB-09" # 프로세스 권한
  printf '$ ps -o user,ppid,args (Apache 프로세스)\n'
  ps -eo user:32,pid,ppid,comm 2>/dev/null |
    awk -v b="$(basename "$BIN")" '$4 == b {printf "PROCESS_USER=%s PID=%s PPID=%s\n", $1, $2, $3}' | head -n 50
  directive "User|Group"
  if [ -n "$ENVVARS" ]; then
    grep -E '^[[:space:]]*export[[:space:]]+APACHE_RUN_(USER|GROUP)=' "$ENVVARS" | sed 's/^[[:space:]]*export[[:space:]]*/ENVVARS_/'
  fi
  end "WEB-09"

  begin "WEB-10" # 불필요한 프록시
  modules proxy_module proxy_http_module proxy_connect_module
  directive "ProxyRequests|ProxyPass|ProxyVia|AllowCONNECT"
  end "WEB-10"

  begin "WEB-11" # 웹 서비스 경로
  directive "DocumentRoot"
  end "WEB-11"

  begin "WEB-12" # 링크 사용 금지
  directive "Options"
  end "WEB-12"

  begin "WEB-13"; na "DB 연결 파일 노출 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-13"

  begin "WEB-14" # 주요 설정 파일 권한
  printf '$ stat <설정 파일>\n'
  while IFS= read -r f; do [ -n "$f" ] && perm "$f"; done <<<"$CONF_FILES"
  end "WEB-14"

  begin "WEB-15"; na "스크립트 매핑 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-15"

  begin "WEB-16" # 헤더 정보 노출
  directive "ServerTokens|ServerSignature"
  end "WEB-16"

  begin "WEB-17" # 가상 디렉터리
  directive "Alias|AliasMatch|ScriptAlias"
  end "WEB-17"

  begin "WEB-18" # WebDAV
  modules dav_module dav_fs_module
  directive "Dav"
  end "WEB-18"

  begin "WEB-19" # SSI
  modules include_module
  directive "Options|AddOutputFilter|AddType"
  end "WEB-19"

  begin "WEB-20" # SSL/TLS
  modules ssl_module
  directive "SSLEngine|SSLProtocol|Listen"
  end "WEB-20"

  begin "WEB-21" # HTTP → HTTPS 리디렉션
  directive "Redirect|RedirectMatch|RewriteRule|RewriteCond|<VirtualHost"
  end "WEB-21"

  begin "WEB-22" # 에러 페이지
  directive "ErrorDocument"
  end "WEB-22"

  begin "WEB-23"; na "LDAP 다이제스트 알고리즘 점검은 Tomcat 대상"; end "WEB-23"

  begin "WEB-24" # 업로드 경로
  printf '$ 업로드 경로로 보이는 Directory·Alias\n'
  directive "<Directory|<Location|Alias" | grep -iE '^\$|upload|attach|file' || true
  end "WEB-24"

  begin "WEB-25" # 버전
  printf '$ %s -v\n' "$(basename "$BIN")"
  printf 'VERSION=%s\n' "${VERSION:-unknown}"
  printf '$ 패키지 버전\n'
  (rpm -q httpd 2>/dev/null || dpkg-query -W -f='${Package} ${Version}\n' apache2 2>/dev/null) |
    grep -v 'not installed' | sed 's/^/PACKAGE=/' | head -n 3
  end "WEB-25"

  begin "WEB-26" # 로그 디렉터리·파일 권한
  printf '$ stat <ErrorLog·CustomLog 경로와 디렉터리>\n'
  directive "ErrorLog|CustomLog|TransferLog" | grep -v '^\$' |
    sed -E 's/^CONF=[^ ]+ +[A-Za-z]+ +"?([^" ]+)"?.*/\1/' | grep -v '^|' | sort -u |
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      p="$(abs_path "$p")"
      perm "$(dirname "$p")"
      perm "$p"
    done | sort -u
  end "WEB-26"

  echo "[END]"
}

OUT="${HOST}_apache_${STAMP}.txt"
umask 077
collect >"$OUT" 2>&1
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
