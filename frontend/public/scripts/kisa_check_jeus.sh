#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - JEUS 표준 점검 스크립트 (Linux)
#   대상: TmaxSoft JEUS 8 (도메인 구조: $JEUS_HOME/domains/<도메인>/config/domain.xml)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸지 않고 판정에 필요한 근거(설정 요소·파일 권한·프로세스 계정)만
# 모아 현재 디렉터리에 <호스트명>_jeus_<일시>.txt 파일로 저장합니다.
# 비밀번호 값은 수집하지 않습니다(관리자 비밀번호는 저장 방식 접두어 {SHA-256} 등만 남김).
#
# 실행: sudo bash kisa_check_jeus.sh
#   실행 중인 JEUS 프로세스(-Djeus.home)에서 JEUS_HOME·도메인을 자동으로 찾습니다.
#   찾지 못하면 JEUS_HOME 과 도메인 이름을 지정합니다:
#     sudo bash kisa_check_jeus.sh /home/jeus/jeus8 jeus_domain
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
MAX_LINES=200

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo bash $0" >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1
fi

JEUS_HOME="${1:-}"
DOMAIN="${2:-}"
prop() { tr '\0' '\n' <"/proc/$1/cmdline" 2>/dev/null | sed -n "s/^-D$2=//p" | head -n 1; }
PIDS="$(pgrep -f -- '-Djeus.home=' 2>/dev/null)"
for p in $PIDS; do
  [ -z "$JEUS_HOME" ] && JEUS_HOME="$(prop "$p" jeus.home)"
  [ -z "$DOMAIN" ] && DOMAIN="$(prop "$p" jeus.domain.name)"
  [ -n "$JEUS_HOME" ] && [ -n "$DOMAIN" ] && break
done
if [ -z "$JEUS_HOME" ] || [ ! -d "$JEUS_HOME" ]; then
  echo "실행 중인 JEUS 를 찾지 못했습니다. JEUS_HOME 과 도메인을 지정하세요: sudo bash $0 /home/jeus/jeus8 jeus_domain" >&2
  exit 1
fi
if [ -z "$DOMAIN" ]; then
  DOMAIN="$(ls "$JEUS_HOME/domains" 2>/dev/null | head -n 1)"
fi
DOMAIN_DIR="$JEUS_HOME/domains/$DOMAIN"
CONF="$DOMAIN_DIR/config"
SECURITY="$CONF/security/SYSTEM_DOMAIN"

flat() {
  [ -f "$1" ] || return 0
  awk 'BEGIN { RS = "\001" } {
    gsub(/<!--([^-]|-[^-])*-->/, "")
    gsub(/[ \t\r\n]+/, " ")
    n = split($0, parts, "<")
    for (i = 2; i <= n; i++) { t = parts[i]; sub(/ +$/, "", t); print "<" t }
  }' "$1"
}
# 요소 값: "<태그>값" 줄에서 값만
values() { flat "$1" | sed -n "s#^<$2>\\(.*\\)#\\1#p"; }
perm() {
  if [ -e "$1" ]; then stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a' "$1"; else printf 'MISSING=%s\n' "$1"; fi
}
mappings() {
  flat "$1" | awk -v f="$1" '
    /^<servlet-mapping>/ { inmap = 1; name = ""; next }
    inmap && /^<servlet-name>/ { sub(/^<[^>]*>/, ""); name = $0 }
    inmap && /^<url-pattern>/ { sub(/^<[^>]*>/, ""); printf "MAPPING=%s URL=%s FILE=%s\n", name, $0, f }
    /^<\/servlet-mapping>/ { inmap = 0 }'
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }

# 배포된 애플리케이션 경로(domain.xml <deployed-application> 의 <path>)와 그 아래 설정 파일
APP_PATHS="$(flat "$CONF/domain.xml" | awk '/^<deployed-application>/ {a=1} a && /^<path>/ {sub(/^<path>/, ""); print} /^<\/deployed-application>/ {a=0}')"
APP_FILES() {
  local name="$1" p
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$p" in /*) ;; *) p="$DOMAIN_DIR/$p" ;; esac
    find "$p" -maxdepth 3 -name "$name" -type f 2>/dev/null
  done <<<"$APP_PATHS" | head -n 50
}
WEBCOMMON="$(find "$CONF" -maxdepth 3 -name webcommon.xml 2>/dev/null | head -n 5)"

version() {
  local v=""
  if [ -x "$JEUS_HOME/bin/jeusadmin" ]; then
    v="$(timeout 30 "$JEUS_HOME/bin/jeusadmin" -version 2>/dev/null | grep -m1 -i 'JEUS')"
  fi
  printf '%s\n' "${v:-unknown}"
}

collect() {
  local ver
  ver="$(version)"
  printf '[START] OS=JEUS HOSTNAME=jeus@%s DATE=%s SCRIPT=kisa_check_jeus VERSION=%s\n' \
    "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=%s\n' "$ver"
  printf '[INFO] JEUS_HOME=%s\n' "$JEUS_HOME"
  printf '[INFO] DOMAIN=%s\n' "$DOMAIN"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi

  users() {
    flat "$SECURITY/accounts.xml" | awk '
      /^<user>/ { u = 1; name = ""; pw = "NONE"; groups = ""; next }
      u && /^<name>/ { sub(/^<name>/, ""); name = $0 }
      u && /^<password>/ { sub(/^<password>/, ""); if (match($0, /^\{[A-Za-z0-9_-]+\}/)) pw = substr($0, RSTART, RLENGTH); else pw = "PLAIN" }
      u && /^<group>/ { sub(/^<group>/, ""); groups = groups (groups ? "," : "") $0 }
      /^<\/user>/ { u = 0; gsub(/ /, "_", groups); printf "JEUS_USER=%s GROUPS=%s PASSWORD_SCHEME=%s\n", name, (groups ? groups : "none"), pw }'
  }

  begin "WEB-01" # 기본 관리자 계정명
  printf '$ accounts.xml 사용자(이름·그룹만)\n'
  users
  end "WEB-01"

  begin "WEB-02" # 관리자 비밀번호 저장 방식
  printf '$ accounts.xml 비밀번호 저장 방식 접두어(값은 수집하지 않음)\n'
  users
  end "WEB-02"

  begin "WEB-03" # 비밀번호·역할 파일 권한
  printf '$ stat accounts.xml·policies.xml\n'
  perm "$SECURITY/accounts.xml"
  perm "$SECURITY/policies.xml"
  end "WEB-03"

  begin "WEB-04" # 디렉터리 리스팅
  printf '$ jeus-web-dd.xml·webcommon.xml allow-indexing\n'
  for f in $(APP_FILES jeus-web-dd.xml 2>/dev/null) $WEBCOMMON; do
    values "$f" allow-indexing | sed "s#^#ALLOW_INDEXING=#; s#\$# FILE=$f#"
  done
  end "WEB-04"

  begin "WEB-05"; na "CGI 실행 제한 점검은 Apache·Tomcat·Nginx·IIS·WebtoB 대상"; end "WEB-05"
  begin "WEB-06"; na "상위 디렉터리 접근 제한 점검은 Apache·Tomcat·Nginx·IIS·WebtoB 대상"; end "WEB-06"

  begin "WEB-07" # 매뉴얼·샘플
  printf '$ JEUS 매뉴얼·샘플 디렉터리\n'
  for d in "$JEUS_HOME/docs" "$JEUS_HOME/samples" "$JEUS_HOME/docs/manuals"; do
    [ -e "$d" ] && printf 'EXISTS=%s\n' "$d"
  done
  end "WEB-07"

  begin "WEB-08" # 업로드 용량
  printf '$ 애플리케이션 web.xml multipart-config\n'
  for f in $(APP_FILES web.xml 2>/dev/null); do
    printf 'APP_WEB_XML=%s\n' "$f"
    values "$f" max-file-size | sed "s#^#MAX_FILE_SIZE=#; s#\$# FILE=$f#"
  done
  end "WEB-08"

  begin "WEB-09" # 프로세스 권한
  printf '$ ps (JEUS java 프로세스 계정)\n'
  for p in $PIDS; do
    printf 'PROCESS_USER=%s PID=%s SERVER=%s\n' "$(ps -o user= -p "$p" | tr -d ' ')" "$p" "$(prop "$p" jeus.server.name)"
  done
  [ -z "$PIDS" ] && printf 'PROCESS=NOT_RUNNING\n'
  end "WEB-09"

  begin "WEB-10" # 프록시
  printf '$ domain.xml 프록시·ReverseProxy 웹앱\n'
  flat "$CONF/domain.xml" | grep -iE '^<(reverse-proxy|proxy)' | sed 's/^/PROXY=/' | head -n 20
  printf '%s\n' "$APP_PATHS" | grep -i 'reverseproxy' | sed 's/^/PROXY_APP=/'
  end "WEB-10"

  begin "WEB-11" # 웹 서비스 경로
  printf '$ 배포 애플리케이션 경로\n'
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$p" in /*) ;; *) p="$DOMAIN_DIR/$p" ;; esac
    printf 'APP_PATH=%s\n' "$p"
  done <<<"$APP_PATHS"
  end "WEB-11"

  begin "WEB-12" # 링크(aliasing)
  printf '$ jeus-web-dd.xml aliasing\n'
  for f in $(APP_FILES jeus-web-dd.xml 2>/dev/null); do
    values "$f" alias-name | sed "s#^#ALIAS=#; s#\$# FILE=$f#"
  done
  end "WEB-12"

  begin "WEB-13" # DB 연결 정보가 있는 설정 파일
  printf '$ data-source 비밀번호가 있는 설정 파일과 권한\n'
  for f in "$CONF/domain.xml" $(APP_FILES jeus-web-dd.xml 2>/dev/null); do
    if flat "$f" | grep -qE '^<password>'; then
      printf 'DB_RESOURCE_FILE=%s ' "$f"
      stat -L -c 'OWNER=%U MODE=%a' "$f"
    fi
  done
  end "WEB-13"

  begin "WEB-14" # 주요 설정 파일 권한
  printf '$ stat 주요 설정 파일\n'
  for f in "$CONF/domain.xml" "$SECURITY/accounts.xml" "$SECURITY/policies.xml" $WEBCOMMON; do
    [ -e "$f" ] && perm "$f"
  done
  end "WEB-14"

  begin "WEB-15" # 스크립트 매핑
  printf '$ webcommon.xml servlet-mapping\n'
  for f in $WEBCOMMON; do mappings "$f"; done
  end "WEB-15"

  begin "WEB-16" # 응답 헤더 서버 정보
  printf '$ JVM 옵션 jeus.servlet.response.header.serverInfo\n'
  for p in $PIDS; do
    v="$(prop "$p" jeus.servlet.response.header.serverInfo)"
    printf 'SERVER_INFO_OPTION=%s PID=%s\n' "${v:-unset}" "$p"
  done
  flat "$CONF/domain.xml" | grep -o 'jeus.servlet.response.header.serverInfo=[a-z]*' | sed 's/^/DOMAIN_JVM_OPTION=/' | head -n 5
  end "WEB-16"

  begin "WEB-17"; na "가상 디렉터리 삭제 점검은 Apache·Tomcat·Nginx·WebtoB 대상"; end "WEB-17"
  begin "WEB-18"; na "WebDAV 점검은 Apache·Nginx·IIS·WebtoB 대상"; end "WEB-18"
  begin "WEB-19"; na "SSI 점검은 Apache·Tomcat·Nginx·IIS·WebtoB 대상"; end "WEB-19"
  begin "WEB-20"; na "SSL/TLS 활성화 점검은 Apache·Nginx·IIS·WebtoB 대상(앞단 WebtoB 에서 점검)"; end "WEB-20"
  begin "WEB-21"; na "HTTP 리디렉션 점검은 Apache·Nginx·IIS·WebtoB 대상"; end "WEB-21"

  begin "WEB-22" # 에러 페이지
  printf '$ webcommon.xml·애플리케이션 web.xml error-page\n'
  for f in $WEBCOMMON $(APP_FILES web.xml 2>/dev/null); do
    values "$f" error-code | sed "s#^#ERROR_CODE=#; s#\$# FILE=$f#"
  done
  end "WEB-22"

  begin "WEB-23"; na "LDAP 다이제스트 알고리즘 점검은 Tomcat 대상"; end "WEB-23"

  begin "WEB-24" # 업로드 경로
  printf '$ web.xml 업로드 경로로 보이는 context-param\n'
  for f in $(APP_FILES web.xml 2>/dev/null); do
    flat "$f" | tr '\n' ' ' | grep -oiE '<param-name> ?[A-Za-z_.]*upload[A-Za-z_.]* ?</param-name> ?<param-value> ?[^<]*' |
      sed -E 's/<param-name> ?//; s/ ?<\/param-name> ?<param-value> ?/ PATH=/; s/^/UPLOAD_PARAM=/'
  done
  end "WEB-24"

  begin "WEB-25" # 버전
  printf '$ jeusadmin -version\n'
  printf 'VERSION=%s\n' "$ver"
  end "WEB-25"

  begin "WEB-26" # 로그 디렉터리·파일 권한
  printf '$ stat servers/*/logs\n'
  for d in "$DOMAIN_DIR"/servers/*/logs; do
    [ -d "$d" ] || continue
    perm "$d"
    find "$d" -maxdepth 1 -type f 2>/dev/null | head -n 20 | while IFS= read -r f; do perm "$f"; done
  done
  end "WEB-26"

  echo "[END]"
}

OUT="${HOST}_jeus_${STAMP}.txt"
umask 077
collect >"$OUT" 2>/dev/null
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
