#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - Apache Tomcat 표준 점검 스크립트 (Linux)
#   대상: Apache Tomcat 9 이상 (패키지 설치 tomcat9·tomcat10, 압축 해제 설치 /opt/tomcat 등)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸지 않고 판정에 필요한 근거(설정 요소·파일 권한·프로세스 계정)만
# 모아 현재 디렉터리에 <호스트명>_tomcat_<일시>.txt 파일로 저장합니다.
# 비밀번호·DB 접속 정보 값은 수집하지 않습니다(관리자 비밀번호는 서버 안에서 약한지만 확인해 참·거짓으로 남김).
#
# 실행: sudo bash kisa_check_tomcat.sh
#   실행 중인 Tomcat(java ... org.apache.catalina.startup.Bootstrap)에서 CATALINA_BASE·HOME 을 자동으로 찾습니다.
#   찾지 못하거나 인스턴스가 여러 개면 CATALINA_BASE 를 지정합니다:
#     sudo bash kisa_check_tomcat.sh /app/tomcat/instance1 [인스턴스이름]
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

# ---- 인스턴스 찾기 ------------------------------------------------------------
BASE="${1:-}"
INSTANCE="${2:-tomcat}"
HOME_DIR=""
PID=""
prop() { tr '\0' '\n' <"/proc/$1/cmdline" 2>/dev/null | sed -n "s/^-D$2=//p" | head -n 1; }
for p in $(pgrep -f 'org.apache.catalina.startup.Bootstrap' 2>/dev/null); do
  b="$(prop "$p" catalina.base)"
  if [ -z "$BASE" ] || [ "$(readlink -f "$b")" = "$(readlink -f "$BASE")" ]; then
    PID="$p"
    BASE="${BASE:-$b}"
    HOME_DIR="$(prop "$p" catalina.home)"
    break
  fi
done
if [ -z "$BASE" ] || [ ! -d "$BASE/conf" ]; then
  echo "실행 중인 Tomcat 을 찾지 못했습니다. CATALINA_BASE 를 지정하세요: sudo bash $0 /경로/tomcat" >&2
  exit 1
fi
HOME_DIR="${HOME_DIR:-$BASE}"
CONF="$BASE/conf"

# XML 을 주석을 빼고 한 줄로 편 뒤 요소마다 한 줄씩 낸다: "<요소 속성...>" 또는 "</요소>" 와 그 뒤 글자.
flat() {
  [ -f "$1" ] || return 0
  awk 'BEGIN { RS = "\001" } {
    gsub(/<!--([^-]|-[^-])*-->/, "")
    gsub(/[ \t\r\n]+/, " ")
    n = split($0, parts, "<")
    for (i = 2; i <= n; i++) { t = parts[i]; sub(/ +$/, "", t); print "<" t }
  }' "$1"
}
# 특정 요소의 시작 태그를 "XML=<파일> <태그>" 로 남긴다(비밀번호·접속 정보 속성은 가린다)
tags() {
  local file="$1" pattern="$2"
  flat "$file" | grep -E "^<(${pattern})[ >/]" |
    sed -E 's/(password|connectionPassword|keystorePass|truststorePass|certificateKeystorePassword|certificateKeyPassword)="[^"]*"/\1="(가림)"/g' |
    sed -E "s#^#XML=${file} #" | head -n "$MAX_LINES"
}
# web.xml 의 servlet-mapping·filter-mapping 을 "MAPPING=이름 URL=패턴" 으로
mappings() {
  flat "$1" | awk -v f="$1" '
    /^<servlet-mapping>|^<filter-mapping>/ { inmap = 1; name = ""; next }
    inmap && /^<servlet-name>|^<filter-name>/ { sub(/^<[^>]*>/, ""); name = $0 }
    inmap && /^<url-pattern>/ { sub(/^<[^>]*>/, ""); printf "MAPPING=%s URL=%s FILE=%s\n", name, $0, f }
    /^<\/servlet-mapping>|^<\/filter-mapping>/ { inmap = 0 }'
}
perm() {
  if [ -e "$1" ]; then
    stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a' "$1"
  else
    printf 'MISSING=%s\n' "$1"
  fi
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
CONTEXT_FILES="$(ls "$CONF"/context.xml "$CONF"/Catalina/*/*.xml 2>/dev/null)"

version() {
  local jar="$HOME_DIR/lib/catalina.jar" v=""
  if command -v unzip >/dev/null 2>&1; then
    v="$(unzip -p "$jar" org/apache/catalina/util/ServerInfo.properties 2>/dev/null | sed -n 's/^server.info=//p')"
  fi
  if [ -z "$v" ] && [ -n "$PID" ]; then
    v="$("$(readlink -f "/proc/$PID/exe")" -cp "$jar" org.apache.catalina.util.ServerInfo 2>/dev/null | sed -n 's/^Server version: *//p')"
  fi
  if [ -z "$v" ] && [ -f "$HOME_DIR/RELEASE-NOTES" ]; then
    v="$(grep -m1 -o 'Apache Tomcat Version [0-9.]*' "$HOME_DIR/RELEASE-NOTES" | sed 's/ Version /\//')"
  fi
  printf '%s\n' "${v:-unknown}"
}

# tomcat-users.xml 관리자 계정: 이름·역할만 남기고, 비밀번호는 약한지만 판단한다
users() {
  flat "$CONF/tomcat-users.xml" | grep -E '^<user ' | while IFS= read -r tag; do
    name="$(printf '%s' "$tag" | sed -n 's/.*username="\([^"]*\)".*/\1/p')"
    roles="$(printf '%s' "$tag" | sed -n 's/.*roles="\([^"]*\)".*/\1/p' | tr -d ' ')"
    pw="$(printf '%s' "$tag" | sed -n 's/.*password="\([^"]*\)".*/\1/p')"
    weak=0
    case "$pw" in
      "" | tomcat | admin | manager | password | changeme | s3cret | "<must-be-changed>" | 1234* | qwer*) weak=1 ;;
    esac
    [ "$pw" = "$name" ] && weak=1
    [ "${#pw}" -lt 8 ] && weak=1
    # 해시(16진 32자 이상)로 저장된 값은 복잡도를 볼 수 없어 '해시'로만 표시한다
    hashed=0
    printf '%s' "$pw" | grep -Eq '^([0-9a-fA-F]{32,}|[0-9a-fA-F]+\$[0-9]+\$[0-9a-fA-F]+)$' && hashed=1 && weak=0
    printf 'TOMCAT_USER=%s ROLES=%s PASSWORD_WEAK=%s PASSWORD_HASHED=%s\n' "$name" "${roles:-none}" "$weak" "$hashed"
  done
}

collect() {
  printf '[START] OS=Tomcat HOSTNAME=%s@%s DATE=%s SCRIPT=kisa_check_tomcat VERSION=%s\n' \
    "$INSTANCE" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=%s\n' "$(version)"
  printf '[INFO] CATALINA_BASE=%s\n' "$BASE"
  printf '[INFO] CATALINA_HOME=%s\n' "$HOME_DIR"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi

  begin "WEB-01" # 기본 관리자 계정명
  printf '$ tomcat-users.xml <user> (이름·역할만)\n'
  users
  end "WEB-01"

  begin "WEB-02" # 관리자 비밀번호
  printf '$ tomcat-users.xml 비밀번호 약함·해시 여부(값은 수집하지 않음)\n'
  users
  tags "$CONF/server.xml" "Realm|CredentialHandler"
  end "WEB-02"

  begin "WEB-03" # 비밀번호 파일 권한
  printf '$ stat tomcat-users.xml\n'
  perm "$CONF/tomcat-users.xml"
  end "WEB-03"

  begin "WEB-04" # 디렉터리 리스팅
  printf '$ conf/web.xml DefaultServlet listings\n'
  flat "$CONF/web.xml" | tr '\n' ' ' |
    grep -oE '<param-name> ?listings ?</param-name> ?<param-value> ?[A-Za-z]+' |
    sed -E 's/.*<param-value> ?/LISTINGS=/'
  end "WEB-04"

  begin "WEB-05" # CGI
  printf '$ conf/web.xml·context.xml CGI 서블릿 매핑\n'
  mappings "$CONF/web.xml" | grep -i 'MAPPING=cgi' || true
  end "WEB-05"

  begin "WEB-06" # 상위 디렉터리 접근(allowLinking)
  printf '$ Context·Resources allowLinking\n'
  for f in "$CONF/server.xml" $CONTEXT_FILES; do tags "$f" "Context|Resources"; done | grep -i 'allowLinking' || true
  end "WEB-06"

  begin "WEB-07" # 기본 샘플·매뉴얼 웹앱
  printf '$ 기본 웹앱(docs·examples·manager·host-manager) 존재·배포 여부\n'
  for app in docs examples manager host-manager; do
    for d in "$BASE/webapps/$app" "$HOME_DIR/webapps/$app"; do [ -e "$d" ] && printf 'EXISTS=%s\n' "$d"; done
    for x in "$CONF"/Catalina/*/"$app".xml; do [ -f "$x" ] && printf 'DEPLOYED=%s\n' "$x"; done
  done | sort -u
  for f in RELEASE-NOTES BUILDING.txt RUNNING.txt; do [ -f "$HOME_DIR/$f" ] && printf 'EXISTS=%s\n' "$HOME_DIR/$f"; done
  end "WEB-07"

  begin "WEB-08" # 업로드 용량
  printf '$ Connector maxPostSize·web.xml multipart-config\n'
  tags "$CONF/server.xml" "Connector"
  flat "$CONF/web.xml" | grep -E '^<max-file-size>|^<max-request-size>' | sed 's/^</MULTIPART=/; s/>/ /'
  end "WEB-08"

  begin "WEB-09" # 프로세스 권한
  printf '$ ps (Tomcat java 프로세스 계정)\n'
  if [ -n "$PID" ]; then
    ps -o user:32=,pid= -p "$PID" | awk '{printf "PROCESS_USER=%s PID=%s\n", $1, $2}'
  else
    printf 'PROCESS=NOT_RUNNING\n'
  fi
  end "WEB-09"

  begin "WEB-10" # 프록시 설정
  printf '$ Connector proxyName·proxyPort\n'
  tags "$CONF/server.xml" "Connector" | grep -iE 'proxyName|proxyPort' || true
  end "WEB-10"

  begin "WEB-11" # 웹 서비스 경로
  printf '$ Host appBase·Context docBase\n'
  tags "$CONF/server.xml" "Host|Context"
  while IFS= read -r f; do [ -n "$f" ] && tags "$f" "Context"; done <<<"$CONTEXT_FILES"
  end "WEB-11"

  begin "WEB-12" # 링크 사용 금지(allowLinking)
  printf '$ Context·Resources allowLinking (설정 없음은 기본값 false)\n'
  for f in "$CONF/server.xml" $CONTEXT_FILES; do tags "$f" "Context|Resources"; done | grep -i 'allowLinking' || true
  end "WEB-12"

  begin "WEB-13" # DB 연결 정보가 있는 설정 파일
  printf '$ DB 연결 Resource(비밀번호 속성 포함) 가 있는 설정 파일과 권한\n'
  for f in "$CONF/server.xml" $CONTEXT_FILES; do
    if flat "$f" | grep -E '^<Resource ' | grep -qi 'password='; then
      printf 'DB_RESOURCE_FILE=%s ' "$f"
      stat -L -c 'OWNER=%U MODE=%a' "$f"
    fi
  done
  end "WEB-13"

  begin "WEB-14" # 주요 설정 파일 권한
  printf '$ stat conf/*\n'
  for f in server.xml web.xml context.xml tomcat-users.xml catalina.properties logging.properties catalina.policy; do
    [ -e "$CONF/$f" ] && perm "$CONF/$f"
  done
  end "WEB-14"

  begin "WEB-15" # 스크립트 매핑
  printf '$ conf/web.xml servlet·filter mapping\n'
  mappings "$CONF/web.xml"
  end "WEB-15"

  begin "WEB-16" # 헤더·오류 페이지 서버 정보
  printf '$ Connector server 속성·ErrorReportValve (Valve 없으면 showServerInfo 기본값 true)\n'
  tags "$CONF/server.xml" "Connector|Valve" | grep -E 'Connector|ErrorReportValve' || true
  end "WEB-16"

  begin "WEB-17" # 가상 디렉터리(Context path)
  printf '$ Context path·docBase\n'
  for f in "$CONF/server.xml" $CONTEXT_FILES; do tags "$f" "Context"; done
  end "WEB-17"

  begin "WEB-18"; na "WebDAV 점검은 Apache·Nginx·IIS·WebtoB 대상"; end "WEB-18"

  begin "WEB-19" # SSI
  printf '$ conf/web.xml SSI 서블릿·필터 매핑\n'
  mappings "$CONF/web.xml" | grep -iE 'MAPPING=ssi' || true
  end "WEB-19"

  begin "WEB-20"; na "SSL/TLS 활성화 점검은 Apache·Nginx·IIS·WebtoB 대상(Tomcat 앞단 웹서버에서 점검)"; end "WEB-20"
  begin "WEB-21"; na "HTTP 리디렉션 점검은 Apache·Nginx·IIS·WebtoB 대상"; end "WEB-21"

  begin "WEB-22" # 에러 페이지
  printf '$ conf/web.xml error-page\n'
  flat "$CONF/web.xml" | grep -E '^<error-code>|^<exception-type>' | sed -E 's/^<error-code> ?/ERROR_CODE=/; s/^<exception-type> ?/EXCEPTION_TYPE=/'
  tags "$CONF/server.xml" "Valve" | grep 'ErrorReportValve' || true
  end "WEB-22"

  begin "WEB-23" # LDAP 다이제스트
  printf '$ JNDIRealm digest·CredentialHandler\n'
  tags "$CONF/server.xml" "Realm|CredentialHandler" | grep -iE 'JNDIRealm|digest|algorithm' || true
  end "WEB-23"

  begin "WEB-24" # 업로드 경로
  printf '$ 업로드 경로로 보이는 Context·설정\n'
  for f in "$CONF/server.xml" $CONTEXT_FILES; do tags "$f" "Context|Resources|PreResources|PostResources"; done |
    grep -iE 'upload|attach|file' || true
  end "WEB-24"

  begin "WEB-25" # 버전
  printf 'VERSION=%s\n' "$(version)"
  (rpm -qa 'tomcat*' 2>/dev/null; dpkg-query -W -f='${Package} ${Version}\n' 'tomcat*' 2>/dev/null) |
    grep -E '^tomcat[0-9]* |^tomcat-[0-9]|^tomcat[0-9]*-[0-9]' | sed 's/^/PACKAGE=/' | head -n 3
  end "WEB-25"

  begin "WEB-26" # 로그 디렉터리·파일 권한
  printf '$ stat logs 디렉터리·파일\n'
  perm "$BASE/logs"
  find -L "$BASE/logs" -maxdepth 1 -type f 2>/dev/null | head -n 50 | while IFS= read -r f; do perm "$f"; done
  end "WEB-26"

  echo "[END]"
}

OUT="${HOST}_tomcat_${STAMP}.txt"
umask 077
collect >"$OUT" 2>&1
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
