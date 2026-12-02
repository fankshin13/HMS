#!/usr/bin/env bash
# =============================================================================
# 시스템 취약점 진단 - WebtoB 표준 점검 스크립트 (Linux)
#   대상: TmaxSoft WebtoB 5 (환경 설정 원본 $WEBTOBDIR/config/http.m)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (웹 서비스 WEB-01~WEB-26)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸거나 컴파일(wscfl)하지 않고 http.m 과 파일 권한·프로세스 계정만
# 모아 현재 디렉터리에 <호스트명>_webtob_<일시>.txt 파일로 저장합니다.
# SSL 개인키 비밀번호(PassPhraseDialog 등)는 가립니다.
#
# 실행: sudo bash kisa_check_webtob.sh
#   실행 중인 WebtoB(wsm 프로세스)의 환경 변수에서 WEBTOBDIR 를 자동으로 찾습니다.
#   찾지 못하면 지정합니다: sudo bash kisa_check_webtob.sh /home/tmax/webtob [http.m 경로]
# SCRIPT_VERSION=1.0.0
# =============================================================================
set -u
export LC_ALL=C

SCRIPT_VERSION="1.0.0"
HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo bash $0" >&2
  exit 1
fi
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1
fi

WEBTOB_DIR="${1:-}"
HTTPM="${2:-}"
WSM_PID="$(pgrep -o -x wsm 2>/dev/null || true)"
if [ -z "$WEBTOB_DIR" ] && [ -n "$WSM_PID" ]; then
  WEBTOB_DIR="$(tr '\0' '\n' <"/proc/$WSM_PID/environ" 2>/dev/null | sed -n 's/^WEBTOBDIR=//p' | head -n 1)"
fi
if [ -z "$WEBTOB_DIR" ] || [ ! -d "$WEBTOB_DIR" ]; then
  echo "실행 중인 WebtoB 를 찾지 못했습니다. WEBTOBDIR 를 지정하세요: sudo bash $0 /home/tmax/webtob" >&2
  exit 1
fi
HTTPM="${HTTPM:-$WEBTOB_DIR/config/http.m}"
if [ ! -f "$HTTPM" ]; then
  echo "http.m 을 찾지 못했습니다: $HTTPM (두 번째 인자로 경로를 지정하세요)" >&2
  exit 1
fi

# http.m 을 항목 단위로 한 줄씩 편다: "HTTPM=*절 이름 속성 = 값, ..."  (# 주석 제외, 비밀번호 속성 가림)
entries() {
  awk '
    { sub(/#.*/, "") }
    /^[ \t]*$/ { next }
    /^\*/ { if (cur != "") print cur; cur = ""; sect = $1; next }
    /^[^ \t]/ { if (cur != "") print cur; cur = "HTTPM=" sect " " $0; next }
    { line = $0; sub(/^[ \t]+/, " ", line); cur = cur line }
    END { if (cur != "") print cur }
  ' "$HTTPM" | sed -E 's/[ \t]+/ /g; s/((PassPhrase[A-Za-z]*|[A-Za-z]*Password[A-Za-z]*) *= *)"[^"]*"/\1"(가림)"/Ig'
}
section() { entries | grep -E "^HTTPM=\\*$1 " || true; }
attr() { entries | grep -iE "$1" || true; }
perm() {
  if [ -e "$1" ]; then stat -L -c 'FILE=%n OWNER=%U GROUP=%G MODE=%a' "$1"; else printf 'MISSING=%s\n' "$1"; fi
}
na() { printf 'NOT_APPLICABLE=%s\n' "$1"; }
begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
abs() { case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$WEBTOB_DIR" "$1" ;; esac; }

version() {
  local v=""
  if [ -x "$WEBTOB_DIR/bin/wscfl" ]; then
    v="$(WEBTOBDIR="$WEBTOB_DIR" timeout 20 "$WEBTOB_DIR/bin/wscfl" -version 2>&1 | grep -m1 -iE 'webtob|version')"
  fi
  printf '%s\n' "${v:-unknown}"
}

collect() {
  local ver
  ver="$(version)"
  printf '[START] OS=WebtoB HOSTNAME=webtob@%s DATE=%s SCRIPT=kisa_check_webtob VERSION=%s\n' \
    "$HOST" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$SCRIPT_VERSION"
  printf '[INFO] PRODUCT_VERSION=%s\n' "$ver"
  printf '[INFO] WEBTOBDIR=%s\n' "$WEBTOB_DIR"
  printf '[INFO] HTTPM=%s\n' "$HTTPM"
  if [ -r /etc/os-release ]; then
    printf '[INFO] DISTRO=%s\n' "$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  fi

  begin "WEB-01"; na "기본 관리자 계정 점검은 Tomcat·JEUS 대상"; end "WEB-01"
  begin "WEB-02"; na "관리자 비밀번호 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-02"
  begin "WEB-03"; na "비밀번호 파일 권한 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-03"

  begin "WEB-04" # 디렉터리 리스팅(Options Indexes)
  printf '$ http.m Options\n'
  attr 'options *='
  end "WEB-04"

  begin "WEB-05" # CGI
  printf '$ http.m SVRGROUP·URI 의 CGI\n'
  section SVRGROUP | grep -iE 'svrtype *= *"?cgi' || true
  section URI | grep -iE 'svrtype *= *"?cgi' || true
  end "WEB-05"

  begin "WEB-06" # 상위 디렉터리 접근(UpperDirRestrict)
  printf '$ http.m UpperDirRestrict\n'
  attr 'upperdirrestrict'
  end "WEB-06"

  begin "WEB-07" # 매뉴얼·샘플
  printf '$ WebtoB 매뉴얼·샘플 디렉터리\n'
  for d in "$WEBTOB_DIR/docs/manuals" "$WEBTOB_DIR/samples" "$WEBTOB_DIR/docs/sample"; do
    [ -e "$d" ] && printf 'EXISTS=%s\n' "$d"
  done
  end "WEB-07"

  begin "WEB-08"; printf '$ http.m LimitRequestBody\n'; attr 'limitrequestbody'; end "WEB-08"

  begin "WEB-09" # 프로세스 권한
  printf '$ ps (wsm·htl·hth 프로세스 계정)\n'
  ps -eo user:32=,pid=,comm= 2>/dev/null | awk '$3 == "wsm" || $3 == "htl" || $3 == "hth" {printf "PROCESS_USER=%s PID=%s NAME=%s\n", $1, $2, $3}' | head -n 20
  section NODE | grep -ioE '(^| |,)(user|group) *= *"?[^", ]+' | sed 's/^[ ,]*/NODE_/' || true
  end "WEB-09"

  begin "WEB-10"; printf '$ http.m REVERSE_PROXY\n'; section REVERSE_PROXY; attr 'reverse_proxy|proxypass'; end "WEB-10"

  begin "WEB-11"; printf '$ http.m NODE·VHOST DOCROOT\n'; attr 'docroot *='; end "WEB-11"

  begin "WEB-12"; printf '$ http.m ALIAS\n'; section ALIAS; end "WEB-12"

  begin "WEB-13"; na "DB 연결 파일 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-13"

  begin "WEB-14" # 설정 파일 권한
  printf '$ stat http.m·wsconfig\n'
  perm "$HTTPM"
  [ -e "$WEBTOB_DIR/config/wsconfig" ] && perm "$WEBTOB_DIR/config/wsconfig"
  end "WEB-14"

  begin "WEB-15"; na "스크립트 매핑 점검은 Tomcat·IIS·JEUS 대상"; end "WEB-15"

  begin "WEB-16"; printf '$ http.m ServerTokens·ServerSignature\n'; attr 'servertokens|serversignature'; end "WEB-16"

  begin "WEB-17"; printf '$ http.m ALIAS\n'; section ALIAS; end "WEB-17"

  begin "WEB-18"; printf '$ http.m Method\n'; attr 'method *='; end "WEB-18"

  begin "WEB-19" # SSI
  printf '$ http.m SVRGROUP SSI\n'
  section SVRGROUP | grep -iE 'svrtype *= *"?ssi' || true
  end "WEB-19"

  begin "WEB-20"; printf '$ http.m SSLFLAG·SSL 절\n'; attr 'sslflag'; section SSL; end "WEB-20"

  begin "WEB-21" # HTTPS 전환
  printf '$ http.m SSLFLAG·URLRewrite·Rewrite 규칙\n'
  attr 'sslflag|urlrewrite'
  entries | grep -ioE 'urlrewriteconfig *= *"[^"]+"' | sed -E 's/.*"([^"]+)"/\1/' | sort -u | while IFS= read -r f; do
    f="$(abs "$f")"
    grep -iE '^[ \t]*Rewrite(Rule|Cond)' "$f" 2>/dev/null | sed "s#^[ \t]*#REWRITE=#; s#\$# FILE=$f#"
  done
  end "WEB-21"

  begin "WEB-22"; printf '$ http.m ERRORDOCUMENT\n'; section ERRORDOCUMENT; attr 'errordocument *='; end "WEB-22"

  begin "WEB-23"; na "LDAP 다이제스트 알고리즘 점검은 Tomcat 대상"; end "WEB-23"

  begin "WEB-24"; printf '$ http.m 업로드로 보이는 ALIAS·URI\n'; entries | grep -iE 'upload|attach' || true; end "WEB-24"

  begin "WEB-25"; printf '$ wscfl -version\n'; printf 'VERSION=%s\n' "$ver"; end "WEB-25"

  begin "WEB-26" # 로그 디렉터리·파일 권한
  printf '$ stat LOGGING 파일 경로와 디렉터리\n'
  {
    entries | grep -ioE 'filename *= *"[^"]+"' | sed -E 's/.*"([^"]+)"/\1/'
    printf '%s/log/x\n' "$WEBTOB_DIR"
  } | while IFS= read -r f; do
    f="$(abs "$f")"
    d="$(dirname "$f")"
    [ -d "$d" ] || continue
    perm "$d"
    find "$d" -maxdepth 1 -type f 2>/dev/null | head -n 10 | while IFS= read -r x; do perm "$x"; done
  done | sort -u
  end "WEB-26"

  echo "[END]"
}

OUT="${HOST}_webtob_${STAMP}.txt"
umask 077
collect >"$OUT" 2>/dev/null
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
