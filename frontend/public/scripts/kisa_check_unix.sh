#!/bin/ksh
# =============================================================================
# 시스템 취약점 진단 - 상용 Unix 표준 점검 스크립트
#   대상: AIX 6.1 이상 / HP-UX 11i v2·v3 / Solaris 10·11
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (Unix 서버)
#
# 이 스크립트는 읽기 전용입니다. 설정을 바꾸지 않고 판정에 필요한 근거만 모아
# 현재 디렉터리에 <호스트명>_<os>_<일시>.txt 파일로 저장합니다.
# 비밀번호 해시·SNMP Community 등 비밀 값은 수집하지 않습니다(복잡도 판정 결과만 남김).
#
# 실행: root 로 로그인한 뒤  ksh kisa_check_unix.sh
#   (Solaris 10 의 /bin/sh 는 구형 Bourne 셸이므로 반드시 ksh 로 실행)
# =============================================================================
set -u
LC_ALL=C
export LC_ALL

SCRIPT_VERSION="1.0.0"
KERNEL_NAME="$(uname -s)"
case "$KERNEL_NAME" in
  AIX) OS=AIX; OSKEY=aix ;;
  HP-UX) OS=HPUX; OSKEY=hpux ;;
  SunOS)
    OS=Solaris; OSKEY=solaris
    # Solaris 기본 grep·awk 는 POSIX 옵션(-E, 함수)을 지원하지 않는다
    PATH=/usr/xpg4/bin:/usr/bin:/usr/sbin:/sbin:$PATH
    export PATH
    ;;
  *)
    echo "지원하지 않는 OS 입니다: $KERNEL_NAME (Linux 는 kisa_check_linux.sh 사용)" >&2
    exit 1
    ;;
esac
# HP-UX ps 의 -o 옵션은 UNIX95 환경에서만 동작한다
UNIX95=1
export UNIX95

HOST="$(hostname 2>/dev/null || uname -n)"
STAMP="$(date +%Y%m%d%H%M%S)"
OUT="${HOST}_${OSKEY}_${STAMP}.txt"
MAX_LINES=200
# 일반 사용자 계정 UID 하한 (상용 Unix 는 100 부터 일반 사용자에게 배정)
MIN_UID=100

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: root 로 로그인한 뒤 ksh $0" >&2
  exit 1
fi

# 운영 서버 보호: 가장 낮은 CPU 우선순위로 돌린다(판정 결과는 같고 시간만 늘 수 있음).
# 끄려면: KISA_NORMAL_PRIORITY=1 ksh kisa_check_unix.sh
if [ -z "${KISA_NORMAL_PRIORITY:-}" ]; then
  renice -n 19 -p $$ >/dev/null 2>&1 || true
fi

# 실행 중인 프로세스 이름 목록(경로 제외)을 한 번만 모은다
PROCS="$(ps -e -o comm 2>/dev/null | sed 's,.*/,,' | sort -u)"
[ -n "$PROCS" ] || PROCS="$(ps -e 2>/dev/null | awk 'NR > 1 {print $NF}' | sed 's,.*/,,' | sort -u)"
NOW_EPOCH="$(awk 'BEGIN {srand(); print srand()}')"

# 명령과 출력(최대 MAX_LINES 줄)을 함께 남긴다.
run() {
  printf '$ %s\n' "$1"
  (eval "$1") 2>&1 | head -n "$MAX_LINES"
}

# 설정 파일에서 주석·빈 줄을 뺀 내용을 남긴다.
show_conf() {
  if [ -f "$1" ]; then
    printf '$ grep -v "^#" %s\n' "$1"
    grep -Ev '^[[:space:]]*(#|$)' "$1" 2>/dev/null | head -n "$MAX_LINES"
  else
    printf 'NOT_FOUND=%s\n' "$1"
  fi
}

begin() { printf '==== %s BEGIN ====\n' "$1"; }
end() { printf '==== %s END ====\n\n' "$1"; }
hdr() { printf '$ %s\n' "$1"; }

# ls -l 권한 문자열(-rwsr-xr-x)을 8진수(4755)로
MODE_AWK='
function oct(p,   i, c, v, pos, w) {
  v = 0
  for (i = 2; i <= 10; i++) {
    c = substr(p, i, 1); pos = i - 2; w = (pos % 3 == 0) ? 4 : ((pos % 3 == 1) ? 2 : 1)
    if (c == "r" || c == "w" || c == "x" || c == "s" || c == "t") v += w * (pos < 3 ? 64 : (pos < 6 ? 8 : 1))
    if (c == "s" || c == "S") v += (pos < 3 ? 2048 : 1024)
    if (c == "t" || c == "T") v += 512
  }
  return sprintf("%o", v)
}'

# MODE= 값이 allowed(8진수 문자열)에 없는 권한 비트를 가지면 1
BAD_AWK='
function o2d(s,   i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 8 + substr(s, i, 1); return v }
function bad(m, allowed,   b, v, a) { v = o2d(m); a = o2d(allowed)
  for (b = 1; b <= 2048; b *= 2) if (int(v / b) % 2 == 1 && int(a / b) % 2 == 0) return 1
  return 0 }
function field(k,   x, y) { x = substr($0, index($0, k "=") + length(k) + 1); split(x, y, " "); return y[1] }'

# 파일 소유자·권한: <앞말>FILE=경로 OWNER= GROUP= MODE= (심볼릭 링크는 대상 파일 기준)
st() {
  typeset prefix="$1" file="$2"
  ls -ldL "$file" 2>/dev/null | awk -v pre="$prefix" -v f="$file" "$MODE_AWK"'
    {print pre "FILE=" f, "OWNER=" $3, "GROUP=" $4, "MODE=" oct($1)}'
}

# Linux 스크립트와 같은 형식(OWNER= MODE= FILE=)
st_owner_first() {
  ls -ldL "$1" 2>/dev/null | awk -v f="$1" "$MODE_AWK"'{print "OWNER=" $3, "MODE=" oct($1), "FILE=" f}'
}

stat_line() {
  hdr "stat $*"
  typeset file
  for file in "$@"; do
    if [ -e "$file" ]; then st "" "$file"; else printf 'MISSING=%s\n' "$file"; fi
  done
}

running() { printf '%s\n' "$PROCS" | grep -qx "$1"; }

# 서비스 상태 (SERVICE=이름 ACTIVE=active|inactive ENABLED=enabled|disabled)
#   인자: 이름, 프로세스 목록, Solaris SMF FMRI 목록, AIX SRC 하위시스템 목록, HP-UX rc.config.d 변수 목록
#   (해당 없는 인자는 "-")
svc() {
  typeset name="$1" procs="$2" fmris="$3" srcs="$4" rcvars="$5" active=inactive enabled=disabled p state
  for p in $procs; do
    [ "$p" = "-" ] && continue
    running "$p" && active=active
  done
  if [ "$OS" = Solaris ] && [ "$fmris" != "-" ]; then
    for p in $fmris; do
      state="$(svcs -H -o state "$p" 2>/dev/null | head -n 1)"
      case "$state" in
        online | degraded) active=active; enabled=enabled ;;
        offline | maintenance) enabled=enabled ;;
      esac
    done
  fi
  if [ "$OS" = AIX ] && [ "$srcs" != "-" ]; then
    for p in $srcs; do
      lssrc -s "$p" 2>/dev/null | awk 'NR > 1' | grep -qw active && active=active
      grep -Eq "^[[:space:]]*start[[:space:]]+[^#]*/$p([[:space:]]|\$)" /etc/rc.tcpip /etc/rc.nfs 2>/dev/null && enabled=enabled
    done
  fi
  if [ "$OS" = HPUX ] && [ "$rcvars" != "-" ]; then
    for p in $rcvars; do
      cat /etc/rc.config.d/* 2>/dev/null | grep -Eq "^[[:space:]]*$p=\"?1\"?" && enabled=enabled
    done
  fi
  printf 'SERVICE=%s ACTIVE=%s ENABLED=%s\n' "$name" "$active" "$enabled"
}

svc_hdr() {
  hdr "service state $*"
}

# 실행 중인 프로세스 (PROCESS=이름)
procs() {
  hdr "ps -e $*"
  typeset name
  for name in "$@"; do
    running "$name" && printf 'PROCESS=%s\n' "$name"
  done
  return 0
}

# inetd 로 켜진 서비스 (INETD_ENABLED=이름). Solaris 10 이상은 SMF(inetadm) 기준.
inet_check() {
  hdr "inetd $*"
  typeset name
  for name in "$@"; do
    if [ "$OS" = Solaris ] && whence inetadm >/dev/null 2>&1; then
      inetadm 2>/dev/null | awk -v n="$name" '$1 == "enabled" && (index($3, "/" n ":") > 0 || index($3, "/" n "/") > 0) {found = 1} END {exit !found}' &&
        printf 'INETD_ENABLED=%s\n' "$name"
    elif [ -f /etc/inetd.conf ] && grep -Eq "^[[:space:]]*${name}[[:space:]]" /etc/inetd.conf; then
      printf 'INETD_ENABLED=%s\n' "$name"
    fi
  done
  return 0
}

# 수신 대기 포트 (LISTEN=프로토콜/주소:포트)
LISTEN_CACHE="$(netstat -an 2>/dev/null | awk '
  /^(TCP|UDP)/ {proto = tolower(substr($1, 1, 3)); next}
  $NF == "LISTEN" { for (i = 1; i <= NF; i++) if ($i ~ /[.:][0-9]+$/) {a = $i; break}
                    p = ($1 ~ /^(tcp|udp)/) ? substr($1, 1, 3) : "tcp"
                    sub(/\.[0-9]+$/, ":&", a); sub(/:\./, ":", a); print "LISTEN=" p "/" a; next }
  $1 ~ /^udp/ && $4 ~ /[.:][0-9]+$/ {a = $4; sub(/\.[0-9]+$/, ":&", a); sub(/:\./, ":", a); print "LISTEN=udp/" a; next}
  proto == "udp" && $2 == "Idle" {a = $1; sub(/\.[0-9]+$/, ":&", a); sub(/:\./, ":", a); print "LISTEN=udp/" a}' | sort -u)"
listen() {
  hdr "netstat -an (listening)"
  [ -n "$LISTEN_CACHE" ] && printf '%s\n' "$LISTEN_CACHE"
  return 0
}

# SNMP 설정 요약. 커뮤니티 문자열·v3 비밀번호는 남기지 않는다(public/private 기본값 여부와 복잡도 판정만 표시).
SNMP_AWK='
function c(v) { return (v == "public" || v == "private") ? v : "MASKED" }
function s(v,  a, d, x) {
  a = v ~ /[A-Za-z]/; d = v ~ /[0-9]/; x = v ~ /[^A-Za-z0-9]/
  return (c(v) == "MASKED" && ((length(v) >= 10 && a && d) || (length(v) >= 8 && a && d && x))) ? "ok" : "weak"
}
function src(ip, mask) { if (ip == "") return "none"; if (ip == "0.0.0.0" && (mask == "" || mask == "0.0.0.0")) return "0.0.0.0/0"; return ip }'
snmp_conf() {
  hdr "snmpd.conf (community/user lines, secrets masked)"
  # net-snmp 형식 (Solaris 10 SMA, Solaris 11, 별도 설치한 net-snmp)
  cat /etc/sma/snmp/snmpd.conf /etc/net-snmp/snmp/snmpd.conf /usr/local/etc/snmp/snmpd.conf 2>/dev/null |
    grep -E '^[[:space:]]*(rocommunity6?|rwcommunity6?|com2sec6?|createUser|rouser|rwuser)[[:space:]]' |
    awk "$SNMP_AWK"'
      $1 ~ /^r[ow]community6?$/ { print "SNMP=" $1, "COMMUNITY=" c($2), "STRENGTH=" s($2), "SOURCE=" ($3 == "" ? "none" : $3); next }
      $1 ~ /^com2sec6?$/ { print "SNMP=" $1, "SECNAME=" $2, "SOURCE=" $3, "COMMUNITY=" c($4), "STRENGTH=" s($4); next }
      { print "SNMP=" $1, "USER=" $2 }'
  if [ "$OS" = AIX ]; then
    # snmpdv1: community <이름> [IP] [mask] [readOnly|readWrite]
    grep -E '^[[:space:]]*community[[:space:]]' /etc/snmpd.conf 2>/dev/null |
      awk "$SNMP_AWK"'{ print "SNMP=" ($5 == "readWrite" ? "rwcommunity" : "rocommunity"), "COMMUNITY=" c($2), "STRENGTH=" s($2), "SOURCE=" src($3, $4) }'
    # snmpdv3: COMMUNITY <이름> <보안이름> <수준> <IP> <mask> / USM_USER <사용자> ...
    grep -E '^[[:space:]]*(COMMUNITY|USM_USER)[[:space:]]' /etc/snmpdv3.conf 2>/dev/null |
      awk "$SNMP_AWK"'
        $1 == "COMMUNITY" { print "SNMP=com2sec", "SECNAME=" $3, "SOURCE=" src($5, $6), "COMMUNITY=" c($2), "STRENGTH=" s($2); next }
        { print "SNMP=createUser", "USER=" $2 }'
  fi
  if [ "$OS" = HPUX ]; then
    # get-community-name: <이름> [IP: <주소> ...]
    grep -Ei '^[[:space:]]*(get|set)-community-name:' /etc/SnmpAgent.d/snmpd.conf 2>/dev/null |
      awk "$SNMP_AWK"'{
        kind = (tolower($1) ~ /^set/) ? "rwcommunity" : "rocommunity"; ip = ""
        for (i = 3; i <= NF; i++) if (toupper($i) == "IP:") ip = $(i + 1)
        print "SNMP=" kind, "COMMUNITY=" c($2), "STRENGTH=" s($2), "SOURCE=" src(ip, "") }'
  fi
}

# root(UID 0)와 일반 사용자 계정의 이름과 홈 디렉터리
user_homes() {
  awk -F: -v min="$MIN_UID" '($3 == 0 || $3 >= min) && $3 < 60000 {print $1, $6}' /etc/passwd
}

# sshd 설정 파일 위치 (HP-UX 는 /opt/ssh)
SSHD_CONF=""
for f in /etc/ssh/sshd_config /opt/ssh/etc/sshd_config /usr/local/etc/sshd_config /etc/sshd_config; do
  if [ -z "$SSHD_CONF" ] && [ -f "$f" ]; then SSHD_CONF="$f"; fi
done

# 'KEY=값' 또는 'KEY = 값' 형식 설정 파일에서 값 하나 (마지막 설정 우선)
conf_value() {
  [ -f "$2" ] || return 0
  grep -E "^[[:space:]]*$1[[:space:]]*=" "$2" 2>/dev/null | tail -n 1 | sed 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*#.*$//; s/"//g'
}

# AIX /etc/security/* 스탠자 파일에서 값 (예: aix_attr /etc/security/user default minlen)
aix_attr() {
  awk -v st="$2:" -v key="$3" '
    /^[^[:space:]*].*:[[:space:]]*$/ {cur = $1; next}
    cur == st && $1 == key {v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); val = v}
    END {if (val != "") print val}' "$1" 2>/dev/null
}

# 비밀번호 정책 값 한 줄 (값이 없으면 none)
pw_line() {
  printf '%s=%s\n' "$1" "${2:-none}"
}

collect() {
  printf '[START] OS=%s HOSTNAME=%s DATE=%s SCRIPT=kisa_check_unix VERSION=%s\n' \
    "$OS" "$HOST" "$(date +%Y-%m-%dT%H:%M:%S)" "$SCRIPT_VERSION"
  case "$OS" in
    AIX) printf '[INFO] DISTRO=AIX %s\n' "$(oslevel -s 2>/dev/null || oslevel 2>/dev/null)" ;;
    HPUX) printf '[INFO] DISTRO=HP-UX %s\n' "$(uname -r)" ;;
    Solaris) printf '[INFO] DISTRO=%s\n' "$(head -n 1 /etc/release 2>/dev/null | sed 's/^[[:space:]]*//')" ;;
  esac
  printf '[INFO] KERNEL=%s\n' "$(uname -srm 2>/dev/null || uname -sr)"
  if [ "$OS" = HPUX ]; then
    netstat -in 2>/dev/null | awk 'NR > 1 && $4 ~ /^[0-9.]+$/ && $4 != "127.0.0.1" {print "[INFO] IP=" $4}' | sort -u
  else
    ifconfig -a 2>/dev/null | awk '$1 == "inet" && $2 != "127.0.0.1" {print "[INFO] IP=" $2}'
  fi
  echo

  begin "U-01" # root 계정 원격접속 제한
  hdr "sshd_config PermitRootLogin"
  if [ -n "$SSHD_CONF" ]; then
    printf 'SSHD_CONFIG=%s\n' "$SSHD_CONF"
    value="$(grep -Ei '^[[:space:]]*PermitRootLogin[[:space:]]' "$SSHD_CONF" | head -n 1 | awk '{print tolower($2)}')"
    printf 'PERMIT_ROOT_LOGIN=%s\n' "${value:-default}"
  else
    echo "SSHD_CONFIG=none"
  fi
  inet_check telnet
  hdr "telnet root login restriction"
  case "$OS" in
    Solaris)
      grep -E '^[[:space:]]*#?[[:space:]]*CONSOLE=' /etc/default/login 2>/dev/null
      grep -Eq '^[[:space:]]*CONSOLE=/dev/console' /etc/default/login 2>/dev/null && b=yes || b=no
      ;;
    AIX)
      v="$(aix_attr /etc/security/user root rlogin)"
      [ -z "$v" ] && v="$(aix_attr /etc/security/user default rlogin)"
      printf 'ROOT_RLOGIN=%s\n' "${v:-true}"
      [ "${v:-true}" = false ] && b=yes || b=no
      ;;
    HPUX)
      if [ -f /etc/securetty ]; then
        grep -Ev '^[[:space:]]*(#|$)' /etc/securetty | sed 's/^/SECURETTY=/'
        grep -Ev '^[[:space:]]*(#|$|console[[:space:]]*$)' /etc/securetty | grep -q . && b=no || b=yes
      else
        echo "SECURETTY=missing"; b=no
      fi
      ;;
  esac
  printf 'TELNET_ROOT_BLOCKED=%s\n' "$b"
  end "U-01"

  begin "U-02" # 비밀번호 관리정책 설정
  case "$OS" in
    AIX)
      hdr "lssec /etc/security/user default"
      for k in minlen minalpha minother minspecialchar mindigit minupperalpha minloweralpha minage maxage histsize; do
        printf 'AIX_%s=%s\n' "$k" "$(aix_attr /etc/security/user default "$k")"
      done
      a() { aix_attr /etc/security/user default "$1"; }
      wk() { [ -n "$1" ] && echo $(($1 * 7)); }
      pw_line PW_MINLEN "$(a minlen)"
      pw_line PW_MIN_ALPHA "$(a minalpha)"
      pw_line PW_MIN_OTHER "$(a minother)"
      pw_line PW_MIN_SPECIAL "$(a minspecialchar)"
      pw_line PW_MIN_DIGIT "$(a mindigit)"
      pw_line PW_MIN_UPPER "$(a minupperalpha)"
      pw_line PW_MIN_LOWER "$(a minloweralpha)"
      pw_line PW_MIN_DAYS "$(wk "$(a minage)")"
      pw_line PW_MAX_DAYS "$(wk "$(a maxage)")"
      pw_line PW_HISTORY "$(a histsize)"
      ;;
    HPUX)
      show_conf /etc/default/security
      f=/etc/default/security
      pw_line PW_MINLEN "$(conf_value MIN_PASSWORD_LENGTH $f)"
      pw_line PW_MIN_UPPER "$(conf_value PASSWORD_MIN_UPPER_CASE_CHARS $f)"
      pw_line PW_MIN_LOWER "$(conf_value PASSWORD_MIN_LOWER_CASE_CHARS $f)"
      pw_line PW_MIN_DIGIT "$(conf_value PASSWORD_MIN_DIGIT_CHARS $f)"
      pw_line PW_MIN_SPECIAL "$(conf_value PASSWORD_MIN_SPECIAL_CHARS $f)"
      pw_line PW_MIN_DAYS "$(conf_value PASSWORD_MINDAYS $f)"
      pw_line PW_MAX_DAYS "$(conf_value PASSWORD_MAXDAYS $f)"
      h="$(conf_value PASSWORD_HISTORY_DEPTH $f)"; [ -z "$h" ] && h="$(conf_value HISTORY $f)"
      pw_line PW_HISTORY "$h"
      ;;
    Solaris)
      show_conf /etc/default/passwd
      f=/etc/default/passwd
      wk() { [ -n "$1" ] && echo $(($1 * 7)); }
      pw_line PW_MINLEN "$(conf_value PASSLENGTH $f)"
      pw_line PW_MIN_ALPHA "$(conf_value MINALPHA $f)"
      pw_line PW_MIN_OTHER "$(conf_value MINNONALPHA $f)"
      pw_line PW_MIN_UPPER "$(conf_value MINUPPER $f)"
      pw_line PW_MIN_LOWER "$(conf_value MINLOWER $f)"
      pw_line PW_MIN_DIGIT "$(conf_value MINDIGIT $f)"
      pw_line PW_MIN_SPECIAL "$(conf_value MINSPECIAL $f)"
      d="$(conf_value MINDAYS $f)"; [ -z "$d" ] && d="$(wk "$(conf_value MINWEEKS $f)")"
      pw_line PW_MIN_DAYS "$d"
      d="$(conf_value MAXDAYS $f)"; [ -z "$d" ] && d="$(wk "$(conf_value MAXWEEKS $f)")"
      pw_line PW_MAX_DAYS "$d"
      pw_line PW_HISTORY "$(conf_value HISTORY $f)"
      ;;
  esac
  end "U-02"

  begin "U-03" # 계정 잠금 임계값 설정
  case "$OS" in
    AIX)
      hdr "lssec /etc/security/user default loginretries"
      v="$(aix_attr /etc/security/user default loginretries)"
      printf 'AIX_loginretries=%s\n' "$v"
      [ -n "$v" ] && [ "$v" != 0 ] && pw_line LOCKOUT_THRESHOLD "$v" || pw_line LOCKOUT_THRESHOLD ""
      ;;
    HPUX)
      hdr "AUTH_MAXTRIES / u_maxtries"
      v="$(conf_value AUTH_MAXTRIES /etc/default/security)"
      t="$(sed -n 's/.*u_maxtries#\([0-9]*\).*/\1/p' /tcb/files/auth/system/default 2>/dev/null | head -n 1)"
      printf 'AUTH_MAXTRIES=%s\nU_MAXTRIES=%s\n' "${v:-none}" "${t:-none}"
      [ -n "$v" ] && [ "$v" != 0 ] || v="$t"
      pw_line LOCKOUT_THRESHOLD "$v"
      ;;
    Solaris)
      hdr "RETRIES / LOCK_AFTER_RETRIES"
      r="$(conf_value RETRIES /etc/default/login)"
      l="$(conf_value LOCK_AFTER_RETRIES /etc/security/policy.conf)"
      printf 'RETRIES=%s\nLOCK_AFTER_RETRIES=%s\n' "${r:-default}" "${l:-NO}"
      # RETRIES 기본값 5
      if [ "$(echo "$l" | tr 'a-z' 'A-Z')" = YES ]; then pw_line LOCKOUT_THRESHOLD "${r:-5}"; else pw_line LOCKOUT_THRESHOLD ""; fi
      ;;
  esac
  end "U-03"

  begin "U-04" # 패스워드 파일 보호
  # 두 번째 필드가 쉐도우 표시(x, AIX !, HP-UX Trusted *)가 아닌 계정 이름만 남긴다(해시 값은 남기지 않음)
  case "$OS" in
    AIX) shadow=/etc/security/passwd; marks='^(!|\*)$' ;;
    HPUX) if [ -d /tcb/files/auth ]; then shadow=/tcb/files/auth; marks='^(\*|x)$'; else shadow=/etc/shadow; marks='^x$'; fi ;;
    Solaris) shadow=/etc/shadow; marks='^x$' ;;
  esac
  run "awk -F: '\$2 !~ /$marks/ {print \"ACCOUNT=\" \$1}' /etc/passwd"
  run "awk -F: '\$2 !~ /$marks/' /etc/passwd | wc -l | awk '{print \"NON_SHADOW_COUNT=\" \$1}'"
  hdr "shadow password store"
  if [ -e "$shadow" ]; then printf 'SHADOW_FILE=%s\n' "$shadow"; else echo "SHADOW_FILE=none"; fi
  end "U-04"

  begin "U-05" # root 이외의 UID가 '0' 금지
  run "awk -F: '\$3 == 0 {print \"UID0=\" \$1}' /etc/passwd"
  end "U-05"

  begin "U-06" # 사용자 계정 su 기능 제한
  stat_line /usr/bin/su
  hdr "su group restriction"
  case "$OS" in
    AIX) printf 'SU_GROUPS=%s\n' "$(aix_attr /etc/security/user root sugroups | tr -d ' ')" ;;
    HPUX) printf 'SU_GROUPS=%s\n' "$(conf_value SU_ROOT_GROUP /etc/default/security)" ;;
    Solaris) echo "SU_GROUPS=" ;;
  esac
  run "awk -F: '\$1 == \"wheel\" {print \"WHEEL_MEMBERS=\" (\$4 == \"\" ? 0 : split(\$4, m, \",\"))}' /etc/group"
  run "awk -F: -v min=$MIN_UID '\$3 >= min && \$3 < 60000 && \$7 !~ /(nologin|false)\$/ {n++} END {print \"NORMAL_USERS=\" n+0}' /etc/passwd"
  end "U-06"

  begin "U-07" # 불필요한 계정 제거
  if [ "$OS" = AIX ]; then
    hdr "login-shell accounts not logged in for 90 days (lsuser time_last_login)"
    awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1, $3}' /etc/passwd | while read -r account uid; do
      last="$(lsuser -a time_last_login "$account" 2>/dev/null | sed -n 's/.*time_last_login=\([0-9]*\).*/\1/p')"
      if [ -z "$last" ] || [ $((NOW_EPOCH - last)) -gt 7776000 ]; then flag=yes; else flag=no; fi
      printf 'ACCOUNT=%s UID=%s STALE=%s\n' "$account" "$uid" "$flag"
    done
  else
    hdr "last login per account"
    echo "LASTLOG=unavailable"
  fi
  hdr "default unnecessary accounts (lp, uucp, nuucp)"
  awk -F: '$1 ~ /^(lp|uucp|nuucp)$/ {print "DEFAULT_ACCOUNT=" $1, "SHELL=" ($7 == "" ? "/bin/sh" : $7)}' /etc/passwd
  end "U-07"

  begin "U-08" # 관리자 그룹에 최소한의 계정 포함
  hdr "members of root group (GID 0)"
  awk -F: '$3 == 0 {n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] != "") print "USER=" m[i]}' /etc/group
  awk -F: '$4 == 0 && $1 != "root" {print "USER=" $1, "PRIMARY_GID=0"}' /etc/passwd
  end "U-08"

  begin "U-09" # 계정이 존재하지 않는 GID 금지
  hdr "groups (GID >= $MIN_UID) without any member"
  awk -F: -v min="$MIN_UID" 'NR == FNR {primary[$4] = 1; next} $3 >= min && $3 < 60000 && $4 == "" && !($3 in primary) {print "GROUP=" $1, "EMPTY=yes"}' /etc/passwd /etc/group
  end "U-09"

  begin "U-10" # 동일한 UID 금지
  hdr "duplicate UIDs in /etc/passwd"
  awk -F: '{count[$3]++} END {for (u in count) if (count[u] > 1) print "DUP_UID=" u, "COUNT=" count[u]}' /etc/passwd
  end "U-10"

  begin "U-11" # 사용자 shell 점검
  hdr "system accounts with a login shell"
  awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher|lp|uucp|nuucp|news|mail|invscout|snapp|ipsec|nuucp|smmsp|webservd|pconsole|svctag|hpsmh|sfmdb|iwww|owww|tftp|www)$/ && $7 !~ /(nologin|false)$/ {print "SYSTEM_SHELL=" $1 ":" ($7 == "" ? "/bin/sh" : $7)}' /etc/passwd
  end "U-11"

  begin "U-12" # 세션 종료 시간 설정
  run "cat /etc/profile /etc/security/.profile /etc/environment /etc/default/login 2>/dev/null | grep -E '^[[:space:]]*(export[[:space:]]+|readonly[[:space:]]+|typeset[[:space:]]+-r[[:space:]]+)?TMOUT='"
  run "cat /etc/csh.cshrc /etc/csh.login /etc/.login 2>/dev/null | grep -E '^[[:space:]]*set[[:space:]]+autologout'"
  end "U-12"

  begin "U-13" # 안전한 비밀번호 암호화 알고리즘 사용
  hdr "default password hash algorithm"
  case "$OS" in
    AIX) printf 'CRYPT_DEFAULT=%s\n' "$(aix_attr /etc/security/login.cfg usw pwd_algorithm)" ;;
    HPUX) printf 'CRYPT_DEFAULT=%s\n' "$(conf_value CRYPT_DEFAULT /etc/default/security)" ;;
    Solaris) printf 'CRYPT_DEFAULT=%s\n' "$(conf_value CRYPT_DEFAULT /etc/security/policy.conf)" ;;
  esac
  hdr "password hash algorithms (counts only, no hashes)"
  if [ "$OS" = AIX ]; then
    awk '$1 == "password" && $3 != "*" && $3 != "" {v = $3; if (v ~ /^\{/) {sub(/^\{/, "", v); sub(/\}.*/, "", v)} else if (length(v) == 13) v = "des"; else v = "unknown"; a[v]++}
      END {for (k in a) print "HASH_ALGO=" k, "COUNT=" a[k]}' /etc/security/passwd 2>/dev/null
  elif [ -f /etc/shadow ]; then
    awk -F: '$2 ~ /^\$/ {split($2, p, "$"); a[p[2]]++; next} length($2) == 13 {a["des"]++} END {for (k in a) print "HASH_ALGO=" k, "COUNT=" a[k]}' /etc/shadow
  fi
  end "U-13"

  begin "U-14" # root 홈, 패스 디렉터리 권한 및 패스 설정
  run "su - root -c 'echo PATH=\$PATH' 2>/dev/null | tail -n 1"
  run "ls -ld ~root 2>/dev/null || ls -ld /"
  end "U-14"

  begin "U-15" # 파일 및 디렉터리 소유자 설정
  run "find / -xdev \\( -nouser -o -nogroup \\) -print 2>/dev/null | head -n 50"
  end "U-15"

  begin "U-16" # /etc/passwd 파일 소유자 및 권한 설정
  hdr "stat /etc/passwd"
  st_owner_first /etc/passwd
  end "U-16"

  begin "U-17" # 시스템 시작 스크립트 권한 설정
  case "$OS" in
    AIX) dirs="/etc/rc.d" ;;
    HPUX) dirs="/sbin/init.d /sbin/rc0.d /sbin/rc1.d /sbin/rc2.d /sbin/rc3.d" ;;
    Solaris) dirs="/etc/init.d /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rcS.d /lib/svc/method" ;;
  esac
  hdr "find startup scripts (owner not root/bin/sys or writable by others)"
  find $dirs -type f 2>/dev/null | wc -l | awk '{print "STARTUP_FILES=" $1}'
  find $dirs -type f 2>/dev/null | while read -r f; do st "BAD " "$f"; done |
    awk "$BAD_AWK"'{o = field("OWNER"); if ((o != "root" && o != "bin" && o != "sys") || bad(field("MODE"), "7775")) print}' |
    head -n 50
  end "U-17"

  begin "U-18" # /etc/shadow 파일 소유자 및 권한 설정
  hdr "stat shadow password file"
  case "$OS" in
    AIX) st_owner_first /etc/security/passwd ;;
    *) if [ -f /etc/shadow ]; then st_owner_first /etc/shadow; else st_owner_first /tcb/files/auth; fi ;;
  esac
  end "U-18"

  begin "U-19" # /etc/hosts 파일 소유자 및 권한 설정
  stat_line /etc/hosts
  end "U-19"

  begin "U-20" # /etc/(x)inetd.conf 파일 소유자 및 권한 설정
  if [ "$OS" = Solaris ] && [ -f /etc/inet/inetd.conf ]; then stat_line /etc/inet/inetd.conf; else stat_line /etc/inetd.conf; fi
  end "U-20"

  begin "U-21" # /etc/(r)syslog.conf 파일 소유자 및 권한 설정
  stat_line /etc/syslog.conf
  end "U-21"

  begin "U-22" # /etc/services 파일 소유자 및 권한 설정
  stat_line /etc/services
  end "U-22"

  begin "U-23" # SUID, SGID, Sticky bit 설정 파일 점검
  hdr "find / -xdev -user root -type f -perm -4000 -o -perm -2000"
  find / -xdev -user root -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -n 200 | sed 's/^/SPECIAL=/'
  end "U-23"

  begin "U-24" # 사용자, 시스템 환경변수 파일 소유자 및 권한 설정
  hdr "stat <home>/.profile .kshrc ... (root and UID>=$MIN_UID)"
  user_homes | while read -r account home; do
    for name in .profile .kshrc .cshrc .login .exrc .netrc .bashrc .bash_profile .dtprofile; do
      [ -f "$home/$name" ] && st "USER=$account " "$home/$name"
    done
  done
  end "U-24"

  begin "U-25" # world writable 파일 점검
  hdr "find / -xdev -type f -perm -0002"
  find / -xdev -type f -perm -0002 2>/dev/null | head -n 50 | sed 's/^/WORLD_WRITABLE=/'
  end "U-25"

  begin "U-26" # /dev에 존재하지 않는 device 파일 점검
  hdr "find /dev -type f"
  find /dev -type f 2>/dev/null | head -n 50 | sed 's/^/DEV_FILE=/'
  end "U-26"

  begin "U-27" # $HOME/.rhosts, hosts.equiv 사용 금지
  inet_check rsh rlogin rexec shell login exec
  hdr "stat /etc/hosts.equiv <home>/.rhosts"
  { echo "root /etc/hosts.equiv"; user_homes | awk '{print $1, $2 "/.rhosts"}'; } | while read -r account file; do
    if [ -f "$file" ]; then
      printf '%s PLUS=%s\n' "$(st "USER=$account " "$file")" "$(grep -c '^[[:space:]]*+' "$file" 2>/dev/null)"
    fi
  done
  end "U-27"

  begin "U-28" # 접속 IP 및 포트 제한
  show_conf /etc/hosts.deny
  show_conf /etc/hosts.allow
  hdr "host firewall rules"
  case "$OS" in
    AIX) printf 'FILTER_RULES=%s\n' "$(lsfilt -v4 -O 2>/dev/null | grep -v 'Default Rule' | grep -Ec '^[0-9]+\|(permit|deny)')" ;;
    HPUX | Solaris) printf 'FILTER_RULES=%s\n' "$(ipfstat -i 2>/dev/null | grep -Ec '^(pass|block)')" ;;
  esac
  if [ "$OS" = Solaris ]; then
    printf 'TCP_WRAPPERS=%s\n' "$(inetadm -p 2>/dev/null | awk -F= '$1 ~ /tcp_wrappers/ {print $2}')"
  fi
  end "U-28"

  begin "U-29" # hosts.lpd 파일 소유자 및 권한 설정
  stat_line /etc/hosts.lpd
  end "U-29"

  begin "U-30" # UMASK 설정 관리
  hdr "configured umask"
  cat /etc/profile 2>/dev/null | awk 'tolower($1) == "umask" && $2 ~ /^[0-7]+$/ {print "UMASK=" $2, "SOURCE=/etc/profile"}'
  [ "$OS" = AIX ] && printf 'UMASK=%s SOURCE=/etc/security/user\n' "$(aix_attr /etc/security/user default umask)"
  [ "$OS" = Solaris ] && printf 'UMASK=%s SOURCE=/etc/default/login\n' "$(conf_value UMASK /etc/default/login)"
  end "U-30"

  begin "U-31" # 홈디렉토리 소유자 및 권한 설정
  hdr "stat home directories (UID >= $MIN_UID)"
  awk -F: -v min="$MIN_UID" '$3 >= min && $3 < 60000 {print $1, $6}' /etc/passwd | while read -r account home; do
    [ -d "$home" ] && st "USER=$account " "$home"
  done
  end "U-31"

  begin "U-32" # 홈 디렉토리로 지정한 디렉토리의 존재 관리
  hdr "accounts with a login shell whose home directory is missing"
  awk -F: -v min="$MIN_UID" '$3 >= min && $3 < 60000 && $7 !~ /(nologin|false)$/ {print $1, $6}' /etc/passwd | while read -r account home; do
    [ -d "$home" ] || printf 'USER=%s HOME_EXISTS=no\n' "$account"
  done
  end "U-32"

  begin "U-33" # 숨겨진 파일 및 디렉토리 검색 및 제거
  hdr "find hidden files in /tmp /var/tmp /dev"
  find /tmp /var/tmp /dev -xdev -name '.*' ! -name '.X11-unix' ! -name '.ICE-unix' ! -name '.font-unix' \
    ! -name '.XIM-unix' ! -name '.TTX-unix' ! -name '.X0-lock' ! -name '.pcmcia' 2>/dev/null | head -n 50 | sed 's/^/HIDDEN=/'
  end "U-33"

  begin "U-34" # Finger 서비스 비활성화
  inet_check finger
  listen
  end "U-34"

  begin "U-35" # 공유 서비스에 대한 익명 접근 제한 설정
  run "grep -E '^(ftp|anonymous):' /etc/passwd | cut -d: -f1 | sed 's/^/ACCOUNT=/'"
  inet_check ftp
  svc_hdr vsftpd proftpd
  svc vsftpd vsftpd - - -
  svc proftpd proftpd - - -
  show_conf /etc/vsftpd.conf
  show_conf /etc/ftpd/ftpaccess
  end "U-35"

  begin "U-36" # r 계열 서비스 비활성화
  inet_check rsh rlogin rexec shell login exec
  listen
  end "U-36"

  begin "U-37" # crontab 설정파일 권한 설정 미흡
  hdr "stat crontab/at commands"
  for file in /usr/bin/crontab /usr/bin/at; do
    [ -e "$file" ] && st "KIND=cmd " "$file"
  done
  hdr "stat cron/at files"
  for file in /etc/cron.d/cron.allow /etc/cron.d/cron.deny /etc/cron.d/at.allow /etc/cron.d/at.deny \
    /var/adm/cron/cron.allow /var/adm/cron/cron.deny /var/adm/cron/at.allow /var/adm/cron/at.deny; do
    [ -e "$file" ] && st "KIND=conf " "$file"
  done
  find /var/spool/cron/crontabs /var/spool/cron/atjobs -type f 2>/dev/null | head -n 50 | while read -r f; do st "KIND=conf " "$f"; done
  end "U-37"

  begin "U-38" # DoS 공격에 취약한 서비스 비활성화
  inet_check echo discard daytime chargen
  listen
  end "U-38"

  begin "U-39" # 불필요한 NFS 서비스 비활성화
  svc_hdr nfs-server
  svc nfs-server nfsd svc:/network/nfs/server:default nfsd NFS_SERVER
  procs nfsd mountd rpc.mountd statd rpc.statd lockd rpc.lockd
  end "U-39"

  begin "U-40" # NFS 접근 통제
  svc_hdr nfs-server
  svc nfs-server nfsd svc:/network/nfs/server:default nfsd NFS_SERVER
  for f in /etc/exports /etc/dfs/dfstab; do
    if [ -f "$f" ]; then
      printf '$ grep -v "^#" %s (exports)\n' "$f"
      grep -Ev '^[[:space:]]*(#|$)' "$f" | head -n "$MAX_LINES"
    fi
  done
  stat_line /etc/exports /etc/dfs/dfstab
  end "U-40"

  begin "U-41" # 불필요한 automountd 제거
  svc_hdr autofs
  svc autofs "automountd automount" svc:/system/filesystem/autofs:default automountd AUTOFS
  end "U-41"

  begin "U-42" # 불필요한 RPC 서비스 비활성화
  inet_check cmsd rpc.cmsd ttdbserver rpc.ttdbserverd sadmind rusersd rusers walld wall sprayd spray rstatd rstat rexd rex rpc.nisd pcnfsd rpc.pcnfsd ypupdated rquotad kcms_server cachefsd cde-calendar-manager cde-ttdbserver
  procs rpc.cmsd rpc.ttdbserverd sadmind rpc.rusersd rpc.walld rpc.sprayd rpc.rstatd rpc.nisd rpc.rexd rpc.pcnfsd rpc.ypupdated rpc.rquotad kcms_server cachefsd
  end "U-42"

  begin "U-43" # NIS, NIS+ 점검
  svc_hdr nis
  svc ypserv "ypserv ypxfrd rpc.yppasswdd" "svc:/network/nis/server:default svc:/network/nis/xfr:default svc:/network/nis/passwd:default" "ypserv yppasswdd" "NIS_MASTER_SERVER NIS_SLAVE_SERVER"
  svc ypbind ypbind svc:/network/nis/client:default ypbind NIS_CLIENT
  procs ypserv ypbind ypxfrd rpc.yppasswdd rpc.ypupdated
  end "U-43"

  begin "U-44" # tftp, talk 서비스 비활성화
  inet_check tftp talk ntalk
  listen
  end "U-44"

  begin "U-45" # 메일 서비스 버전 점검
  svc_hdr sendmail
  svc sendmail sendmail svc:/network/smtp:sendmail sendmail SENDMAIL_SERVER
  run "echo | sendmail -d0.1 -bv root 2>/dev/null | grep -i '^Version' | head -n 1"
  end "U-45"

  begin "U-46" # 일반 사용자의 메일 서비스 실행 방지
  svc_hdr sendmail
  svc sendmail sendmail svc:/network/smtp:sendmail sendmail SENDMAIL_SERVER
  run "grep -E '^O PrivacyOptions' /etc/mail/sendmail.cf /etc/sendmail.cf 2>/dev/null"
  end "U-46"

  begin "U-47" # 스팸 메일 릴레이 제한
  svc_hdr sendmail
  svc sendmail sendmail svc:/network/smtp:sendmail sendmail SENDMAIL_SERVER
  run "cat /etc/mail/sendmail.cf /etc/sendmail.cf 2>/dev/null | grep -Ec 'Relaying denied' | sed 's/^/SENDMAIL_RELAY_RULES=/'"
  run "cat /etc/mail/sendmail.mc /etc/mail/sendmail.cf /etc/sendmail.cf 2>/dev/null | grep -E 'promiscuous_relay'"
  end "U-47"

  begin "U-48" # expn, vrfy 명령어 제한
  svc_hdr sendmail
  svc sendmail sendmail svc:/network/smtp:sendmail sendmail SENDMAIL_SERVER
  run "grep -E '^O PrivacyOptions' /etc/mail/sendmail.cf /etc/sendmail.cf 2>/dev/null"
  end "U-48"

  begin "U-49" # DNS 보안 버전 패치
  svc_hdr named
  svc named named svc:/network/dns/server:default named NAMED
  run "named -v 2>/dev/null | head -n 1"
  end "U-49"

  begin "U-50" # DNS ZoneTransfer 설정
  svc_hdr named
  svc named named svc:/network/dns/server:default named NAMED
  run "cat /etc/named.conf /etc/namedb/named.conf /etc/named.boot 2>/dev/null | grep -E 'allow-transfer|xfrnets'"
  end "U-50"

  begin "U-51" # DNS 서비스의 취약한 동적 업데이트 설정 금지
  svc_hdr named
  svc named named svc:/network/dns/server:default named NAMED
  run "cat /etc/named.conf /etc/namedb/named.conf 2>/dev/null | grep -E 'allow-update|update-policy'"
  end "U-51"

  begin "U-52" # Telnet 서비스 비활성화
  inet_check telnet
  procs in.telnetd telnetd
  listen
  end "U-52"

  begin "U-53" # FTP 서비스 정보 노출 제한
  inet_check ftp
  svc_hdr vsftpd proftpd
  svc vsftpd vsftpd - - -
  svc proftpd proftpd - - -
  run "cat /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null | grep -E '^[[:space:]]*ftpd_banner'"
  run "cat /etc/ftpd/ftpaccess /etc/ftpaccess 2>/dev/null | grep -Ei '^[[:space:]]*(greeting|suppresshostname|suppressversion|banner)'"
  hdr "AIX ftpd banner (/etc/ftpd.cnf)"
  [ "$OS" = AIX ] && { cat /etc/ftpd.cnf 2>/dev/null | grep -Ei '^[[:space:]]*herald' | sed 's/^/FTP_HERALD: /'; }
  end "U-53"

  begin "U-54" # 암호화되지 않는 FTP 서비스 비활성화
  inet_check ftp
  svc_hdr vsftpd proftpd
  svc vsftpd vsftpd - - -
  svc proftpd proftpd - - -
  run "cat /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null | grep -E '^[[:space:]]*(ssl_enable|force_local_logins_ssl|force_local_data_ssl)'"
  end "U-54"

  begin "U-55" # FTP 계정 shell 제한
  run "awk -F: '\$1 == \"ftp\" {print \"FTP_ACCOUNT_SHELL=\" (\$7 == \"\" ? \"/bin/sh\" : \$7)}' /etc/passwd"
  end "U-55"

  begin "U-56" # FTP 서비스 접근 제어 설정
  inet_check ftp
  svc_hdr vsftpd proftpd
  svc vsftpd vsftpd - - -
  svc proftpd proftpd - - -
  run "cat /etc/hosts.allow /etc/hosts.deny 2>/dev/null | grep -Ei '^[[:space:]]*(vsftpd|proftpd|in.ftpd|ftpd|ALL)[[:space:]]*:'"
  run "cat /etc/ftpd/ftphosts /etc/ftphosts 2>/dev/null | grep -Ei '^[[:space:]]*(allow|deny)[[:space:]]'"
  [ "$OS" = Solaris ] && printf 'FTP_TCP_WRAPPERS=%s\n' "$(inetadm -l svc:/network/ftp:default 2>/dev/null | awk -F= '/tcp_wrappers/ {print $2}')"
  end "U-56"

  begin "U-57" # Ftpusers 파일 설정
  inet_check ftp
  svc_hdr vsftpd proftpd
  svc vsftpd vsftpd - - -
  svc proftpd proftpd - - -
  run "cat /etc/ftpusers /etc/ftpd/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers 2>/dev/null | grep -E '^[[:space:]]*root[[:space:]]*$'"
  end "U-57"

  SNMP_ARGS='snmpd "snmpd snmpdv3ne snmpdm hp_unixagt" "svc:/application/management/net-snmp:default svc:/application/management/sma:default svc:/application/management/snmpdx:default" snmpd "SNMP_MASTER_START"'
  begin "U-58" # 불필요한 SNMP 서비스 구동 점검
  svc_hdr snmpd
  eval svc $SNMP_ARGS
  end "U-58"

  begin "U-59" # 안전한 SNMP 버전 사용
  svc_hdr snmpd
  eval svc $SNMP_ARGS
  snmp_conf
  end "U-59"

  begin "U-60" # SNMP Community String 복잡성 설정
  svc_hdr snmpd
  eval svc $SNMP_ARGS
  snmp_conf
  end "U-60"

  begin "U-61" # SNMP Access Control 설정
  svc_hdr snmpd
  eval svc $SNMP_ARGS
  snmp_conf
  end "U-61"

  begin "U-62" # 로그인 시 경고 메시지 설정
  hdr "login banner files (first 5 lines)"
  for file in /etc/motd /etc/issue /etc/issue.net; do
    if [ -s "$file" ]; then
      printf 'BANNER_FILE=%s\n' "$file"
      grep -v '^[[:space:]]*$' "$file" | head -n 5 | sed 's/^/BANNER_TEXT: /'
    fi
  done
  [ "$OS" = AIX ] && aix_attr /etc/security/login.cfg default herald | head -n 1 | sed 's/^/BANNER_TEXT: /'
  [ "$OS" = Solaris ] && conf_value BANNER /etc/default/telnetd | head -n 1 | sed 's/^/BANNER_TEXT: /'
  hdr "sshd_config ^banner"
  if [ -n "$SSHD_CONF" ]; then
    v="$(grep -Ei '^[[:space:]]*Banner[[:space:]]' "$SSHD_CONF" | head -n 1 | awk '{print $2}')"
    printf 'banner %s\n' "${v:-none}"
  fi
  end "U-62"

  begin "U-63" # sudo 명령어 접근 관리
  sudoers=""
  for f in /etc/sudoers /usr/local/etc/sudoers /opt/sudo/etc/sudoers /opt/sfw/etc/sudoers; do
    [ -z "$sudoers" ] && [ -f "$f" ] && sudoers="$f"
  done
  stat_line "${sudoers:-/etc/sudoers}"
  end "U-63"

  begin "U-64" # 주기적 보안 패치 및 벤더 권고사항 적용
  hdr "OS patch level"
  case "$OS" in
    AIX)
      printf 'OS_LEVEL=%s\n' "$(oslevel -s 2>/dev/null)"
      run "instfix -i 2>/dev/null | grep -c 'All filesets for' | sed 's/^/INSTALLED_FIXES=/'"
      ;;
    HPUX)
      printf 'OS_LEVEL=%s\n' "$(uname -r)"
      run "swlist -l bundle 2>/dev/null | grep -E 'QPK|GOLD|HPUX11i' | head -n 10"
      ;;
    Solaris)
      if whence pkg >/dev/null 2>&1; then
        printf 'OS_LEVEL=%s\n' "$(pkg info entire 2>/dev/null | awk -F: '/Branch|Version/ {gsub(/^[ \t]+/, "", $2); printf "%s ", $2}')"
      else
        printf 'OS_LEVEL=%s\n' "$(uname -v)"
        run "showrev -p 2>/dev/null | wc -l | sed 's/^ */INSTALLED_PATCHES=/'"
      fi
      ;;
  esac
  end "U-64"

  begin "U-65" # NTP 및 시각 동기화 설정
  svc_hdr ntp
  svc ntp "xntpd ntpd" "svc:/network/ntp:default svc:/network/ntp4:default" xntpd XNTPD
  run "cat /etc/ntp.conf /etc/inet/ntp.conf 2>/dev/null | grep -E '^[[:space:]]*(server|peer|pool)[[:space:]]' | awk '{print \"TIME_SOURCE=\" \$1}'"
  end "U-65"

  begin "U-66" # 정책에 따른 시스템 로깅 설정
  svc_hdr syslog
  svc syslog syslogd svc:/system/system-log:default syslogd -
  show_conf /etc/syslog.conf
  end "U-66"

  begin "U-67" # 로그 디렉터리 소유자 및 권한 설정
  hdr "files in /var/adm /var/log (owner not root or mode > 644)"
  for f in /var/adm/* /var/log/*; do
    [ -f "$f" ] && st "BAD " "$f"
  done | awk "$BAD_AWK"'{if (field("OWNER") != "root" || bad(field("MODE"), "644")) print}' | head -n 50
  for f in /var/adm/* /var/log/*; do [ -f "$f" ] && echo x; done | wc -l | awk '{print "LOG_FILES=" $1}'
  end "U-67"

  echo "[END]"
}

collect >"$OUT" 2>&1
chmod 600 "$OUT"
echo "점검이 끝났습니다. 결과 파일: $(pwd)/$OUT"
echo "이 파일을 웹 콘솔의 '신규 진단' 화면에 업로드하세요."
