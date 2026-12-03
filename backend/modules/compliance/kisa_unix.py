"""KISA 2026 Unix 서버 판정 규칙 — 상용 Unix(AIX·HP-UX·Solaris).

표준 스크립트 kisa_check_unix.sh 출력 기준.

kisa_check_unix.sh 는 OS 마다 다른 설정 파일(AIX /etc/security/user, HP-UX /etc/default/security,
Solaris /etc/default/passwd 등)을 읽어 Linux 스크립트와 같은 'KEY=값' 형식으로 정리해 남긴다.
그래서 근거 형식이 같은 항목은 Linux 규칙을 그대로 쓰고, OS 별 설정이 다른 항목만 여기서 판정한다.

근거가 부족해 자동으로 확정할 수 없으면 보수적으로 '취약'으로 판정하고 사유를 남긴다.
"""

import re

from modules.compliance.judgement import (
    Judgement,
    Rule,
    active_services,
    exceeds,
    file_stats,
    good,
    inet_enabled,
    int_or_none,
    listening_ports,
    na,
    vulnerable,
)
from modules.compliance.kisa_linux import LINUX_RULES
from modules.compliance.kisa_linux_files import _names
from modules.compliance.kisa_linux_medium import (
    NO_LOGIN,
    STRONG_HASHES,
    WEAK_HASHES,
    _entries,
    _listing,
)
from modules.compliance.kisa_linux_services import _versioned_service
from modules.parser.log_parser import ParsedLog, Section

UNIX_OS_LABELS = {"aix": "AIX", "hpux": "HP-UX", "solaris": "Solaris"}


def _os(log: ParsedLog) -> str:
    return UNIX_OS_LABELS.get(log.os_type or "", "Unix")


def _first(section: Section, key: str) -> str | None:
    values = section.values(key)
    return values[0] if values else None


def _num(section: Section, key: str) -> int | None:
    value = _first(section, key)
    return None if value in (None, "none", "") else int_or_none(value)


def _running(section: Section) -> list[str]:
    return active_services(section) + inet_enabled(section)


# --- 계정 관리 ----------------------------------------------------------------------------------

TELNET_ROOT_GUIDE = {
    "aix": "/etc/security/user 의 root rlogin = false",
    "hpux": "/etc/securetty 에 console 만 등록",
    "solaris": "/etc/default/login 의 CONSOLE=/dev/console",
}


def u01(section: Section, log: ParsedLog) -> Judgement:
    telnet = "telnet" in inet_enabled(section) or 23 in listening_ports(section)
    telnet_blocked = _first(section, "TELNET_ROOT_BLOCKED") == "yes"
    sshd = _first(section, "SSHD_CONFIG")
    permit = (_first(section, "PERMIT_ROOT_LOGIN") or "").lower()
    if sshd is None:
        return vulnerable("root 원격 접속 설정을 확인하지 못했습니다(수동 확인 필요)")
    if telnet and not telnet_blocked:
        guide = TELNET_ROOT_GUIDE.get(log.os_type or "", "Telnet root 접속 차단")
        return vulnerable(
            f"Telnet 이 사용 중이며 root 직접 접속이 차단되어 있지 않습니다({guide} 필요)"
        )
    if sshd != "none" and permit != "no":
        shown = "미설정(기본값 허용)" if permit in ("", "default") else f"'{permit}'"
        return vulnerable(f"SSH PermitRootLogin 값이 {shown} 입니다(no 여야 함)")
    if sshd == "none" and not telnet:
        return good("원격 터미널 서비스(SSH·Telnet)를 사용하지 않습니다")
    parts = ["SSH PermitRootLogin no"] if sshd != "none" else []
    if telnet:
        parts.append("Telnet root 접속 차단")
    return good(f"{'·'.join(parts)} 로 root 직접 접속이 차단되어 있습니다")


def u02(section: Section, log: ParsedLog) -> Judgement:
    """영문·숫자·특수문자 포함 8자 이상, 최소 사용 1일, 최대 사용 90일, 최근 비밀번호 4회 기억.

    AIX 의 minother(영문 외 문자 수)·Solaris 의 MINNONALPHA 는 숫자·특수문자를 함께 센다.
    KISA AIX 권고(minalpha 2, minother 2, minspecialchar 1)처럼
    특수문자 외 '영문 외 문자'가 더 요구되면
    숫자 조건을 만족한 것으로 본다.
    """
    if _first(section, "PW_MINLEN") is None:
        return vulnerable("비밀번호 관리정책을 확인하지 못했습니다(수동 확인 필요)")

    def at_least(key: str) -> int:
        return _num(section, key) or 0

    alpha = max(at_least("PW_MIN_ALPHA"), at_least("PW_MIN_UPPER") + at_least("PW_MIN_LOWER"))
    special = at_least("PW_MIN_SPECIAL")
    digit = at_least("PW_MIN_DIGIT") or max(0, at_least("PW_MIN_OTHER") - special)
    missing: list[str] = []
    if not (alpha >= 1 and digit >= 1 and special >= 1):
        missing.append("영문·숫자·특수문자 조합")
    if at_least("PW_MINLEN") < 8:
        missing.append("최소 8자")
    min_days = _num(section, "PW_MIN_DAYS")
    max_days = _num(section, "PW_MAX_DAYS")
    if min_days is None or min_days < 1:
        missing.append("최소 사용 기간 1일")
    if max_days is None or not 1 <= max_days <= 90:
        missing.append("최대 사용 기간 90일")
    if at_least("PW_HISTORY") < 4:
        missing.append("최근 비밀번호 4회 기억")
    if missing:
        return vulnerable(f"{_os(log)} 비밀번호 관리정책 미흡: {', '.join(missing)}")
    return good("비밀번호 복잡성·길이·사용 기간·재사용 제한이 모두 설정되어 있습니다")


def u03(section: Section, log: ParsedLog) -> Judgement:
    value = _first(section, "LOCKOUT_THRESHOLD")
    if value is None:
        return vulnerable("계정 잠금 임계값을 확인하지 못했습니다(수동 확인 필요)")
    threshold = _num(section, "LOCKOUT_THRESHOLD")
    if threshold is None or threshold <= 0:
        hint = {
            "aix": "loginretries",
            "hpux": "AUTH_MAXTRIES",
            "solaris": "LOCK_AFTER_RETRIES=YES·RETRIES",
        }.get(log.os_type or "", "잠금 임계값")
        return vulnerable(f"계정 잠금 임계값({hint})이 설정되어 있지 않습니다")
    if threshold <= 10:
        return good(f"계정 잠금 임계값이 {threshold}회로 설정되어 있습니다")
    return vulnerable(f"계정 잠금 임계값이 {threshold}회로 기준(10회 이하)을 벗어납니다")


def u04(section: Section, _: ParsedLog) -> Judgement:
    count = _num(section, "NON_SHADOW_COUNT")
    store = _first(section, "SHADOW_FILE")
    if count is None or store is None:
        return vulnerable("패스워드 파일 점검 결과를 읽지 못했습니다(수동 확인 필요)")
    if store == "none":
        return vulnerable("쉐도우 비밀번호 파일이 없어 /etc/passwd 에 비밀번호가 저장됩니다")
    if count:
        accounts = section.values("ACCOUNT")
        return vulnerable(
            f"쉐도우 비밀번호를 쓰지 않는(비밀번호 필드가 비었거나 /etc/passwd 에 저장된) 계정 "
            f"{count}개: {_listing(accounts)}"
        )
    return good(f"모든 계정의 비밀번호가 {store} 에 암호화되어 저장됩니다")


SU_GROUP_OWNERS = frozenset({"root", "system", "sys", "bin", "other", "security", ""})


def u06(section: Section, _: ParsedLog) -> Judgement:
    groups = (_first(section, "SU_GROUPS") or "").strip()
    if groups and groups.upper() not in ("ALL", "NONE"):
        return good(f"root 로 su 할 수 있는 그룹이 {groups} 로 제한되어 있습니다")
    su = next((s for s in file_stats(section.lines) if s.path.endswith("/su")), None)
    if su and su.group not in SU_GROUP_OWNERS and su.mode & 0o007 == 0:
        return good(f"su 실행 파일이 {su.group} 그룹 전용(권한 {su.mode_text})입니다")
    if _num(section, "NORMAL_USERS") == 0:
        return good("일반 사용자 계정 없이 root 만 사용하므로 su 제한이 필요하지 않습니다")
    detail = f"su 권한 {su.mode_text}, 그룹 {su.group}" if su else "su 실행 파일 정보 없음"
    return vulnerable(f"모든 사용자가 su 를 사용할 수 있습니다({detail}, su 허용 그룹 미설정)")


MIN_UID = 100


def u07(section: Section, _: ParsedLog) -> Judgement:
    defaults = [
        d["DEFAULT_ACCOUNT"]
        for d in _entries(section, "DEFAULT_ACCOUNT")
        if not NO_LOGIN.search(d.get("SHELL", ""))
    ]
    problems = []
    if defaults:
        problems.append(f"로그인 가능한 기본 불필요 계정 {_listing(defaults)}")
    if section.values("LASTLOG") == ["unavailable"]:
        return vulnerable(
            "; ".join([*problems, "장기 미사용 계정은 last 명령으로 수동 확인 필요"])
            + " — 필요한 계정이면 사유와 함께 판정을 변경하세요"
        )
    stale = [
        a["ACCOUNT"]
        for a in _entries(section, "ACCOUNT")
        if a.get("STALE") == "yes" and (int_or_none(a.get("UID")) or 0) >= MIN_UID
    ]
    if stale:
        problems.insert(0, f"90일 넘게 로그인하지 않은 계정 {_listing(stale)}")
    if problems:
        return vulnerable("; ".join(problems) + " — 필요한 계정이면 사유와 함께 판정을 변경하세요")
    return good("장기 미사용 일반 계정과 로그인 가능한 기본 불필요 계정(lp·uucp·nuucp)이 없습니다")


def u09(section: Section, _: ParsedLog) -> Judgement:
    groups = [g["GROUP"] for g in _entries(section, "GROUP") if g.get("EMPTY") == "yes"]
    if groups:
        return vulnerable(
            f"구성원이 없는 그룹(GID {MIN_UID} 이상): {_listing(groups)}"
            " — 관리자 검토 후 제거하세요"
        )
    return good("계정이 속하지 않은 불필요한 그룹이 없습니다")


# AIX pwd_algorithm, HP-UX·Solaris CRYPT_DEFAULT
STRONG_DEFAULTS = {"5", "6", "ssha256", "ssha512", "sha256", "sha512", "bcrypt", "2a", "2b"}
UNIX_STRONG_HASHES = {**STRONG_HASHES, "ssha256": "SHA-256", "ssha512": "SHA-512"}
UNIX_WEAK_HASHES = {
    **WEAK_HASHES,
    "smd5": "MD5",
    "ssha1": "SHA-1",
    "md5": "MD5",
    "__unix__": "DES",
    "unknown": "알 수 없음",
}


def u13(section: Section, log: ParsedLog) -> Judgement:
    algos = {
        a["HASH_ALGO"]: int_or_none(a.get("COUNT")) or 0 for a in _entries(section, "HASH_ALGO")
    }
    default = (_first(section, "CRYPT_DEFAULT") or "").strip().lower()
    weak = [
        f"{UNIX_WEAK_HASHES.get(k, k)} {v}개"
        for k, v in algos.items()
        if k not in UNIX_STRONG_HASHES
    ]
    if weak:
        return vulnerable(f"취약한 알고리즘으로 저장된 비밀번호가 있습니다: {', '.join(weak)}")
    setting = {
        "aix": "/etc/security/login.cfg pwd_algorithm",
        "hpux": "/etc/default/security CRYPT_DEFAULT",
        "solaris": "/etc/security/policy.conf CRYPT_DEFAULT",
    }.get(log.os_type or "", "기본 알고리즘")
    if default not in STRONG_DEFAULTS:
        shown = default or "미설정(DES crypt)"
        return vulnerable(
            f"비밀번호 암호화 기본 알고리즘({setting})이 {shown} 입니다(SHA-2 이상 필요)"
        )
    used = ", ".join(sorted({UNIX_STRONG_HASHES[k] for k in algos})) or "저장된 비밀번호 없음"
    return good(f"SHA-2 이상 알고리즘을 사용합니다(기본 {default}, 사용 중 {used})")


# --- 파일·디렉터리 관리 --------------------------------------------------------------------------

_OWNER_MODE = re.compile(r"OWNER=(\S+) MODE=([0-7]{1,4}) FILE=(\S+)")


def u18(section: Section, _: ParsedLog) -> Judgement:
    match = _OWNER_MODE.search(section.text())
    if not match:
        return vulnerable("비밀번호 파일의 소유자·권한을 확인하지 못했습니다(수동 확인 필요)")
    owner, mode_text, path = match.groups()
    if owner == "root" and int(mode_text, 8) & ~0o400 & 0o7777 == 0:
        return good(f"{path} 소유자 root, 권한 {mode_text} 입니다")
    return vulnerable(
        f"{path} 소유자 {owner}, 권한 {mode_text} 로 기준(root, 400 이하)을 벗어납니다"
    )


def u17(section: Section, _: ParsedLog) -> Judgement:
    bad = file_stats(section.lines, prefix="BAD ")
    total = _num(section, "STARTUP_FILES")
    if bad:
        return vulnerable(
            "소유자가 시스템 계정(root·bin·sys)이 아니거나 "
            "일반 사용자 쓰기 권한이 있는 시작 스크립트: " + _names(bad)
        )
    if not total:
        return vulnerable("시스템 시작 스크립트를 찾지 못했습니다(수동 확인 필요)")
    return good(
        f"시작 스크립트 {total}개 모두 시스템 계정 소유이며 일반 사용자 쓰기 권한이 없습니다"
    )


def u28(section: Section, log: ParsedLog) -> Judgement:
    deny = section.command_output("/etc/hosts.deny") or []
    if any(re.match(r"^\s*ALL\s*:\s*ALL\b", line, re.IGNORECASE) for line in deny):
        if log.os_type == "solaris" and (_first(section, "TCP_WRAPPERS") or "").upper() != "TRUE":
            return vulnerable(
                "hosts.deny ALL:ALL 이 있으나 inetd tcp_wrappers 가 꺼져 있어 적용되지 않습니다"
                "(inetadm -M tcp_wrappers=TRUE)"
            )
        return good("TCP Wrapper(hosts.deny ALL:ALL)로 허용 호스트만 접속하도록 제한합니다")
    rules = _num(section, "FILTER_RULES") or 0
    if rules > 0:
        kind = "IPsec 필터" if log.os_type == "aix" else "IPFilter"
        return good(f"{kind} 규칙 {rules}개로 접속 IP·포트를 제한합니다")
    return vulnerable("TCP Wrapper·호스트 방화벽(IPFilter·IPsec 필터) 접속 제한이 없습니다")


def u30(section: Section, _: ParsedLog) -> Judgement:
    values = [
        (u["UMASK"], u.get("SOURCE", ""))
        for u in _entries(section, "UMASK")
        if re.fullmatch(r"[0-7]{1,4}", u.get("UMASK", ""))
    ]
    if not values:
        return vulnerable("UMASK 설정을 찾지 못했습니다(기본값 사용, 수동 확인 필요)")
    weak = [f"{source} {value}" for value, source in values if int(value, 8) & 0o022 != 0o022]
    if weak:
        return vulnerable(f"UMASK 가 022 미만입니다: {', '.join(weak)}")
    shown = ", ".join(f"{source} {value}" for value, source in values)
    return good(f"UMASK 가 그룹·기타 사용자 쓰기 권한을 막습니다({shown})")


# --- 서비스 관리 --------------------------------------------------------------------------------


def _disabled_service(section: Section, label: str, ports: set[int]) -> Judgement:
    found = _running(section) + [f"포트 {p}" for p in sorted(listening_ports(section) & ports)]
    if found:
        return vulnerable(
            f"{label} 서비스가 활성화되어 있습니다: {', '.join(dict.fromkeys(found))}"
        )
    return good(f"{label} 서비스가 비활성화되어 있습니다")


def u34(section: Section, _: ParsedLog) -> Judgement:
    return _disabled_service(section, "Finger", {79})


def u36(section: Section, _: ParsedLog) -> Judgement:
    return _disabled_service(section, "r 계열(rsh·rlogin·rexec)", {512, 513, 514})


def u35(section: Section, _: ParsedLog) -> Judgement:
    text = section.text()
    if re.search(r"^anonymous_enable\s*=\s*YES", text, re.IGNORECASE | re.MULTILINE):
        return vulnerable("vsftpd 에서 익명 FTP(anonymous_enable=YES)가 허용되어 있습니다")
    ftp = _running(section)
    accounts = section.values("ACCOUNT")
    if not ftp:
        return na("FTP 서비스를 사용하지 않습니다")
    if accounts:
        return vulnerable(
            f"FTP 서비스가 실행 중이며 익명 접속용 계정({', '.join(accounts)})이 있습니다"
        )
    return good("FTP 서비스에 익명 접속용 계정(ftp·anonymous)이 없습니다")


def _export_lines(section: Section) -> list[str]:
    """'$ grep -v "^#" <파일> (exports)' 뒤의 공유 설정 줄 (/etc/exports·/etc/dfs/dfstab 모두)."""
    lines: list[str] = []
    collecting = False
    for line in section.lines:
        if line.startswith("$ "):
            collecting = line.endswith("(exports)")
        elif collecting and line.strip():
            lines.append(line.strip())
    return lines


def u40(section: Section, _: ParsedLog) -> Judgement:
    exports = _export_lines(section)
    running = _running(section)
    if not running and not exports:
        return na("NFS 서비스를 사용하지 않습니다")
    problems: list[str] = []
    for line in exports:
        if line.startswith("share"):
            # Solaris·HP-UX dfstab: share -F nfs -o rw=host1,root=host2 /path
            path = line.split()[-1]
            if not re.search(r"\b(rw|ro|access)=", line):
                problems.append(f"{path}(접근 호스트 미지정)")
            elif re.search(r"\b(rw|ro|access)=[^,\s]*\*", line):
                problems.append(f"{path}(모든 호스트 허용 '*')")
        else:
            # AIX: /path -rw=host,access=host / Linux 형식: /path host(options)
            parts = line.split()
            options = " ".join(parts[1:])
            if not options or (
                options.startswith("-") and not re.search(r"(access|rw|ro)=", options)
            ):
                problems.append(f"{parts[0]}(접근 호스트 미지정)")
            elif "*" in options:
                problems.append(f"{parts[0]}(모든 호스트 허용 '*')")
    for stat in file_stats(section.lines):
        if stat.owner != "root" or exceeds(stat.mode, 0o644):
            problems.append(f"{stat.path}(소유자 {stat.owner}, 권한 {stat.mode_text})")
    if running and not exports:
        problems.append("공유 설정(/etc/exports·/etc/dfs/dfstab)에 접근 통제 없음")
    if problems:
        return vulnerable("NFS 접근 통제 미흡: " + ", ".join(problems))
    return good("NFS 공유마다 허용 호스트가 지정되어 있고 설정 파일 권한이 644 이하입니다")


def u45(section: Section, _: ParsedLog) -> Judgement:
    return _versioned_service(
        section, "메일(sendmail)", "MAIL_PENDING_UPDATES", ("sendmail -d0.1",)
    )


def u49(section: Section, _: ParsedLog) -> Judgement:
    return _versioned_service(section, "DNS(BIND)", "DNS_PENDING_UPDATES", ("named -v",))


def u53(section: Section, _: ParsedLog) -> Judgement:
    daemons = _running(section)
    if not daemons:
        return na("FTP 서비스를 사용하지 않습니다")
    text = section.text()
    if "vsftpd" in daemons and not re.search(r"^\s*ftpd_banner", text, re.MULTILINE):
        return vulnerable("vsftpd 기본 배너가 서비스 이름·버전을 노출합니다(ftpd_banner 미설정)")
    if "ftp" in daemons:
        terse = re.search(r"^\s*greeting\s+(terse|text)", text, re.MULTILINE | re.IGNORECASE)
        suppressed = re.search(r"^\s*suppressversion\s+yes", text, re.MULTILINE | re.IGNORECASE)
        herald = any(line.startswith("FTP_HERALD: ") for line in section.lines)
        if not (terse or suppressed or herald):
            return vulnerable(
                "기본 FTP 서버 배너가 호스트·버전 정보를 노출합니다"
                "(ftpaccess greeting terse 또는 suppressversion yes 미설정)"
            )
    return good("FTP 접속 배너에 서비스 정보가 노출되지 않도록 설정되어 있습니다")


def u56(section: Section, log: ParsedLog) -> Judgement:
    if not _running(section):
        return na("FTP 서비스를 사용하지 않습니다")
    wrappers = [line for line in section.command_output("/etc/hosts.allow") or [] if line.strip()]
    ftphosts = [line for line in section.command_output("ftphosts") or [] if line.strip()]
    solaris_wrappers = (_first(section, "FTP_TCP_WRAPPERS") or "").upper() == "TRUE"
    if ftphosts:
        return good("ftphosts 파일로 FTP 접속 허용·차단 호스트가 제한되어 있습니다")
    if wrappers and (log.os_type != "solaris" or solaris_wrappers):
        return good("FTP 서비스에 TCP Wrapper 접속 허용 호스트 제한이 설정되어 있습니다")
    return vulnerable("FTP 서비스에 IP 주소 접근 제어 설정이 없습니다")


# --- 패치·로그 관리 -----------------------------------------------------------------------------


def u64(section: Section, log: ParsedLog) -> Judgement:
    level = (_first(section, "OS_LEVEL") or "").strip()
    line = next((line for line in section.lines if line.startswith("OS_LEVEL=")), "")
    shown = line.removeprefix("OS_LEVEL=").strip() or level or "확인 불가"
    return vulnerable(
        f"{_os(log)} 패치 수준 {shown} — 벤더 최신 보안 패치(TL·SP, QPK, SRU) 적용 여부를 "
        "수동 확인 후 판정을 변경하세요"
    )


def u66(section: Section, _: ParsedLog) -> Judgement:
    if not active_services(section):
        return vulnerable("시스템 로깅 서비스(syslogd)가 실행 중이 아닙니다")
    rules = [
        line
        for line in section.command_output("/etc/syslog.conf") or []
        if line.strip() and not line.startswith("$")
    ]
    selectors = " ".join(line.split()[0] for line in rules if line.split())
    has_auth = re.search(r"\bauth(priv)?\.(\*|info|debug|notice)", selectors) is not None
    has_general = re.search(r"\*\.(\*|info|notice|debug)", selectors) is not None
    if has_auth and has_general:
        return good(
            "로깅 서비스가 실행 중이며 인증(auth)·일반(*.notice 이상) 로그 정책이 설정되어 있습니다"
        )
    missing = [
        label
        for label, ok in (("인증(auth.info)", has_auth), ("일반(*.notice)", has_general))
        if not ok
    ]
    return vulnerable(f"syslogd 는 실행 중이나 {'·'.join(missing)} 로그 정책이 없습니다")


OVERRIDES = {
    "U-01": u01,
    "U-02": u02,
    "U-03": u03,
    "U-04": u04,
    "U-06": u06,
    "U-07": u07,
    "U-09": u09,
    "U-13": u13,
    "U-17": u17,
    "U-18": u18,
    "U-28": u28,
    "U-30": u30,
    "U-34": u34,
    "U-35": u35,
    "U-36": u36,
    "U-40": u40,
    "U-45": u45,
    "U-49": u49,
    "U-53": u53,
    "U-56": u56,
    "U-64": u64,
    "U-66": u66,
}

# 상용 Unix 스크립트는 1.0.0 부터 67개 항목을 모두 수집하므로 Linux 규칙의 버전 조건은 쓰지 않는다
UNIX_RULES: list[Rule] = [
    Rule(rule.item_code, rule.section, OVERRIDES.get(rule.item_code, rule.judge))
    for rule in LINUX_RULES
]
