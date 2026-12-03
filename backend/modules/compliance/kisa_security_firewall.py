"""KISA 2026 상세가이드 보안 장비(S-01~S-23) FortiGate·Palo Alto 판정 규칙.

업로드 화면이 설정 원문(FortiGate 설정 백업, Palo Alto running-config.xml)을 표준 형식으로 감싼다.
- [START] OS=FortiGate|PaloAlto HOSTNAME=<호스트명>, [INFO] PRODUCT_VERSION=<OS 버전>
- 'CONFIG' 구간: 한 줄에 설정값 하나인 평탄한 형식(경로 … 키 값)
    FortiGate : system admin "admin" trusthost1 10.0.0.0 255.0.0.0
    Palo Alto : deviceconfig system hostname PA-01 / rulebase security rules web from trust
- 비밀번호·키는 업로드 전에 가려지고, SNMP Community 는 '(가림:len=12,classes=3,default=0)' 처럼
  복잡도 특성만 남는다.
- 설정만으로 알 수 없는 운영 항목(미사용 계정·정책 백업·이상징후 모니터링·사용량 검토 등)은
  근거 설정을 보여 주고 담당자 확인(판정 변경)으로 확정한다.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from modules.compliance.judgement import Judgement, Rule, good, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

CONFIG = "CONFIG"
MAX_LOCKOUT = 5
MAX_IDLE_MINUTES = 10
MIN_PASSWORD_LENGTH = 8
MIN_LOG_DAYS = 90
DEFAULT_ADMINS = {"admin"}
_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_FEATURES = re.compile(r"\(가림:len=(\d+),classes=(\d+),default=([01])\)")


def _tokens(line: str) -> list[str]:
    return [
        re.sub(r"\\(.)", r"\1", quoted) if quoted is not None and quoted != "" else bare or ""
        for quoted, bare in _TOKEN.findall(line)
    ]


@dataclass(frozen=True)
class Row:
    line: str
    tokens: list[str]


class FlatConfig:
    """평탄한 설정 줄 묶음. find('system', 'admin') 은 그 경로로 시작하는 줄을 돌려준다."""

    def __init__(self, lines: list[str]) -> None:
        self.rows = [Row(line, _tokens(line)) for line in lines if line.strip()]

    def find(self, *prefix: str) -> list[Row]:
        n = len(prefix)
        return [r for r in self.rows if r.tokens[:n] == list(prefix)]

    def values(self, *path: str) -> list[str]:
        """경로 끝의 값(여러 개면 모두). 예: values('system','global','admintimeout') → ['5']"""
        n = len(path)
        return [t for r in self.find(*path) for t in r.tokens[n:]]

    def first(self, *path: str) -> str | None:
        found = self.values(*path)
        return found[0] if found else None

    def entries(self, *prefix: str) -> dict[str, dict[str, list[str]]]:
        """prefix 아래 항목 이름 → {바로 다음 키: 나머지 값}. 같은 키가 여러 줄이면 값이 이어진다.

        예: firewall policy 2 service "HTTP" "HTTPS" → {'2': {'service': ['HTTP', 'HTTPS']}}
        """
        n = len(prefix)
        out: dict[str, dict[str, list[str]]] = {}
        for r in self.find(*prefix):
            rest = r.tokens[n:]
            if not rest:
                continue
            entry = out.setdefault(rest[0], {})
            if len(rest) >= 2:
                entry.setdefault(rest[1], []).extend(rest[2:])
        return out

    def evidence(self, *prefixes: tuple[str, ...], limit: int = 20) -> str:
        rows = [r.line for prefix in prefixes for r in self.find(*prefix)]
        shown = rows[:limit]
        if not shown:
            return "(관련 설정 없음)"
        more = f"\n…(외 {len(rows) - limit}줄)" if len(rows) > limit else ""
        return "\n".join(shown) + more


def _config(log: ParsedLog) -> FlatConfig:
    section = log.sections.get(CONFIG)
    return FlatConfig(section.lines if section else [])


def _int(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


def _weak_community(feature: str) -> bool:
    match = _FEATURES.search(feature)
    if not match:
        return True
    length, classes, default = (int(g) for g in match.groups())
    return bool(default) or length < MIN_PASSWORD_LENGTH or classes < 3


def _version(log: ParsedLog) -> str:
    return " ".join(log.info.get("PRODUCT_VERSION", [])).strip() or "알 수 없음"


def _manual(reason: str, evidence: str) -> Judgement:
    return vulnerable(f"{reason} {MANUAL}", evidence)


Judge = Callable[[FlatConfig, ParsedLog], Judgement]


# =============================================================================================
# FortiGate
# =============================================================================================

F_ADMIN = ("system", "admin")
F_GLOBAL = ("system", "global")


def _f_admins(c: FlatConfig) -> dict[str, dict[str, list[str]]]:
    return c.entries(*F_ADMIN)


def _f_policies(c: FlatConfig) -> dict[str, dict[str, list[str]]]:
    return c.entries("firewall", "policy")


def _f_accept(policy: dict[str, list[str]]) -> bool:
    return policy.get("action", ["deny"])[0] == "accept" and policy.get("status") != ["disable"]


def f01(c: FlatConfig, _: ParsedLog) -> Judgement:
    admins = _f_admins(c)
    defaults = sorted(set(admins) & DEFAULT_ADMINS)
    ev = c.evidence(F_ADMIN, limit=12)
    if not admins:
        return _manual("관리자 계정 설정(config system admin)이 없습니다", ev)
    if defaults:
        return vulnerable(f"기본 관리자 계정({', '.join(defaults)})을 그대로 사용합니다", ev)
    return good("기본 관리자 계정(admin)을 다른 이름으로 바꿔 사용합니다", ev)


def f02(c: FlatConfig, _: ParsedLog) -> Judgement:
    path = ("system", "password-policy")
    ev = c.evidence(path)
    status = c.first(*path, "status")
    if status != "enable":
        return vulnerable("관리자 비밀번호 정책(password-policy)이 꺼져 있습니다", ev)
    length = _int(c.first(*path, "minimum-length")) or 8
    classes = sum(
        1
        for key in (
            "min-lower-case-letter",
            "min-upper-case-letter",
            "min-number",
            "min-non-alphanumeric",
        )
        if (_int(c.first(*path, key)) or 0) > 0
    )
    must = c.values(*path, "must-contain")  # 6.x 이전 형식
    classes = max(classes, len(must))
    if length < MIN_PASSWORD_LENGTH or classes < 3:
        return vulnerable(
            f"비밀번호 정책이 약합니다(최소 {length}자, 문자 종류 {classes}개 요구 — "
            "8자 이상·3종류 이상 권고)",
            ev,
        )
    return good(f"비밀번호 정책 적용(최소 {length}자, 문자 종류 {classes}개 이상)", ev)


def _privilege_check(admins: dict[str, bool], ev: str) -> Judgement:
    supers = [name for name, is_super in admins.items() if is_super]
    if len(admins) <= 1:
        return good("관리자 계정이 1개뿐입니다(권한 차등 대상 아님)", ev)
    if len(supers) == len(admins):
        return vulnerable(
            f"모든 관리자 계정({len(admins)}개)이 최고 관리자 권한입니다(업무별 권한 차등 필요)", ev
        )
    return good(
        f"최고 관리자 {len(supers)}개, 제한 권한 {len(admins) - len(supers)}개로 차등 부여", ev
    )


def f03(c: FlatConfig, _: ParsedLog) -> Judgement:
    admins = {
        name: values.get("accprofile", ["super_admin"])[0] == "super_admin"
        for name, values in _f_admins(c).items()
    }
    return _privilege_check(admins, c.evidence(F_ADMIN, limit=12))


def f04(c: FlatConfig, _: ParsedLog) -> Judgement:
    names = sorted(_f_admins(c))
    return _manual(
        f"관리자 계정 {len(names)}개({', '.join(names[:8])}) — 퇴직·휴면·공용 계정이 없는지 확인",
        c.evidence(F_ADMIN, limit=12),
    )


def f05(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*F_GLOBAL, "admin-lockout-threshold"), (*F_GLOBAL, "admin-lockout-duration"))
    threshold = _int(c.first(*F_GLOBAL, "admin-lockout-threshold"))
    if threshold is None:
        return good("로그인 실패 임계값 기본값(3회) 적용", ev)
    if 0 < threshold <= MAX_LOCKOUT:
        return good(f"로그인 실패 임계값 {threshold}회", ev)
    return vulnerable(f"로그인 실패 임계값이 {threshold}회입니다(5회 이하 권고)", ev)


def _open_trusthost(values: dict[str, list[str]]) -> bool:
    hosts = [
        " ".join(v)
        for k, v in values.items()
        if re.fullmatch(r"trusthost\d+", k) or re.fullmatch(r"ip6-trusthost\d+", k)
    ]
    restricted = [h for h in hosts if h not in ("0.0.0.0 0.0.0.0", "::/0", "0.0.0.0/0")]
    return not restricted


def f06(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(F_ADMIN, ("firewall", "local-in-policy"), limit=20)
    admins = _f_admins(c)
    open_admins = [name for name, values in admins.items() if _open_trusthost(values)]
    if c.find("firewall", "local-in-policy"):
        return good("관리 접근을 local-in-policy 로 제한합니다", ev)
    if not admins:
        return _manual("관리자 계정 설정이 없습니다", ev)
    if open_admins:
        return vulnerable(
            f"접속 허용 IP(trusthost)가 없는 관리자 계정: {', '.join(sorted(open_admins))}", ev
        )
    return good("모든 관리자 계정에 접속 허용 IP(trusthost)를 지정했습니다", ev)


def _f_allowaccess(c: FlatConfig) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for row in c.find("system", "interface"):
        rest = row.tokens[2:]
        if len(rest) >= 2 and rest[1] == "allowaccess":
            out[rest[0]] = rest[2:]
    return out


def f07(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*F_GLOBAL, "admin-https-redirect"), *[
        ("system", "interface", name, "allowaccess") for name in _f_allowaccess(c)
    ])  # fmt: skip
    redirect = c.first(*F_GLOBAL, "admin-https-redirect") != "disable"
    plain: list[str] = []
    for name, services in _f_allowaccess(c).items():
        if "telnet" in services:
            plain.append(f"{name}(telnet)")
        if "http" in services and not redirect:
            plain.append(f"{name}(http)")
    if plain:
        return vulnerable(f"평문 관리 접속 허용 인터페이스: {', '.join(plain)}", ev)
    return good("관리 접속은 HTTPS·SSH 만 허용합니다(HTTP 는 HTTPS 로 전환)", ev)


def f08(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*F_GLOBAL, "admintimeout"))
    minutes = _int(c.first(*F_GLOBAL, "admintimeout"))
    if minutes is None:
        return good("관리자 유휴 시간 기본값(5분) 적용", ev)
    if minutes <= MAX_IDLE_MINUTES:
        return good(f"관리자 유휴 시간 {minutes}분", ev)
    return vulnerable(f"관리자 유휴 시간이 {minutes}분입니다(10분 이하 권고)", ev)


def f09(_c: FlatConfig, log: ParsedLog) -> Judgement:
    return _manual(
        f"{_version(log)} — Fortinet PSIRT 보안 권고·권장 릴리스와 비교해 패치 여부 확인",
        f"PRODUCT_VERSION={_version(log)}",
    )


def f10(c: FlatConfig, _: ParsedLog) -> Judgement:
    no_log = [
        f"{pid}({p.get('name', [''])[0]})"
        for pid, p in _f_policies(c).items()
        if _f_accept(p) and p.get("logtraffic") == ["disable"]
    ]
    targets = [
        name
        for name in ("memory", "disk", "syslogd", "fortianalyzer")
        if c.first("log", name, "setting", "status") == "enable"
    ]
    ev = c.evidence(
        ("log", "memory", "setting", "status"),
        ("log", "disk", "setting", "status"),
        ("log", "syslogd", "setting", "status"),
        ("log", "fortianalyzer", "setting", "status"),
        *[("firewall", "policy", pid.split("(")[0], "logtraffic") for pid in no_log],
    )
    if no_log:
        return vulnerable(f"트래픽 로그를 남기지 않는 허용 정책: {', '.join(no_log[:8])}", ev)
    if not targets:
        return vulnerable(
            "로그 저장 위치(메모리·디스크·syslog·FortiAnalyzer)가 설정되지 않았습니다", ev
        )
    return good(f"로그 저장({', '.join(targets)}), 허용 정책 트래픽 로그 기록", ev)


def f11(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(
        ("log", "disk", "setting"),
        ("log", "syslogd", "setting", "status"),
        ("log", "fortianalyzer", "setting", "status"),
    )
    age = _int(c.first("log", "disk", "setting", "maximum-log-age"))
    disk = c.first("log", "disk", "setting", "status") == "enable"
    if disk and age is not None and age >= MIN_LOG_DAYS:
        return good(f"장비 디스크에 로그 {age}일 보관", ev)
    remote = any(
        c.first("log", name, "setting", "status") == "enable"
        for name in ("syslogd", "fortianalyzer")
    )
    if remote:
        return _manual("원격 로그 서버로 전송 중 — 그 서버에서 3개월 이상 보관하는지 확인", ev)
    return vulnerable("로그 보관 기간이 3개월 미만이거나 보관 설정이 없습니다", ev)


def f12(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("system", "auto-script"), ("system", "central-management"))
    return _manual("설정 파일 정기 백업(별도 보관) 여부를 확인", ev)


def f13(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("log", "syslogd", "setting"), ("log", "fortianalyzer", "setting"))
    remote = [
        name
        for name in ("syslogd", "fortianalyzer")
        if c.first("log", name, "setting", "status") == "enable"
    ]
    if remote:
        return good(f"원격 로그 서버 전송 사용({', '.join(remote)})", ev)
    return vulnerable("원격 로그 서버(syslog·FortiAnalyzer) 전송이 설정되지 않았습니다", ev)


def f14(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("system", "ntp"))
    sync = c.first("system", "ntp", "ntpsync")
    if sync == "disable":
        return vulnerable("NTP 시각 동기화(ntpsync)가 꺼져 있습니다", ev)
    if sync is None:
        return good("NTP 시각 동기화 기본값(FortiGuard) 적용", ev)
    return good("NTP 시각 동기화 사용", ev)


def _duplicates(rules: dict[str, dict[str, list[str]]], keys: tuple[str, ...]) -> list[str]:
    seen: dict[tuple[tuple[str, ...], ...], str] = {}
    dups: list[str] = []
    for rid, rule in rules.items():
        signature = tuple(tuple(sorted(rule.get(k, []))) for k in keys)
        if signature in seen:
            dups.append(f"{seen[signature]}={rid}")
        else:
            seen[signature] = rid
    return dups


F_MATCH = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action", "schedule")


def f15(c: FlatConfig, _: ParsedLog) -> Judgement:
    policies = _f_policies(c)
    disabled = [pid for pid, p in policies.items() if p.get("status") == ["disable"]]
    dups = _duplicates(policies, F_MATCH)
    ev = c.evidence(
        *[("firewall", "policy", pid) for pid in (disabled + [d.split("=")[1] for d in dups])[:4]]
    )
    if disabled or dups:
        parts = []
        if disabled:
            parts.append(f"사용 중지 정책 {len(disabled)}개({', '.join(disabled[:6])})")
        if dups:
            parts.append(f"조건이 같은 중복 정책 {len(dups)}쌍({', '.join(dups[:4])})")
        return vulnerable(" · ".join(parts) + " — 정리 필요", ev)
    return _manual(
        f"정책 {len(policies)}개에 중지·중복 정책은 없음 — 사용 횟수(hit count)로 미사용 정책 확인",
        ev,
    )


def f16(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("firewall", "vip"), ("firewall", "ippool"))
    vips = sorted(c.entries("firewall", "vip"))
    return _manual(
        f"외부 공개 매핑(VIP) {len(vips)}개 — 외부 공개가 필요 없는 시스템에 공인 IP가 없는지 확인",
        ev,
    )


def f17(c: FlatConfig, _: ParsedLog) -> Judgement:
    dmz = [
        row.tokens[2]
        for row in c.find("system", "interface")
        if len(row.tokens) >= 5 and row.tokens[3] == "role" and row.tokens[4] == "dmz"
    ]
    ev = c.evidence(*[("system", "interface", name) for name in dmz[:3]])
    if dmz:
        return good(f"DMZ 인터페이스 구성: {', '.join(dmz)}", ev)
    return _manual("DMZ 역할 인터페이스가 없습니다 — 공개 서버가 별도 망에 있는지 확인", ev)


def _any(values: list[str]) -> bool:
    return not values or any(v.lower() in ("all", "any", "all_icmp") for v in values)


def f18(c: FlatConfig, _: ParsedLog) -> Judgement:
    broad = [
        f"{pid}({p.get('name', [''])[0]})"
        for pid, p in _f_policies(c).items()
        if _f_accept(p)
        and _any(p.get("srcaddr", []))
        and _any(p.get("dstaddr", []))
        and any(s.upper() == "ALL" for s in p.get("service", ["ALL"]))
    ]
    ev = c.evidence(*[("firewall", "policy", b.split("(")[0]) for b in broad[:3]])
    if broad:
        return vulnerable(f"출발지·목적지·서비스가 모두 전체인 허용 정책: {', '.join(broad)}", ev)
    return good("모든 허용 정책이 출발지·목적지·서비스를 제한합니다(기본 정책은 전체 차단)", ev)


def f19(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("system", "automation-stitch"), ("alertemail", "setting"))
    return _manual("이상징후 탐지 모니터링(경보·관제) 수행 여부 확인", ev)


def f20(c: FlatConfig, _: ParsedLog) -> Judgement:
    return _manual(
        "장비 사용량(CPU·메모리·세션) 정기 검토 여부 확인", c.evidence(("system", "snmp"))
    )


def f21(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("system", "snmp", "sysinfo", "status"), ("system", "snmp", "community"))
    enabled = c.first("system", "snmp", "sysinfo", "status") == "enable"
    if not enabled and not c.find("system", "snmp", "community"):
        return good("SNMP 서비스를 쓰지 않습니다", ev)
    return good(
        "SNMP 를 사용 중입니다(NMS 연동이 없으면 비활성화). Community 는 S-22 에서 점검", ev
    )


def f22(c: FlatConfig, _: ParsedLog) -> Judgement:
    rows = [
        r
        for r in c.find("system", "snmp", "community")
        if len(r.tokens) >= 5 and r.tokens[4] == "name"
    ]
    ev = c.evidence(("system", "snmp", "community"), limit=12)
    if not rows:
        return good("SNMP Community 를 쓰지 않습니다(또는 SNMPv3)", ev)
    weak = [r for r in rows if _weak_community(r.line)]
    if weak:
        return vulnerable(
            f"기본값이거나 복잡성 기준(3종류 이상·8자 이상)에 맞지 않는 Community {len(weak)}개", ev
        )
    return good("SNMP Community 가 복잡성 기준을 충족합니다", ev)


def f23(c: FlatConfig, _: ParsedLog) -> Judgement:
    protected = [
        pid
        for pid, p in _f_policies(c).items()
        if _f_accept(p) and (p.get("ips-sensor") or p.get("av-profile"))
    ]
    dos = sorted(c.entries("firewall", "DoS-policy"))
    ev = c.evidence(
        ("firewall", "DoS-policy"),
        *[("firewall", "policy", pid, "ips-sensor") for pid in protected[:5]],
    )
    if protected or dos:
        parts = []
        if protected:
            parts.append(f"IPS·백신 프로필 적용 정책 {len(protected)}개")
        if dos:
            parts.append(f"DoS 정책 {len(dos)}개")
        return good("유해 트래픽 탐지·차단: " + ", ".join(parts), ev)
    return vulnerable("IPS·백신 프로필이나 DoS 정책이 적용된 허용 정책이 없습니다", ev)


_FORTI: dict[str, Judge] = {
    "S-01": f01, "S-02": f02, "S-03": f03, "S-04": f04, "S-05": f05, "S-06": f06,
    "S-07": f07, "S-08": f08, "S-09": f09, "S-10": f10, "S-11": f11, "S-12": f12,
    "S-13": f13, "S-14": f14, "S-15": f15, "S-16": f16, "S-17": f17, "S-18": f18,
    "S-19": f19, "S-20": f20, "S-21": f21, "S-22": f22, "S-23": f23,
}  # fmt: skip


# =============================================================================================
# Palo Alto
# =============================================================================================

P_USERS = ("mgt-config", "users")
P_RULES = ("rulebase", "security", "rules")
P_SYSTEM = ("deviceconfig", "system")
P_MGMT = ("deviceconfig", "setting", "management")


def _p_users(c: FlatConfig) -> list[str]:
    return sorted({r.tokens[2] for r in c.find(*P_USERS) if len(r.tokens) > 2})


def _p_rules(c: FlatConfig) -> dict[str, dict[str, list[str]]]:
    rules: dict[str, dict[str, list[str]]] = {}
    for row in c.find(*P_RULES):
        rest = row.tokens[3:]
        if not rest:
            continue
        rule = rules.setdefault(rest[0], {})
        if len(rest) >= 3:
            rule.setdefault(rest[1], []).append(" ".join(rest[2:]))
        elif len(rest) == 2:
            rule.setdefault(rest[1], [])
    return rules


def _p_allow(rule: dict[str, list[str]]) -> bool:
    return rule.get("action", ["allow"])[0] == "allow" and rule.get("disabled") != ["yes"]


def p01(c: FlatConfig, _: ParsedLog) -> Judgement:
    users = _p_users(c)
    ev = c.evidence(P_USERS, limit=12)
    if not users:
        return _manual("관리자 계정 설정(mgt-config users)이 없습니다", ev)
    defaults = sorted(set(users) & DEFAULT_ADMINS)
    if defaults:
        return vulnerable(f"기본 관리자 계정({', '.join(defaults)})을 그대로 사용합니다", ev)
    return good("기본 관리자 계정(admin)을 다른 이름으로 바꿔 사용합니다", ev)


def p02(c: FlatConfig, _: ParsedLog) -> Judgement:
    path = ("mgt-config", "password-complexity")
    ev = c.evidence(path)
    if c.first(*path, "enabled") != "yes":
        return vulnerable("관리자 비밀번호 복잡성(password-complexity)이 꺼져 있습니다", ev)
    length = _int(c.first(*path, "minimum-length")) or 0
    classes = sum(
        1
        for key in (
            "minimum-uppercase-letters",
            "minimum-lowercase-letters",
            "minimum-numeric-letters",
            "minimum-special-characters",
        )
        if (_int(c.first(*path, key)) or 0) > 0
    )
    if length < MIN_PASSWORD_LENGTH or classes < 3:
        return vulnerable(
            f"비밀번호 정책이 약합니다(최소 {length}자, 문자 종류 {classes}개 요구 — "
            "8자 이상·3종류 이상 권고)",
            ev,
        )
    return good(f"비밀번호 정책 적용(최소 {length}자, 문자 종류 {classes}개 이상)", ev)


def p03(c: FlatConfig, _: ParsedLog) -> Judgement:
    admins = {
        user: bool(c.find(*P_USERS, user, "permissions", "role-based", "superuser"))
        for user in _p_users(c)
    }
    return _privilege_check(admins, c.evidence(P_USERS, limit=12))


def p04(c: FlatConfig, _: ParsedLog) -> Judgement:
    users = _p_users(c)
    return _manual(
        f"관리자 계정 {len(users)}개({', '.join(users[:8])}) — 퇴직·휴면·공용 계정이 없는지 확인",
        c.evidence(P_USERS, limit=12),
    )


def p05(c: FlatConfig, _: ParsedLog) -> Judgement:
    lockout = (*P_MGMT, "admin-lockout")
    ev = c.evidence(lockout, ("shared", "authentication-profile"))
    attempts = [
        _int(v)
        for v in c.values(*lockout, "failed-attempts")
        + [
            r.tokens[-1]
            for r in c.find("shared", "authentication-profile")
            if "failed-attempts" in r.tokens
        ]
    ]
    valid = [a for a in attempts if a]
    if valid and all(a <= MAX_LOCKOUT for a in valid):
        return good(f"로그인 실패 임계값 {max(valid)}회", ev)
    if valid:
        return vulnerable(f"로그인 실패 임계값이 {max(valid)}회입니다(5회 이하 권고)", ev)
    return vulnerable("관리자 로그인 실패 잠금(failed-attempts)이 설정되지 않았습니다", ev)


def p06(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*P_SYSTEM, "permitted-ip"))
    permitted = c.values(*P_SYSTEM, "permitted-ip")
    if permitted and not any(p in ("0.0.0.0/0", "any") for p in permitted):
        return good(f"관리 접속 허용 IP 지정: {', '.join(permitted[:6])}", ev)
    return vulnerable("관리 인터페이스 접속 허용 IP(permitted-ip)가 지정되지 않았습니다", ev)


def p07(c: FlatConfig, _: ParsedLog) -> Judgement:
    service = (*P_SYSTEM, "service")
    profiles = c.entries("network", "profiles", "interface-management-profile")
    plain = []
    if c.first(*service, "disable-telnet") == "no":
        plain.append("관리 포트 telnet")
    if c.first(*service, "disable-http") == "no":
        plain.append("관리 포트 http")
    for name, values in profiles.items():
        for proto in ("telnet", "http"):
            if values.get(proto) == ["yes"]:
                plain.append(f"인터페이스 프로필 {name}({proto})")
    ev = c.evidence(service, ("network", "profiles", "interface-management-profile"))
    if plain:
        return vulnerable(f"평문 관리 접속 허용: {', '.join(plain)}", ev)
    return good("관리 접속은 HTTPS·SSH 만 허용합니다", ev)


def p08(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*P_MGMT, "idle-timeout"))
    minutes = _int(c.first(*P_MGMT, "idle-timeout"))
    if minutes is None:
        return vulnerable("관리자 유휴 시간이 기본값(60분)입니다(10분 이하 권고)", ev)
    if 0 < minutes <= MAX_IDLE_MINUTES:
        return good(f"관리자 유휴 시간 {minutes}분", ev)
    return vulnerable(f"관리자 유휴 시간이 {minutes}분입니다(10분 이하 권고)", ev)


def p09(_c: FlatConfig, log: ParsedLog) -> Judgement:
    return _manual(
        f"{_version(log)} — Palo Alto 보안 권고·권장 릴리스와 비교해 패치 여부 확인",
        f"PRODUCT_VERSION={_version(log)}",
    )


def p10(c: FlatConfig, _: ParsedLog) -> Judgement:
    rules = _p_rules(c)
    no_log = [name for name, r in rules.items() if _p_allow(r) and r.get("log-end") == ["no"]]
    ev = c.evidence(
        *[(*P_RULES, name, "log-end") for name in no_log[:6]], ("shared", "log-settings")
    )
    if no_log:
        return vulnerable(f"세션 종료 로그를 남기지 않는 허용 규칙: {', '.join(no_log[:8])}", ev)
    return good("허용 규칙의 트래픽 로그(세션 종료 시)를 기록합니다", ev)


def _p_remote_log(c: FlatConfig) -> list[str]:
    targets = []
    if c.find("shared", "log-settings", "syslog"):
        targets.append("syslog")
    if c.find(*P_SYSTEM, "panorama-server") or c.find("deviceconfig", "system", "panorama"):
        targets.append("Panorama")
    return targets


def p11(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("shared", "log-settings"), (*P_MGMT, "quota-settings"), limit=12)
    if _p_remote_log(c):
        return _manual("원격 로그 서버로 전송 중 — 그 서버에서 3개월 이상 보관하는지 확인", ev)
    days = [_int(r.tokens[-1]) for r in c.find(*P_MGMT, "quota-settings") if "max-days" in r.tokens]
    if days and all(d is not None and d >= MIN_LOG_DAYS for d in days):
        return good("장비 로그 보관 기간 3개월 이상", ev)
    return vulnerable("원격 로그 전송·보관 기간 설정이 없어 3개월 보관을 보장하지 못합니다", ev)


def p12(c: FlatConfig, _: ParsedLog) -> Judgement:
    return _manual(
        "설정 파일 정기 백업(예약 내보내기·Panorama) 여부를 확인",
        c.evidence(("deviceconfig", "system", "panorama-server")),
    )


def p13(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(("shared", "log-settings"), limit=12)
    targets = _p_remote_log(c)
    if targets:
        return good(f"원격 로그 서버 전송 사용({', '.join(targets)})", ev)
    return vulnerable("원격 로그 서버(syslog·Panorama) 전송이 설정되지 않았습니다", ev)


def p14(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence((*P_SYSTEM, "ntp-servers"))
    if c.find(*P_SYSTEM, "ntp-servers"):
        return good("NTP 서버 연동", ev)
    return vulnerable("NTP 서버가 설정되지 않았습니다", ev)


P_MATCH = ("from", "to", "source", "destination", "application", "service", "action")


def p15(c: FlatConfig, _: ParsedLog) -> Judgement:
    rules = _p_rules(c)
    disabled = [name for name, r in rules.items() if r.get("disabled") == ["yes"]]
    dups = _duplicates(rules, P_MATCH)
    ev = c.evidence(
        *[(*P_RULES, name) for name in (disabled + [d.split("=")[1] for d in dups])[:3]]
    )
    if disabled or dups:
        parts = []
        if disabled:
            parts.append(f"사용 중지 규칙 {len(disabled)}개({', '.join(disabled[:6])})")
        if dups:
            parts.append(f"조건이 같은 중복 규칙 {len(dups)}쌍({', '.join(dups[:4])})")
        return vulnerable(" · ".join(parts) + " — 정리 필요", ev)
    return _manual(
        f"규칙 {len(rules)}개에 중지·중복 규칙은 없음 — 사용 횟수(hit count)로 미사용 규칙 확인", ev
    )


def p16(c: FlatConfig, _: ParsedLog) -> Judgement:
    nat = sorted(c.entries("rulebase", "nat", "rules"))
    return _manual(
        f"NAT 규칙 {len(nat)}개 — 외부 공개가 필요 없는 시스템에 공인 IP가 없는지 확인",
        c.evidence(("rulebase", "nat", "rules"), limit=12),
    )


def p17(c: FlatConfig, _: ParsedLog) -> Judgement:
    zones = sorted(c.entries("zone"))
    dmz = [z for z in zones if "dmz" in z.lower()]
    ev = c.evidence(*[("zone", z) for z in dmz[:3]])
    if dmz:
        return good(f"DMZ 영역 구성: {', '.join(dmz)}", ev)
    return _manual(
        f"DMZ 영역이 없습니다(영역: {', '.join(zones[:6])}) — 공개 서버가 별도 망에 있는지 확인", ev
    )


def p18(c: FlatConfig, _: ParsedLog) -> Judgement:
    broad = [
        name
        for name, r in _p_rules(c).items()
        if _p_allow(r)
        and all(_any(r.get(k, [])) for k in ("source", "destination", "application"))
        and _any(r.get("service", []))
    ]
    ev = c.evidence(*[(*P_RULES, name) for name in broad[:2]])
    if broad:
        return vulnerable(
            f"출발지·목적지·응용·서비스가 모두 any 인 허용 규칙: {', '.join(broad)}", ev
        )
    return good("모든 허용 규칙이 대상을 제한합니다(기본 규칙은 영역 간 차단)", ev)


def p19(c: FlatConfig, _: ParsedLog) -> Judgement:
    return _manual(
        "이상징후 탐지 모니터링(경보·관제) 수행 여부 확인", c.evidence(("shared", "log-settings"))
    )


def p20(c: FlatConfig, _: ParsedLog) -> Judgement:
    return _manual(
        "장비 사용량(CPU·메모리·세션) 정기 검토 여부 확인", c.evidence((*P_SYSTEM, "snmp-setting"))
    )


P_SNMP = (*P_SYSTEM, "snmp-setting")


def p21(c: FlatConfig, _: ParsedLog) -> Judgement:
    ev = c.evidence(P_SNMP, limit=8)
    if not c.find(*P_SNMP, "access-setting"):
        return good("SNMP 서비스를 쓰지 않습니다", ev)
    return good(
        "SNMP 를 사용 중입니다(NMS 연동이 없으면 비활성화). Community 는 S-22 에서 점검", ev
    )


def p22(c: FlatConfig, _: ParsedLog) -> Judgement:
    rows = [r for r in c.find(*P_SNMP) if any(t.endswith("community-string") for t in r.tokens)]
    ev = c.evidence(P_SNMP, limit=8)
    if not rows:
        return good("SNMP Community 를 쓰지 않습니다(또는 SNMPv3)", ev)
    weak = [r for r in rows if _weak_community(r.line)]
    if weak:
        return vulnerable(
            f"기본값이거나 복잡성 기준(3종류 이상·8자 이상)에 맞지 않는 Community {len(weak)}개", ev
        )
    return good("SNMP Community 가 복잡성 기준을 충족합니다", ev)


def p23(c: FlatConfig, _: ParsedLog) -> Judgement:
    protected = [
        name
        for name, r in _p_rules(c).items()
        if _p_allow(r) and any(k.startswith("profile-setting") for k in r)
    ]
    zone_protection = [r.tokens[1] for r in c.find("zone") if "zone-protection-profile" in r.tokens]
    ev = c.evidence(
        *[(*P_RULES, name, "profile-setting") for name in protected[:4]],
        *[("zone", z, "network", "zone-protection-profile") for z in zone_protection[:3]],
    )
    if protected or zone_protection:
        parts = []
        if protected:
            parts.append(f"보안 프로필 적용 규칙 {len(protected)}개")
        if zone_protection:
            parts.append(f"영역 보호 프로필 {len(zone_protection)}개 영역")
        return good("유해 트래픽 탐지·차단: " + ", ".join(parts), ev)
    return vulnerable("보안 프로필(취약점·백신·스파이웨어)이나 영역 보호가 적용되지 않았습니다", ev)


_PALO: dict[str, Judge] = {
    "S-01": p01, "S-02": p02, "S-03": p03, "S-04": p04, "S-05": p05, "S-06": p06,
    "S-07": p07, "S-08": p08, "S-09": p09, "S-10": p10, "S-11": p11, "S-12": p12,
    "S-13": p13, "S-14": p14, "S-15": p15, "S-16": p16, "S-17": p17, "S-18": p18,
    "S-19": p19, "S-20": p20, "S-21": p21, "S-22": p22, "S-23": p23,
}  # fmt: skip


def _rule(judge: Judge) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(_section: Section, log: ParsedLog) -> Judgement:
        result = judge(_config(log), log)
        return (
            result
            if result.evidence is not None
            else Judgement(result.status, result.reason, "(관련 설정 없음)")
        )

    return wrapper


FORTIGATE_RULES: list[Rule] = [Rule(code, CONFIG, _rule(j)) for code, j in _FORTI.items()]
PALOALTO_RULES: list[Rule] = [Rule(code, CONFIG, _rule(j)) for code, j in _PALO.items()]
