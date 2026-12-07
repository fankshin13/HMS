"""KISA 2026 상세가이드 클라우드(CA-01~CA-19) Azure 판정 규칙.

kisa_check_azure.sh 가 Azure CLI·Microsoft Graph 조회 결과를 항목별 'KEY=값' 줄로 정리해 남긴다.
- 구독 1개 단위로 점검한다. 계정(사용자)은 그 구독에 역할이 할당된 Entra ID 사용자만 본다.
- 구독 조회가 실패하면 'ERROR=<조회> CODE=<오류 코드>' 줄이 남고 그 항목은 담당자 확인으로 둔다.
- Entra ID 로그인 기록·조건부 액세스처럼 추가 권한이 필요한 보조 조회는
  실패하면 'UNAVAILABLE=' 로 남고,
  Microsoft Defender for Cloud 권고 등 다른 근거로 판정한다.
"""

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_cloud_common import Judge, checked, exposed_ports
from modules.compliance.kisa_cloud_common import int_value as _int
from modules.compliance.kisa_cloud_common import names as _names
from modules.compliance.kisa_cloud_common import rows as _rows
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

IDLE_LIMIT_DAYS = 90
# Microsoft 권고: 구독 소유자는 3명 이하
MAX_OWNERS = 3
MAX_LOCKOUT_THRESHOLD = 10
MIN_LOG_RETENTION_DAYS = 365
WEAK_TLS = ("1_0", "1.0", "1_1", "1.1", "20150501", "20170401")
MODERN_APPGW = ("TLSv1_2", "TLSv1_3", "20170401S", "20220101")


def _guest(name: str) -> bool:
    return "#EXT#" in name.upper()


def _assessments(section: Section, *words: str) -> tuple[list[str], list[str]]:
    """Defender for Cloud 권고 중 단어가 들어간 것의 (Unhealthy, Healthy) 이름."""
    bad: list[str] = []
    ok: list[str] = []
    for row in _rows(section, "ASSESSMENT"):
        name = row["ASSESSMENT"]
        if not any(w in name.lower() for w in words):
            continue
        label = name.replace("_", " ")
        if row.get("STATUS") == "Unhealthy":
            bad.append(label)
        elif row.get("STATUS") == "Healthy":
            ok.append(label)
    return bad, ok


# --- 1. 계정 관리 -------------------------------------------------------------------------


def _ca01(section: Section, _log: ParsedLog) -> Judgement:
    users = _rows(section, "USER")
    limit = _int(next(iter(section.values("IDLE_LIMIT")), None)) or IDLE_LIMIT_DAYS
    problems: list[str] = []
    stale = [
        f"{u['USER']}({u['IDLE_DAYS']}일)"
        for u in users
        if u.get("ENABLED") == "true" and (_int(u.get("IDLE_DAYS")) or 0) > limit
    ]
    if stale:
        problems.append(f"{limit}일 넘게 로그인하지 않은 역할 보유 계정: {_names(stale)}")
    bad, _ = _assessments(section, "guest", "blocked", "deprecated")
    if bad:
        problems.append(f"Defender for Cloud 권고 미이행: {_names(bad, 3)}")
    if problems:
        return vulnerable("; ".join(problems) + " (삭제 또는 역할 회수 필요)")
    if not users:
        return good("구독에 역할이 직접 할당된 사용자가 없습니다(그룹 구성원은 Entra ID 에서 확인)")
    unknown = [u["USER"] for u in users if _int(u.get("IDLE_DAYS")) is None]
    if unknown:
        return vulnerable(
            f"로그인 기록을 조회하지 못한 계정: {_names(unknown)} "
            f"(Entra ID 전역 읽기 권한자로 다시 점검하거나 로그인 기록 확인) {MANUAL}"
        )
    return good(
        f"역할이 있는 사용자 {len(users)}명 모두 최근 {limit}일 안에 로그인"
        "(퇴사자 계정 여부는 인사 정보와 대조)"
    )


def _ca02(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    owners = [
        r["USER"]
        for r in _rows(section, "RBAC_ROLE")
        if r["RBAC_ROLE"] == "Owner"
        and "USER" in r
        and r.get("SCOPE") in {"subscription", "managementGroup"}
    ]
    if len(owners) > MAX_OWNERS:
        problems.append(
            f"구독 소유자(Owner) 사용자 {len(owners)}명(권고 {MAX_OWNERS}명 이하): {_names(owners)}"
        )
    guests = [
        f"{r['USER']}({r['RBAC_ROLE']})"
        for r in _rows(section, "RBAC_ROLE")
        if _guest(r.get("USER", ""))
    ]
    if guests:
        problems.append(f"외부(게스트) 계정에 관리 역할: {_names(guests)}")
    custom = section.values("CUSTOM_ROLE_ALL_ACTIONS")
    if custom:
        problems.append(f"모든 작업('*')을 허용하는 사용자 지정 역할: {_names(custom)}")
    if problems:
        return vulnerable("; ".join(problems))
    return good(
        f"구독 소유자 사용자 {len(owners)}명, 게스트 관리자·전체 허용 사용자 지정 역할 없음"
        "(1인 1계정 여부는 담당자 확인)"
    )


def _ca03(section: Section, _log: ParsedLog) -> Judgement:
    bad, ok = _assessments(section, "mfa", "multi-factor")
    if bad:
        return vulnerable(f"MFA 관련 Defender for Cloud 권고 미이행: {_names(bad, 3)}")
    defaults = next(iter(section.values("SECURITY_DEFAULTS")), "unknown")
    policies = _int(next(iter(section.values("CA_MFA_POLICIES")), None))
    enforced: list[str] = []
    if defaults == "true":
        enforced.append("보안 기본값 사용")
    if policies:
        enforced.append(f"MFA 요구 조건부 액세스 정책 {policies}개")
    if ok:
        enforced.append("MFA 권고 이행")
    if enforced:
        return good(", ".join(enforced))
    if defaults == "unknown" and policies is None:
        return vulnerable(
            "MFA 적용 근거를 조회하지 못했습니다(Defender 권고 없음, Entra ID 정책 조회 권한 없음) "
            f"{MANUAL}"
        )
    return vulnerable("보안 기본값이 꺼져 있고 MFA 를 요구하는 조건부 액세스 정책이 없습니다")


def _ca04(section: Section, _log: ParsedLog) -> Judgement:
    raw = next(iter(section.values("LOCKOUT_THRESHOLD")), "default_10")
    threshold = 10 if raw == "default_10" else _int(raw)
    complexity = "Entra ID 비밀번호 정책은 8자 이상·4종 중 3종 조합으로 고정"
    if threshold is None:
        return vulnerable(f"{complexity}이나 스마트 잠금 임계값을 해석하지 못했습니다({raw})")
    if threshold > MAX_LOCKOUT_THRESHOLD:
        return vulnerable(
            f"{complexity}, 스마트 잠금 임계값 {threshold}회({MAX_LOCKOUT_THRESHOLD}회 이하 권장)"
        )
    note = "(기본값)" if raw == "default_10" else ""
    return good(
        f"{complexity}, 스마트 잠금 {threshold}회{note}"
        "(온프레미스 동기화 계정은 AD 비밀번호 정책을 함께 확인)"
    )


# --- 2. 권한 관리 -------------------------------------------------------------------------


def _role_scope(subject: str) -> Judge:
    def judge(section: Section, _log: ParsedLog) -> Judgement:
        roles = _rows(section, "RBAC_ROLE")
        direct = [f"{r['USER']}({r['RBAC_ROLE'].replace('_', ' ')})" for r in roles if "USER" in r]
        if direct:
            return vulnerable(
                f"{subject} 관리 역할을 사용자에게 직접 할당: {_names(direct)} "
                "(관리자 그룹에만 할당)"
            )
        via = [f"그룹 {r['GROUP']}" for r in roles if "GROUP" in r] + [
            f"서비스 주체 {r['PRINCIPAL']}" for r in roles if "PRINCIPAL" in r
        ]
        if via:
            return good(
                f"{subject} 관리 역할은 {_names(sorted(set(via)))} 에만 할당(구성원은 담당자 확인)"
            )
        return good(f"{subject} 관리 역할(기여자 포함)이 할당된 대상이 없습니다(소유자는 CA-02)")

    return judge


# --- 3. 가상 리소스 관리 -------------------------------------------------------------------


def _vnets(section: Section) -> list[dict[str, str]]:
    return [v for v in _rows(section, "VNET") if (_int(v.get("VMS")) or 0) > 0]


def _ca07(section: Section, _log: ParsedLog) -> Judgement:
    vnets = _vnets(section)
    if not vnets:
        return na("VM 이 있는 가상 네트워크(VNet)가 없습니다")
    flat = [v["VNET"] for v in vnets if (_int(v.get("PRIVATE_SUBNETS")) or 0) == 0]
    if flat:
        return vulnerable(
            f"모든 서브넷에 공인 IP 리소스가 있어 내부 서브넷이 없는 VNet: {_names(flat)}"
        )
    return good(f"VM 이 있는 VNet {len(vnets)}개 모두 공인 IP 가 없는 내부 서브넷을 분리")


def _ca08(section: Section, _log: ParsedLog) -> Judgement:
    vms = _rows(section, "VM")
    servers = _rows(section, "DB_SERVER")
    if not vms and not servers:
        return na("VM 과 데이터베이스 서버가 없습니다")
    hosts = [f"{v['VM']}(공인 IP)" for v in vms if v.get("PUBLIC_IP") == "yes"]
    exposed = [
        f"{s['DB_SERVER']}(공용 액세스·방화벽 허용 {s.get('FIREWALL_RULES')}개)"
        for s in servers
        if s.get("PUBLIC_ACCESS") == "Enabled" and (_int(s.get("FIREWALL_RULES")) or 0) > 0
    ]
    databases = len(exposed)
    exposed += hosts
    if exposed:
        return vulnerable(
            f"공인 IP·인터넷 공개 리소스(공개 DB {databases}개·공인 IP 서버 {len(hosts)}대): "
            f"{_names(exposed)} "
            "(Bastion·Private Endpoint 사용, 불가피하면 예외 승인)"
        )
    return good(f"VM {len(vms)}대·DB 서버 {len(servers)}개 모두 공인 IP·인터넷 허용 규칙 없음")


def _port_ranges(text: str) -> list[tuple[int, int]] | None:
    """'22', '80,443', '3000-4000', '*' → 구간 목록. '*' 은 None(전체)."""
    ranges: list[tuple[int, int]] = []
    for part in text.split(","):
        part = part.strip()
        if part in {"*", ""}:
            return None
        low, _, high = part.partition("-")
        start, end = _int(low), _int(high or low)
        if start is not None and end is not None:
            ranges.append((start, end))
    return ranges


def _ca09(section: Section, _log: ParsedLog) -> Judgement:
    rules = _rows(section, "NSG")
    if not rules:
        return good("인터넷 전체를 허용하는 NSG 인바운드 규칙이 없습니다")
    risky: list[str] = []
    for r in rules:
        proto = r.get("PROTO", "*")
        if proto not in {"*", "tcp", "udp"}:
            continue
        ranges = _port_ranges(r.get("PORTS", "*"))
        label = f"{r['NSG']} {proto} {r.get('PORTS')}"
        if ranges is None:
            risky.append(f"{label}(전체 포트)")
            continue
        hit = sorted({name for a, b in ranges for name in exposed_ports(a, b)})
        if hit:
            risky.append(f"{label}({'·'.join(hit)})")
    if risky:
        return vulnerable(f"인터넷 전체에 열린 관리·DB 포트·넓은 포트 범위: {_names(risky)}")
    opened = [f"{r['NSG']} {r.get('PROTO')} {r.get('PORTS')}" for r in rules]
    return good(
        f"인터넷 전체에 열린 규칙은 서비스 포트만({_names(opened)})"
        " — 정책 주기적 검토 기록은 담당자 확인"
    )


def _ca10(section: Section, _log: ParsedLog) -> Judgement:
    accounts = _rows(section, "STORAGE")
    if not accounts:
        return na("스토리지 계정이 없습니다")
    public = [
        a["STORAGE"] + ("(설정 없음: 예전 기본값 허용)" if a.get("BLOB_PUBLIC") == "null" else "")
        for a in accounts
        if a.get("BLOB_PUBLIC") in {"true", "null"}
    ]
    if public:
        return vulnerable(f"Blob 익명(퍼블릭) 액세스를 허용하는 스토리지 계정: {_names(public)}")
    open_net = [a["STORAGE"] for a in accounts if a.get("DEFAULT_ACTION") == "Allow"]
    advice = (
        f", 모든 네트워크 허용 계정 {_names(open_net)} — 방화벽·Private Endpoint 권장"
        if open_net
        else ""
    )
    return good(f"스토리지 계정 {len(accounts)}개 모두 Blob 익명 액세스 차단{advice}")


# --- 4. 운영 관리 -------------------------------------------------------------------------


def _ca11(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _rows(section, "DB")
    if not dbs:
        return na("Azure SQL·MySQL·PostgreSQL 데이터베이스가 없습니다")
    plain = [d["DB"] for d in dbs if d.get("ENCRYPTED") == "false"]
    if plain:
        return vulnerable(f"투명한 데이터 암호화(TDE)가 꺼진 DB: {_names(plain)}")
    unknown = [d["DB"] for d in dbs if d.get("ENCRYPTED") == "unknown"]
    if unknown:
        return vulnerable(f"암호화 상태를 조회하지 못한 DB: {_names(unknown)} {MANUAL}")
    return good(f"DB {len(dbs)}개 모두 저장 데이터 암호화 적용(유연한 서버는 플랫폼 기본 암호화)")


def _weak_tls(value: str) -> bool:
    return any(marker in value for marker in WEAK_TLS) and not any(
        marker in value for marker in MODERN_APPGW
    )


def _ca12(section: Section, _log: ParsedLog) -> Judgement:
    resources = _rows(section, "RESOURCE")
    if not resources:
        return na(
            "스토리지·웹 앱·SQL·Application Gateway 가 없습니다(VM 간 통신 암호화는 담당자 확인)"
        )
    weak: list[str] = []
    for r in resources:
        name, kind, tls = r["RESOURCE"], r.get("TYPE", ""), r.get("MIN_TLS", "-")
        if kind in {"storage", "webapp"} and r.get("HTTPS_ONLY") != "true":
            weak.append(f"{name} HTTP 허용")
        if (
            kind == "appgw"
            and (_int(r.get("HTTP_LISTENERS")) or 0) > 0
            and (_int(r.get("REDIRECTS")) or 0) == 0
        ):
            weak.append(f"{name} HTTP 리스너(HTTPS 전환 없음)")
        if _weak_tls(tls) or (kind == "storage" and tls == "-"):
            weak.append(f"{name} 최소 TLS {tls}")
    if weak:
        return vulnerable(f"암호화되지 않았거나 TLS 1.0·1.1 을 허용하는 리소스: {_names(weak)}")
    return good(f"리소스 {len(resources)}개 모두 HTTPS 전용·TLS 1.2 이상")


def _ca13(section: Section, _log: ParsedLog) -> Judgement:
    exports = [
        e["ACTIVITY_LOG_EXPORT"]
        for e in _rows(section, "ACTIVITY_LOG_EXPORT")
        if (_int(e.get("ENABLED_CATEGORIES")) or 0) > 0
    ]
    if exports:
        return good(
            f"구독 활동 로그를 진단 설정으로 내보냄: {_names(exports)}"
            "(Entra ID 로그인 로그 내보내기는 담당자 확인)"
        )
    return vulnerable("구독 활동 로그 진단 설정이 없습니다(활동 로그는 90일만 보관)")


def _ca14(section: Section, _log: ParsedLog) -> Judgement:
    vnets = _vnets(section)
    if not vnets:
        return na("VM 이 있는 가상 네트워크(VNet)가 없습니다")
    missing = [v["VNET"] for v in vnets if v.get("FLOW_LOG") != "yes"]
    if missing:
        return vulnerable(
            f"흐름 로그(VNet·NSG flow log)가 없는 VNet(VM 운영 중): {_names(missing)}"
        )
    return good(f"VM 이 있는 VNet {len(vnets)}개 모두 흐름 로그 설정")


def _ca15(section: Section, _log: ParsedLog) -> Judgement:
    servers = _rows(section, "DB_SERVER")
    if not servers:
        return na("데이터베이스 서버가 없습니다")
    silent: list[str] = []
    for s in servers:
        audit = s.get("AUDIT", "-").lower()
        diag = (_int(s.get("DIAG_LOGS")) or 0) > 0
        logged = audit == "enabled" if s.get("KIND") == "sql" else audit in {"on"} or diag
        if not logged:
            silent.append(s["DB_SERVER"])
    if silent:
        return vulnerable(f"감사·진단 로그를 남기지 않는 DB 서버: {_names(silent)}")
    return good(f"DB 서버 {len(servers)}개 모두 감사 또는 진단 로그 설정")


def _ca16(section: Section, _log: ParsedLog) -> Judgement:
    accounts = _rows(section, "STORAGE")
    if not accounts:
        return na("스토리지 계정이 없습니다")
    targets = {a.get("TARGET") for a in accounts}
    missing = [
        a["STORAGE"] for a in accounts if a.get("BLOB_LOGS") != "on" and a["STORAGE"] not in targets
    ]
    if missing:
        return vulnerable(f"Blob 서비스 진단 로그가 없는 스토리지 계정: {_names(missing)}")
    return good(f"스토리지 계정 {len(accounts)}개 모두 Blob 로그 설정(로그 저장 계정 제외)")


def _ca17(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    if not _rows(section, "ACTIVITY_LOG_EXPORT"):
        problems.append("활동 로그를 장기 보관할 내보내기 설정이 없음(기본 90일)")
    short = [
        f"{w['WORKSPACE']}({w.get('RETENTION_DAYS')}일)"
        for w in _rows(section, "WORKSPACE")
        if (_int(w.get("RETENTION_DAYS")) or 0) < MIN_LOG_RETENTION_DAYS
    ]
    if short:
        problems.append(
            f"보관 기간 {MIN_LOG_RETENTION_DAYS}일 미만 Log Analytics 작업 영역: {_names(short)}"
        )
    if problems:
        return vulnerable("; ".join(problems))
    return good(
        f"활동 로그를 내보내고 Log Analytics 작업 영역 모두 {MIN_LOG_RETENTION_DAYS}일 이상 보관"
        "(스토리지 보관 시 수명 주기 정책은 담당자 확인)"
    )


def _ca18(section: Section, _log: ParsedLog) -> Judgement:
    vms = _rows(section, "VM")
    dbs = _rows(section, "DB")
    if not vms and not dbs:
        return na("백업 대상 VM·데이터베이스가 없습니다")
    missing = [f"{v['VM']}(VM 백업 없음)" for v in vms if v.get("BACKUP") != "yes"]
    missing += [
        f"{d['DB']}(백업 보존 0일)"
        for d in dbs
        if d.get("BACKUP") != "automatic" and (_int(d.get("BACKUP_RETENTION")) or 0) < 1
    ]
    if missing:
        return vulnerable(f"백업이 설정되지 않은 리소스: {_names(missing)}")
    return good(
        f"VM {len(vms)}대는 Recovery Services 자격 증명 모음으로 백업, DB 는 자동 백업"
        "(백업 주기·보존 기간은 기관 정책과 대조)"
    )


def _ca19(section: Section, _log: ParsedLog) -> Judgement:
    plans = {p["DEFENDER"]: p.get("TIER", "") for p in _rows(section, "DEFENDER")}
    counts = next(iter(_rows(section, "RESOURCES")), {})
    required = {
        "VirtualMachines": "VMS",
        "SqlServers": "SQL",
        "OpenSourceRelationalDatabases": "OSSDB",
        "StorageAccounts": "STORAGE",
    }
    problems: list[str] = []
    off = [
        plan
        for plan, key in required.items()
        if (_int(counts.get(key)) or 0) > 0 and plans.get(plan) != "Standard"
    ]
    if off:
        problems.append(f"리소스가 있는데 Defender for Cloud 플랜이 꺼짐: {_names(off)}")
    if not any(tier == "Standard" for tier in plans.values()) and not off:
        problems.append("켜진 Defender for Cloud 플랜이 없음")
    contacts = _int(next(iter(section.values("SECURITY_CONTACTS")), None)) or 0
    alerts = sum(
        _int(next(iter(section.values(key)), None)) or 0
        for key in ("ACTIVITY_ALERTS", "METRIC_ALERTS")
    )
    if contacts == 0 and alerts == 0:
        problems.append("보안 경고 알림 연락처·경고 규칙이 없음")
    if problems:
        return vulnerable("; ".join(problems))
    on = [plan for plan, tier in plans.items() if tier == "Standard"]
    return good(
        f"Defender for Cloud 플랜 {_names(on)}, 알림 연락처 {contacts}개·경고 규칙 {alerts}개"
    )


_JUDGES: dict[str, Judge] = {
    "CA-01": _ca01,
    "CA-02": _ca02,
    "CA-03": _ca03,
    "CA-04": _ca04,
    "CA-05": _role_scope("가상 머신"),
    "CA-06": _role_scope("네트워크"),
    "CA-07": _ca07,
    "CA-08": _ca08,
    "CA-09": _ca09,
    "CA-10": _ca10,
    "CA-11": _ca11,
    "CA-12": _ca12,
    "CA-13": _ca13,
    "CA-14": _ca14,
    "CA-15": _ca15,
    "CA-16": _ca16,
    "CA-17": _ca17,
    "CA-18": _ca18,
    "CA-19": _ca19,
}

AZURE_RULES: list[Rule] = [
    Rule(code, code, checked(judge, "구독 Reader·Security Reader"))
    for code, judge in _JUDGES.items()
]
