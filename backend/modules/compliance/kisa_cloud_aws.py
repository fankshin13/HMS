"""KISA 2026 상세가이드 클라우드(CA-01~CA-19) AWS 판정 규칙.

kisa_check_aws.sh 가 AWS CLI 조회 결과를 항목별 'KEY=값' 줄로 정리해 남긴다.
- 계정 1개 단위로 점검하고, 리전 자원은 활성화된 모든 리전(또는 지정한 리전)을 모은다.
- 조회 권한이 없거나 API 가 실패하면 'ERROR=<조회> CODE=<오류 코드> OP=<API>' 줄이 남는다.
  이때는 근거가 모자라므로 취약으로 두고 담당자 확인(판정 변경)으로 확정한다.
- 퇴사자 계정·접근 정책 주기적 검토처럼 설정만으로 알 수 없는 부분은 사유에 확인할 점을 함께 적는다.
"""

from collections.abc import Callable

from modules.compliance.judgement import Judgement, Rule, good, kv, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

IDLE_LIMIT_DAYS = 90
ROOT_RECENT_LOGIN_DAYS = 30
MIN_LOG_RETENTION_DAYS = 365
# 인터넷 전체에 열려 있으면 안 되는 원격 관리·파일 공유·DB·캐시 포트
SENSITIVE_PORTS = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    69: "TFTP",
    135: "RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    161: "SNMP",
    389: "LDAP",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
# TLS 1.2 이상만 허용하는 ELB 보안 정책 이름에 들어가는 표시
MODERN_TLS_MARKERS = ("TLS13", "TLS-1-2", "FS-1-2")
Rows = list[dict[str, str]]


def _rows(section: Section, first_key: str) -> Rows:
    return [kv(line) for line in section.lines if line.startswith(f"{first_key}=")]


def _int(value: str | None) -> int | None:
    try:
        return int(value or "")
    except ValueError:
        return None


def _true(value: str | None) -> bool:
    return (value or "").lower() == "true"


def _names(items: list[str], limit: int = 5) -> str:
    shown = ", ".join(items[:limit])
    return shown if len(items) <= limit else f"{shown} 외 {len(items) - limit}개"


def _errors(section: Section) -> list[str]:
    found: list[str] = []
    for line in section.lines:
        if line.startswith("ERROR="):
            fields = kv(line)
            found.append(f"{fields.get('OP', '?')}({fields.get('CODE', '?')})")
    return found


def _checked(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    """조회 오류가 있으면 근거가 모자라므로 양호·해당없음으로 확정하지 않는다."""

    def wrapped(section: Section, log: ParsedLog) -> Judgement:
        result = judge(section, log)
        errors = _errors(section)
        if not errors:
            return result
        note = (
            f"일부 조회 실패: {_names(sorted(set(errors)))} — SecurityAudit 권한 확인 후 다시 점검"
        )
        if result.status == "vulnerable":
            return vulnerable(f"{result.reason} ({note})")
        return vulnerable(f"{note}. 수집된 범위의 결과: {result.reason} {MANUAL}")

    return wrapped


# --- 1. 계정 관리 -------------------------------------------------------------------------


def _ca01(section: Section, _log: ParsedLog) -> Judgement:
    users = _rows(section, "USER")
    limit = _int(next(iter(section.values("IDLE_LIMIT")), None)) or IDLE_LIMIT_DAYS
    if not users:
        return good(
            "IAM 사용자가 없습니다(IAM Identity Center·외부 IdP 계정을 쓰면 그쪽 계정 현황을 확인)"
        )
    stale: list[str] = []
    for u in users:
        name = u.get("USER", "?")
        idle = _int(u.get("IDLE_DAYS"))
        if _true(u.get("CONSOLE")) and idle is not None and idle > limit:
            stale.append(f"{name} 콘솔 {idle}일")
        for key in ("KEY_A", "KEY_B"):
            key_idle = _int(u.get(f"{key}_IDLE_DAYS"))
            if _true(u.get(key)) and key_idle is not None and key_idle > limit:
                stale.append(f"{name} 액세스 키 {key_idle}일")
    if stale:
        return vulnerable(
            f"{limit}일 넘게 쓰지 않은 활성 계정·키: {_names(stale)} (삭제 또는 비활성화 필요)"
        )
    return good(
        f"IAM 사용자 {len(users)}명 모두 최근 {limit}일 안에 사용"
        "(퇴사자 계정 여부는 인사 정보와 대조)"
    )


def _ca02(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    root = next(iter(_rows(section, "ROOT")), None)
    if root is not None:
        if _true(root.get("KEY_A")) or _true(root.get("KEY_B")):
            problems.append("root 계정 액세스 키 존재")
        last = _int(root.get("LAST_LOGIN_DAYS"))
        if last is not None and last <= ROOT_RECENT_LOGIN_DAYS:
            problems.append(f"root 계정 {last}일 전 콘솔 로그인(일상 운영 사용 금지)")
    holders = _rows(section, "POLICY")
    direct = [h["USER"] for h in holders if "USER" in h]
    if direct:
        problems.append(
            f"AdministratorAccess 를 사용자에게 직접 연결: {_names(direct)} (그룹·역할로 부여)"
        )
    if problems:
        return vulnerable("; ".join(problems))
    via = [f"그룹 {h['GROUP']}" for h in holders if "GROUP" in h] + [
        f"역할 {h['ROLE']}" for h in holders if "ROLE" in h
    ]
    granted = f"관리자 권한은 {_names(via)} 로만 부여" if via else "관리자 권한 연결 없음"
    return good(
        f"root 액세스 키 없음, 최근 {ROOT_RECENT_LOGIN_DAYS}일 root 로그인 없음, {granted}"
        "(1인 1계정 여부는 담당자 확인)"
    )


def _ca03(section: Section, _log: ParsedLog) -> Judgement:
    missing: list[str] = []
    root = next(iter(_rows(section, "ROOT")), None)
    if root is not None and not _true(root.get("MFA")):
        missing.append("root")
    console = [u for u in _rows(section, "USER") if _true(u.get("CONSOLE"))]
    missing += [u.get("USER", "?") for u in console if not _true(u.get("MFA"))]
    if missing:
        return vulnerable(f"MFA 미설정 계정: {_names(missing)}")
    return good(f"root 와 콘솔 로그인 사용자 {len(console)}명 모두 MFA 설정")


def _ca04(section: Section, _log: ParsedLog) -> Judgement:
    lockout = (
        "IAM 사용자 로그인 실패 잠금은 AWS 가 제공하지 않으므로(실패 반복 시 CAPTCHA) "
        "IAM Identity Center·외부 IdP 를 쓰면 그쪽 잠금 정책을 확인"
    )
    policy = next(iter(_rows(section, "PASSWORD_POLICY")), None)
    if policy is None:
        return vulnerable("비밀번호 정책 조회 결과가 없습니다")
    if policy.get("PASSWORD_POLICY") == "none":
        return vulnerable(f"IAM 비밀번호 정책이 없습니다(AWS 기본값은 8자 이상만 요구). {lockout}")
    length = _int(policy.get("MIN_LENGTH")) or 0
    letters = _true(policy.get("UPPER")) or _true(policy.get("LOWER"))
    classes = sum([letters, _true(policy.get("NUMBERS")), _true(policy.get("SYMBOLS"))])
    summary = f"최소 {length}자, 문자 종류 {classes}가지(영문·숫자·특수문자 중)"
    if (classes >= 3 and length >= 8) or (classes >= 2 and length >= 10):
        return good(f"{summary}로 복잡성 기준 충족. {lockout}")
    return vulnerable(f"{summary}: 2종류 10자 이상 또는 3종류 8자 이상이 필요합니다. {lockout}")


# --- 2. 권한 관리 -------------------------------------------------------------------------


def _policy_scope(subject: str) -> Callable[[Section, ParsedLog], Judgement]:
    def judge(section: Section, _log: ParsedLog) -> Judgement:
        holders = _rows(section, "POLICY")
        direct = [f"{h['USER']}({h['POLICY']})" for h in holders if "USER" in h]
        if direct:
            return vulnerable(
                f"{subject} 전체 권한을 사용자에게 직접 연결: {_names(direct)} "
                "(관리자 그룹·역할로만 부여)"
            )
        via = [f"그룹 {h['GROUP']}" for h in holders if "GROUP" in h] + [
            f"역할 {h['ROLE']}" for h in holders if "ROLE" in h
        ]
        custom = "고객 관리형·인라인 정책은 담당자 확인"
        if via:
            return good(
                f"{subject} 전체 권한은 {_names(via)} 에만 부여(구성원이 관리자인지·{custom})"
            )
        return good(
            f"{subject} 전체 권한 AWS 관리형 정책을 가진 사용자·그룹·역할이 없습니다({custom})"
        )

    return judge


# --- 3. 가상 리소스 관리 -------------------------------------------------------------------


def _ca07(section: Section, _log: ParsedLog) -> Judgement:
    vpcs = [
        v for v in _rows(section, "REGION") if "VPC" in v and (_int(v.get("INSTANCES")) or 0) > 0
    ]
    if not vpcs:
        return na("인스턴스가 있는 VPC 가 없습니다")
    mixed = [
        f"{v['REGION']} {v['VPC']}" for v in vpcs if (_int(v.get("PRIVATE_SUBNETS")) or 0) == 0
    ]
    if mixed:
        return vulnerable(
            "Private 서브넷 없이 인터넷 게이트웨이로 연결된 Public 서브넷만 있는 VPC 에 "
            "인스턴스 운영: "
            f"{_names(mixed)}"
        )
    return good(f"인스턴스가 있는 VPC {len(vpcs)}개 모두 Public·Private 서브넷을 분리")


def _ca08(section: Section, _log: ParsedLog) -> Judgement:
    rows = _rows(section, "REGION")
    instances = [r for r in rows if "INSTANCE" in r]
    dbs = [r for r in rows if "DB" in r]
    if not instances and not dbs:
        return na("EC2 인스턴스와 RDS 가 없습니다")
    exposed = [
        f"{r['REGION']} {r['INSTANCE']}(공인 IP)" for r in instances if r.get("PUBLIC_IP") == "yes"
    ]
    exposed += [f"{r['REGION']} {r['DB']}(RDS 외부 공개)" for r in dbs if _true(r.get("PUBLIC"))]
    if exposed:
        return vulnerable(
            f"공인 IP·외부 공개 리소스: {_names(exposed)} "
            "(외부 서비스는 로드밸런서 뒤에 두고, 불가피하면 예외 승인)"
        )
    return good(f"인스턴스 {len(instances)}대·RDS {len(dbs)}개 모두 공인 IP·외부 공개 없음")


def _rule_label(rule: dict[str, str]) -> str:
    proto = rule.get("PROTO", "")
    if proto in {"-1", "all"}:
        return "전체 트래픽"
    low, high = rule.get("FROM", "-"), rule.get("TO", "-")
    return f"{proto} {low}" if low == high else f"{proto} {low}-{high}"


def _sensitive(rule: dict[str, str]) -> list[str]:
    proto = rule.get("PROTO", "")
    if proto in {"-1", "all"}:
        return ["전체"]
    if proto not in {"tcp", "udp", "6", "17"}:
        return []
    low, high = _int(rule.get("FROM")), _int(rule.get("TO"))
    if low is None or high is None:
        return []
    return sorted({name for port, name in SENSITIVE_PORTS.items() if low <= port <= high})


def _ca09(section: Section, _log: ParsedLog) -> Judgement:
    rules = [r for r in _rows(section, "REGION") if "SG" in r]
    if not rules:
        return good("인터넷 전체(0.0.0.0/0·::/0)에 열린 보안 그룹 규칙이 없습니다")
    risky = [
        f"{r['REGION']} {r['SG']} {_rule_label(r)}({'·'.join(_sensitive(r))})"
        for r in rules
        if _sensitive(r)
    ]
    if risky:
        return vulnerable(f"인터넷 전체에 열린 관리·DB 포트: {_names(risky)}")
    opened = [f"{r['SG']} {_rule_label(r)}" for r in rules]
    return good(
        f"인터넷 전체에 열린 규칙은 서비스 포트만({_names(opened)})"
        " — 정책 주기적 검토 기록은 담당자 확인"
    )


def _ca10(section: Section, _log: ParsedLog) -> Judgement:
    account = next(iter(section.values("ACCOUNT_BLOCK")), "none")
    buckets = _rows(section, "BUCKET")
    public = [
        b["BUCKET"]
        for b in buckets
        if _true(b.get("POLICY_PUBLIC")) or (_int(b.get("ACL_PUBLIC")) or 0) > 0
    ]
    if account == "all":
        return good("계정 수준 S3 퍼블릭 액세스 차단 4개 설정이 모두 켜져 있습니다")
    if public:
        return vulnerable(f"모든 인터넷 사용자에게 공개된 버킷: {_names(public)}")
    if not buckets:
        return na("S3 버킷이 없습니다(계정 수준 퍼블릭 액세스 차단 설정 권장)")
    unblocked = [b["BUCKET"] for b in buckets if b.get("BLOCK") != "all"]
    advice = (
        f", 퍼블릭 액세스 차단 미설정 버킷 {_names(unblocked)} — 계정 수준 차단 권장"
        if unblocked
        else ""
    )
    return good(f"공개된 버킷 없음(버킷 {len(buckets)}개){advice}")


# --- 4. 운영 관리 -------------------------------------------------------------------------


def _dbs(section: Section) -> Rows:
    return [r for r in _rows(section, "REGION") if "DB" in r]


def _ca11(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _dbs(section)
    if not dbs:
        return na("RDS·Aurora 데이터베이스가 없습니다")
    plain = [f"{d['REGION']} {d['DB']}" for d in dbs if not _true(d.get("ENCRYPTED"))]
    if plain:
        return vulnerable(f"저장 데이터 암호화(StorageEncrypted)가 꺼진 DB: {_names(plain)}")
    return good(f"DB {len(dbs)}개 모두 저장 데이터 암호화 적용")


def _ca12(section: Section, _log: ParsedLog) -> Judgement:
    listeners = [r for r in _rows(section, "REGION") if "LB" in r]
    if not listeners:
        return na("로드밸런서가 없습니다(인스턴스 간 통신 구간 암호화는 담당자 확인)")
    weak: list[str] = []
    for item in listeners:
        name = f"{item['LB']}:{item.get('PORT', '?')}"
        protocol = item.get("LISTENER", "").upper()
        if protocol == "HTTP" and item.get("ACTION") != "redirect":
            weak.append(f"{name} HTTP(HTTPS 전환 없음)")
        elif protocol in {"HTTPS", "TLS", "SSL"} and not any(
            marker in item.get("POLICY", "") for marker in MODERN_TLS_MARKERS
        ):
            weak.append(f"{name} {item.get('POLICY', '-')}(TLS 1.0·1.1 허용)")
    if weak:
        return vulnerable(f"암호화되지 않았거나 낮은 TLS 를 허용하는 리스너: {_names(weak)}")
    return good(f"로드밸런서 리스너 {len(listeners)}개 모두 HTTPS 전환 또는 TLS 1.2 이상")


def _ca13(section: Section, _log: ParsedLog) -> Judgement:
    trails = _rows(section, "TRAIL")
    if not trails:
        return vulnerable("CloudTrail 추적이 없습니다(콘솔 이벤트 기록은 90일만 보관)")
    active = [
        t["TRAIL"] for t in trails if _true(t.get("MULTI_REGION")) and _true(t.get("LOGGING"))
    ]
    if active:
        return good(f"모든 리전을 기록하는 CloudTrail 추적 동작 중: {_names(active)}")
    return vulnerable(
        "모든 리전을 기록하며 동작 중인 CloudTrail 추적이 없습니다"
        f"(추적: {_names([t['TRAIL'] for t in trails])})"
    )


def _ca14(section: Section, _log: ParsedLog) -> Judgement:
    vpcs = [
        v for v in _rows(section, "REGION") if "VPC" in v and (_int(v.get("INSTANCES")) or 0) > 0
    ]
    if not vpcs:
        return na("인스턴스가 있는 VPC 가 없습니다")
    missing = [f"{v['REGION']} {v['VPC']}" for v in vpcs if v.get("FLOW_LOG") != "yes"]
    if missing:
        return vulnerable(f"VPC Flow Logs 가 없는 VPC(인스턴스 운영 중): {_names(missing)}")
    return good(f"인스턴스가 있는 VPC {len(vpcs)}개 모두 VPC Flow Logs 설정")


def _ca15(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _dbs(section)
    if not dbs:
        return na("RDS·Aurora 데이터베이스가 없습니다")
    silent = [f"{d['REGION']} {d['DB']}" for d in dbs if d.get("LOG_EXPORTS", "-") in {"-", ""}]
    if silent:
        return vulnerable(f"CloudWatch Logs 로 로그를 내보내지 않는 DB: {_names(silent)}")
    return good(f"DB {len(dbs)}개 모두 로그 내보내기 설정")


def _ca16(section: Section, _log: ParsedLog) -> Judgement:
    buckets = _rows(section, "BUCKET")
    if not buckets:
        return na("S3 버킷이 없습니다")
    targets = {b.get("TARGET") for b in buckets}
    missing = [
        b["BUCKET"] for b in buckets if b.get("LOGGING") != "on" and b["BUCKET"] not in targets
    ]
    if missing:
        return vulnerable(f"서버 액세스 로깅이 꺼진 버킷: {_names(missing)}")
    return good(f"버킷 {len(buckets)}개 모두 서버 액세스 로깅 설정(로그 저장 버킷 제외)")


def _ca17(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    trails = [t for t in _rows(section, "TRAIL") if _true(t.get("LOGGING"))]
    if not trails:
        problems.append("로그를 장기 보관할 CloudTrail 추적이 없음(이벤트 기록 90일)")
    for t in trails:
        days = _int(t.get("EXPIRATION_DAYS"))
        if days is not None and days < MIN_LOG_RETENTION_DAYS:
            problems.append(f"추적 {t['TRAIL']} 로그 버킷 {days}일 후 삭제")
    short = [
        f"{g['LOG_GROUP']}({g.get('RETENTION_DAYS', '?')}일)"
        for g in _rows(section, "REGION")
        if "LOG_GROUP" in g
    ]
    if short:
        problems.append(f"보관 기간 {MIN_LOG_RETENTION_DAYS}일 미만 로그 그룹: {_names(short)}")
    if problems:
        return vulnerable("; ".join(problems))
    return good(
        "CloudTrail 로그 버킷과 CloudWatch 로그 그룹 모두 "
        f"{MIN_LOG_RETENTION_DAYS}일 이상 또는 무기한 보관"
    )


def _ca18(section: Section, _log: ParsedLog) -> Judgement:
    rows = _rows(section, "REGION")
    regions = [r for r in rows if "BACKUP_PLANS" in r and (_int(r.get("INSTANCES")) or 0) > 0]
    dbs = [r for r in rows if "DB" in r]
    if not regions and not dbs:
        return na("백업 대상 EC2·RDS 가 없습니다")
    problems = [
        f"{r['REGION']}(인스턴스 {r['INSTANCES']}대, AWS Backup·DLM 정책 없음)"
        for r in regions
        if (_int(r.get("BACKUP_PLANS")) or 0) == 0 and (_int(r.get("DLM_POLICIES")) or 0) == 0
    ]
    problems += [
        f"{d['REGION']} {d['DB']}(자동 백업 꺼짐)"
        for d in dbs
        if (_int(d.get("BACKUP_RETENTION")) or 0) == 0
    ]
    if problems:
        return vulnerable(f"백업이 설정되지 않은 리소스: {_names(problems)}")
    return good(
        "인스턴스가 있는 리전에 백업 정책이 있고 DB 자동 백업이 켜져 있음"
        "(백업 대상 포함 여부는 담당자 확인)"
    )


def _ca19(section: Section, _log: ParsedLog) -> Judgement:
    regions = [r for r in _rows(section, "REGION") if "GUARDDUTY" in r]
    if not regions:
        return vulnerable("이상징후 탐지 설정 조회 결과가 없습니다")
    used = [r for r in regions if (_int(r.get("RESOURCES")) or 0) > 0]
    enabled = [r["REGION"] for r in regions if r.get("GUARDDUTY") == "ENABLED"]
    problems: list[str] = []
    if used:
        off = [r["REGION"] for r in used if r.get("GUARDDUTY") != "ENABLED"]
        if off:
            problems.append(f"리소스가 있는 리전에 GuardDuty 꺼짐: {_names(off)}")
    elif not enabled:
        problems.append("GuardDuty 가 켜진 리전이 없음")
    notices = sum(
        (_int(r.get("ALARMS_WITH_ACTIONS")) or 0) + (_int(r.get("FINDING_RULES")) or 0)
        for r in regions
    )
    if notices == 0:
        problems.append("알림이 연결된 CloudWatch 경보·EventBridge 규칙이 없음")
    if problems:
        return vulnerable("; ".join(problems))
    return good(f"GuardDuty 사용 리전 {_names(enabled)}, 알림 경보·규칙 {notices}개")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "CA-01": _ca01,
    "CA-02": _ca02,
    "CA-03": _ca03,
    "CA-04": _ca04,
    "CA-05": _policy_scope("EC2(인스턴스)"),
    "CA-06": _policy_scope("VPC(네트워크)"),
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

AWS_RULES: list[Rule] = [Rule(code, code, _checked(judge)) for code, judge in _JUDGES.items()]
