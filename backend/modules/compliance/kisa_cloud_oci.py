"""KISA 2026 상세가이드 클라우드(CA-01~CA-19) Oracle Cloud Infrastructure(OCI) 판정 규칙.

kisa_check_oci.py 가 OCI CLI 조회 결과를 항목별 'KEY=값' 줄로 정리해 남긴다.
- 테넌시 1개 전체(접근 가능한 모든 구획)와 구독한 모든 리전을 한 번에 점검한다.
- 조회가 실패하면 'ERROR=<조회> CODE=<오류 코드>' 줄이 남고 그 항목은 담당자 확인으로 둔다.
- Identity Domain 사용자·비밀번호 정책처럼 도메인 권한이 필요한 보조 조회는
  실패하면 'UNAVAILABLE=' 로 남고, IAM 사용자·인증 정책 등 다른 근거로 판정한다.
- OCI 정책 문장은 항상 그룹(또는 any-user·동적 그룹)에 권한을 주므로,
  'any-user'·'any-group' 에 관리 권한을 주는 문장을 사용자 직접 할당과 같은 위험으로 본다.
"""

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_cloud_common import Judge, checked, exposed_ports
from modules.compliance.kisa_cloud_common import int_value as _int
from modules.compliance.kisa_cloud_common import names as _names
from modules.compliance.kisa_cloud_common import rows as _rows
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

IDLE_LIMIT_DAYS = 90
# Administrators 그룹 구성원 권고 상한(Azure 구독 소유자 권고와 같게 둔다)
MAX_ADMINS = 3
ADMIN_GROUP = "Administrators"
MIN_PASSWORD_LENGTH = 8
MIN_PASSWORD_CLASSES = 3
MAX_PASSWORD_AGE_DAYS = 90
MAX_LOCKOUT = 10
MIN_LOG_RETENTION_DAYS = 365
WEAK_TLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"}
# 비밀번호 정책 출처가 IAM 인증 정책(만료 설정 없음)인 경우
LEGACY_POLICY_SOURCES = {"IAM"}
OPEN_SUBJECTS = {"any-user", "any-group"}
SECURITY_LOG_SERVICES = {"flowlogs", "objectstorage", "waf", "loadbalancer"}


# --- 1. 계정 관리 -------------------------------------------------------------------------


def _signin(user: dict[str, str]) -> str | None:
    """로그인 기록 여부.

    1.0.0 은 LOGIN= 으로 남겼는데 업로드 가림에 걸려 1.0.1 부터 SIGNIN= 을 쓴다.
    """
    return user.get("SIGNIN") or user.get("LOGIN")


def _ca01(section: Section, _log: ParsedLog) -> Judgement:
    users = [u for u in _rows(section, "USER") if u.get("ACTIVE") == "true"]
    limit = _int(next(iter(section.values("IDLE_LIMIT")), None)) or IDLE_LIMIT_DAYS
    if not users:
        return na("활성 사용자가 없습니다")
    local = [u for u in users if u.get("FEDERATED") != "true"]
    if section.values("LOGIN_TIME") == ["unavailable"]:
        return vulnerable(
            f"사용자 {len(users)}명의 마지막 로그인 시각을 조회하지 못했습니다"
            f"(Identity Domain 감사자 권한으로 다시 점검하거나 콘솔에서 확인) {MANUAL}"
        )
    stale = [
        f"{u['USER']}({u['IDLE_DAYS']}일{', 로그인 기록 없음' if _signin(u) == 'never' else ''})"
        for u in local
        if (_int(u.get("IDLE_DAYS")) or 0) > limit
    ]
    if stale:
        return vulnerable(
            f"{limit}일 넘게 로그인하지 않은 활성 사용자: {_names(stale)} (비활성화 또는 삭제 필요)"
        )
    unknown = [u["USER"] for u in local if _int(u.get("IDLE_DAYS")) is None]
    if unknown:
        return vulnerable(f"로그인 기록을 해석하지 못한 사용자: {_names(unknown)} {MANUAL}")
    federated = len(users) - len(local)
    note = f", 외부 IdP 연동 사용자 {federated}명은 IdP 에서 확인" if federated else ""
    return good(
        f"활성 사용자 {len(local)}명 모두 최근 {limit}일 안에 로그인{note}"
        "(퇴사자 계정 여부는 인사 정보와 대조)"
    )


def _ca02(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    admins = [
        r.get("USER", "-")
        for r in _rows(section, "MEMBER_OF") + _rows(section, "ADMIN_MEMBER")
        if "USER" in r
    ]
    if len(admins) > MAX_ADMINS:
        problems.append(
            f"{ADMIN_GROUP} 그룹 구성원 {len(admins)}명(권고 {MAX_ADMINS}명 이하): {_names(admins)}"
        )
    extra = [
        f"{s['SUBJECT_TYPE']} {s['SUBJECT']}({s['POLICY']})".replace(" -(", "(")
        for s in _rows(section, "POLICY")
        if not (s.get("SUBJECT_TYPE") == "group" and s.get("SUBJECT") == ADMIN_GROUP)
        and s.get("CONDITION") != "yes"
    ]
    if extra:
        problems.append(f"{ADMIN_GROUP} 외에 테넌시 전체 관리 권한을 받은 대상: {_names(extra)}")
    if problems:
        return vulnerable("; ".join(problems))
    return good(
        f"{ADMIN_GROUP} 그룹 구성원 {len(admins)}명, "
        f"테넌시 전체 관리 권한은 {ADMIN_GROUP} 그룹만 보유"
        "(1인 1계정 여부는 담당자 확인)"
    )


def _ca03(section: Section, _log: ParsedLog) -> Judgement:
    users = _rows(section, "USER")
    if not users:
        return na("콘솔 로그인 사용자가 없습니다")
    local = [u for u in users if u.get("FEDERATED") != "true"]
    missing = [u["USER"] for u in local if u.get("MFA") == "none"]
    if missing:
        return vulnerable(f"MFA 를 등록하지 않은 콘솔 사용자: {_names(missing)}")
    unknown = [u["USER"] for u in local if u.get("MFA") not in {"enrolled", "none"}]
    if unknown:
        return vulnerable(
            f"MFA 등록 상태를 조회하지 못한 사용자: {_names(unknown)} "
            f"(도메인 로그인 정책(Sign-On Policy)의 MFA 요구 여부 확인) {MANUAL}"
        )
    federated = len(users) - len(local)
    note = f", 외부 IdP 연동 사용자 {federated}명은 IdP 의 MFA 확인" if federated else ""
    return good(f"콘솔 사용자 {len(local)}명 모두 MFA 등록{note}")


def _classes(policy: dict[str, str]) -> int:
    return sum(
        1 for key in ("UPPER", "LOWER", "NUMERIC", "SPECIAL") if (_int(policy.get(key)) or 0) > 0
    )


def _ca04(section: Section, _log: ParsedLog) -> Judgement:
    # 기본 정책과 그룹·우선순위가 지정된 정책만 실제로 적용된다(1.0.0 결과는 모두 판정)
    policies = [p for p in _rows(section, "PASSWORD_POLICY") if p.get("APPLIED") != "no"]
    if not policies:
        return vulnerable(f"비밀번호 정책을 조회하지 못했습니다 {MANUAL}")
    problems: list[str] = []
    for p in policies:
        name = p["PASSWORD_POLICY"]
        issues: list[str] = []
        length = _int(p.get("MIN_LENGTH")) or 0
        if length < MIN_PASSWORD_LENGTH:
            issues.append(f"최소 길이 {length}자")
        if _classes(p) < MIN_PASSWORD_CLASSES:
            issues.append(f"문자 종류 {_classes(p)}종")
        expires = _int(p.get("EXPIRES_DAYS"))
        if expires is not None and (expires == 0 or expires > MAX_PASSWORD_AGE_DAYS):
            issues.append("만료 없음" if expires == 0 else f"만료 {expires}일")
        lockout = _int(p.get("LOCKOUT"))
        if lockout is not None and (lockout == 0 or lockout > MAX_LOCKOUT):
            issues.append("잠금 없음" if lockout == 0 else f"잠금 {lockout}회")
        if issues:
            problems.append(f"{name}({', '.join(issues)})")
    if problems:
        return vulnerable(
            f"기준(8자 이상·3종 조합·{MAX_PASSWORD_AGE_DAYS}일 이내 변경·"
            f"{MAX_LOCKOUT}회 이하 잠금)에 "
            f"못 미치는 비밀번호 정책: {_names(problems)}"
        )
    legacy = any(p["PASSWORD_POLICY"] in LEGACY_POLICY_SOURCES for p in policies)
    note = "(IAM 인증 정책에는 만료 설정이 없어 담당자 확인)" if legacy else ""
    return good(f"비밀번호 정책 {len(policies)}개 모두 길이·조합·만료·잠금 기준 충족{note}")


# --- 2. 권한 관리 -------------------------------------------------------------------------


def _policy_scope(subject: str) -> Judge:
    def judge(section: Section, _log: ParsedLog) -> Judgement:
        grants = [s for s in _rows(section, "POLICY") if s.get("VERB") == "manage"]
        members = {
            g["GROUP_MEMBERS"]: _int(g.get("COUNT")) or 0 for g in _rows(section, "GROUP_MEMBERS")
        }
        open_grants = [
            f"{s['SUBJECT_TYPE']}({s['RESOURCE']}, {s['POLICY']})"
            for s in grants
            if s.get("SUBJECT_TYPE") in OPEN_SUBJECTS and s.get("CONDITION") != "yes"
        ]
        if open_grants:
            return vulnerable(
                f"{subject} 관리 권한을 모든 사용자에게 부여하는 정책: {_names(open_grants)} "
                "(관리자 그룹으로 한정)"
            )
        groups = sorted(
            {
                f"{s['SUBJECT']}({members[s['SUBJECT']]}명)"
                if s["SUBJECT"] in members
                else s["SUBJECT"]
                for s in grants
                if s.get("SUBJECT_TYPE") == "group"
            }
        )
        if groups:
            return good(
                f"{subject} 관리 권한은 그룹 {_names(groups)} 에만 부여"
                "(구성원 적정성은 담당자 확인)"
            )
        return good(f"{subject} 관리 권한을 받은 그룹이 없습니다")

    return judge


# --- 3. 가상 리소스 관리 -------------------------------------------------------------------


def _vcns(section: Section) -> list[dict[str, str]]:
    return [v for v in _rows(section, "VCN") if (_int(v.get("INSTANCES")) or 0) > 0]


def _ca07(section: Section, _log: ParsedLog) -> Judgement:
    vcns = _vcns(section)
    if not vcns:
        return na("인스턴스가 있는 VCN 이 없습니다")
    flat = [
        f"{v['VCN']}({v.get('REGION')})" for v in vcns if (_int(v.get("PRIVATE_SUBNETS")) or 0) == 0
    ]
    if flat:
        return vulnerable(f"비공개(Private) 서브넷 없이 공개 서브넷만 있는 VCN: {_names(flat)}")
    return good(f"인스턴스가 있는 VCN {len(vcns)}개 모두 비공개 서브넷을 분리")


def _ca08(section: Section, _log: ParsedLog) -> Judgement:
    instances = _rows(section, "INSTANCE")
    adbs = _rows(section, "ADB")
    if not instances and not adbs:
        return na("인스턴스와 Autonomous Database 가 없습니다")
    hosts = [f"{i['INSTANCE']}(공인 IP)" for i in instances if i.get("PUBLIC_IP") == "yes"]
    exposed = [
        f"{d['ADB']}(공개 엔드포인트·접근 제어 목록 없음)"
        for d in adbs
        if d.get("PUBLIC_ENDPOINT") == "yes" and (_int(d.get("ACL_ENTRIES")) or 0) == 0
    ]
    databases = len(exposed)
    exposed += hosts
    if exposed:
        return vulnerable(
            f"인터넷에 노출된 리소스(공개 DB {databases}개·공인 IP 서버 {len(hosts)}대): "
            f"{_names(exposed)} "
            "(Bastion·비공개 엔드포인트 사용, 불가피하면 예외 승인)"
        )
    return good(
        f"인스턴스 {len(instances)}대·Autonomous Database {len(adbs)}개 모두 "
        "공인 IP·무제한 공개 없음"
    )


def _ca09(section: Section, _log: ParsedLog) -> Judgement:
    rules = [r for r in _rows(section, "RULE") if r.get("ATTACHED") != "no"]
    if not rules:
        return good("서브넷에 연결된 보안 목록·NSG 에 인터넷 전체 허용 인바운드 규칙이 없습니다")
    risky: list[str] = []
    for r in rules:
        proto = r.get("PROTO", "all")
        if proto not in {"all", "tcp", "udp"}:
            continue
        ports = r.get("PORTS", "*")
        label = f"{r['RULE']} {proto} {ports}"
        if ports == "*":
            risky.append(f"{label}(전체 포트)")
            continue
        low, _, high = ports.partition("-")
        start, end = _int(low), _int(high or low)
        if start is None or end is None:
            continue
        hit = exposed_ports(start, end)
        if hit:
            risky.append(f"{label}({'·'.join(hit)})")
    if risky:
        return vulnerable(f"인터넷 전체에 열린 관리·DB 포트·넓은 포트 범위: {_names(risky)}")
    opened = sorted({f"{r['RULE']} {r.get('PROTO')} {r.get('PORTS')}" for r in rules})
    return good(
        f"인터넷 전체에 열린 규칙은 서비스 포트만({_names(opened)})"
        " — 정책 주기적 검토 기록은 담당자 확인"
    )


def _ca10(section: Section, _log: ParsedLog) -> Judgement:
    buckets = _rows(section, "BUCKET")
    if not buckets:
        return na("Object Storage 버킷이 없습니다")
    public = [
        f"{b['BUCKET']}({b.get('PUBLIC')})"
        for b in buckets
        if b.get("PUBLIC") in {"ObjectRead", "ObjectReadWithoutList"}
    ]
    if public:
        return vulnerable(f"공개(Public) 버킷: {_names(public)}")
    unknown = [b["BUCKET"] for b in buckets if b.get("PUBLIC") != "NoPublicAccess"]
    if unknown:
        return vulnerable(f"공개 여부를 조회하지 못한 버킷: {_names(unknown)} {MANUAL}")
    return good(f"버킷 {len(buckets)}개 모두 공개 접근 차단(NoPublicAccess)")


# --- 4. 운영 관리 -------------------------------------------------------------------------


def _ca11(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _rows(section, "DB")
    if not dbs:
        return na("Autonomous Database·MySQL HeatWave·Base Database 가 없습니다")
    customer = sum(1 for d in dbs if d.get("KEY") == "customer")
    return good(
        f"DB {len(dbs)}개 모두 OCI 기본 저장 데이터 암호화(TDE·AES-256) 적용, "
        f"고객 관리 키(Vault) 사용 {customer}개"
    )


def _ca12(section: Section, _log: ParsedLog) -> Judgement:
    listeners = [li for li in _rows(section, "LISTENER") if li.get("PUBLIC") == "yes"]
    if not listeners:
        return na("공개 Load Balancer 리스너가 없습니다(인스턴스 간 통신 암호화는 담당자 확인)")
    weak: list[str] = []
    for li in listeners:
        name = li["LISTENER"]
        protocols = set((li.get("TLS_PROTOCOLS") or "-").split(","))
        plain_http = li.get("TLS") != "yes" and li.get("PROTOCOL", "").upper().startswith("HTTP")
        if plain_http and (_int(li.get("RULE_SETS")) or 0) == 0:
            weak.append(f"{name} HTTP {li.get('PORT')}(HTTPS 전환 없음)")
        bad = sorted(protocols & WEAK_TLS)
        if bad:
            weak.append(f"{name} {'·'.join(bad)} 허용")
    if weak:
        return vulnerable(f"암호화되지 않았거나 TLS 1.0·1.1 을 허용하는 리스너: {_names(weak)}")
    return good(
        f"공개 리스너 {len(listeners)}개 모두 TLS 1.2 이상 또는 HTTPS 전환 규칙 사용"
        "(전환 규칙 내용은 담당자 확인)"
    )


def _ca13(section: Section, _log: ParsedLog) -> Judgement:
    audit = next(iter(_rows(section, "AUDIT")), {})
    retention = audit.get("RETENTION_DAYS", "-")
    archives = [a["ARCHIVE"] for a in _rows(section, "ARCHIVE")]
    archived = f", Service Connector 로 보관: {_names(archives)}" if archives else ""
    return good(
        f"OCI Audit 이 모든 API·콘솔 활동을 기록(끌 수 없음), 보관 {retention}일{archived}"
        "(Identity Domain 로그인 감사는 도메인 보고서에서 확인)"
    )


def _ca14(section: Section, _log: ParsedLog) -> Judgement:
    vcns = _vcns(section)
    if not vcns:
        return na("인스턴스가 있는 VCN 이 없습니다")
    missing = [f"{v['VCN']}({v.get('REGION')})" for v in vcns if v.get("FLOW_LOG") != "yes"]
    if missing:
        return vulnerable(
            f"흐름 로그(VCN Flow Log)가 없는 VCN(인스턴스 운영 중): {_names(missing)}"
        )
    return good(f"인스턴스가 있는 VCN {len(vcns)}개 모두 흐름 로그 설정")


def _ca15(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _rows(section, "DB")
    if not dbs:
        return na("데이터베이스가 없습니다")
    unknown = [
        f"{d['DB']}({d.get('KIND')})" for d in dbs if d.get("AUDIT") not in {"datasafe", "default"}
    ]
    if unknown:
        return vulnerable(
            f"감사 로그 설정을 API 로 확인할 수 없는 DB: {_names(unknown)} "
            f"(MySQL 감사 플러그인·Base DB 통합 감사·Data Safe 등록 여부) {MANUAL}"
        )
    safe = sum(1 for d in dbs if d.get("AUDIT") == "datasafe")
    return good(
        f"Autonomous Database {len(dbs)}개 모두 기본 감사 정책 적용, Data Safe 등록 {safe}개"
        "(감사 기록 보관 기간은 담당자 확인)"
    )


def _ca16(section: Section, _log: ParsedLog) -> Judgement:
    buckets = _rows(section, "BUCKET")
    if not buckets:
        return na("Object Storage 버킷이 없습니다")
    missing = [
        f"{b['BUCKET']}({b.get('REGION')})" for b in buckets if b.get("LOGS") in {None, "none"}
    ]
    if missing:
        return vulnerable(f"읽기·쓰기 서비스 로그가 없는 버킷: {_names(missing)}")
    return good(f"버킷 {len(buckets)}개 모두 Object Storage 서비스 로그 설정")


def _ca17(section: Section, _log: ParsedLog) -> Judgement:
    problems: list[str] = []
    retention = _int(next(iter(section.values("AUDIT_RETENTION_DAYS")), None))
    archives = _rows(section, "ARCHIVE")
    audit_archived = any(
        a.get("SOURCE") == "audit" and a.get("TARGET") == "objectstorage" for a in archives
    )
    if (retention or 0) < MIN_LOG_RETENTION_DAYS and not audit_archived:
        problems.append(
            f"감사 로그 보관 {retention if retention is not None else '?'}일"
            f"({MIN_LOG_RETENTION_DAYS}일 이상 또는 Object Storage 보관 필요)"
        )
    short = [
        f"{log['LOG']}({log.get('SERVICE')} {log.get('RETENTION_DAYS')}일)"
        for log in _rows(section, "LOG")
        if log.get("SERVICE") in SECURITY_LOG_SERVICES
        and log.get("ARCHIVED") != "yes"
        and (_int(log.get("RETENTION_DAYS")) or 0) < MIN_LOG_RETENTION_DAYS
    ]
    if short:
        problems.append(f"보관 기간이 짧고 별도 보관하지 않는 보안 로그: {_names(short)}")
    if problems:
        return vulnerable("; ".join(problems))
    how = "Object Storage 로 보관" if audit_archived else f"{retention}일 보관"
    return good(f"감사 로그 {how}, 흐름·버킷 로그도 {MIN_LOG_RETENTION_DAYS}일 이상 또는 별도 보관")


def _ca18(section: Section, _log: ParsedLog) -> Judgement:
    instances = _rows(section, "INSTANCE")
    dbs = _rows(section, "DB")
    if not instances and not dbs:
        return na("백업 대상 인스턴스·데이터베이스가 없습니다")
    missing = [
        f"{i['INSTANCE']}(부트 볼륨 백업 정책 없음)"
        for i in instances
        if i.get("BACKUP_POLICY") == "no"
    ]
    missing += [f"{d['DB']}(자동 백업 꺼짐)" for d in dbs if d.get("BACKUP") == "disabled"]
    if missing:
        return vulnerable(f"백업이 설정되지 않은 리소스: {_names(missing)}")
    unknown = [i["INSTANCE"] for i in instances if i.get("BACKUP_POLICY") not in {"yes", "no"}]
    if unknown:
        return vulnerable(
            f"부트 볼륨 백업 정책을 조회하지 못한 인스턴스: {_names(unknown)} {MANUAL}"
        )
    return good(
        f"인스턴스 {len(instances)}대 부트 볼륨 백업 정책, DB {len(dbs)}개 자동 백업 설정"
        "(백업 주기·보존 기간은 기관 정책과 대조)"
    )


def _ca19(section: Section, _log: ParsedLog) -> Judgement:
    guard = next(iter(_rows(section, "CLOUD_GUARD")), {})
    counts = next(iter(_rows(section, "EVENT_RULES")), {})
    rules = _int(counts.get("EVENT_RULES")) or 0
    alarms = _int(counts.get("ALARMS")) or 0
    problems: list[str] = []
    if guard.get("CLOUD_GUARD") != "ENABLED":
        problems.append(f"Cloud Guard 가 꺼져 있음({guard.get('CLOUD_GUARD', '?')})")
    if rules == 0 and alarms == 0:
        problems.append("이상 징후를 알리는 Events 규칙·Monitoring 알람이 없음")
    if problems:
        return vulnerable("; ".join(problems))
    return good(
        f"Cloud Guard 사용(보고 리전 {guard.get('REPORTING_REGION', '-')}), "
        f"Events 규칙 {rules}개·알람 {alarms}개(알림 수신자는 담당자 확인)"
    )


_JUDGES: dict[str, Judge] = {
    "CA-01": _ca01,
    "CA-02": _ca02,
    "CA-03": _ca03,
    "CA-04": _ca04,
    "CA-05": _policy_scope("인스턴스"),
    "CA-06": _policy_scope("네트워크"),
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

OCI_RULES: list[Rule] = [
    Rule(code, code, checked(judge, "테넌시 inspect·read all-resources"))
    for code, judge in _JUDGES.items()
]
