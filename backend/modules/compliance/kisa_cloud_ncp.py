"""KISA 2026 상세가이드 클라우드(CA-01~CA-19) 네이버 클라우드 플랫폼(NCP) 판정 규칙.

kisa_check_ncp.py 가 NCP API(VPC 환경, 리전 1개) 조회 결과를 항목별 'KEY=값' 줄로 정리해 남긴다.
- 계정은 서브 계정만 본다.
  메인 계정의 2차 인증·공유 여부는 API 로 확인할 수 없어 담당자 확인으로 안내한다.
- 조회가 실패하면 'ERROR=<조회> CODE=<오류 코드>' 줄이 남고 그 항목은 담당자 확인으로 둔다.
- DB 감사 로그(CA-15), 스토리지 접근 로그(CA-16), 로그 보관 기간(CA-17), 보안 모니터링(CA-19)은
  API 로 판정 근거를 모을 수 없어 대상이 있으면 담당자 확인으로 둔다.
"""

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_cloud_common import Judge, checked, exposed_ports
from modules.compliance.kisa_cloud_common import int_value as _int
from modules.compliance.kisa_cloud_common import names as _names
from modules.compliance.kisa_cloud_common import rows as _rows
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

IDLE_LIMIT_DAYS = 90
MAX_ADMINS = 3
MAX_PASSWORD_DAYS = 90
WEAK_TLS = {"TLSV10", "TLSV11", "TLSV1", "TLSV1_0", "TLSV1_1"}
NEVER = ", 로그인 기록 없음"
MAIN_ACCOUNT = "메인 계정은 API 로 확인할 수 없어 콘솔에서 확인"


def _first(section: Section, key: str) -> str | None:
    return next(iter(section.values(key)), None)


# --- 1. 계정 관리 -------------------------------------------------------------------------


def _ca01(section: Section, _log: ParsedLog) -> Judgement:
    users = [u for u in _rows(section, "USER") if u.get("ACTIVE") == "true"]
    limit = _int(_first(section, "IDLE_LIMIT")) or IDLE_LIMIT_DAYS
    stale = [
        f"{u['USER']}({u['IDLE_DAYS']}일"
        f"{NEVER if (u.get('SIGNIN') or u.get('LOGIN')) == 'never' else ''})"
        for u in users
        if (_int(u.get("IDLE_DAYS")) or 0) > limit
    ]
    if stale:
        return vulnerable(
            f"{limit}일 넘게 로그인하지 않은 활성 서브 계정: {_names(stale)}"
            " (삭제 또는 비활성화 필요)"
        )
    idle = next(iter(_rows(section, "IDLE_DISABLE")), {})
    auto = (
        f", 장기 미사용 자동 비활성화 {idle.get('DAYS')}일 설정"
        if idle.get("IDLE_DISABLE") == "true"
        else ""
    )
    if not users:
        return good(f"활성 서브 계정이 없습니다{auto}")
    unknown = [u["USER"] for u in users if _int(u.get("IDLE_DAYS")) is None]
    if unknown:
        return vulnerable(f"마지막 로그인 일시를 해석하지 못한 계정: {_names(unknown)} {MANUAL}")
    return good(
        f"활성 서브 계정 {len(users)}개 모두 최근 {limit}일 안에 로그인{auto}"
        "(퇴사자 계정 여부는 인사 정보와 대조)"
    )


def _ca02(section: Section, _log: ParsedLog) -> Judgement:
    subs = _int(_first(section, "SUB_ACCOUNTS"))
    admins = _rows(section, "PERM")
    if subs == 0:
        return vulnerable(
            f"서브 계정이 없어 메인 계정을 함께 쓰는 것으로 보입니다(1인 1계정 분리 필요) {MANUAL}"
        )
    if len(admins) > MAX_ADMINS:
        listed = [
            f"{a.get('USER')}({'그룹' if a.get('VIA') == 'group' else '직접'})" for a in admins
        ]
        return vulnerable(
            f"관리자 정책(NCP_ADMINISTRATOR) 보유 서브 계정 {len(admins)}개"
            f"(권고 {MAX_ADMINS}개 이하): {_names(listed)}"
        )
    open_api = [a["USER"] for a in admins if a.get("API_SOURCE") == "any" and "USER" in a]
    advice = (
        f" — API 접근 소스 제한이 없는 관리자 {_names(open_api)} 는 접근 소스(IP·VPC) 지정 권장"
        if open_api
        else ""
    )
    return good(
        f"관리자 정책 보유 서브 계정 {len(admins)}개{advice} "
        f"({MAIN_ACCOUNT}, 1인 1계정 여부는 담당자 확인)"
    )


def _ca03(section: Section, _log: ParsedLog) -> Judgement:
    users = _rows(section, "USER")
    missing = [u["USER"] for u in users if u.get("MFA_MANDATORY") == "false"]
    if missing:
        return vulnerable(f"2차 인증이 필수가 아닌 콘솔 접근 서브 계정: {_names(missing)}")
    unknown = [u["USER"] for u in users if u.get("MFA_MANDATORY") not in {"true", "false"}]
    if unknown:
        return vulnerable(f"2차 인증 설정을 조회하지 못한 계정: {_names(unknown)} {MANUAL}")
    if not users:
        return good(f"콘솔에 접근할 수 있는 서브 계정이 없습니다({MAIN_ACCOUNT})")
    return good(f"콘솔 접근 서브 계정 {len(users)}개 모두 2차 인증 필수({MAIN_ACCOUNT})")


def _ca04(section: Section, _log: ParsedLog) -> Judgement:
    policy = next(iter(_rows(section, "PASSWORD_POLICY")), None)
    note = "비밀번호 복잡도·로그인 실패 잠금은 API 로 조회되지 않아 콘솔에서 확인"
    if policy is None:
        return vulnerable(f"서브 계정 비밀번호 정책을 조회하지 못했습니다 {MANUAL}")
    days = _int(policy.get("DAYS"))
    if policy.get("EXPIRATION") != "true" or days is None or days <= 0:
        return vulnerable(f"서브 계정 비밀번호 만료일이 설정되지 않았습니다({note})")
    if days > MAX_PASSWORD_DAYS:
        return vulnerable(
            f"서브 계정 비밀번호 만료일 {days}일({MAX_PASSWORD_DAYS}일 이하 권장, {note})"
        )
    return good(f"서브 계정 비밀번호 만료일 {days}일({note})")


# --- 2. 권한 관리 -------------------------------------------------------------------------


def _policy_scope(subject: str) -> Judge:
    def judge(section: Section, _log: ParsedLog) -> Judgement:
        perms = _rows(section, "PERM")
        direct = [f"{p['USER']}({p['PERM']})" for p in perms if "USER" in p]
        if direct:
            return vulnerable(
                f"{subject} 관리 정책을 서브 계정에 직접 할당: {_names(direct)} "
                "(관리자 그룹에만 할당)"
            )
        groups = sorted({p["GROUP"] for p in perms if "GROUP" in p})
        if groups:
            return good(
                f"{subject} 관리 정책은 그룹 {_names(groups)} 에만 할당(구성원은 담당자 확인)"
            )
        return good(
            f"{subject} 관리 정책이 할당된 서브 계정·그룹이 없습니다"
            "(관리자 정책은 CA-02, 사용자 정의 정책은 담당자 확인)"
        )

    return judge


# --- 3. 가상 리소스 관리 -------------------------------------------------------------------


def _ca07(section: Section, _log: ParsedLog) -> Judgement:
    vpcs = _rows(section, "VPC")
    if not vpcs:
        return na("서버가 있는 VPC 가 없습니다")
    flat = [v["VPC"] for v in vpcs if (_int(v.get("PRIVATE_SUBNETS")) or 0) == 0]
    if flat:
        return vulnerable(
            f"Private 서브넷 없이 Public 서브넷만 있는 VPC(서버 운영 중): {_names(flat)}"
        )
    return good(f"서버가 있는 VPC {len(vpcs)}개 모두 Private 서브넷을 분리")


def _ca08(section: Section, _log: ParsedLog) -> Judgement:
    servers = _rows(section, "SERVER")
    dbs = _rows(section, "DB_SERVER")
    if not servers and not dbs:
        return na("서버와 Cloud DB 가 없습니다")
    hosts = [f"{s['SERVER']}(공인 IP)" for s in servers if s.get("PUBLIC_IP") == "yes"]
    exposed = [f"{d['DB_SERVER']}(Public 도메인)" for d in dbs if d.get("PUBLIC") == "yes"]
    databases = len(exposed)
    exposed += hosts
    if exposed:
        return vulnerable(
            "공인 IP·Public 도메인이 붙은 리소스"
            f"(공개 DB {databases}개·공인 IP 서버 {len(hosts)}대): "
            f"{_names(exposed)} "
            "(Load Balancer·SSL VPN·NAT Gateway 사용, 불가피하면 예외 승인)"
        )
    return good(f"서버 {len(servers)}대·Cloud DB 서버 {len(dbs)}대 모두 공인 IP 없음")


def _port_ranges(text: str) -> list[tuple[int, int]] | None:
    """'22', '3000-4000', '1-65535' → 구간 목록. '*'·빈 값은 None(전체)."""
    if text in {"*", "", "-"}:
        return None
    low, _, high = text.partition("-")
    start, end = _int(low), _int(high or low)
    return [(start, end)] if start is not None and end is not None else []


def _ca09(section: Section, _log: ParsedLog) -> Judgement:
    rules = [r for r in _rows(section, "ACG") if r.get("PROTO", "").upper() in {"TCP", "UDP"}]
    if not rules:
        return good("인터넷 전체(0.0.0.0/0)를 허용하는 TCP·UDP 인바운드 ACG 규칙이 없습니다")
    risky: list[str] = []
    for r in rules:
        ranges = _port_ranges(r.get("PORTS", "*"))
        label = f"{r['ACG']} {r['PROTO'].lower()} {r.get('PORTS')}"
        if ranges is None:
            risky.append(f"{label}(전체 포트)")
            continue
        hit = sorted({name for a, b in ranges for name in exposed_ports(a, b)})
        if hit:
            risky.append(f"{label}({'·'.join(hit)})")
    if risky:
        return vulnerable(f"인터넷 전체에 열린 관리·DB 포트·넓은 포트 범위: {_names(risky)}")
    opened = [f"{r['ACG']} {r['PROTO'].lower()} {r.get('PORTS')}" for r in rules]
    return good(
        f"인터넷 전체에 열린 규칙은 서비스 포트만({_names(opened)})"
        " — 정책 주기적 검토 기록은 담당자 확인"
    )


def _ca10(section: Section, _log: ParsedLog) -> Judgement:
    buckets = _rows(section, "BUCKET")
    if not buckets:
        return na("Object Storage 버킷이 없습니다")
    public = [b["BUCKET"] for b in buckets if b.get("PUBLIC") == "yes"]
    if public:
        return vulnerable(f"전체 공개(public-read 등) 권한이 있는 버킷: {_names(public)}")
    unknown = [b["BUCKET"] for b in buckets if b.get("PUBLIC") != "no"]
    if unknown:
        return vulnerable(f"권한(ACL)을 조회하지 못한 버킷: {_names(unknown)} {MANUAL}")
    return good(
        f"버킷 {len(buckets)}개 모두 전체 공개 권한 없음(객체 단위 공개 설정은 담당자 확인)"
    )


# --- 4. 운영 관리 -------------------------------------------------------------------------


def _ca11(section: Section, _log: ParsedLog) -> Judgement:
    dbs = _rows(section, "DB")
    if not dbs:
        return na("Cloud DB for MySQL 이 없습니다(다른 Cloud DB 는 담당자 확인)")
    plain = [d["DB"] for d in dbs if d.get("ENCRYPTED") == "false"]
    if plain:
        return vulnerable(f"데이터 스토리지 암호화를 쓰지 않는 Cloud DB: {_names(plain)}")
    unknown = [d["DB"] for d in dbs if d.get("ENCRYPTED") != "true"]
    if unknown:
        return vulnerable(f"암호화 상태를 조회하지 못한 Cloud DB: {_names(unknown)} {MANUAL}")
    return good(
        f"Cloud DB for MySQL {len(dbs)}개 모두 데이터 스토리지 암호화(다른 Cloud DB 는 담당자 확인)"
    )


def _ca12(section: Section, _log: ParsedLog) -> Judgement:
    listeners = _rows(section, "LB")
    if not listeners:
        return na("Load Balancer 가 없습니다(서버 간 통신 암호화는 담당자 확인)")
    weak: list[str] = []
    for item in listeners:
        name, proto = item["LB"], item.get("PROTO", "").upper()
        if proto == "HTTP" and item.get("NET") == "PUBLIC":
            weak.append(f"{name} HTTP {item.get('PORT')}")
        if item.get("TLS_MIN", "-").upper() in WEAK_TLS:
            weak.append(f"{name} {proto} {item.get('PORT')} 최소 TLS {item.get('TLS_MIN')}")
    if weak:
        return vulnerable(
            f"암호화되지 않았거나 TLS 1.0·1.1 을 허용하는 리스너: {_names(weak)}"
            " (HTTP 는 HTTPS 리다이렉트만 둔 경우 담당자 확인)"
        )
    return good(f"Load Balancer 리스너 {len(listeners)}개 모두 인터넷 구간 HTTPS·TLS 1.2 이상")


def _ca13(section: Section, _log: ParsedLog) -> Judgement:
    tracer = next(iter(_rows(section, "ACTIVITY_TRACER")), None)
    if tracer is None or tracer["ACTIVITY_TRACER"] != "available":
        return vulnerable("Cloud Activity Tracer 를 조회하지 못했습니다(이용 신청 여부 확인)")
    events = _int(tracer.get("RECENT_EVENTS")) or 0
    if events == 0:
        return vulnerable(
            f"Cloud Activity Tracer 에 최근 30일 기록이 없습니다(이용 신청·수집 설정 확인) {MANUAL}"
        )
    return good(f"Cloud Activity Tracer 로 계정 활동 기록 중(최근 30일 {events}건)")


def _ca14(section: Section, _log: ParsedLog) -> Judgement:
    vpcs = _rows(section, "VPC")
    if not vpcs:
        return na("서버가 있는 VPC 가 없습니다")
    missing = [v["VPC"] for v in vpcs if (_int(v.get("FLOW_LOG_NICS")) or 0) == 0]
    if missing:
        return vulnerable(
            f"Flow Log 를 수집하는 서버 네트워크 인터페이스가 없는 VPC: {_names(missing)}"
        )
    partial = [
        f"{v['VPC']}({v.get('FLOW_LOG_NICS')}/{v.get('NICS')})"
        for v in vpcs
        if (_int(v.get("FLOW_LOG_NICS")) or 0) < (_int(v.get("NICS")) or 0)
    ]
    note = f" — 일부 인터페이스만 수집: {_names(partial)}" if partial else ""
    return good(f"서버가 있는 VPC {len(vpcs)}개 모두 Flow Log 수집{note}")


def _manual(count_key: str, empty: str, what: str) -> Judge:
    def judge(section: Section, _log: ParsedLog) -> Judgement:
        if _int(_first(section, count_key)) == 0:
            return na(empty)
        return vulnerable(f"{what} {MANUAL}")

    return judge


def _ca17(section: Section, _log: ParsedLog) -> Judgement:
    return vulnerable(
        "Cloud Activity Tracer·Cloud Log Analytics 보관 기간과 Object Storage 로그 보관 설정은 "
        f"API 로 확인할 수 없습니다(1년 이상 보관 여부 확인) {MANUAL}"
    )


def _ca18(section: Section, _log: ParsedLog) -> Judgement:
    servers = _rows(section, "SERVER")
    dbs = _rows(section, "DB")
    if not servers and not dbs:
        return na("백업 대상 서버·Cloud DB 가 없습니다")
    missing = [
        f"{s['SERVER']}(스냅숏 없음)" for s in servers if (_int(s.get("SNAPSHOTS")) or 0) == 0
    ]
    missing += [f"{d['DB']}(자동 백업 꺼짐)" for d in dbs if d.get("BACKUP") != "true"]
    if missing:
        return vulnerable(
            f"백업이 확인되지 않은 리소스: {_names(missing)}"
            " (NCP Backup 상품으로 백업하면 담당자 확인으로 변경)"
        )
    return good(
        f"서버 {len(servers)}대는 블록 스토리지 스냅숏, Cloud DB {len(dbs)}개는 자동 백업"
        "(백업 주기·보존 기간은 기관 정책과 대조)"
    )


_JUDGES: dict[str, Judge] = {
    "CA-01": _ca01,
    "CA-02": _ca02,
    "CA-03": _ca03,
    "CA-04": _ca04,
    "CA-05": _policy_scope("서버"),
    "CA-06": _policy_scope("네트워크"),
    "CA-07": _ca07,
    "CA-08": _ca08,
    "CA-09": _ca09,
    "CA-10": _ca10,
    "CA-11": _ca11,
    "CA-12": _ca12,
    "CA-13": _ca13,
    "CA-14": _ca14,
    "CA-15": _manual(
        "DB_COUNT",
        "Cloud DB for MySQL 이 없습니다(다른 Cloud DB 는 담당자 확인)",
        "Cloud DB 감사 로그(audit)·DB 서버 로그 설정은 API 로 확인할 수 없습니다",
    ),
    "CA-16": _manual(
        "BUCKET_COUNT",
        "Object Storage 버킷이 없습니다",
        "Object Storage 버킷 접근 로그 설정은 API 로 확인할 수 없습니다",
    ),
    "CA-17": _ca17,
    "CA-18": _ca18,
    "CA-19": _manual(
        "SERVER_COUNT",
        "서버가 없습니다(다른 리소스의 이상 징후 알림은 담당자 확인)",
        "Security Monitoring·Cloud Insight 이벤트 알림 설정은 API 로 확인할 수 없습니다",
    ),
}

NCP_RULES: list[Rule] = [
    Rule(code, code, checked(judge, "Sub Account·VPC 조회")) for code, judge in _JUDGES.items()
]
