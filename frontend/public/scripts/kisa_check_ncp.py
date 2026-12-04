#!/usr/bin/env python3
# =============================================================================
# 시스템 취약점 진단 - 네이버 클라우드 플랫폼(NCP) 표준 점검 스크립트
#   대상: NCP 계정 1개의 VPC 환경(기본 리전 KR)
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (클라우드 CA-01~CA-19)
#
# 이 스크립트는 읽기 전용입니다. NCP API 의 조회(GET) 요청만 보내고 설정을 바꾸지 않습니다.
# 판정에 필요한 근거만 모아 현재 디렉터리에 <자산 이름>_ncp_<일시>.txt 파일로 저장합니다.
# 비밀번호·키·IP 주소·이메일 주소·이름은 수집하지 않습니다(서브 계정은 로그인 아이디만 남김).
#
# 인증키(Access Key·Secret Key)는 실행할 때 화면에서 입력받습니다.
# 입력한 키는 메모리에서만 쓰고 파일·화면·로그에 남기지 않습니다.
# 조회 전용 서브 계정을 만들어 그 계정의 키를 쓰는 것을 권장합니다
# (정책 예: NCP_VPC_VIEWER·NCP_SERVER_VIEWER 등 조회 정책, Sub Account·Cloud Activity Tracer 조회,
#  Object Storage 조회).
#
# 실행 환경: Python 3.8 이상(표준 라이브러리만 사용), 인터넷(*.apigw.ntruss.com, kr.object.ncloudstorage.com)
# 실행: python3 kisa_check_ncp.py                 # 리전 KR, 자산 이름 ncp-<계정 번호>
#       python3 kisa_check_ncp.py KR kc-ncp-prod  # 리전과 자산 이름(영문·숫자·._-) 지정
# =============================================================================
import base64
import getpass
import hashlib
import hmac
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

SCRIPT_VERSION="1.0.1"
API = "https://ncloud.apigw.ntruss.com"
SUBACCOUNT = "https://subaccount.apigw.ntruss.com"
TRACER = "https://cloudactivitytracer.apigw.ntruss.com"
OBJECT_HOST = "kr.object.ncloudstorage.com"
OBJECT_REGION = "kr-standard"
IDLE_DAYS = 90
KST = timezone(timedelta(hours=9))
NOW = datetime.now(timezone.utc)
ADMIN_POLICIES = {"NCP_ADMINISTRATOR"}
ALL_USERS = ("/global/AllUsers", "/global/AuthenticatedUsers")


class ApiError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Keys:
    """인증키. 출력·예외 메시지에 값이 나오지 않도록 repr 을 가린다."""

    def __init__(self, access, secret):
        self.access = access
        self.secret = secret

    def __repr__(self):
        return "Keys(***)"


KEYS = Keys("", "")


def send(method, url, headers):
    """HTTP 요청 한 번. 시험할 때 이 함수만 바꿔 끼운다."""
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def error_code(status, body):
    """응답 본문에서 오류 코드만 뽑는다(메시지 원문은 남기지 않음)."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        match = re.search(rb"<Code>([A-Za-z0-9_.]+)</Code>", body or b"")
        return match.group(1).decode() if match else f"HTTP{status}"
    found = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("returnCode", "errorCode", "code") and isinstance(value, (str, int)):
                    found.append(str(value))
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    code = next((c for c in found if c not in ("0", "200")), "")
    return re.sub(r"[^A-Za-z0-9_.]", "", code)[:40] or f"HTTP{status}"


def ncp_get(base, path, params=None):
    """API Gateway 서명(HMAC-SHA256) 조회."""
    query = urllib.parse.urlencode(params or {})
    uri = f"{path}?{query}" if query else path
    stamp = str(int(time.time() * 1000))
    message = f"GET {uri}\n{stamp}\n{KEYS.access}".encode()
    signature = base64.b64encode(
        hmac.new(KEYS.secret.encode(), message, hashlib.sha256).digest()
    ).decode()
    headers = {
        "x-ncp-apigw-timestamp": stamp,
        "x-ncp-iam-access-key": KEYS.access,
        "x-ncp-apigw-signature-v2": signature,
        "Accept": "application/json",
    }
    try:
        status, body = send("GET", base + uri, headers)
    except (urllib.error.URLError, socket.timeout, OSError):
        raise ApiError("NETWORK") from None
    if status != 200:
        raise ApiError(error_code(status, body))
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ApiError("BAD_RESPONSE") from None


def vlist(service, action, list_key, region, **params):
    """VPC API 목록 조회(페이지 단위로 끝까지)."""
    items = []
    page = 1
    while True:
        query = {"regionCode": region, "responseFormatType": "json"}
        query.update(params)
        query.update({"pageNo": page, "pageSize": 1000})
        data = ncp_get(API, f"/{service}/v2/{action}", query)
        body = data.get(f"{action}Response") or {}
        chunk = body.get(list_key) or []
        items.extend(chunk)
        total = body.get("totalRows") or 0
        if not chunk or len(items) >= total or page >= 100:
            return items
        page += 1


def paged(base, path):
    """Sub Account API 목록 조회(page·size)."""
    items = []
    page = 0
    while True:
        data = ncp_get(base, path, {"page": page, "size": 100})
        items.extend(data.get("items") or [])
        if not data.get("hasNext") or page >= 100:
            return items
        page += 1


def object_get(path, query=""):
    """Object Storage(S3 호환) 조회. AWS 서명 v4."""
    stamp = datetime.now(timezone.utc)
    amz_date = stamp.strftime("%Y%m%dT%H%M%SZ")
    day = stamp.strftime("%Y%m%d")
    empty = hashlib.sha256(b"").hexdigest()
    canonical_headers = (
        f"host:{OBJECT_HOST}\nx-amz-content-sha256:{empty}\nx-amz-date:{amz_date}\n"
    )
    signed = "host;x-amz-content-sha256;x-amz-date"
    canonical = "\n".join(["GET", path, query, canonical_headers, signed, empty])
    scope = f"{day}/{OBJECT_REGION}/s3/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = ("AWS4" + KEYS.secret).encode()
    for part in (day, OBJECT_REGION, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": empty,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={KEYS.access}/{scope}, "
            f"SignedHeaders={signed}, Signature={signature}"
        ),
    }
    url = f"https://{OBJECT_HOST}{path}" + (f"?{query}" if query else "")
    try:
        status, body = send("GET", url, headers)
    except (urllib.error.URLError, socket.timeout, OSError):
        raise ApiError("NETWORK") from None
    if status != 200:
        raise ApiError(error_code(status, body))
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        raise ApiError("BAD_RESPONSE") from None


# --- 수집 결과 정리 ---------------------------------------------------------------------------


def clean(value):
    """KEY=값 한 칸에 들어가도록 공백·제어 문자를 _ 로 바꾼다."""
    text = "-" if value is None or value == "" else str(value)
    return re.sub(r"[\s=]+", "_", text)[:120]


def code_of(value):
    if isinstance(value, dict):
        return value.get("code") or "-"
    return value or "-"


def parse_time(text):
    if not text:
        return None
    value = str(text).strip().replace("Z", "+00:00")
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)
    value = value.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=KST)


def days_since(text):
    parsed = parse_time(text)
    return "N/A" if parsed is None else str(max(0, (NOW - parsed).days))


class Collector:
    def __init__(self, region):
        self.region = region
        self.data = {}
        self.errors = {}

    def load(self, key, fetch, default=None):
        try:
            self.data[key] = fetch()
        except ApiError as exc:
            self.errors[key] = exc.code
            self.data[key] = [] if default is None else default
        return self.data[key]

    def get(self, key):
        return self.data.get(key, [])

    def error_lines(self, *keys):
        return [
            f"ERROR={key} CODE={self.errors[key]}"
            for key in sorted(set(self.errors))
            if any(key == k or key.startswith(k + ".") for k in keys)
        ]


def collect(region):
    c = Collector(region)

    # 서브 계정·그룹·정책
    subs = c.load("subaccounts", lambda: paged(SUBACCOUNT, "/api/v1/sub-accounts"))
    details = {}
    for sub in subs:
        sid = sub.get("subAccountId")
        details[sid] = c.load(
            f"subaccounts.detail.{len(details)}",
            lambda sid=sid: ncp_get(SUBACCOUNT, f"/api/v1/sub-accounts/{sid}"),
            default={},
        ) or sub
    c.data["details"] = details
    mfa = {}
    for sub in subs:
        if sub.get("active") and sub.get("canConsoleAccess"):
            sid = sub.get("subAccountId")
            mfa[sid] = c.load(
                f"mfa.{len(mfa)}",
                lambda sid=sid: ncp_get(SUBACCOUNT, f"/api/v1/sub-accounts/{sid}/mfa"),
                default={"unknown": True},
            )
    c.data["mfa"] = mfa
    groups = c.load("groups", lambda: paged(SUBACCOUNT, "/api/v1/groups"))
    c.data["group_details"] = [
        c.load(
            f"groups.detail.{i}",
            lambda gid=g.get("groupId"): ncp_get(SUBACCOUNT, f"/api/v1/groups/{gid}"),
            default={},
        )
        for i, g in enumerate(groups)
    ]
    c.load(
        "idledisable",
        lambda: ncp_get(SUBACCOUNT, "/api/v1/tenant-settings/idle-disable-settings"),
        default={},
    )
    c.load(
        "passwordpolicy",
        lambda: ncp_get(SUBACCOUNT, "/api/v1/tenant-settings/sub-account-password-policy"),
        default={},
    )

    # 서버·네트워크
    c.load("servers", lambda: vlist("vserver", "getServerInstanceList", "serverInstanceList", region))
    c.load("vpcs", lambda: vlist("vpc", "getVpcList", "vpcList", region))
    c.load("subnets", lambda: vlist("vpc", "getSubnetList", "subnetList", region))
    acgs = c.load(
        "acgs",
        lambda: vlist("vserver", "getAccessControlGroupList", "accessControlGroupList", region),
    )
    rules = []
    for i, acg in enumerate(acgs):
        found = c.load(
            f"acgs.rules.{i}",
            lambda no=acg.get("accessControlGroupNo"): vlist(
                "vserver",
                "getAccessControlGroupRuleList",
                "accessControlGroupRuleList",
                region,
                accessControlGroupNo=no,
                accessControlGroupRuleTypeCode="INBND",
            ),
        )
        rules.extend((acg.get("accessControlGroupName"), rule) for rule in found)
    c.data["acg_rules"] = rules
    nics = c.load(
        "nics", lambda: vlist("vserver", "getNetworkInterfaceList", "networkInterfaceList", region)
    )
    flow = []
    numbers = [n.get("networkInterfaceNo") for n in nics if n.get("instanceNo")]
    for i in range(0, len(numbers), 50):
        params = {f"networkInterfaceNoList.{j + 1}": no for j, no in enumerate(numbers[i : i + 50])}
        flow.extend(
            c.load(
                f"flowlog.{i // 50}",
                lambda params=params: vlist(
                    "vserver",
                    "getFlowLogConfigurationList",
                    "flowLogConfigurationList",
                    region,
                    **params,
                ),
            )
        )
    c.data["flowlogs"] = flow
    c.load(
        "storages",
        lambda: vlist("vserver", "getBlockStorageInstanceList", "blockStorageInstanceList", region),
    )
    c.load(
        "snapshots",
        lambda: vlist(
            "vserver",
            "getBlockStorageSnapshotInstanceList",
            "blockStorageSnapshotInstanceList",
            region,
        ),
    )

    # Cloud DB for MySQL·Load Balancer
    c.load(
        "mysql", lambda: vlist("vmysql", "getCloudMysqlInstanceList", "cloudMysqlInstanceList", region)
    )
    lbs = c.load(
        "lbs",
        lambda: vlist(
            "vloadbalancer", "getLoadBalancerInstanceList", "loadBalancerInstanceList", region
        ),
    )
    listeners = []
    for i, lb in enumerate(lbs):
        found = c.load(
            f"lbs.listeners.{i}",
            lambda no=lb.get("loadBalancerInstanceNo"): vlist(
                "vloadbalancer",
                "getLoadBalancerListenerList",
                "loadBalancerListenerList",
                region,
                loadBalancerInstanceNo=no,
            ),
        )
        listeners.extend((lb, listener) for listener in found)
    c.data["listeners"] = listeners

    # Object Storage
    buckets = []
    root = c.load("buckets", lambda: object_get("/"), default=ET.Element("none"))
    for node in root.iter():
        if not node.tag.endswith("Bucket"):
            continue
        name = next((ch.text for ch in node if ch.tag.endswith("Name")), None)
        if not name:
            continue
        acl = c.load(
            f"buckets.acl.{len(buckets)}",
            lambda name=name: object_get("/" + urllib.parse.quote(name), "acl="),
            default=ET.Element("none"),
        )
        public = any(
            node_.tag.endswith("URI") and (node_.text or "").endswith(ALL_USERS)
            for node_ in acl.iter()
        )
        buckets.append((name, public, acl.tag == "none"))
    c.data["bucket_acl"] = buckets

    # Cloud Activity Tracer (최근 30일 이벤트 수)
    c.load(
        "tracer",
        lambda: ncp_get(TRACER, "/api/v2/activities", {"pageNo": 0, "pageSize": 1}),
        default={},
    )
    return c


# --- 항목별 출력 ------------------------------------------------------------------------------


def policy_holders(c):
    """(정책 이름, 정책 유형, 주체 종류, 주체 이름) 목록. 그룹 정책은 그룹 단위로 남긴다."""
    holders = []
    for detail in c.get("details").values():
        for policy in detail.get("policies") or []:
            holders.append(
                (policy.get("policyName"), policy.get("policyType"), "USER", detail.get("loginId"))
            )
    for group in c.get("group_details"):
        for policy in group.get("policies") or []:
            holders.append(
                (policy.get("policyName"), policy.get("policyType"), "GROUP", group.get("groupName"))
            )
    return holders


def admin_users(c):
    """관리자 정책을 직접 또는 그룹으로 받은 서브 계정."""
    found = {}
    for detail in c.get("details").values():
        if not detail.get("active", True):
            continue
        login = detail.get("loginId")
        for policy in detail.get("policies") or []:
            if policy.get("policyName") in ADMIN_POLICIES:
                found.setdefault(login, (policy.get("policyName"), "direct", detail))
    for group in c.get("group_details"):
        names = [p.get("policyName") for p in group.get("policies") or []]
        admin = next((n for n in names if n in ADMIN_POLICIES), None)
        if not admin:
            continue
        for member in group.get("subAccounts") or []:
            detail = next(
                (d for d in c.get("details").values() if d.get("loginId") == member.get("loginId")),
                {},
            )
            if detail and not detail.get("active", True):
                continue
            found.setdefault(member.get("loginId"), (admin, "group", detail))
    return found


def is_server_policy(name):
    return "SERVER" in name and not name.endswith("_VIEWER") or name == "NCP_INFRA_MANAGER"


def is_network_policy(name):
    keywords = ("VPC_MANAGER", "LOADBALANCER", "NETWORK", "NAT_GATEWAY", "VPN", "ACG")
    return (
        any(k in name for k in keywords) and not name.endswith("_VIEWER")
    ) or name == "NCP_INFRA_MANAGER"


def server_vpcs(c):
    """서버가 있는 VPC: (VPC 이름, VPC 번호, 서버 수)."""
    counts = {}
    for server in c.get("servers"):
        counts[server.get("vpcNo")] = counts.get(server.get("vpcNo"), 0) + 1
    names = {v.get("vpcNo"): v.get("vpcName") for v in c.get("vpcs")}
    return [(names.get(no) or no, no, n) for no, n in counts.items() if no]


def sections(c):
    out = {}
    details = c.get("details")

    # CA-01 미사용 계정
    lines = [f"$ GET /api/v1/sub-accounts + 장기 미사용 비활성화 설정 (미사용 기준 {IDLE_DAYS}일)"]
    lines.append(f"IDLE_LIMIT={IDLE_DAYS}")
    idle = c.data.get("idledisable") or {}
    if idle:
        lines.append(
            f"IDLE_DISABLE={clean(str(bool(idle.get('useIdleDisable'))).lower())} "
            f"DAYS={clean(idle.get('idleDisableDays'))}"
        )
    for detail in details.values():
        login_time = detail.get("lastLoginTime")
        since = days_since(login_time or detail.get("createTime"))
        lines.append(
            f"USER={clean(detail.get('loginId'))} "
            f"ACTIVE={clean(str(bool(detail.get('active'))).lower())} "
            f"CONSOLE={clean(str(bool(detail.get('canConsoleAccess'))).lower())} "
            f"API={clean(str(bool(detail.get('canAPIGatewayAccess'))).lower())} "
            f"IDLE_DAYS={since} SIGNIN={'recorded' if login_time else 'never'}"
        )
    out["CA-01"] = lines + c.error_lines("subaccounts", "idledisable")

    # CA-02 관리자 계정
    lines = ["$ GET 서브 계정·그룹 정책 (관리자 정책: NCP_ADMINISTRATOR)"]
    lines.append(f"SUB_ACCOUNTS={sum(1 for d in details.values() if d.get('active', True))}")
    for login, (policy, via, detail) in sorted(admin_users(c).items()):
        api = "-"
        if detail.get("canAPIGatewayAccess"):
            api = "limited" if detail.get("useApiAllowSource") else "any"
        lines.append(f"PERM={clean(policy)} USER={clean(login)} VIA={via} API_SOURCE={api}")
    out["CA-02"] = lines + c.error_lines("subaccounts", "groups")

    # CA-03 2차 인증
    lines = ["$ GET /api/v1/sub-accounts/{id}/mfa (콘솔 접근 가능 서브 계정)"]
    for sid, info in c.get("mfa").items():
        login = (details.get(sid) or {}).get("loginId")
        if info.get("unknown"):
            lines.append(f"USER={clean(login)} MFA_MANDATORY=unknown")
            continue
        types = ",".join(sorted(code_of(m.get("mfaType")) for m in info.get("mfaList") or []))
        lines.append(
            f"USER={clean(login)} MFA_MANDATORY={str(bool(info.get('isMfaMandatory'))).lower()} "
            f"MFA_TYPES={clean(types or 'none')}"
        )
    out["CA-03"] = lines + c.error_lines("subaccounts", "mfa")

    # CA-04 비밀번호 정책
    lines = ["$ GET /api/v1/tenant-settings/sub-account-password-policy"]
    policy = c.data.get("passwordpolicy") or {}
    if policy:
        lines.append(
            f"PASSWORD_POLICY=set "
            f"EXPIRATION={str(bool(policy.get('usePasswordExpiration'))).lower()} "
            f"DAYS={clean(policy.get('passwordExpirationDays'))}"
        )
    out["CA-04"] = lines + c.error_lines("passwordpolicy")

    # CA-05·06 서버·네트워크 관리 정책
    holders = policy_holders(c)
    for code, subject, test in (
        ("CA-05", "서버", is_server_policy),
        ("CA-06", "네트워크", is_network_policy),
    ):
        lines = [f"$ GET 서브 계정·그룹 정책 ({subject} 관리 정책, 조회 전용·관리자 정책 제외)"]
        for name, _kind, who, holder in sorted(holders, key=lambda h: (h[0] or "", h[3] or "")):
            if name and test(name) and name not in ADMIN_POLICIES:
                lines.append(f"PERM={clean(name)} {who}={clean(holder)}")
        out[code] = lines + c.error_lines("subaccounts", "groups")

    # CA-07 서브넷 분리
    lines = ["$ GET vpc getVpcList·getSubnetList + vserver getServerInstanceList (서버가 있는 VPC)"]
    for name, no, count in server_vpcs(c):
        subnets = [s for s in c.get("subnets") if s.get("vpcNo") == no]
        private = sum(1 for s in subnets if code_of(s.get("subnetType")) == "PRIVATE")
        lines.append(
            f"VPC={clean(name)} SERVERS={count} PRIVATE_SUBNETS={private} "
            f"PUBLIC_SUBNETS={len(subnets) - private}"
        )
    out["CA-07"] = lines + c.error_lines("servers", "vpcs", "subnets")

    # CA-08 공인 IP·공개 DB
    lines = ["$ GET vserver getServerInstanceList + vmysql getCloudMysqlInstanceList"]
    for server in c.get("servers"):
        public = "yes" if server.get("publicIp") or server.get("publicIpInstanceNo") else "no"
        lines.append(f"SERVER={clean(server.get('serverName'))} PUBLIC_IP={public}")
    for instance in c.get("mysql"):
        for server in instance.get("cloudMysqlServerInstanceList") or []:
            public = "yes" if server.get("publicDomain") else "no"
            lines.append(f"DB_SERVER={clean(server.get('cloudMysqlServerName'))} PUBLIC={public}")
    out["CA-08"] = lines + c.error_lines("servers", "mysql")

    # CA-09 ACG 인바운드 전체 허용
    lines = ["$ GET vserver getAccessControlGroupRuleList (인바운드, 출발지 0.0.0.0/0)"]
    for acg, rule in c.get("acg_rules"):
        if rule.get("ipBlock") not in ("0.0.0.0/0", "::/0"):
            continue
        lines.append(
            f"ACG={clean(acg)} PROTO={clean(code_of(rule.get('protocolType')))} "
            f"PORTS={clean(rule.get('portRange') or '*')}"
        )
    out["CA-09"] = lines + c.error_lines("acgs")

    # CA-10 Object Storage 공개
    lines = [f"$ Object Storage ListBuckets + GetBucketAcl ({OBJECT_REGION})"]
    for name, public, failed in c.get("bucket_acl"):
        state = "unknown" if failed else ("yes" if public else "no")
        lines.append(f"BUCKET={clean(name)} PUBLIC={state}")
    out["CA-10"] = lines + c.error_lines("buckets")

    # CA-11 DB 저장 데이터 암호화
    lines = ["$ GET vmysql getCloudMysqlInstanceList (isStorageEncryption)"]
    for instance in c.get("mysql"):
        servers = instance.get("cloudMysqlServerInstanceList") or []
        flags = {server.get("isStorageEncryption") for server in servers}
        state = "unknown" if not servers or None in flags else str(all(flags)).lower()
        lines.append(
            f"DB={clean(instance.get('cloudMysqlServiceName'))} ENGINE=mysql ENCRYPTED={state}"
        )
    out["CA-11"] = lines + c.error_lines("mysql")

    # CA-12 전송 구간 암호화(Load Balancer)
    lines = ["$ GET vloadbalancer getLoadBalancerListenerList"]
    for lb, listener in c.get("listeners"):
        lines.append(
            f"LB={clean(lb.get('loadBalancerName'))} "
            f"NET={clean(code_of(lb.get('loadBalancerNetworkType')))} "
            f"PROTO={clean(code_of(listener.get('protocolType')))} "
            f"PORT={clean(listener.get('port'))} "
            f"TLS_MIN={clean(code_of(listener.get('tlsMinVersionType')))}"
        )
    out["CA-12"] = lines + c.error_lines("lbs")

    # CA-13 감사 추적(Cloud Activity Tracer)
    lines = ["$ GET Cloud Activity Tracer /api/v2/activities (최근 30일)"]
    tracer = c.data.get("tracer") or {}
    if "tracer" not in c.errors:
        lines.append(f"ACTIVITY_TRACER=available RECENT_EVENTS={clean(tracer.get('totalElements', 0))}")
    out["CA-13"] = lines + c.error_lines("tracer")

    # CA-14 네트워크 흐름 로그(Flow Log)
    lines = ["$ GET vserver getNetworkInterfaceList + getFlowLogConfigurationList (서버가 있는 VPC)"]
    logged = {f.get("networkInterfaceNo") for f in c.get("flowlogs")}
    subnet_vpc = {s.get("subnetNo"): s.get("vpcNo") for s in c.get("subnets")}
    for name, no, count in server_vpcs(c):
        nics = [
            n
            for n in c.get("nics")
            if n.get("instanceNo") and subnet_vpc.get(n.get("subnetNo")) == no
        ]
        with_log = sum(1 for n in nics if n.get("networkInterfaceNo") in logged)
        lines.append(f"VPC={clean(name)} SERVERS={count} NICS={len(nics)} FLOW_LOG_NICS={with_log}")
    out["CA-14"] = lines + c.error_lines("servers", "subnets", "nics", "flowlog")

    # CA-15·16·17·19 는 API 로 판정 근거를 모을 수 없어 대상 수만 남긴다
    out["CA-15"] = [
        "$ (API 로 조회하지 않음) Cloud DB 감사 로그(audit)·DB 서버 로그 설정은 콘솔에서 확인",
        f"DB_COUNT={len(c.get('mysql'))}",
    ] + c.error_lines("mysql")
    out["CA-16"] = [
        "$ (API 로 조회하지 않음) Object Storage 접근 로그 설정은 콘솔에서 확인",
        f"BUCKET_COUNT={len(c.get('bucket_acl'))}",
    ] + c.error_lines("buckets")
    out["CA-17"] = [
        "$ (API 로 조회하지 않음) Cloud Activity Tracer·Cloud Log Analytics 보관 기간·"
        "Object Storage 보관 설정은 콘솔에서 확인",
        f"ACTIVITY_TRACER={'available' if 'tracer' not in c.errors else 'unknown'}",
    ]

    # CA-18 백업(블록 스토리지 스냅숏·Cloud DB 백업)
    lines = ["$ GET vserver getBlockStorageSnapshotInstanceList + vmysql getCloudMysqlInstanceList"]
    owner = {s.get("blockStorageInstanceNo"): s.get("serverInstanceNo") for s in c.get("storages")}
    snaps = {}
    for snap in c.get("snapshots"):
        server = owner.get(snap.get("originalBlockStorageInstanceNo"))
        if server:
            snaps[server] = snaps.get(server, 0) + 1
    for server in c.get("servers"):
        lines.append(
            f"SERVER={clean(server.get('serverName'))} "
            f"SNAPSHOTS={snaps.get(server.get('serverInstanceNo'), 0)}"
        )
    for instance in c.get("mysql"):
        lines.append(
            f"DB={clean(instance.get('cloudMysqlServiceName'))} "
            f"BACKUP={str(bool(instance.get('isBackup'))).lower()} "
            f"RETENTION={clean(instance.get('backupFileRetentionPeriod'))}"
        )
    out["CA-18"] = lines + c.error_lines("servers", "storages", "snapshots", "mysql")

    out["CA-19"] = [
        "$ (API 로 조회하지 않음) Security Monitoring·Cloud Insight 이벤트 알림 설정은 콘솔에서 확인",
        f"SERVER_COUNT={len(c.get('servers'))}",
    ]
    return out


def account_number(c):
    nrns = [d.get("nrn") or "" for d in c.get("details").values()]
    nrns += [g.get("nrn") or "" for g in c.get("group_details")]
    for nrn in nrns:
        parts = nrn.split(":")
        if len(parts) > 4 and parts[4].isdigit():
            return parts[4]
    return ""


def main(argv):
    region = (argv[1] if len(argv) > 1 else "KR").upper()
    name = argv[2] if len(argv) > 2 else ""
    if not re.fullmatch(r"[A-Z]{2,5}", region):
        print("리전 코드는 KR 처럼 영문 대문자로 입력하세요.", file=sys.stderr)
        return 1
    if name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,59}", name):
        print("자산 이름은 영문·숫자·._- 60자 이내로 입력하세요.", file=sys.stderr)
        return 1
    print("NCP 조회용 인증키를 입력하세요(입력 내용은 화면에 보이지 않고 저장되지 않습니다).")
    KEYS.access = getpass.getpass("Access Key ID: ").strip()
    KEYS.secret = getpass.getpass("Secret Key: ").strip()
    if not KEYS.access or not KEYS.secret:
        print("인증키가 비어 있습니다.", file=sys.stderr)
        return 1
    try:
        ncp_get(API, "/vserver/v2/getRegionList", {"responseFormatType": "json"})
    except ApiError as exc:
        print(f"NCP API 인증에 실패했습니다(오류 코드 {exc.code}). 키와 권한을 확인하세요.", file=sys.stderr)
        return 1

    print(f"리전 {region} 조회 중... (서버·네트워크 수에 따라 수 분 걸릴 수 있습니다)")
    c = collect(region)
    number = account_number(c)
    host = name or (f"ncp-{number}" if number else "ncp-account")
    out = sections(c)
    KEYS.access = KEYS.secret = ""

    stamp = datetime.now().astimezone()
    path = f"{host}_ncp_{stamp.strftime('%Y%m%d%H%M%S')}.txt"
    account = f"NCP account {number}" if number else "NCP account"
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            f"[START] OS=NCP HOSTNAME={host} DATE={stamp.strftime('%Y-%m-%dT%H:%M:%S%z')} "
            f"SCRIPT=kisa_check_ncp VERSION={SCRIPT_VERSION}\n"
        )
        handle.write(f"[INFO] DISTRO={account} VPC region {region}\n")
        for code in sorted(out):
            handle.write(f"\n==== {code} BEGIN ====\n")
            handle.write("\n".join(out[code]) + "\n")
            handle.write(f"==== {code} END ====\n")
        handle.write("\n[END]\n")
    failed = len(c.errors)
    note = f" (조회 실패 {failed}건: 해당 항목은 담당자 확인으로 표시됩니다)" if failed else ""
    print(f"완료: {path}{note}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        print("\n중단했습니다.", file=sys.stderr)
        sys.exit(130)
