#!/usr/bin/env python3
# =============================================================================
# 시스템 취약점 진단 - Oracle Cloud Infrastructure(OCI) 표준 점검 스크립트
#   대상: OCI 테넌시 1개 전체(접근 가능한 모든 구획), 구독한 모든 리전
#   기준: KISA 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (클라우드 CA-01~CA-19)
#
# 이 스크립트는 읽기 전용입니다. OCI CLI 의 조회(list/get, 리소스 검색) 명령만 쓰고 설정을 바꾸지 않습니다.
# 판정에 필요한 근거만 모아 현재 디렉터리에 <자산 이름>_oci_<일시>.txt 파일로 저장합니다.
# 비밀번호·키·IP 주소·이메일 주소는 수집하지 않습니다(사용자는 이름의 @ 앞부분만 남김).
# 오류는 오류 코드만 남깁니다(오류 원문에는 OCID·사용자 정보가 들어 있어 남기지 않음).
#
# 실행 환경: OCI Cloud Shell(권장, 로그인한 사용자 권한으로 실행) 또는 OCI CLI 3.x 와 Python 3.8 이상
# 필요 권한(예: 점검용 그룹 'Auditors'):
#   Allow group Auditors to inspect all-resources in tenancy
#   Allow group Auditors to read all-resources in tenancy
#   (Identity Domain 사용자·비밀번호 정책 조회는 도메인의 'Security Administrator' 또는 감사자 역할이 있으면 더 정확)
#
# 실행: python3 kisa_check_oci.py                  # 자산 이름 oci-<테넌시 이름>
#       python3 kisa_check_oci.py kc-oci-prod      # 자산 이름(영문·숫자·._-) 지정
# =============================================================================
import configparser
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

SCRIPT_VERSION = "1.0.1"
IDLE_DAYS = 90
NOW = datetime.now(timezone.utc)
ADMIN_GROUP = "Administrators"
# 관리 권한으로 보는 동사·리소스(정책 문장)
INSTANCE_RESOURCES = {"all-resources", "instance-family", "instances", "compute-management-family"}
NETWORK_RESOURCES = {
    "all-resources",
    "virtual-network-family",
    "vcns",
    "subnets",
    "security-lists",
    "network-security-groups",
    "internet-gateways",
    "route-tables",
}
STATEMENT = re.compile(
    r"^\s*allow\s+(group|any-user|any-group|dynamic-group|service)\s*(.*?)\s+to\s+"
    r"(inspect|read|use|manage)\s+(\S+)\s+in\s+(tenancy|compartment\s+(?:id\s+)?\S+)(.*)$",
    re.IGNORECASE,
)
OPEN_SOURCES = {"0.0.0.0/0", "::/0"}
PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "all": "all"}


class OciError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def run_oci(args):
    """OCI CLI 한 번 실행(JSON). 시험할 때 이 함수만 바꿔 끼운다."""
    try:
        proc = subprocess.run(
            ["oci", *args, "--output", "json"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except FileNotFoundError:
        raise OciError("NO_CLI") from None
    except subprocess.TimeoutExpired:
        raise OciError("TIMEOUT") from None
    if proc.returncode != 0:
        match = re.search(r'"code"\s*:\s*"([A-Za-z0-9_.]+)"', proc.stderr or "")
        if not match:
            match = re.search(r"\b(NotAuthorized\w*|NotAuthenticated|NotFound|InvalidParameter|"
                              r"TooManyRequests|ServiceError)\b", proc.stderr or "")
        raise OciError(match.group(1) if match else f"EXIT{proc.returncode}")
    text = (proc.stdout or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError:
        raise OciError("BAD_RESPONSE") from None


def data_of(result):
    if isinstance(result, dict) and "data" in result:
        return result["data"]
    return result


def items_of(result):
    data = data_of(result)
    if isinstance(data, dict):
        data = data.get("items") if "items" in data else data.get("resources", data)
    return data if isinstance(data, list) else []


# --- 값 정리 ----------------------------------------------------------------------------------


def clean(value):
    """KEY=값 한 칸에 들어가도록 공백·제어 문자를 _ 로 바꾼다."""
    text = "-" if value is None or value == "" else str(value)
    return re.sub(r"[\s=]+", "_", text)[:120]


def user_name(value):
    """사용자 이름이 이메일이면 @ 앞부분만 남긴다."""
    return clean(str(value or "-").split("@", 1)[0])


def flag(value):
    return "true" if value is True or str(value).lower() == "true" else "false"


def norm(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def find(node, key):
    """중첩된 응답에서 키(대소문자·하이픈 무시)를 찾아 첫 값을 돌려준다."""
    want = norm(key)
    if isinstance(node, dict):
        for k, v in node.items():
            if norm(k) == want:
                return v
        for v in node.values():
            found = find(v, key)
            if found is not None:
                return found
    elif isinstance(node, list):
        for v in node:
            found = find(v, key)
            if found is not None:
                return found
    return None


def parse_time(text):
    if not text:
        return None
    value = str(text).strip().replace("Z", "+00:00")
    value = re.sub(r"\.(\d{6})\d+", r".\1", value)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def days_since(text):
    parsed = parse_time(text)
    return "N/A" if parsed is None else str(max(0, (NOW - parsed).days))


def alive(item):
    state = str(item.get("lifecycle-state") or "").upper()
    return state not in {"TERMINATED", "TERMINATING", "DELETED", "DELETING", "FAILED"}


# --- 수집 -------------------------------------------------------------------------------------


class Collector:
    def __init__(self, tenancy):
        self.tenancy = tenancy
        self.errors = {}
        self.unavailable = {}

    def call(self, key, args, default=None, optional=False):
        try:
            return run_oci(args)
        except OciError as exc:
            (self.unavailable if optional else self.errors)[key] = exc.code
            return default

    def list(self, key, args, optional=False):
        """목록 조회(끝 페이지까지). '--all' 을 받지 않는 명령이면 그대로 한 번 더 조회한다."""
        try:
            return items_of(run_oci([*args, "--all"]))
        except OciError as exc:
            if exc.code != "EXIT2":
                (self.unavailable if optional else self.errors)[key] = exc.code
                return []
        return items_of(self.call(key, args, default={}, optional=optional))

    def error_lines(self, *prefixes):
        lines = [
            f"ERROR={key} CODE={code}"
            for key, code in sorted(self.errors.items())
            if any(key == p or key.startswith(p + ".") for p in prefixes)
        ]
        lines += [
            f"UNAVAILABLE={key} CODE={code}"
            for key, code in sorted(self.unavailable.items())
            if any(key == p or key.startswith(p + ".") for p in prefixes)
        ]
        return lines


def tenancy_id():
    for name in ("OCI_TENANCY", "OCI_CLI_TENANCY"):
        if os.environ.get(name, "").startswith("ocid1.tenancy."):
            return os.environ[name]
    path = os.environ.get("OCI_CLI_CONFIG_FILE") or os.path.expanduser("~/.oci/config")
    parser = configparser.ConfigParser()
    try:
        parser.read(path, encoding="utf-8")
    except (OSError, configparser.Error):
        return ""
    profile = os.environ.get("OCI_CLI_PROFILE", "DEFAULT")
    section = parser[profile] if parser.has_section(profile) else parser.defaults()
    value = section.get("tenancy", "") if section else ""
    return value if value.startswith("ocid1.tenancy.") else ""


def collect_identity(c):
    t = c.tenancy
    print("[수집] 테넌시·리전·구획", file=sys.stderr)
    c.tenancy_info = data_of(c.call("tenancy", ["iam", "tenancy", "get", "--tenancy-id", t], {})) or {}
    regions = items_of(c.call("regions", ["iam", "region-subscription", "list", "--tenancy-id", t], {}))
    c.regions = sorted(r.get("region-name") for r in regions if r.get("status", "READY") == "READY")
    c.home = next((r.get("region-name") for r in regions if r.get("is-home-region")), None)
    comps = c.list(
        "compartments",
        [
            "iam", "compartment", "list", "--compartment-id", t,
            "--compartment-id-in-subtree", "true", "--access-level", "ACCESSIBLE",
            "--lifecycle-state", "ACTIVE",
        ],
    )
    c.compartments = {t: "root"}
    c.compartments.update({x["id"]: x.get("name") or x["id"][-8:] for x in comps if x.get("id")})

    print("[수집] 사용자·그룹·정책", file=sys.stderr)
    c.domains = [
        d for d in c.list("domains", ["iam", "domain", "list", "--compartment-id", t], optional=True)
        if d.get("lifecycle-state", "ACTIVE") == "ACTIVE" and d.get("url")
    ]
    c.users = []
    for d in c.domains:
        dname = clean(d.get("display-name"))
        found = c.list(
            f"domainusers.{dname}",
            [
                "identity-domains", "users", "list", "--endpoint", d["url"], "--attributes",
                "userName,active,meta,urn:ietf:params:scim:schemas:oracle:idcs:extension:userState:User,"
                "urn:ietf:params:scim:schemas:oracle:idcs:extension:userState:User:lastSuccessfulLoginDate,"
                "urn:ietf:params:scim:schemas:oracle:idcs:extension:mfa:User,"
                "urn:ietf:params:scim:schemas:oracle:idcs:extension:user:User",
            ],
            optional=True,
        )
        for u in found:
            mfa = find(u, "mfaStatus")
            c.users.append(
                {
                    "name": find(u, "userName"),
                    "domain": dname,
                    "active": find(u, "active") is not False,
                    "console": True,
                    "federated": find(u, "isFederatedUser") is True,
                    "mfa": "enrolled" if str(mfa).upper() == "ENROLLED" else ("none" if mfa else "unknown"),
                    "login": find(u, "lastSuccessfulLoginDate"),
                    "created": find(u, "created"),
                }
            )
    # 도메인에서 MFA 상태가 하나라도 보이면, 상태가 없는 사용자는 미등록으로 본다
    for d in {u["domain"] for u in c.users}:
        same = [u for u in c.users if u["domain"] == d]
        if any(u["mfa"] != "unknown" for u in same):
            for u in same:
                if u["mfa"] == "unknown":
                    u["mfa"] = "none"
    # IAM 사용자 목록(도메인 사용자의 마지막 로그인 시각을 보충하는 데에도 쓴다)
    iam_users = c.list("iamusers", ["iam", "user", "list", "--compartment-id", t], optional=bool(c.users))
    iam_login = {
        str(u.get("name") or "").lower(): u.get("last-successful-login-time")
        for u in iam_users
        if u.get("last-successful-login-time")
    }
    for u in c.users:
        if not u["login"]:
            u["login"] = iam_login.get(str(u["name"] or "").lower())
    if not c.users:
        for u in iam_users:
            caps = u.get("capabilities") or {}
            c.users.append(
                {
                    "name": u.get("name"),
                    "domain": "IAM",
                    "active": u.get("lifecycle-state", "ACTIVE") == "ACTIVE",
                    "console": caps.get("can-use-console-password", True) is not False,
                    "federated": bool(u.get("identity-provider-id")),
                    "mfa": "enrolled" if u.get("is-mfa-activated") else "none",
                    "login": u.get("last-successful-login-time"),
                    "created": u.get("time-created"),
                }
            )

    c.groups = {g["id"]: g.get("name") for g in c.list("groups", ["iam", "group", "list", "--compartment-id", t]) if g.get("id")}
    c.members = {}
    for gid, gname in c.groups.items():
        rows = c.list(
            f"members.{clean(gname)}",
            ["iam", "group", "list-users", "--compartment-id", t, "--group-id", gid],
        )
        c.members[gname] = sorted(user_name(m.get("name")) for m in rows)

    c.statements = []
    for cid, cname in c.compartments.items():
        for p in c.list(f"policies.{clean(cname)}", ["iam", "policy", "list", "--compartment-id", cid]):
            for text in p.get("statements") or []:
                parsed = parse_statement(text)
                if parsed:
                    parsed["policy"] = clean(p.get("name"))
                    c.statements.append(parsed)

    c.password = []
    for d in c.domains:
        dname = clean(d.get("display-name"))
        for pol in c.list(
            f"pwpolicy.{dname}",
            ["identity-domains", "password-policies", "list", "--endpoint", d["url"], "--attribute-sets", "all"],
            optional=True,
        ):
            c.password.append(
                {
                    "source": f"{dname}/{clean(find(pol, 'name'))}",
                    "length": find(pol, "minLength"),
                    "upper": find(pol, "minUpperCase"),
                    "lower": find(pol, "minLowerCase"),
                    "numeric": find(pol, "minNumerals"),
                    "special": find(pol, "minSpecialChars"),
                    "expires": find(pol, "passwordExpiresAfter"),
                    "lockout": find(pol, "maxIncorrectAttempts"),
                    "priority": find(pol, "priority"),
                    "groups": len(find(pol, "groups") or []),
                    "default": str(find(pol, "name")) == "defaultPasswordPolicy",
                }
            )
    if not c.password:
        auth = data_of(c.call("authpolicy", ["iam", "authentication-policy", "get", "--compartment-id", t], {}, optional=True)) or {}
        pw = auth.get("password-policy") or {}
        if pw:
            c.password.append(
                {
                    "source": "IAM",
                    "length": pw.get("minimum-password-length"),
                    "upper": 1 if pw.get("is-uppercase-characters-required") else 0,
                    "lower": 1 if pw.get("is-lowercase-characters-required") else 0,
                    "numeric": 1 if pw.get("is-numeric-characters-required") else 0,
                    "special": 1 if pw.get("is-special-characters-required") else 0,
                    "expires": None,
                    "lockout": 10,
                    "priority": None,
                    "groups": 0,
                    "default": True,
                }
            )

    c.audit = data_of(c.call("audit", ["audit", "config", "get", "--compartment-id", t], {})) or {}
    c.cloudguard = data_of(c.call("cloudguard", ["cloud-guard", "configuration", "get", "--compartment-id", t], {})) or {}


def parse_statement(text):
    match = STATEMENT.match(text or "")
    if not match:
        return None
    kind, subject, verb, resource, scope, rest = match.groups()
    subject = subject.strip().strip("'\"")
    if "/" in subject:
        subject = subject.split("/")[-1].strip("'\"")
    if subject.lower().startswith("id "):
        subject = subject[3:].strip()[-8:]
    scope = scope.lower()
    return {
        "kind": kind.lower(),
        "subject": clean(subject) if subject else "-",
        "verb": verb.lower(),
        "resource": resource.lower(),
        "scope": "tenancy" if scope == "tenancy" else "compartment",
        "condition": "yes" if "where" in rest.lower() else "no",
    }


def active_compartments(c, region):
    """리소스 검색으로 리소스가 있는 구획만 고른다. 검색이 안 되면 모든 구획."""
    query = (
        "query instance, vcn, subnet, securitylist, networksecuritygroup, bucket, autonomousdatabase, "
        "mysqldbsystem, dbsystem, loadbalancer, loggroup, serviceconnector, eventrule, alarm resources"
    )
    found = items_of(
        c.call(
            f"search.{region}",
            ["search", "resource", "structured-search", "--query-text", query, "--limit", "1000", "--region", region],
            {},
            optional=True,
        )
    )
    # 검색이 안 되거나 한 번에 다 받지 못했으면(1000개 이상) 모든 구획을 조회한다
    if f"search.{region}" in c.unavailable or len(found) >= 1000:
        return dict(c.compartments)
    ids = {x.get("compartment-id") for x in found}
    return {cid: name for cid, name in c.compartments.items() if cid in ids}


def collect_region(c, region):
    print(f"[수집] 리전 {region}", file=sys.stderr)
    comps = active_compartments(c, region)
    r = ["--region", region]
    ns = data_of(c.call(f"namespace.{region}", ["os", "ns", "get", *r], "")) if comps else ""
    ads = [
        a.get("name")
        for a in c.list(f"ads.{region}", ["iam", "availability-domain", "list", "--compartment-id", c.tenancy, *r])
    ] if comps else []

    for cid, cname in comps.items():
        k = f"{region}.{clean(cname)}"
        cc = ["--compartment-id", cid, *r]
        for inst in c.list(f"instances.{k}", ["compute", "instance", "list", *cc]):
            if not alive(inst):
                continue
            vnics = c.list(f"vnics.{k}", ["compute", "instance", "list-vnics", "--instance-id", inst["id"], *r])
            c.instances.append(
                {
                    "id": inst["id"],
                    "name": clean(inst.get("display-name")),
                    "region": region,
                    "subnets": {v.get("subnet-id") for v in vnics},
                    "public": any(v.get("public-ip") for v in vnics),
                }
            )
        for vcn in c.list(f"vcns.{k}", ["network", "vcn", "list", *cc]):
            if alive(vcn):
                c.vcns[vcn["id"]] = {"name": clean(vcn.get("display-name")), "region": region}
        for sn in c.list(f"subnets.{k}", ["network", "subnet", "list", *cc]):
            if alive(sn):
                c.subnets[sn["id"]] = {
                    "vcn": sn.get("vcn-id"),
                    "private": sn.get("prohibit-public-ip-on-vnic") is True,
                    "lists": set(sn.get("security-list-ids") or []),
                }
        for sl in c.list(f"seclists.{k}", ["network", "security-list", "list", *cc]):
            c.seclists[sl["id"]] = {
                "name": clean(sl.get("display-name")),
                "rules": [x for x in sl.get("ingress-security-rules") or [] if x.get("source") in OPEN_SOURCES],
            }
        for nsg in c.list(f"nsgs.{k}", ["network", "nsg", "list", *cc]):
            rules = c.list(f"nsgrules.{k}", ["network", "nsg", "rules", "list", "--nsg-id", nsg["id"], *r])
            c.nsgs.append(
                {
                    "name": clean(nsg.get("display-name")),
                    "rules": [
                        x for x in rules
                        if x.get("direction") == "INGRESS" and x.get("source") in OPEN_SOURCES
                    ],
                }
            )
        if ns:
            for b in c.list(f"buckets.{k}", ["os", "bucket", "list", "--namespace-name", ns, *cc]):
                info = data_of(
                    c.call(f"bucket.{k}", ["os", "bucket", "get", "--namespace-name", ns, "--bucket-name", b["name"], *r], {})
                ) or {}
                c.buckets.append(
                    {
                        "name": clean(b.get("name")),
                        "region": region,
                        "public": info.get("public-access-type") or "unknown",
                    }
                )
        for adb in c.list(f"adbs.{k}", ["db", "autonomous-database", "list", *cc]):
            if not alive(adb):
                continue
            c.dbs.append(
                {
                    "name": clean(adb.get("display-name")),
                    "kind": "adb",
                    "region": region,
                    "public": "no" if adb.get("private-endpoint") or adb.get("subnet-id") else "yes",
                    "acl": len(adb.get("whitelisted-ips") or []),
                    "kms": "customer" if adb.get("kms-key-id") and "ORACLE_MANAGED" not in str(adb.get("kms-key-id")) else "oracle",
                    "audit": "datasafe" if str(adb.get("data-safe-status")).upper() == "REGISTERED" else "default",
                    "backup": "automatic",
                    "retention": adb.get("backup-retention-period-in-days") or "-",
                }
            )
        for m in c.list(f"mysql.{k}", ["mysql", "db-system", "list", *cc]):
            if not alive(m):
                continue
            info = data_of(c.call(f"mysqlget.{k}", ["mysql", "db-system", "get", "--db-system-id", m["id"], *r], {})) or {}
            backup = info.get("backup-policy") or {}
            c.dbs.append(
                {
                    "name": clean(m.get("display-name")),
                    "kind": "mysql",
                    "region": region,
                    "public": "no",
                    "acl": 0,
                    "kms": "customer" if (info.get("encrypt-data") or {}).get("key-id") else "oracle",
                    "audit": "-",
                    "backup": "enabled" if backup.get("is-enabled") else "disabled",
                    "retention": backup.get("retention-in-days") or "-",
                }
            )
        for s in c.list(f"dbsystems.{k}", ["db", "system", "list", *cc]):
            if not alive(s):
                continue
            dbs = c.list(f"databases.{k}", ["db", "database", "list", "--db-system-id", s["id"], *cc])
            for db in dbs or [{}]:
                cfg = db.get("db-backup-config") or {}
                c.dbs.append(
                    {
                        "name": clean(f"{s.get('display-name')}/{db.get('db-name') or '-'}"),
                        "kind": "dbsystem",
                        "region": region,
                        "public": "no",
                        "acl": 0,
                        "kms": "customer" if db.get("kms-key-id") else "oracle",
                        "audit": "-",
                        "backup": "enabled" if cfg.get("auto-backup-enabled") else "disabled",
                        "retention": cfg.get("recovery-window-in-days") or "-",
                    }
                )
        for lb in c.list(f"lbs.{k}", ["lb", "load-balancer", "list", *cc]):
            if not alive(lb):
                continue
            for lname, li in sorted((lb.get("listeners") or {}).items()):
                ssl = li.get("ssl-configuration") or {}
                c.listeners.append(
                    {
                        "lb": clean(lb.get("display-name")),
                        "region": region,
                        "public": "no" if lb.get("is-private") else "yes",
                        "name": clean(lname),
                        "protocol": clean(li.get("protocol")),
                        "port": li.get("port"),
                        "tls": "yes" if ssl else "no",
                        "protocols": ",".join(ssl.get("protocols") or []) or "-",
                        "rulesets": len(li.get("rule-set-names") or []),
                    }
                )
        for g in c.list(f"loggroups.{k}", ["logging", "log-group", "list", *cc]):
            for log in c.list(f"logs.{k}", ["logging", "log", "list", "--log-group-id", g["id"], *r]):
                src = (log.get("configuration") or {}).get("source") or {}
                c.logs.append(
                    {
                        "name": clean(log.get("display-name")),
                        "group": g["id"],
                        "region": region,
                        "enabled": log.get("is-enabled") is not False,
                        "service": str(src.get("service") or log.get("log-type") or "-").lower(),
                        "resource": src.get("resource"),
                        "category": str(src.get("category") or "-").lower(),
                        "retention": log.get("retention-duration"),
                    }
                )
        for sc in c.list(f"connectors.{k}", ["sch", "service-connector", "list", *cc]):
            if not alive(sc):
                continue
            info = data_of(c.call(f"connector.{k}", ["sch", "service-connector", "get", "--service-connector-id", sc["id"], *r], {})) or {}
            source = info.get("source") or {}
            groups = [s.get("log-group-id") or "" for s in source.get("log-sources") or []]
            c.connectors.append(
                {
                    "name": clean(sc.get("display-name")),
                    "region": region,
                    "source": str(source.get("kind") or "-").lower(),
                    "audit": any(g == "_Audit" or g.startswith("_Audit") for g in groups),
                    "groups": set(groups),
                    "target": str((info.get("target") or {}).get("kind") or "-").lower(),
                }
            )
        c.event_rules += sum(
            1 for e in c.list(f"events.{k}", ["events", "rule", "list", *cc]) if e.get("is-enabled") and alive(e)
        )
        c.alarms += sum(
            1 for a in c.list(f"alarms.{k}", ["monitoring", "alarm", "list", *cc]) if a.get("is-enabled")
        )
        for ad in ads:
            for att in c.list(
                f"bootvols.{k}",
                ["compute", "boot-volume-attachment", "list", "--availability-domain", ad, *cc],
            ):
                if str(att.get("lifecycle-state")).upper() != "ATTACHED":
                    continue
                assigned = c.call(
                    f"bvpolicy.{k}",
                    [
                        "bv", "volume-backup-policy-assignment", "get-volume-backup-policy-asset-assignment",
                        "--asset-id", att.get("boot-volume-id"), *r,
                    ],
                )
                if assigned is not None:
                    c.boot_backup[att.get("instance-id")] = bool(items_of(assigned))


def collect(tenancy):
    c = Collector(tenancy)
    c.instances, c.vcns, c.subnets, c.seclists, c.nsgs = [], {}, {}, {}, []
    c.buckets, c.dbs, c.listeners, c.logs, c.connectors = [], [], [], [], []
    c.event_rules = c.alarms = 0
    c.boot_backup = {}
    collect_identity(c)
    for region in c.regions:
        collect_region(c, region)
    return c


# --- 출력 -------------------------------------------------------------------------------------


def stmt_line(s):
    return (
        f"POLICY={s['policy']} SUBJECT_TYPE={s['kind']} SUBJECT={s['subject']} VERB={s['verb']} "
        f"RESOURCE={s['resource']} SCOPE={s['scope']} CONDITION={s['condition']}"
    )


def grants(c, resources):
    return [
        stmt_line(s) for s in c.statements
        if s["verb"] in {"use", "manage"} and s["resource"] in resources
    ]


def vcn_layout(c):
    rows = []
    for vid, vcn in sorted(c.vcns.items(), key=lambda x: (x[1]["region"], x[1]["name"])):
        subs = {sid: s for sid, s in c.subnets.items() if s["vcn"] == vid}
        inst = [i for i in c.instances if i["subnets"] & set(subs)]
        rows.append((vid, vcn, subs, inst))
    return rows


def flow_logged(c, vid, subs):
    targets = {
        log["resource"] for log in c.logs
        if log["service"] == "flowlogs" and log["enabled"] and log["resource"]
    }
    return vid in targets or bool(targets & set(subs))


def port_text(rule):
    opts = rule.get("tcp-options") or rule.get("udp-options") or {}
    rng = opts.get("destination-port-range") or {}
    low, high = rng.get("min"), rng.get("max")
    if low is None:
        return "*"
    return str(low) if low == high else f"{low}-{high}"


def sections(c):
    out = {}
    console_users = [u for u in c.users if u["active"] and u["console"]]

    # CA-01 사용자 계정 관리
    lines = [f"$ oci identity-domains users list / oci iam user list (미사용 기준 {IDLE_DAYS}일)"]
    lines.append(f"IDLE_LIMIT={IDLE_DAYS}")
    if console_users and not any(u["login"] for u in console_users):
        lines.append("LOGIN_TIME=unavailable")
    for u in c.users:
        lines.append(
            f"USER={user_name(u['name'])} DOMAIN={u['domain']} ACTIVE={flag(u['active'])} "
            f"FEDERATED={flag(u['federated'])} IDLE_DAYS={days_since(u['login'] or u['created'])} "
            f"SIGNIN={'recorded' if u['login'] else 'never'}"
        )
    out["CA-01"] = lines + c.error_lines("iamusers", "domains", "domainusers")

    # CA-02 사용자 정책 관리
    lines = [f"$ oci iam group list-users ({ADMIN_GROUP} 그룹) / oci iam policy list (테넌시 전체 관리 권한)"]
    admins = c.members.get(ADMIN_GROUP, [])
    lines.append(f"ADMIN_GROUP={ADMIN_GROUP} MEMBERS={len(admins)}")
    # 사용자 이름은 업로드 화면의 계정 가림(USER=)에 걸리는 키로 남긴다
    lines += [f"MEMBER_OF={ADMIN_GROUP} USER={a}" for a in admins]
    lines += [
        stmt_line(s) for s in c.statements
        if s["verb"] == "manage" and s["resource"] == "all-resources" and s["scope"] == "tenancy"
    ]
    out["CA-02"] = lines + c.error_lines("groups", "members", "policies", "iamusers")

    # CA-03 MFA
    lines = ["$ oci identity-domains users list (MFA 등록 상태) / oci iam user list (isMfaActivated)"]
    for u in console_users:
        lines.append(f"USER={user_name(u['name'])} DOMAIN={u['domain']} FEDERATED={flag(u['federated'])} MFA={u['mfa']}")
    out["CA-03"] = lines + c.error_lines("iamusers", "domains", "domainusers")

    # CA-04 비밀번호 정책
    lines = ["$ oci identity-domains password-policies list / oci iam authentication-policy get"]
    for p in c.password:
        lines.append(
            f"PASSWORD_POLICY={clean(p['source'])} MIN_LENGTH={clean(p['length'])} UPPER={clean(p['upper'])} "
            f"LOWER={clean(p['lower'])} NUMERIC={clean(p['numeric'])} SPECIAL={clean(p['special'])} "
            f"EXPIRES_DAYS={clean(p['expires'])} LOCKOUT={clean(p['lockout'])} PRIORITY={clean(p['priority'])} "
            f"GROUPS={p['groups']} APPLIED={'yes' if p['default'] or p['groups'] or p['priority'] else 'no'}"
        )
    out["CA-04"] = lines + c.error_lines("pwpolicy", "authpolicy")

    # CA-05·06 서비스 정책
    lines = ["$ oci iam policy list (인스턴스 관리 권한: instance-family·instances·all-resources)"]
    out["CA-05"] = lines + grants(c, INSTANCE_RESOURCES) + [
        f"GROUP_MEMBERS={clean(g)} COUNT={len(m)}" for g, m in sorted(c.members.items())
    ] + c.error_lines("policies", "members")
    lines = ["$ oci iam policy list (네트워크 관리 권한: virtual-network-family 등)"]
    out["CA-06"] = lines + grants(c, NETWORK_RESOURCES) + [
        f"GROUP_MEMBERS={clean(g)} COUNT={len(m)}" for g, m in sorted(c.members.items())
    ] + c.error_lines("policies", "members")

    layout = vcn_layout(c)

    # CA-07 VCN 서브넷
    lines = ["$ oci network vcn/subnet list + compute instance list-vnics (VCN 별 공개·비공개 서브넷, 인스턴스 수)"]
    for _vid, vcn, subs, inst in layout:
        lines.append(
            f"VCN={vcn['name']} REGION={vcn['region']} "
            f"PUBLIC_SUBNETS={sum(1 for s in subs.values() if not s['private'])} "
            f"PRIVATE_SUBNETS={sum(1 for s in subs.values() if s['private'])} INSTANCES={len(inst)}"
        )
    out["CA-07"] = lines + c.error_lines("vcns", "subnets", "instances", "vnics")

    # CA-08 가상 네트워크 리소스
    lines = ["$ oci compute instance list-vnics (공인 IP 보유) / db autonomous-database list (공개 엔드포인트·ACL)"]
    for i in sorted(c.instances, key=lambda x: (x["region"], x["name"])):
        lines.append(f"INSTANCE={i['name']} REGION={i['region']} PUBLIC_IP={'yes' if i['public'] else 'no'}")
    for d in c.dbs:
        if d["kind"] == "adb":
            lines.append(f"ADB={d['name']} REGION={d['region']} PUBLIC_ENDPOINT={d['public']} ACL_ENTRIES={d['acl']}")
    out["CA-08"] = lines + c.error_lines("instances", "vnics", "adbs")

    # CA-09 접근 제어
    lines = ["$ oci network security-list list / nsg rules list (0.0.0.0/0·::/0 허용 인바운드 규칙)"]
    attached = set().union(*[s["lists"] for s in c.subnets.values()]) if c.subnets else set()
    for sid, sl in sorted(c.seclists.items(), key=lambda x: x[1]["name"]):
        for rule in sl["rules"]:
            lines.append(
                f"RULE={sl['name']} KIND=seclist ATTACHED={'yes' if sid in attached else 'no'} "
                f"PROTO={PROTOCOLS.get(str(rule.get('protocol')), clean(rule.get('protocol')))} "
                f"PORTS={port_text(rule)} SOURCE=any"
            )
    for nsg in c.nsgs:
        for rule in nsg["rules"]:
            lines.append(
                f"RULE={nsg['name']} KIND=nsg ATTACHED=yes "
                f"PROTO={PROTOCOLS.get(str(rule.get('protocol')), clean(rule.get('protocol')))} "
                f"PORTS={port_text(rule)} SOURCE=any"
            )
    out["CA-09"] = lines + c.error_lines("seclists", "nsgs", "nsgrules", "subnets")

    # CA-10 스토리지 퍼블릭 접근
    lines = ["$ oci os bucket get (publicAccessType)"]
    lines += [f"BUCKET={b['name']} REGION={b['region']} PUBLIC={clean(b['public'])}" for b in c.buckets]
    out["CA-10"] = lines + c.error_lines("namespace", "buckets", "bucket")

    # CA-11 RDB 암호화
    lines = ["$ oci db autonomous-database / mysql db-system / db system (저장 데이터 암호화·키 관리)"]
    lines += [
        f"DB={d['name']} KIND={d['kind']} REGION={d['region']} ENCRYPTED=platform KEY={d['kms']}"
        for d in c.dbs
    ]
    out["CA-11"] = lines + c.error_lines("adbs", "mysql", "mysqlget", "dbsystems", "databases")

    # CA-12 통신 구간 암호화
    lines = ["$ oci lb load-balancer list (리스너 프로토콜·SSL·TLS 버전)"]
    for li in c.listeners:
        lines.append(
            f"LISTENER={li['lb']}/{li['name']} REGION={li['region']} PUBLIC={li['public']} "
            f"PROTOCOL={li['protocol']} PORT={clean(li['port'])} TLS={li['tls']} "
            f"TLS_PROTOCOLS={clean(li['protocols'])} RULE_SETS={li['rulesets']}"
        )
    out["CA-12"] = lines + c.error_lines("lbs")

    # CA-13 사용자 계정 로깅
    lines = ["$ oci audit config get (감사 로그는 항상 기록, 보관 기간)"]
    lines.append(f"AUDIT=enabled RETENTION_DAYS={clean(c.audit.get('retention-period-days'))}")
    lines += [
        f"ARCHIVE={s['name']} REGION={s['region']} SOURCE=audit TARGET={clean(s['target'])}"
        for s in c.connectors if s["audit"]
    ]
    out["CA-13"] = lines + c.error_lines("audit", "connectors", "connector")

    # CA-14 인스턴스 로깅
    lines = ["$ oci logging log list (VCN·서브넷 흐름 로그)"]
    for vid, vcn, subs, inst in layout:
        lines.append(
            f"VCN={vcn['name']} REGION={vcn['region']} FLOW_LOG={'yes' if flow_logged(c, vid, subs) else 'no'} "
            f"INSTANCES={len(inst)}"
        )
    out["CA-14"] = lines + c.error_lines("loggroups", "logs", "vcns", "subnets")

    # CA-15 RDB 로깅
    lines = ["$ oci db autonomous-database list (Data Safe 등록·기본 감사) / mysql·db system"]
    lines += [f"DB={d['name']} KIND={d['kind']} REGION={d['region']} AUDIT={d['audit']}" for d in c.dbs]
    out["CA-15"] = lines + c.error_lines("adbs", "mysql", "dbsystems")

    # CA-16 오브젝트 스토리지 로깅
    lines = ["$ oci logging log list (Object Storage 읽기·쓰기 서비스 로그)"]
    for b in c.buckets:
        cats = sorted(
            {
                log["category"] for log in c.logs
                if log["service"] == "objectstorage" and log["enabled"] and log["resource"] == b["name"]
            }
        )
        lines.append(f"BUCKET={b['name']} REGION={b['region']} LOGS={','.join(cats) or 'none'}")
    out["CA-16"] = lines + c.error_lines("loggroups", "logs", "buckets")

    # CA-17 로그 보관 기간
    lines = ["$ oci audit config get / logging log list (보관 기간) / sch service-connector (Object Storage 보관)"]
    lines.append(f"AUDIT_RETENTION_DAYS={clean(c.audit.get('retention-period-days'))}")
    for s in c.connectors:
        lines.append(
            f"ARCHIVE={s['name']} REGION={s['region']} SOURCE={'audit' if s['audit'] else clean(s['source'])} "
            f"TARGET={clean(s['target'])}"
        )
    archived = set().union(*[s["groups"] for s in c.connectors if s["target"] == "objectstorage"]) if c.connectors else set()
    for log in c.logs:
        if log["service"] in {"flowlogs", "objectstorage", "waf", "loadbalancer"}:
            lines.append(
                f"LOG={log['name']} REGION={log['region']} SERVICE={clean(log['service'])} "
                f"RETENTION_DAYS={clean(log['retention'])} ARCHIVED={'yes' if log['group'] in archived else 'no'}"
            )
    out["CA-17"] = lines + c.error_lines("audit", "logs", "connectors", "connector")

    # CA-18 백업
    lines = ["$ oci bv volume-backup-policy-assignment (부트 볼륨 백업 정책) / DB 자동 백업"]
    for i in sorted(c.instances, key=lambda x: (x["region"], x["name"])):
        state = c.boot_backup.get(i["id"])
        lines.append(
            f"INSTANCE={i['name']} REGION={i['region']} BACKUP_POLICY="
            f"{'yes' if state else ('no' if state is False else 'unknown')}"
        )
    lines += [
        f"DB={d['name']} KIND={d['kind']} REGION={d['region']} BACKUP={d['backup']} RETENTION_DAYS={clean(d['retention'])}"
        for d in c.dbs
    ]
    out["CA-18"] = lines + c.error_lines("bootvols", "bvpolicy", "ads", "adbs", "mysqlget", "databases")

    # CA-19 이상징후 알림
    lines = ["$ oci cloud-guard configuration get / events rule list / monitoring alarm list"]
    lines.append(
        f"CLOUD_GUARD={clean(c.cloudguard.get('status') or 'unknown')} "
        f"REPORTING_REGION={clean(c.cloudguard.get('reporting-region'))}"
    )
    lines.append(f"EVENT_RULES={c.event_rules} ALARMS={c.alarms}")
    out["CA-19"] = lines + c.error_lines("cloudguard", "events", "alarms")

    search_errors = [f"UNAVAILABLE={k} CODE={v}" for k, v in sorted(c.unavailable.items()) if k.startswith("search.")]
    if search_errors:
        out["CA-07"] += search_errors
    return out


def main(argv):
    name = argv[1] if len(argv) > 1 else ""
    if name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,59}", name):
        print("자산 이름은 영문·숫자·._- 60자 이내로 입력하세요.", file=sys.stderr)
        return 1
    tenancy = tenancy_id()
    if not tenancy:
        print("테넌시 OCID 를 찾지 못했습니다. OCI Cloud Shell 에서 실행하거나 ~/.oci/config 를 설정하세요.", file=sys.stderr)
        return 1
    try:
        run_oci(["iam", "region-subscription", "list", "--tenancy-id", tenancy])
    except OciError as exc:
        print(f"OCI CLI 조회에 실패했습니다(오류 코드 {exc.code}). 로그인·권한을 확인하세요.", file=sys.stderr)
        return 1

    print("테넌시 전체·구독 리전 전체를 조회합니다. 리소스 수에 따라 수 분~수십 분 걸릴 수 있습니다.")
    c = collect(tenancy)
    tname = re.sub(r"[^A-Za-z0-9._-]+", "-", str(c.tenancy_info.get("name") or "")).strip("-")[:60]
    host = name or (f"oci-{tname}" if tname else f"oci-{tenancy[-8:]}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", host):
        host = f"oci-{tenancy[-8:]}"
    out = sections(c)

    stamp = datetime.now().astimezone()
    path = f"{host}_oci_{stamp.strftime('%Y%m%d%H%M%S')}.txt"
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            f"[START] OS=OCI HOSTNAME={host} DATE={stamp.strftime('%Y-%m-%dT%H:%M:%S%z')} "
            f"SCRIPT=kisa_check_oci VERSION={SCRIPT_VERSION}\n"
        )
        handle.write(
            f"[INFO] DISTRO=OCI tenancy {tname or tenancy[-8:]} home {c.home or '-'} "
            f"regions {len(c.regions)} compartments {len(c.compartments)}\n"
        )
        for code in sorted(out):
            handle.write(f"\n==== {code} BEGIN ====\n")
            handle.write("\n".join(out[code]) + "\n")
            handle.write(f"==== {code} END ====\n")
        handle.write("\n[END]\n")
    failed = len(c.errors)
    note = f" (조회 실패 {failed}건: 해당 항목은 담당자 확인으로 표시됩니다)" if failed else ""
    print(f"완료: {path}{note}")
    print("Cloud Shell 메뉴의 '다운로드'로 내려받아 시스템 취약점 진단 화면의 '로그 업로드'에서 올려 주세요.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        print("\n중단했습니다.", file=sys.stderr)
        sys.exit(130)
