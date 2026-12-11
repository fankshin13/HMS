"""OCI 클라우드 CA-01~CA-19 판정: kisa_check_oci.py 출력 형식(가짜 OCI CLI 응답으로 만든 결과)."""

import re
from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_oci.py"
CODES = [f"CA-{n:02d}" for n in range(1, 20)]
# CLI 로 판정 근거를 모을 수 없어 대상이 있으면 담당자 확인으로 두는 항목(MySQL 감사 로그)
MANUAL_CODES = {"CA-15"}


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(kind: str) -> str:
    return (FIXTURES / f"oci_{kind}.txt").read_text(encoding="utf-8")


def _replace_section(text: str, code: str, body: str) -> str:
    begin, end = f"==== {code} BEGIN ====\n", f"==== {code} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_all_sections() -> None:
    text = _fixture("default")
    log = parse_log(text)
    assert text.startswith("[START] OS=OCI HOSTNAME=oci-example ")
    assert log.os_type == "oci" and log.has_end and log.error_lines == []
    assert log.info["DISTRO"] == ["OCI tenancy example home ap-seoul-1 regions 2 compartments 3"]
    assert sorted(_statuses(text)) == CODES
    assert parse_log(_fixture("hardened")).hostname == "kc-oci-prod"


def test_default_tenancy_findings() -> None:
    s = _statuses(_fixture("default"))
    good = {c for c, (status, _) in s.items() if status != "vulnerable"}
    # 암호화(CA-11)·감사 로그(CA-13)는 OCI 에서 끌 수 없어 항상 양호,
    # 네트워크 관리 권한(CA-06)은 그룹에만 부여돼 있다
    assert good == {"CA-06", "CA-11", "CA-13"}
    assert (
        "old.park(199일)" in s["CA-01"][1] and "dev.choi(399일, 로그인 기록 없음)" in s["CA-01"][1]
    )
    assert (
        "구성원 4명(권고 3명 이하)" in s["CA-02"][1]
        and "group DevOps(root-policy)" in s["CA-02"][1]
    )
    assert "dev.choi" in s["CA-03"][1] and "admin.kim" not in s["CA-03"][1]
    assert "최소 길이" not in s["CA-04"][1] and "문자 종류 3종" not in s["CA-04"][1]
    assert "만료 120일" in s["CA-04"][1]
    assert "any-user(instance-family, root-policy)" in s["CA-05"][1]
    assert "vcn-prod(ap-seoul-1)" in s["CA-07"][1]
    assert "web01(공인 IP)" in s["CA-08"][1] and "kcadb(공개 엔드포인트" in s["CA-08"][1]
    assert "Default_Security_List tcp 22(SSH)" in s["CA-09"][1]
    assert "nsg-web tcp 3000-4000(MySQL·RDP·넓은 범위 1001개 포트)" in s["CA-09"][1]
    # 서브넷에 연결되지 않은 보안 목록·ICMP·서비스 포트는 문제 삼지 않는다
    assert (
        "old-list" not in s["CA-09"][1]
        and "icmp" not in s["CA-09"][1]
        and " 443" not in s["CA-09"][1]
    )
    assert "kc-public-img(ObjectRead)" in s["CA-10"][1] and "kc-backup" not in s["CA-10"][1]
    assert "lb-web/http HTTP 80" in s["CA-12"][1] and "TLSv1.1" in s["CA-12"][1]
    assert "vcn-prod" in s["CA-14"][1]
    assert "kc-backup(ap-seoul-1)" in s["CA-16"][1]
    assert "감사 로그 보관 90일" in s["CA-17"][1] and "vcn-flow(flowlogs 30일)" in s["CA-17"][1]
    assert (
        "app01(부트 볼륨 백업 정책 없음)" in s["CA-18"][1]
        and "kc-mysql(자동 백업 꺼짐)" in s["CA-18"][1]
    )
    assert "web01" not in s["CA-18"][1]
    assert "Cloud Guard 가 꺼져 있음" in s["CA-19"][1]


def test_hardened_tenancy_is_good_except_manual_items() -> None:
    s = _statuses(_fixture("hardened"))
    assert {c for c, (status, _) in s.items() if status != "good"} == MANUAL_CODES
    assert all("수동 확인" in s[c][1] for c in MANUAL_CODES)
    assert "kc-mysql(mysql)" in s["CA-15"][1]
    assert "그룹 Administrators(2명), ComputeAdmins 에만" in s["CA-05"][1]
    assert "NetworkAdmins(1명)" in s["CA-06"][1]
    assert "Object Storage 로 보관" in s["CA-17"][1]


def test_tenancy_without_resources_is_not_applicable() -> None:
    text = _fixture("hardened")
    for code in ("CA-07", "CA-08", "CA-10", "CA-11", "CA-12", "CA-14", "CA-15", "CA-16", "CA-18"):
        text = _replace_section(text, code, "$ oci (리소스 없음)")
    s = _statuses(text)
    assert all(
        s[c][0] == "na"
        for c in ("CA-07", "CA-08", "CA-10", "CA-11", "CA-12", "CA-14", "CA-15", "CA-16", "CA-18")
    )


def test_missing_login_and_mfa_data_needs_manual_review() -> None:
    body = (
        "$ oci identity-domains users list\nIDLE_LIMIT=90\nLOGIN_TIME=unavailable\n"
        "USER=a DOMAIN=Default ACTIVE=true FEDERATED=false IDLE_DAYS=400 LOGIN=never"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-01", body))["CA-01"]
    assert status == "vulnerable" and "수동 확인" in reason
    body = (
        "$ oci\nUSER=a DOMAIN=Default FEDERATED=false MFA=unknown\n"
        "USER=b DOMAIN=Okta FEDERATED=true MFA=unknown"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-03", body))["CA-03"]
    assert status == "vulnerable" and "a" in reason and "b" not in reason and "수동 확인" in reason


def test_query_errors_never_pass_silently() -> None:
    body = (
        "$ oci network security-list list\n"
        "ERROR=seclists.ap-seoul-1.prod CODE=NotAuthorizedOrNotFound"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-09", body))["CA-09"]
    assert status == "vulnerable" and "seclists.ap-seoul-1.prod(NotAuthorizedOrNotFound)" in reason
    assert "inspect·read" in reason


def test_any_protocol_rule_covers_all_ports() -> None:
    body = "$ oci\nRULE=sl-any KIND=seclist ATTACHED=yes PROTO=all PORTS=* SOURCE=any"
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-09", body))["CA-09"]
    assert status == "vulnerable" and "sl-any all *(전체 포트)" in reason


def test_script_is_read_only_and_keeps_no_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'SCRIPT_VERSION = "1.0.1"' in script
    # OCI CLI 는 run_oci() 한 곳에서만 실행한다
    assert script.count("subprocess.run(") == 1 and script.count('["oci"') == 1
    # 쓰기 명령(create·update·delete 등)을 쓰지 않는다
    commands = [
        re.findall(r'"([a-z-]+)"', block)
        for block in re.findall(r'\[((?:\s*"[a-z-]+",){3,})', script)
    ]
    assert len(commands) > 30, "명령 목록을 찾지 못함"
    allowed = (
        "list",
        "get",
        "structured-search",
        "list-vnics",
        "list-users",
        "get-volume-backup-policy-asset-assignment",
    )
    for words in commands:
        assert any(w in allowed for w in words), words
    for verb in ("create", "update", "delete", "terminate", "remove", "change", "action"):
        assert f'"{verb}"' not in script, verb
    # IP·이메일은 남기지 않는다(공인 IP 는 여부만, 사용자는 @ 앞부분만)
    assert 'public-ip")' not in script.replace('v.get("public-ip") for', "")
    assert 'split("@", 1)[0]' in script and 'whitelisted-ips") or [])' in script


def test_only_applied_password_policies_are_judged() -> None:
    s = _statuses(_fixture("default"))
    # 쓰지 않는 기본 제공 정책(simplePasswordPolicy, APPLIED=no)은 판정에서 뺀다
    assert "simplePasswordPolicy" not in s["CA-04"][1]
    assert "defaultPasswordPolicy" in s["CA-04"][1]
    body = (
        "$ oci identity-domains password-policies list\n"
        "PASSWORD_POLICY=Default/defaultPasswordPolicy MIN_LENGTH=12 UPPER=1 LOWER=1 NUMERIC=1 "
        "SPECIAL=- EXPIRES_DAYS=90 LOCKOUT=5 PRIORITY=- GROUPS=0 APPLIED=yes\n"
        "PASSWORD_POLICY=Default/simplePasswordPolicy MIN_LENGTH=8 UPPER=- LOWER=- NUMERIC=1 "
        "SPECIAL=- EXPIRES_DAYS=- LOCKOUT=20 PRIORITY=- GROUPS=0 APPLIED=no"
    )
    status, reason = _statuses(_replace_section(_fixture("default"), "CA-04", body))["CA-04"]
    assert status == "good" and "정책 1개" in reason


def test_version_100_keys_are_still_understood() -> None:
    body = (
        "$ oci\nIDLE_LIMIT=90\n"
        "USER=a DOMAIN=Default ACTIVE=true FEDERATED=false IDLE_DAYS=200 LOGIN=never"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-01", body))["CA-01"]
    assert status == "vulnerable" and "a(200일, 로그인 기록 없음)" in reason
    body = "$ oci\nADMIN_GROUP=Administrators MEMBERS=4\n" + "\n".join(
        f"ADMIN_MEMBER=Administrators USER=u{n}" for n in range(4)
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-02", body))["CA-02"]
    assert status == "vulnerable" and "구성원 4명" in reason
