"""NCP 클라우드 CA-01~CA-19 판정: kisa_check_ncp.py 출력 형식(가짜 NCP API 응답으로 만든 결과)."""

from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_ncp.py"
CODES = [f"CA-{n:02d}" for n in range(1, 20)]
# API 로 판정 근거를 모을 수 없어 대상이 있으면 담당자 확인으로 두는 항목
MANUAL_CODES = {"CA-15", "CA-16", "CA-17", "CA-19"}


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(kind: str) -> str:
    return (FIXTURES / f"ncp_{kind}.txt").read_text(encoding="utf-8")


def _replace_section(text: str, code: str, body: str) -> str:
    begin, end = f"==== {code} BEGIN ====\n", f"==== {code} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_all_sections() -> None:
    text = _fixture("default")
    log = parse_log(text)
    assert text.startswith("[START] OS=NCP HOSTNAME=ncp-2710 ")
    assert log.os_type == "ncp" and log.has_end and log.error_lines == []
    assert log.info["DISTRO"] == ["NCP account 2710 VPC region KR"]
    assert sorted(_statuses(text)) == CODES
    assert parse_log(_fixture("hardened")).hostname == "kc-ncp-prod"


def test_default_account_is_vulnerable_everywhere() -> None:
    s = _statuses(_fixture("default"))
    assert {c for c, (status, _) in s.items() if status != "vulnerable"} == set()
    assert "old.park(200일)" in s["CA-01"][1]
    assert "dev.choi(400일, 로그인 기록 없음)" in s["CA-01"][1]
    assert "4개(권고 3개 이하)" in s["CA-02"][1]
    assert "old.park" in s["CA-03"][1] and "admin.kim" not in s["CA-03"][1]
    assert "mfa.2(SAM0403)" in s["CA-03"][1]
    assert "dev.choi(NCP_VPC_SERVER_MANAGER)" in s["CA-05"][1]
    assert "dev.choi(NCP_VPC_MANAGER)" in s["CA-06"][1]
    assert "web01(공인 IP)" in s["CA-08"][1] and "shop-db-001(Public 도메인)" in s["CA-08"][1]
    assert "acg-web tcp 22(SSH)" in s["CA-09"][1]
    assert "3000-4000(MySQL·RDP·넓은 범위 1001개 포트)" in s["CA-09"][1]
    assert "443" not in s["CA-09"][1] and "icmp" not in s["CA-09"][1]
    assert "kc-assets" in s["CA-10"][1] and "kc-logs" not in s["CA-10"][1]
    assert "lb-web HTTP 80" in s["CA-12"][1] and "TLSV10" in s["CA-12"][1]
    assert "tracer(CAT403)" in s["CA-13"][1]
    assert "app01(스냅숏 없음)" in s["CA-18"][1] and "shop-db(자동 백업 꺼짐)" in s["CA-18"][1]


def test_hardened_account_is_good_except_manual_items() -> None:
    s = _statuses(_fixture("hardened"))
    assert {c for c, (status, _) in s.items() if status != "good"} == MANUAL_CODES
    assert all("수동 확인" in s[c][1] for c in MANUAL_CODES)
    assert "그룹 InfraOps 에만 할당" in s["CA-05"][1]
    assert "자동 비활성화 90일" in s["CA-01"][1]
    assert "최근 30일 1532건" in s["CA-13"][1]


def test_accounts_without_resources_are_not_applicable() -> None:
    text = _fixture("hardened")
    for code in ("CA-07", "CA-14"):
        text = _replace_section(text, code, "$ GET vpc")
    text = _replace_section(text, "CA-15", "$ (API 로 조회하지 않음)\nDB_COUNT=0")
    text = _replace_section(text, "CA-16", "$ (API 로 조회하지 않음)\nBUCKET_COUNT=0")
    s = _statuses(text)
    assert {c for c in ("CA-07", "CA-14", "CA-15", "CA-16") if s[c][0] == "na"} == {
        "CA-07",
        "CA-14",
        "CA-15",
        "CA-16",
    }


def test_main_account_only_needs_manual_review() -> None:
    body = "$ GET 서브 계정·그룹 정책\nSUB_ACCOUNTS=0"
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-02", body))["CA-02"]
    assert status == "vulnerable" and "메인 계정" in reason and "수동 확인" in reason


def test_query_errors_never_pass_silently() -> None:
    body = "$ GET vserver getAccessControlGroupRuleList\nERROR=acgs.rules.0 CODE=401"
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-09", body))["CA-09"]
    assert status == "vulnerable" and "acgs.rules.0(401)" in reason and "Sub Account" in reason


def test_acg_full_port_range_covers_admin_ports() -> None:
    body = "$ GET acg\nACG=acg-any PROTO=TCP PORTS=1-65535\nACG=acg-dns PROTO=UDP PORTS=53"
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-09", body))["CA-09"]
    assert status == "vulnerable" and "acg-any tcp 1-65535" in reason and "acg-dns" not in reason


def test_script_is_read_only_and_keeps_no_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'SCRIPT_VERSION="1.0.1"' in script
    # 로그인 기록 여부는 업로드 가림(LOGIN=)에 걸리지 않는 키로 남긴다
    assert " SIGNIN=" in script and " LOGIN=" not in script
    # 모든 요청은 send() 하나를 거치고, 호출하는 곳은 GET 뿐이다
    assert script.count('send("GET"') == 2 and script.count("send(") == 3
    for verb in ("POST", "PUT", "DELETE", "PATCH"):
        assert verb not in script, verb
    # 키는 실행할 때 입력받고 파일로 쓰지 않는다
    assert "getpass.getpass(" in script and "os.environ" not in script
    assert "KEYS.secret" not in script.split("handle.write")[1]
    # 이름·이메일은 남기지 않고 로그인 아이디만 남긴다
    assert "email" not in script and "'name'" not in script
    # 역할·계정 이름은 업로드 화면 가림(USER=·GROUP=)에 걸리는 키로 남긴다
    assert "USER={clean(" in script and " ROLE=" not in script
