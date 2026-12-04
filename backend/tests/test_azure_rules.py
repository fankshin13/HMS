"""Azure 클라우드 CA-01~CA-19 판정: kisa_check_azure.sh 출력 형식(가짜 Azure CLI 로 만든 결과)."""

from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_azure.sh"
CODES = [f"CA-{n:02d}" for n in range(1, 20)]


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(kind: str) -> str:
    return (FIXTURES / f"azure_{kind}.txt").read_text(encoding="utf-8")


def _replace_section(text: str, code: str, body: str) -> str:
    begin, end = f"==== {code} BEGIN ====\n", f"==== {code} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_all_sections() -> None:
    text = _fixture("default")
    log = parse_log(text)
    assert text.startswith("[START] OS=Azure HOSTNAME=KC-Prod ")
    assert log.os_type == "azure" and log.has_end and log.error_lines == []
    assert sorted(_statuses(text)) == CODES


def test_non_ascii_subscription_name_falls_back_to_subscription_id() -> None:
    log = parse_log(_fixture("hardened"))
    assert log.hostname == "azure-0000aaaa-1111-2222-3333-444455556666"


def test_default_subscription_is_vulnerable_except_fixed_password_policy() -> None:
    s = _statuses(_fixture("default"))
    assert {c for c, (status, _) in s.items() if status != "vulnerable"} == {"CA-04"}
    assert "old.lee(200일)" in s["CA-01"][1]
    assert "4명(권고 3명 이하)" in s["CA-02"][1] and "partner_x.com#EXT#(Owner)" in s["CA-02"][1]
    assert "Super_Operator" in s["CA-02"][1]
    assert "MFA enabled" in s["CA-03"][1]
    assert "net.choi(Network Contributor)" in s["CA-06"][1]
    assert "tcp 22(SSH)" in s["CA-09"][1]
    assert "3000-4000(MySQL·RDP·넓은 범위 1001개 포트)" in s["CA-09"][1]
    assert "443" not in s["CA-09"][1]
    assert "kclogs(설정 없음" in s["CA-10"][1]
    assert "law-sec(30일)" in s["CA-17"][1]


def test_hardened_subscription_is_good_everywhere() -> None:
    s = _statuses(_fixture("hardened"))
    assert {c: r for c, (status, r) in s.items() if status != "good"} == {}
    # 로그 저장 계정은 자기 자신의 Blob 로그가 없어도 된다
    assert "로그 저장 계정 제외" in s["CA-16"][1]


def test_unavailable_graph_lookup_does_not_block_other_evidence() -> None:
    """Entra ID 조회 권한이 없어도 Defender 권고가 이행되면 MFA 는 양호."""
    body = (
        "$ az security assessment list (MFA 권고)\n"
        "ASSESSMENT=Accounts_with_owner_permissions_on_Azure_resources_should_be_MFA_enabled "
        "STATUS=Healthy\n"
        "SECURITY_DEFAULTS=unknown\nCA_MFA_POLICIES=unknown\n"
        "UNAVAILABLE=secdefaults CODE=Authorization_RequestDenied\n"
        "UNAVAILABLE=capolicies CODE=Authorization_RequestDenied"
    )
    assert _statuses(_replace_section(_fixture("hardened"), "CA-03", body))["CA-03"][0] == "good"
    no_evidence = body.replace("STATUS=Healthy", "STATUS=NotApplicable")
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-03", no_evidence))[
        "CA-03"
    ]
    assert status == "vulnerable" and "조회하지 못했습니다" in reason


def test_unknown_sign_in_activity_needs_manual_review() -> None:
    body = "$ az role assignment list\nIDLE_LIMIT=90\nUSER=MASKED_USER_1 IDLE_DAYS=N/A ROLES=Owner"
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-01", body))["CA-01"]
    assert status == "vulnerable" and "MASKED_USER_1" in reason and "수동 확인" in reason


def test_subscription_query_errors_never_pass_silently() -> None:
    body = (
        "$ az monitor diagnostic-settings subscription list\n"
        "ERROR=activitylog CODE=AuthorizationFailed"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-13", body))["CA-13"]
    assert status == "vulnerable"
    assert "activitylog(AuthorizationFailed)" in reason and "Reader" in reason


def test_script_is_read_only_and_keeps_no_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'SCRIPT_VERSION="1.0.0"' in script
    # 모든 Azure 호출은 fetch/fetch_opt 를 거치고, 명령은 list·show 이거나 Graph GET 이다
    calls = [
        line.split(None, 2)[2]
        for line in script.splitlines()
        if line.strip().startswith(("fetch ", "fetch_opt "))
    ]
    assert len(calls) > 30
    for call in calls:
        command: list[str] = []
        for word in call.split():
            if word.startswith(("-", "\\")):
                break
            command.append(word)
        if command[0] == "rest":
            assert "--method get" in call, call
        else:
            assert command[-1] in {"list", "show"}, call
    # 오류 원문(UPN·객체 ID) 대신 오류 코드만, 사용자는 UPN 의 @ 앞부분만 남긴다
    assert "%s=%s CODE=%s" in script and '"${upn%%@*}"' in script
    # 역할 이름은 업로드 화면의 DB 계정 가림(ROLE=)에 걸리지 않는 키로 남긴다
    assert "RBAC_ROLE=" in script and " ROLE=" not in script
