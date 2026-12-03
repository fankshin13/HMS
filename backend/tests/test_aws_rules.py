"""AWS 클라우드 CA-01~CA-19 판정: kisa_check_aws.sh 출력 형식(가짜 AWS CLI 로 만든 결과)."""

from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_aws.sh"
CODES = [f"CA-{n:02d}" for n in range(1, 20)]


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(kind: str) -> str:
    return (FIXTURES / f"aws_{kind}.txt").read_text(encoding="utf-8")


def _replace_section(text: str, code: str, body: str) -> str:
    begin, end = f"==== {code} BEGIN ====\n", f"==== {code} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_all_sections() -> None:
    text = _fixture("default")
    log = parse_log(text)
    assert text.startswith("[START] OS=AWS HOSTNAME=aws-111122223333 ")
    assert log.os_type == "aws" and log.has_end and log.error_lines == []
    assert log.info["DISTRO"] == ["AWS account 111122223333"]
    assert sorted(_statuses(text)) == CODES


def test_default_account_is_vulnerable_everywhere() -> None:
    s = _statuses(_fixture("default"))
    assert {c for c, (status, _) in s.items() if status != "vulnerable"} == set()
    assert "old.lee 콘솔 200일" in s["CA-01"][1]
    assert "root 계정 액세스 키 존재" in s["CA-02"][1]
    assert "admin.kim, old.lee" in s["CA-02"][1]
    assert "root, admin.kim" in s["CA-03"][1]
    assert "dev.park(AmazonEC2FullAccess)" in s["CA-05"][1]
    assert "sg-admin tcp 22(SSH)" in s["CA-09"][1] and "전체 트래픽" in s["CA-09"][1]
    assert "sg-web" not in s["CA-09"][1]
    assert "kc-web-assets" in s["CA-10"][1]
    assert "ELBSecurityPolicy-2016-08" in s["CA-12"][1]
    assert "30일 후 삭제" in s["CA-17"][1] and "/aws/lambda/api(14일)" in s["CA-17"][1]


def test_hardened_account_is_good_everywhere() -> None:
    s = _statuses(_fixture("hardened"))
    assert {c: r for c, (status, r) in s.items() if status != "good"} == {}
    # 로그 저장 버킷은 자기 자신을 로깅하지 않아도 된다
    assert "로그 저장 버킷 제외" in s["CA-16"][1]
    # IAM 은 로그인 실패 잠금을 제공하지 않으므로 확인할 곳을 안내한다
    assert "IAM Identity Center" in s["CA-04"][1]


def test_query_errors_never_pass_silently() -> None:
    text = _replace_section(
        _fixture("hardened"),
        "CA-13",
        "$ aws cloudtrail describe-trails / get-trail-status\n"
        "ERROR=ct.trails CODE=AccessDeniedException OP=DescribeTrails",
    )
    status, reason = _statuses(text)["CA-13"]
    assert status == "vulnerable"
    assert "DescribeTrails(AccessDeniedException)" in reason and "SecurityAudit" in reason


def test_accounts_without_resources_are_not_applicable() -> None:
    text = _fixture("hardened")
    for code in ("CA-11", "CA-15"):
        text = _replace_section(text, code, "$ aws rds describe-db-instances")
    text = _replace_section(text, "CA-12", "$ aws elbv2 describe-listeners")
    s = _statuses(text)
    assert s["CA-11"][0] == "na" and s["CA-12"][0] == "na" and s["CA-15"][0] == "na"


def test_password_policy_follows_kisa_length_by_character_classes() -> None:
    def judge(line: str) -> tuple[str, str]:
        body = f"$ aws iam get-account-password-policy\n{line}\nLOCKOUT=not_supported_by_iam"
        return _statuses(_replace_section(_fixture("hardened"), "CA-04", body))["CA-04"]

    base = "PASSWORD_POLICY=set MIN_LENGTH={n} UPPER=True LOWER=False NUMBERS=True SYMBOLS={s}"
    assert judge(base.format(n=8, s="True"))[0] == "good"
    assert judge(base.format(n=10, s="False"))[0] == "good"
    status, reason = judge(base.format(n=9, s="False"))
    assert status == "vulnerable" and "2종류 10자" in reason


def test_security_group_port_ranges_cover_admin_ports() -> None:
    body = (
        "$ aws ec2 describe-security-groups\n"
        "REGION=ap-northeast-2 SG=sg-wide PROTO=tcp FROM=0 TO=65535 SOURCE=any\n"
        "REGION=ap-northeast-2 SG=sg-ping PROTO=icmp FROM=-1 TO=-1 SOURCE=any"
    )
    status, reason = _statuses(_replace_section(_fixture("hardened"), "CA-09", body))["CA-09"]
    assert status == "vulnerable"
    assert "sg-wide tcp 0-65535" in reason and "SSH" in reason and "sg-ping" not in reason


def test_script_is_read_only_and_keeps_no_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'SCRIPT_VERSION="1.0.0"' in script
    # 조회 외 AWS 명령(생성·삭제·변경)이 없어야 한다. 자격 증명 보고서 생성만 예외.
    for verb in ("create-", "delete-", "put-", "update-", "modify-", "attach-", "detach-"):
        assert f" {verb}" not in script, verb
    # 오류 원문(사용자 ARN·이메일이 들어 있음) 대신 오류 코드·API 이름만 남긴다
    assert "ERROR=%s CODE=%s OP=%s" in script
    assert "base64 -d" in script
