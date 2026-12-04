"""판정 근거 원문 줄이기: 명령별로 공간을 나누고 조회 실패·판정에 나온 줄을 먼저 남긴다."""

from modules.parser.log_parser import MAX_SNIPPET_CHARS, fit_evidence


def _section() -> list[str]:
    lines = ["$ aws ec2 describe-instances (공인 IP 보유 인스턴스)"]
    lines += [f"REGION=ap-northeast-2 INSTANCE=i-{n:017d} PUBLIC_IP=no" for n in range(400)]
    lines.insert(300, "REGION=ap-northeast-2 INSTANCE=i-web-public-0001 PUBLIC_IP=yes")
    lines += ["$ aws rds describe-db-instances (PubliclyAccessible)"]
    lines += ["REGION=ap-northeast-2 DB=komis-prd-aurmy ENGINE=aurora-mysql PUBLIC=False"]
    lines += ["ERROR=ap-northeast-2.rds CODE=AccessDenied"]
    return lines


def test_short_evidence_is_kept_as_is() -> None:
    lines = ["$ cmd", "A=1", "B=2"]
    assert fit_evidence(lines) == "$ cmd\nA=1\nB=2"


def test_long_command_output_does_not_push_out_the_next_command() -> None:
    text = fit_evidence(_section(), "i-web-public-0001(공인 IP)")
    assert len(text) <= MAX_SNIPPET_CHARS + 100
    # 뒤쪽 명령(DB)과 조회 실패 줄이 남는다
    assert "DB=komis-prd-aurmy" in text and "ERROR=ap-northeast-2.rds" in text
    # 판정 근거에 나온 줄은 300번째 줄이어도 남는다
    assert "i-web-public-0001" in text
    assert "줄 생략)" in text


def test_line_limit_is_strict_and_split_per_command() -> None:
    text = fit_evidence(_section(), "i-web-public-0001", max_lines=30)
    out = text.splitlines()
    assert len(out) <= 30
    assert out[0].startswith("$ aws ec2") and any(line.startswith("$ aws rds") for line in out)
    assert any("i-web-public-0001" in line for line in out)
    assert any(line.startswith("ERROR=") for line in out)
