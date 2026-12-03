"""보고서 조판 테스트용 표본 데이터: 실제 점검 결과 fixture 를 판정해 ReportData 로 만든다."""

from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.compliance.risk_evaluator import RiskPolicy, risk_score
from modules.parser.log_parser import parse_log
from modules.renderer.model import (
    AssetResult,
    IsmsControl,
    IsmsFinding,
    IsmsView,
    ItemRow,
    OverrideRow,
    QuarantinedLog,
    ReportData,
    RiskLevel,
    RiskPolicyView,
)

FIXTURES = Path(__file__).parent.parent / "fixtures"
LEVELS: dict[str, RiskLevel] = {"U": "high", "W": "high"}
GENERATED = datetime(2026, 11, 28, 3, 0, tzinfo=UTC)


def _asset(name: str, hostname: str, cia: tuple[int, int, int]) -> AssetResult:
    text = (FIXTURES / name).read_text(encoding="utf-8")
    mapped = map_log(parse_log(text))
    policy = RiskPolicy()
    items = []
    for r in mapped.results:
        level: RiskLevel = "medium" if r.item_code in ("U-66",) else "high"
        reason, _, evidence = r.stdout_snippet.partition("\n")
        items.append(
            ItemRow(
                code=r.item_code,
                name=f"{r.item_code} 점검 항목",
                category="account_management"
                if r.item_code in ("U-01", "U-02", "U-03", "U-04", "U-05", "U-06", "W-01", "W-02")
                else "service_management",
                risk_level=level,
                auto_status=r.status,
                final_status=r.status,
                score=risk_score(r.status, level, *cia, policy),
                reason=reason.removeprefix("[판정 근거] "),
                evidence=evidence,
                start_line=r.start_line,
                end_line=r.end_line,
                good_condition="양호 기준 <원문>",
                vulnerable_condition="취약 기준 & 원문",
                remediation="조치 방법 설명",
            )
        )
    os_type = "windows" if hostname.startswith("WIN") else "linux"
    return AssetResult(hostname, os_type, None, cia[0], cia[1], cia[2], items)


def sample(hosts: int = 3) -> ReportData:
    assets = [_asset("windows_default.txt", "WIN-SRV-01", (3, 3, 3))]
    for i in range(hosts - 1):
        assets.append(_asset("linux_ubuntu_default.txt", f"host-{i:02d}", (2, 2, 2)))
    return ReportData(
        organization="보안팀",
        run_title="2026 하반기 정기 진단",
        run_created_at=GENERATED,
        generated_at=GENERATED,
        policy=RiskPolicyView(),
        assets=assets,
        overrides=[
            OverrideRow(
                GENERATED,
                "host-00",
                "U-18",
                "/etc/shadow 권한",
                "vulnerable",
                "good",
                "사내 보안 승인(SEC-2026-088)으로 예외",
                "홍길동 (owner@example.com)",
            )
        ],
        quarantined=[QuarantinedLog("broken.txt", None, 1, ["표준 형식이 아닌 줄입니다"])],
        isms=isms_sample(),
    )


def isms_sample() -> IsmsView:
    """통제항목 4개(미이행·부분이행·이행·해당없음)와 2.11.2(기한 초과 1건)."""
    controls = [
        IsmsControl(
            "2.5.4",
            "2.5 인증 및 권한관리",
            "비밀번호 관리",
            "비밀번호 규칙 적용",
            4,
            1,
            3,
            0,
            0,
            1,
            "partial",
            ["U-02", "U-04", "W-05"],
        ),
        IsmsControl(
            "2.10.8",
            "2.10 시스템 및 서비스 보안관리",
            "패치관리",
            "보안 패치 적용",
            2,
            0,
            2,
            0,
            0,
            0,
            "noncompliant",
            ["U-64"],
        ),
        IsmsControl(
            "2.10.9",
            "2.10 시스템 및 서비스 보안관리",
            "악성코드 통제",
            "백신",
            1,
            1,
            0,
            0,
            0,
            0,
            "compliant",
            ["W-39"],
        ),
        IsmsControl(
            "2.10.7",
            "2.10 시스템 및 서비스 보안관리",
            "보조저장매체 관리",
            "매체",
            0,
            0,
            0,
            0,
            0,
            0,
            "not_applicable",
            [],
        ),
        IsmsControl(
            "2.11.2",
            "2.11 사고 예방 및 대응",
            "취약점 점검 및 조치",
            "점검·조치",
            7,
            2,
            5,
            0,
            0,
            1,
            "partial",
            [],
        ),
    ]
    findings = [
        IsmsFinding("2.5.4", "host-00", "U-02", "패스워드 복잡성", "open", date(2026, 11, 1), True),
        IsmsFinding(
            "2.5.4", "host-01", "U-02", "패스워드 복잡성", "in_progress", date(2027, 1, 31), False
        ),
        IsmsFinding("2.5.4", "WIN-SRV-01", "W-05", "해독 가능한 암호화", "none", None, False),
        IsmsFinding(
            "2.10.8",
            "host-00",
            "U-64",
            "보안 패치 <최신>",
            "risk_accepted",
            date(2027, 3, 1),
            False,
        ),
        IsmsFinding(
            "2.10.8", "host-01", "U-64", "보안 패치 <최신>", "open", date(2027, 2, 1), False
        ),
        IsmsFinding(
            "2.11.2", "host-00", "U-02", "패스워드 복잡성", "open", date(2026, 11, 1), True
        ),
    ]
    return IsmsView(controls, findings, changed_items=2)


def score(value: str) -> Decimal:
    return Decimal(value)
