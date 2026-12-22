"""보고서 생성 입력(DTO)과 중립 문서 모델.

생성 코어는 DB 를 직접 조회하지 않는다. 워커의 서비스 계층이 ReportData 를 채워 넘기면,
보고서 구성(reports.py)이 문서 블록 목록을 만들고, DOCX·PDF 출력기가 같은 블록을 각자 그린다.
"""

from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Literal

Status = Literal["good", "vulnerable", "na"]
RiskLevel = Literal["high", "medium", "low"]
RiskCategory = Literal["critical", "warning", "caution"]
ReportType = Literal["detailed", "summary", "risk_plan", "isms", "web"]

# 모든 진단 차수·묶음이 만드는 4종. 웹 취약점 진단 차수는 여기에 'web' 을 더한다(report_types).
REPORT_TYPES: tuple[ReportType, ...] = ("detailed", "summary", "risk_plan", "isms")
REPORT_TITLES: dict[ReportType, str] = {
    "detailed": "취약점 진단 상세 결과 보고서",
    "summary": "취약점 진단 결과 보고서",
    "risk_plan": "위험평가 결과 및 조치계획서",
    "isms": "ISMS-P 통제항목 이행 현황 보고서",
    "web": "웹 취약점 진단 결과보고서",
}


# --- 입력 DTO ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class ItemRow:
    code: str
    name: str
    category: str
    risk_level: RiskLevel
    auto_status: Status
    final_status: Status
    score: Decimal
    reason: str
    evidence: str
    start_line: int | None
    end_line: int | None
    good_condition: str
    vulnerable_condition: str
    remediation: str
    overridden: bool = False
    # LLM 맞춤 조치 권고(완료된 것만). 없으면 빈 문자열 → 표준 조치 방법만 쓴다.
    ai_remediation: str = ""


@dataclass(frozen=True)
class AssetResult:
    hostname: str
    os_type: str
    os_version: str | None
    confidentiality: int
    integrity: int
    availability: int
    items: list[ItemRow]
    quarantined_errors: int = 0

    @property
    def importance(self) -> int:
        return self.confidentiality + self.integrity + self.availability


@dataclass(frozen=True)
class OverrideRow:
    created_at: datetime
    hostname: str
    code: str
    name: str
    previous: Status
    new: Status
    reason: str
    actor: str


@dataclass(frozen=True)
class QuarantinedLog:
    file_name: str
    hostname: str | None
    error_count: int
    first_errors: list[str]


@dataclass(frozen=True)
class RiskPolicyView:
    critical: int = 15
    warning: int = 8
    weight_c: Decimal = Decimal("1.00")
    weight_i: Decimal = Decimal("1.00")
    weight_a: Decimal = Decimal("1.00")


Change = Literal["regressed", "new_vulnerable", "still_vulnerable", "improved", "not_assessed"]
CHANGES: tuple[Change, ...] = (
    "regressed",
    "new_vulnerable",
    "still_vulnerable",
    "improved",
    "not_assessed",
)


@dataclass(frozen=True)
class ChangeRow:
    change: Change
    hostname: str
    ip_address: str | None
    code: str
    name: str
    risk_level: RiskLevel
    base_status: Status | None
    target_status: Status | None
    base_score: Decimal | None
    target_score: Decimal | None


@dataclass(frozen=True)
class Comparison:
    """이전 진단 대비 변화(기준 차수 = 같은 자산을 진단한 직전 완료 차수)."""

    base_title: str
    base_created_at: datetime
    rows: list[ChangeRow]


IsmsStatus = Literal["compliant", "partial", "noncompliant", "not_applicable"]
TaskState = Literal["open", "in_progress", "fixed_pending", "verified", "risk_accepted", "none"]


@dataclass(frozen=True)
class IsmsControl:
    """진단 차수의 ISMS-P 통제항목 하나(public.isms_control_status 결과)."""

    code: str
    domain: str
    name: str
    description: str
    item_count: int
    good_count: int
    vulnerable_count: int
    accepted_count: int
    na_count: int
    overdue_count: int
    status: IsmsStatus
    item_codes: list[str] = field(default_factory=list)  # 이번 차수에서 연결된 진단 항목


@dataclass(frozen=True)
class IsmsFinding:
    """통제항목에 연결된 취약 판정 1건과 조치 상태."""

    control_code: str
    hostname: str
    code: str
    name: str
    task: TaskState
    due: date | None
    overdue: bool


@dataclass(frozen=True)
class IsmsView:
    controls: list[IsmsControl]
    findings: list[IsmsFinding]
    changed_items: int = 0  # 워크스페이스에서 기본 대응을 바꾼 진단 항목 수


@dataclass(frozen=True)
class WebStep:
    description: str
    image_png: bytes | None = None  # 정규화한 화면 캡처
    image_missing: bool = False  # 캡처가 있었지만 불러오거나 읽지 못함


@dataclass(frozen=True)
class WebFinding:
    code: str
    ref_code: str
    name: str
    page_menu: str
    uris: str
    parameters: str
    summary: str
    remediation: str
    note: str
    recheck: Status | None
    steps: list[WebStep]


@dataclass(frozen=True)
class WebItemResult:
    code: str
    ref_code: str
    name: str
    status: Status
    summary: str  # 취약일 때 내용 요약
    recheck: Status | None


@dataclass(frozen=True)
class WebTarget:
    url: str
    ip_address: str | None
    service_name: str | None
    results: list[WebItemResult]
    findings: list[WebFinding]


@dataclass(frozen=True)
class WebGuide:
    code: str
    ref_code: str
    name: str
    criteria: str
    good_condition: str
    vulnerable_condition: str
    remediation: str


@dataclass(frozen=True)
class WebReport:
    """웹 취약점 진단(URL 별 화면 입력) 결과."""

    started_at: datetime | None
    completed_at: datetime | None
    targets: list[WebTarget]
    guides: list[WebGuide]


@dataclass(frozen=True)
class ReportData:
    organization: str
    run_title: str
    run_created_at: datetime
    generated_at: datetime
    policy: RiskPolicyView
    assets: list[AssetResult]
    overrides: list[OverrideRow] = field(default_factory=list)
    quarantined: list[QuarantinedLog] = field(default_factory=list)
    comparison: Comparison | None = None
    classification: str = ""  # 바닥글·표지 보안등급 문구(비우면 생략)
    logo_png: bytes | None = None  # 정규화된 표지 로고
    isms: IsmsView | None = None  # ISMS-P 통제항목 이행 현황(없으면 보고서에 안내만)
    web: WebReport | None = None  # 웹 취약점 진단 차수만


def report_types(data: ReportData) -> tuple[ReportType, ...]:
    """이 자료로 만들 보고서 유형: 웹 취약점 진단 차수는 4종 + 웹 결과보고서."""
    return (*REPORT_TYPES, "web") if data.web is not None else REPORT_TYPES


# --- 중립 문서 블록 ----------------------------------------------------------------------------

Tone = Literal["danger", "warning", "muted", "safe", "plain"]


@dataclass(frozen=True)
class Cell:
    text: str
    tone: Tone = "plain"
    bold: bool = False


@dataclass(frozen=True)
class Heading:
    text: str
    level: Literal[1, 2, 3] = 1


@dataclass(frozen=True)
class Paragraph:
    text: str
    tone: Tone = "plain"
    small: bool = False


@dataclass(frozen=True)
class Table:
    headers: list[str]
    rows: list[list[Cell]]
    # 열 너비 비율(합계 무관). 비우면 균등.
    widths: list[int] = field(default_factory=list)
    caption: str | None = None


@dataclass(frozen=True)
class KeyValues:
    pairs: list[tuple[str, str]]


@dataclass(frozen=True)
class Code:
    text: str
    caption: str | None = None


@dataclass(frozen=True)
class Image:
    png: bytes
    width_cm: float
    caption: str | None = None


@dataclass(frozen=True)
class PageBreak:
    pass


@dataclass(frozen=True)
class Cover:
    title: str
    subtitle: str
    meta: list[tuple[str, str]]
    logo_png: bytes | None = None
    classification: str = ""


Block = Heading | Paragraph | Table | KeyValues | Code | Image | PageBreak | Cover


@dataclass(frozen=True)
class Document:
    title: str
    header: str
    blocks: list[Block]
    footer: str = ""  # 쪽 번호 앞에 붙는 문구(회사명·보안등급)
