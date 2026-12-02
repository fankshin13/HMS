"""분기 조치 결과 보고서.

조치 실적(기간 기준)·현황(작성 시점 기준)·위험 수용·조치 증빙·정기 진단 이행을 싣는다.

조판 코어는 DB 를 직접 조회하지 않는다. 워커가 RemediationReportData 를 채워 넘긴다.
"""

from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from modules.renderer.model import (
    Block,
    Cell,
    Cover,
    Document,
    Heading,
    KeyValues,
    PageBreak,
    Paragraph,
    Table,
    Tone,
)

SEOUL = ZoneInfo("Asia/Seoul")
TITLE = "취약점 조치 결과 보고서"
CATEGORIES = ("critical", "warning", "caution")
CATEGORY_LABELS = {"critical": "긴급", "warning": "경고", "caution": "주의"}
CATEGORY_TONES: dict[str, Tone] = {"critical": "danger", "warning": "warning", "caution": "muted"}
STATUS_LABELS = {
    "open": "미조치",
    "in_progress": "조치 중",
    "fixed_pending": "조치 완료(확인 대기)",
    "verified": "완료",
    "risk_accepted": "위험 수용",
}
ACTIVE = ("open", "in_progress", "fixed_pending")
LIST_LIMIT = 300  # 진행 중 과제 목록 상한(나머지는 건수로)


@dataclass(frozen=True)
class TaskRow:
    hostname: str
    ip_address: str | None
    code: str
    name: str
    category: str
    score: Decimal
    status: str
    due_date: date
    created_on: date
    verified_on: date | None
    verified_run: str | None
    assignee: str | None
    risk_expires_on: date | None
    evidence_count: int


@dataclass(frozen=True)
class EvidenceRow:
    hostname: str
    code: str
    file_name: str | None
    size_bytes: int | None
    sha256: str | None
    note: str | None
    uploader: str
    created_at: datetime
    voided_at: datetime | None
    void_reason: str | None


@dataclass(frozen=True)
class AcceptanceRow:
    hostname: str
    code: str
    name: str
    category: str
    status: str  # approved | expired
    reason: str
    control: str
    requester: str
    approver: str
    decided_at: datetime
    expires_on: date
    self_approved: bool


@dataclass(frozen=True)
class ScheduleRow:
    hostname: str
    ip_address: str | None
    status: str  # overdue | never
    next_due_on: date | None
    interval_months: int


@dataclass(frozen=True)
class ReviewItemRow:
    name: str
    email: str
    role: str
    inactive: bool
    last_login_at: datetime | None
    decision: str | None  # keep | change_role | deactivate
    new_role: str | None
    reason: str | None
    decided_by: str | None


@dataclass(frozen=True)
class AccessReviewSummary:
    status: str  # open | completed
    completed_at: datetime | None
    completed_by: str | None
    note: str | None
    items: list[ReviewItemRow]


@dataclass(frozen=True)
class RemediationReportData:
    organization: str
    classification: str
    period_start: date
    period_end: date  # 마지막 날(포함)
    generated_at: datetime
    runs_in_period: int
    assets_in_period: int
    tasks: list[TaskRow]
    evidence: list[EvidenceRow] = field(default_factory=list)
    acceptances: list[AcceptanceRow] = field(default_factory=list)
    schedule_attention: list[ScheduleRow] = field(default_factory=list)
    logo_png: bytes | None = None
    access_review: AccessReviewSummary | None = None

    @property
    def period_label(self) -> str:
        quarter = (self.period_start.month - 1) // 3 + 1
        return f"{self.period_start.year}년 {quarter}분기"

    @property
    def today(self) -> date:
        return self.generated_at.astimezone(SEOUL).date()


def _in_period(value: date | None, data: RemediationReportData) -> bool:
    return value is not None and data.period_start <= value <= data.period_end


def _dt(value: datetime) -> str:
    return value.astimezone(SEOUL).strftime("%Y-%m-%d %H:%M")


def _host(row: TaskRow) -> str:
    return row.hostname + (f" ({row.ip_address})" if row.ip_address else "")


def _size(value: int | None) -> str:
    if value is None:
        return "-"
    if value < 1024:
        return f"{value}B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f}KB"
    return f"{value / 1024 / 1024:.1f}MB"


def _category(category: str) -> Cell:
    return Cell(CATEGORY_LABELS.get(category, category), CATEGORY_TONES.get(category, "plain"))


def _rate(part: int, whole: int) -> str:
    return f"{part * 100 / whole:.1f}%" if whole else "-"


@dataclass(frozen=True)
class Totals:
    found: int
    completed: int
    completed_on_time: int
    active: int
    overdue: int
    accepted: int
    evidence: int


def totals(data: RemediationReportData) -> Totals:
    completed = [t for t in data.tasks if _in_period(t.verified_on, data)]
    active = [t for t in data.tasks if t.status in ACTIVE]
    return Totals(
        found=sum(1 for t in data.tasks if _in_period(t.created_on, data)),
        completed=len(completed),
        completed_on_time=sum(
            1 for t in completed if t.verified_on is not None and t.verified_on <= t.due_date
        ),
        active=len(active),
        overdue=sum(1 for t in active if t.due_date < data.today),
        accepted=sum(1 for t in data.tasks if t.status == "risk_accepted"),
        evidence=sum(1 for e in data.evidence if e.voided_at is None),
    )


def build(data: RemediationReportData) -> Document:
    t = totals(data)
    period = f"{data.period_start.isoformat()} ~ {data.period_end.isoformat()}"
    blocks: list[Block] = [
        Cover(
            title=TITLE,
            subtitle=f"{data.period_label} 조치 실적과 현황",
            logo_png=data.logo_png,
            classification=data.classification,
            meta=[
                ("회사", data.organization),
                ("대상 기간", period),
                ("보고서 작성일", data.today.isoformat()),
                ("작성 기준", "실적은 대상 기간, 현황은 작성일 기준"),
            ],
        ),
        PageBreak(),
        Heading("1. 요약"),
        KeyValues(
            [
                ("대상 기간", f"{data.period_label} ({period})"),
                (
                    "기간 중 진단",
                    f"{data.runs_in_period}회 · 서버 {data.assets_in_period}대",
                ),
                ("기간 중 신규 발견", f"{t.found:,}건"),
                (
                    "기간 중 조치 완료",
                    f"{t.completed:,}건 (기한 내 {t.completed_on_time:,}건, "
                    f"{_rate(t.completed_on_time, t.completed)})",
                ),
                ("진행 중 과제(작성일 기준)", f"{t.active:,}건 · 기한 초과 {t.overdue:,}건"),
                ("위험 수용 중", f"{t.accepted:,}건"),
                ("기간 중 등록된 조치 증빙", f"{t.evidence:,}건"),
            ]
        ),
        Paragraph(
            "조치 완료는 다음 진단에서 같은 서버·같은 항목이 「양호」로 확인된 경우만 셉니다. "
            "기한 내 완료는 양호로 확인된 날짜가 조치 기한 이내인 경우입니다.",
            small=True,
        ),
        Heading("2. 위험 등급별 현황"),
        _category_table(data),
        Heading("3. 서버별 현황"),
        _host_table(data),
        PageBreak(),
        Heading("4. 기간 중 완료된 조치"),
        *_completed(data),
        Heading("5. 기한 초과·긴급 진행 중 과제"),
        *_attention(data),
        PageBreak(),
        Heading("6. 위험 수용 현황"),
        *_acceptances(data),
        Heading("7. 조치 증빙 목록"),
        *_evidence(data),
        Heading("8. 정기 진단 이행"),
        *_schedule(data),
        PageBreak(),
        Heading("9. 사용자 권한 검토"),
        *_access_review(data),
    ]
    footer = " · ".join(p for p in (data.organization, data.classification) if p)
    return Document(TITLE, f"{data.organization} · {data.period_label} 조치 결과", blocks, footer)


def _category_table(data: RemediationReportData) -> Table:
    rows: list[list[Cell]] = []
    for c in CATEGORIES:
        tasks = [t for t in data.tasks if t.category == c]
        active = [t for t in tasks if t.status in ACTIVE]
        rows.append(
            [
                Cell(CATEGORY_LABELS[c], CATEGORY_TONES[c], True),
                Cell(str(len(active))),
                Cell(
                    str(sum(1 for x in active if x.due_date < data.today)),
                    "danger" if any(x.due_date < data.today for x in active) else "muted",
                ),
                Cell(str(sum(1 for x in tasks if _in_period(x.verified_on, data))), "safe"),
                Cell(str(sum(1 for x in tasks if x.status == "risk_accepted")), "muted"),
            ]
        )
    return Table(
        ["위험 등급", "진행 중", "기한 초과", "기간 중 완료", "위험 수용"],
        rows,
        widths=[20, 20, 20, 20, 20],
    )


def _host_table(data: RemediationReportData) -> Table:
    hosts: dict[str, list[TaskRow]] = {}
    for task in data.tasks:
        hosts.setdefault(_host(task), []).append(task)

    def order(item: tuple[str, list[TaskRow]]) -> tuple[int, int, str]:
        tasks = item[1]
        overdue = sum(1 for x in tasks if x.status in ACTIVE and x.due_date < data.today)
        active = sum(1 for x in tasks if x.status in ACTIVE)
        return (-overdue, -active, item[0])

    rows = []
    for host, tasks in sorted(hosts.items(), key=order):
        active = [x for x in tasks if x.status in ACTIVE]
        overdue = sum(1 for x in active if x.due_date < data.today)
        rows.append(
            [
                Cell(host, bold=True),
                Cell(str(len(active))),
                Cell(str(overdue), "danger" if overdue else "muted", overdue > 0),
                Cell(str(sum(1 for x in tasks if _in_period(x.verified_on, data))), "safe"),
                Cell(str(sum(1 for x in tasks if x.status == "risk_accepted")), "muted"),
                Cell(str(sum(x.evidence_count for x in tasks))),
            ]
        )
    return Table(
        ["서버", "진행 중", "기한 초과", "기간 중 완료", "위험 수용", "증빙"],
        rows or [[Cell("조치 과제가 없습니다", "muted")] + [Cell("")] * 5],
        widths=[30, 14, 14, 14, 14, 14],
    )


def _completed(data: RemediationReportData) -> list[Block]:
    rows = sorted(
        (t for t in data.tasks if _in_period(t.verified_on, data)),
        key=lambda t: (t.verified_on or data.period_end, t.hostname, t.code),
    )
    if not rows:
        return [Paragraph("대상 기간에 양호로 확인된 조치가 없습니다.", "muted")]
    return [
        Table(
            ["서버", "항목", "등급", "발견일", "기한", "완료일", "확인 진단", "증빙"],
            [
                [
                    Cell(_host(t), bold=True),
                    Cell(f"{t.code} {t.name}"),
                    Cell(
                        CATEGORY_LABELS.get(t.category, t.category),
                        CATEGORY_TONES.get(t.category, "plain"),
                    ),
                    Cell(t.created_on.isoformat()),
                    Cell(t.due_date.isoformat()),
                    Cell(
                        t.verified_on.isoformat() if t.verified_on else "-",
                        "safe" if t.verified_on and t.verified_on <= t.due_date else "warning",
                    ),
                    Cell(t.verified_run or "-"),
                    Cell(str(t.evidence_count)),
                ]
                for t in rows
            ],
            widths=[14, 20, 7, 12, 12, 12, 15, 8],
        )
    ]


def _attention(data: RemediationReportData) -> list[Block]:
    active = [t for t in data.tasks if t.status in ACTIVE]
    rows = sorted(
        (t for t in active if t.due_date < data.today or t.category == "critical"),
        key=lambda t: (t.due_date, -t.score, t.hostname, t.code),
    )
    others = len(active) - len(rows)
    blocks: list[Block] = []
    if not rows:
        blocks.append(Paragraph("기한이 지났거나 긴급 등급인 진행 중 과제가 없습니다.", "muted"))
    else:
        shown = rows[:LIST_LIMIT]
        blocks.append(
            Table(
                ["서버", "항목", "등급", "상태", "담당", "기한"],
                [
                    [
                        Cell(_host(t), bold=True),
                        Cell(f"{t.code} {t.name}"),
                        Cell(
                            CATEGORY_LABELS.get(t.category, t.category),
                            CATEGORY_TONES.get(t.category, "plain"),
                        ),
                        Cell(STATUS_LABELS.get(t.status, t.status)),
                        Cell(t.assignee or "미지정", "warning" if not t.assignee else "plain"),
                        Cell(
                            t.due_date.isoformat()
                            + (
                                f" ({(data.today - t.due_date).days}일 초과)"
                                if t.due_date < data.today
                                else ""
                            ),
                            "danger" if t.due_date < data.today else "plain",
                            t.due_date < data.today,
                        ),
                    ]
                    for t in shown
                ],
                widths=[17, 30, 8, 14, 12, 19],
            )
        )
        if len(rows) > LIST_LIMIT:
            blocks.append(
                Paragraph(f"외 {len(rows) - LIST_LIMIT:,}건은 화면에서 확인하십시오.", small=True)
            )
    if others:
        blocks.append(
            Paragraph(
                f"그 밖의 진행 중 과제 {others:,}건(경고·주의, 기한 이내)은 서버별 현황에 건수로 "
                "포함했습니다.",
                small=True,
            )
        )
    return blocks


def _acceptances(data: RemediationReportData) -> list[Block]:
    if not data.acceptances:
        return [Paragraph("위험 수용 중이거나 대상 기간에 승인된 위험 수용이 없습니다.", "muted")]
    return [
        Paragraph(
            "위험 수용은 요청 후 소유자 승인으로만 지정되며, 만료일이 지나면 자동으로 미조치로 "
            "돌아갑니다.",
            small=True,
        ),
        Table(
            ["서버·항목", "등급", "사유", "보완 통제", "요청·승인", "만료일"],
            [
                [
                    Cell(f"{a.hostname}\n{a.code} {a.name}", bold=True),
                    Cell(
                        CATEGORY_LABELS.get(a.category, a.category),
                        CATEGORY_TONES.get(a.category, "plain"),
                    ),
                    Cell(a.reason),
                    Cell(a.control),
                    Cell(
                        f"요청 {a.requester}\n승인 {a.approver} ({_dt(a.decided_at)})"
                        + ("\n단독 소유자 본인 승인" if a.self_approved else "")
                    ),
                    Cell(
                        a.expires_on.isoformat() + (" (종료)" if a.status == "expired" else ""),
                        "muted" if a.status == "expired" else "plain",
                    ),
                ]
                for a in data.acceptances
            ],
            widths=[18, 7, 22, 22, 19, 12],
        ),
    ]


def _evidence(data: RemediationReportData) -> list[Block]:
    valid = [e for e in data.evidence if e.voided_at is None]
    voided = [e for e in data.evidence if e.voided_at is not None]
    blocks: list[Block] = []
    if not valid:
        blocks.append(Paragraph("대상 기간에 등록된 조치 증빙이 없습니다.", "muted"))
    else:
        blocks += [
            Paragraph(
                "증빙 파일은 지울 수 없게 보관되며, SHA-256 해시로 파일이 바뀌지 않았음을 "
                "확인할 수 있습니다.",
                small=True,
            ),
            Table(
                ["서버·항목", "파일 / 설명", "크기", "SHA-256", "등록"],
                [
                    [
                        Cell(f"{e.hostname} {e.code}", bold=True),
                        Cell((e.file_name or "설명") + (f"\n{e.note}" if e.note else "")),
                        Cell(_size(e.size_bytes)),
                        Cell(e.sha256 or "-"),
                        Cell(f"{e.uploader}\n{_dt(e.created_at)}"),
                    ]
                    for e in valid
                ],
                widths=[16, 30, 8, 28, 18],
            ),
        ]
    if voided:
        blocks += [
            Heading("무효 처리된 증빙", 3),
            Table(
                ["서버·항목", "파일 / 설명", "무효 처리", "사유"],
                [
                    [
                        Cell(f"{e.hostname} {e.code}"),
                        Cell(e.file_name or "설명"),
                        Cell(_dt(e.voided_at) if e.voided_at else "-"),
                        Cell(e.void_reason or "-"),
                    ]
                    for e in voided
                ],
                widths=[20, 30, 18, 32],
            ),
        ]
    return blocks


def _schedule(data: RemediationReportData) -> list[Block]:
    if not data.schedule_attention:
        return [Paragraph("작성일 기준 정기 진단 기한이 지난 서버가 없습니다.", "safe")]
    return [
        Paragraph("작성일 기준 정기 진단 기한이 지났거나 진단 이력이 없는 서버입니다.", small=True),
        Table(
            ["서버", "상태", "예정일", "주기"],
            [
                [
                    Cell(s.hostname + (f" ({s.ip_address})" if s.ip_address else ""), bold=True),
                    Cell("진단 이력 없음" if s.status == "never" else "기한 초과", "danger"),
                    Cell(s.next_due_on.isoformat() if s.next_due_on else "-"),
                    Cell(f"{s.interval_months}개월"),
                ]
                for s in data.schedule_attention
            ],
            widths=[40, 20, 20, 20],
        ),
    ]


ROLE_LABELS = {"owner": "소유자", "operator": "작업자", "viewer": "열람자"}
DECISION_LABELS = {"keep": "유지", "change_role": "역할 변경", "deactivate": "비활성화"}


def _access_review(data: RemediationReportData) -> list[Block]:
    review = data.access_review
    if review is None:
        return [Paragraph("대상 분기의 사용자 권한 검토 기록이 없습니다.", "warning")]
    decided = [i for i in review.items if i.decision]
    counts = {k: sum(1 for i in decided if i.decision == k) for k in DECISION_LABELS}
    status = (
        f"완료 ({_dt(review.completed_at)}, {review.completed_by})"
        if review.status == "completed" and review.completed_at
        else f"진행 중 (판정 {len(decided)}/{len(review.items)})"
    )
    blocks: list[Block] = [
        KeyValues(
            [
                ("검토 상태", status),
                (
                    "검토 대상 계정",
                    f"{len(review.items)}명 (장기 미사용 "
                    f"{sum(1 for i in review.items if i.inactive)}명)",
                ),
                (
                    "판정 결과",
                    f"유지 {counts['keep']} · 역할 변경 {counts['change_role']} · "
                    f"비활성화 {counts['deactivate']}",
                ),
                ("검토 의견", review.note or "-"),
            ]
        ),
        Paragraph(
            "장기 미사용: 마지막 로그인(기록이 없으면 등록일)이 검토 시작일 기준 90일을 넘은 계정.",
            small=True,
        ),
        Table(
            ["계정", "역할", "마지막 로그인", "판정", "사유", "판정자"],
            [
                [
                    Cell(f"{i.name}\n{i.email}", bold=True),
                    Cell(ROLE_LABELS.get(i.role, i.role)),
                    Cell(
                        (_dt(i.last_login_at) if i.last_login_at else "기록 없음")
                        + ("\n장기 미사용" if i.inactive else ""),
                        "warning" if i.inactive else "plain",
                    ),
                    _decision_cell(i),
                    Cell(i.reason or "-"),
                    Cell(i.decided_by or "-"),
                ]
                for i in review.items
            ]
            or [[Cell("검토 대상 계정이 없습니다", "muted")] + [Cell("")] * 5],
            widths=[24, 10, 17, 15, 22, 12],
        ),
    ]
    return blocks


def _decision_cell(item: ReviewItemRow) -> Cell:
    if not item.decision:
        return Cell("미판정", "danger", True)
    label = DECISION_LABELS.get(item.decision, item.decision)
    if item.decision == "change_role" and item.new_role:
        label += f" → {ROLE_LABELS.get(item.new_role, item.new_role)}"
    if item.decision == "keep":
        return Cell(label)
    return Cell(label, "warning", True)
