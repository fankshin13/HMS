"""분기 조치 결과 보고서 구성: 집계(기간 실적·작성일 현황)와 문서 블록."""

from dataclasses import replace
from datetime import UTC, date, datetime
from decimal import Decimal

from modules.renderer.docx_builder import build_docx
from modules.renderer.model import Cover, Table
from modules.renderer.pdf_builder import build_pdf, to_html
from modules.renderer.remediation_report import (
    AcceptanceRow,
    AccessReviewSummary,
    EvidenceRow,
    RemediationReportData,
    ReviewItemRow,
    ScheduleRow,
    TaskRow,
    build,
    totals,
)

BASE = TaskRow(
    hostname="web-01",
    ip_address="10.0.0.1",
    code="U-00",
    name="항목",
    category="critical",
    score=Decimal("18"),
    status="open",
    due_date=date(2026, 11, 1),
    created_on=date(2026, 10, 5),
    verified_on=None,
    verified_run=None,
    assignee=None,
    risk_expires_on=None,
    evidence_count=0,
)


def sample() -> RemediationReportData:
    return RemediationReportData(
        organization="교촌에프앤비(주)",
        classification="대외비",
        period_start=date(2026, 10, 1),
        period_end=date(2026, 12, 31),
        generated_at=datetime(2026, 12, 15, 3, tzinfo=UTC),
        runs_in_period=2,
        assets_in_period=1,
        tasks=[
            replace(
                BASE,
                code="U-01",
                status="verified",
                verified_on=date(2026, 10, 30),
                verified_run="11월 진단",
                evidence_count=1,
            ),
            replace(
                BASE,
                code="U-02",
                category="warning",
                status="verified",
                verified_on=date(2026, 11, 20),
            ),
            replace(BASE, code="U-03", category="warning", assignee="김민지담당"),
            replace(
                BASE,
                code="U-04",
                category="caution",
                status="in_progress",
                due_date=date(2027, 1, 30),
            ),
            replace(
                BASE,
                code="U-05",
                category="caution",
                status="risk_accepted",
                created_on=date(2026, 9, 1),
            ),
            replace(BASE, code="U-06", status="verified", verified_on=date(2026, 9, 30)),
        ],
        evidence=[
            EvidenceRow(
                "web-01",
                "U-01",
                "설정 화면.png",
                2048,
                "a" * 64,
                "PermitRootLogin no",
                "김민지담당",
                datetime(2026, 10, 29, 1, tzinfo=UTC),
                None,
                None,
            ),
            EvidenceRow(
                "web-01",
                "U-02",
                "잘못.png",
                100,
                "b" * 64,
                None,
                "김민지담당",
                datetime(2026, 11, 2, 1, tzinfo=UTC),
                datetime(2026, 11, 3, 1, tzinfo=UTC),
                "다른 서버 캡처",
            ),
        ],
        acceptances=[
            AcceptanceRow(
                "web-01",
                "U-05",
                "U-05 항목",
                "caution",
                "approved",
                "레거시 장비",
                "접근 제한",
                "김민지담당",
                "신현민",
                datetime(2026, 11, 2, 1, tzinfo=UTC),
                date(2027, 11, 1),
                True,
            )
        ],
        schedule_attention=[ScheduleRow("db-01", None, "never", None, 3)],
    )


def test_totals_split_period_results_and_current_status() -> None:
    t = totals(sample())
    # 기간 중 신규: U-01~U-04, U-06 (U-05 는 9월 발견)
    assert t.found == 5
    # 기간 중 완료: U-01(기한 내), U-02(기한 초과 후) — U-06 은 9월 완료라 제외
    assert (t.completed, t.completed_on_time) == (2, 1)
    # 진행 중: U-03(기한 초과), U-04
    assert (t.active, t.overdue, t.accepted, t.evidence) == (2, 1, 1, 1)


def test_document_sections() -> None:
    doc = build(sample())
    cover = doc.blocks[0]
    assert isinstance(cover, Cover) and cover.classification == "대외비"
    assert cover.subtitle == "2026년 4분기 조치 실적과 현황"
    assert doc.footer == "교촌에프앤비(주) · 대외비"
    tables = [b for b in doc.blocks if isinstance(b, Table)]
    headers = [t.headers[0] for t in tables]
    assert headers[:2] == ["위험 등급", "서버"]
    html = to_html(doc)
    for text in (
        "기간 중 조치 완료",
        "2건 (기한 내 1건, 50.0%)",
        "U-03 항목",
        "기한 초과",
        "단독 소유자 본인 승인",
        "a" * 64,
        "무효 처리된 증빙",
        "진단 이력 없음",
    ):
        assert text in html, text
    assert "U-06" not in "".join(
        c.text
        for t in tables
        if t.headers[:1] == ["서버"] and "완료일" in t.headers
        for row in t.rows
        for c in row
    )


def test_empty_period_messages_and_files() -> None:
    data = replace(sample(), tasks=[], evidence=[], acceptances=[], schedule_attention=[])
    html = to_html(build(data))
    assert "대상 기간에 양호로 확인된 조치가 없습니다" in html
    assert "작성일 기준 정기 진단 기한이 지난 서버가 없습니다" in html
    assert build_docx(build(data)).startswith(b"PK")
    assert build_pdf(build(sample())).startswith(b"%PDF")


def test_access_review_section() -> None:
    review = AccessReviewSummary(
        status="completed",
        completed_at=datetime(2026, 12, 10, 1, tzinfo=UTC),
        completed_by="신현민",
        note="이상 없음",
        items=[
            ReviewItemRow(
                "김민지담당",
                "kim@example.com",
                "operator",
                False,
                None,
                "keep",
                None,
                None,
                "신현민",
            ),
            ReviewItemRow(
                "퇴사자",
                "old@example.com",
                "operator",
                True,
                None,
                "deactivate",
                None,
                "퇴사",
                "신현민",
            ),
            ReviewItemRow(
                "이열람",
                "lee@example.com",
                "operator",
                False,
                None,
                "change_role",
                "viewer",
                "업무 변경",
                "신현민",
            ),
        ],
    )
    html = to_html(build(replace(sample(), access_review=review)))
    for text in (
        "9. 사용자 권한 검토",
        "완료 (2026-12-10 10:00, 신현민)",
        "3명 (장기 미사용 1명)",
        "유지 1 · 역할 변경 1 · 비활성화 1",
        "역할 변경 → 열람자",
        "장기 미사용",
    ):
        assert text in html, text
    missing = to_html(build(sample()))
    assert "대상 분기의 사용자 권한 검토 기록이 없습니다" in missing
