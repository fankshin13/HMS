"""4종 보고서 생성: 표 분할 방지 불변식, 감사 부록, 집계, PDF 생성."""

import io
import zipfile
from dataclasses import replace
from datetime import date
from decimal import Decimal
from xml.etree import ElementTree as etree

import pytest

from modules.renderer import analysis
from modules.renderer.builders import BUILDERS
from modules.renderer.docx_builder import build_docx
from modules.renderer.hwpx_builder import build_hwpx
from modules.renderer.logo import normalize_logo
from modules.renderer.model import (
    REPORT_TYPES,
    Change,
    ChangeRow,
    Code,
    Comparison,
    Cover,
    Document,
    ReportData,
    Status,
    Table,
)
from modules.renderer.pdf_builder import build_pdf, css_string, to_html
from modules.renderer.reports import (
    SNIPPET_LINES,
    detailed,
    isms,
    risk_plan,
    summary,
)
from tests.renderer.sample import GENERATED, sample

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _xml(docx: bytes) -> etree.Element:
    with zipfile.ZipFile(io.BytesIO(docx)) as archive:
        # 이 테스트가 방금 만든 문서만 읽는다(외부 입력 아님)
        return etree.fromstring(archive.read("word/document.xml"))  # noqa: S314


def _text(docx: bytes) -> str:
    return "".join(_xml(docx).itertext())


@pytest.fixture(scope="module")
def docs() -> dict[str, Document]:
    data = sample(3)
    return {kind: BUILDERS[kind](data) for kind in REPORT_TYPES}


@pytest.fixture(scope="module")
def docx_files(docs: dict[str, Document]) -> dict[str, bytes]:
    return {kind: build_docx(doc) for kind, doc in docs.items()}


@pytest.mark.parametrize("kind", REPORT_TYPES)
def test_every_table_row_cannot_split_and_headers_repeat(
    docx_files: dict[str, bytes], kind: str
) -> None:
    root = _xml(docx_files[kind])
    rows = root.iter(f"{W}tr")
    count = 0
    for row in rows:
        count += 1
        assert row.find(f"{W}trPr/{W}cantSplit") is not None
    assert count > 10
    for table in root.iter(f"{W}tbl"):
        first = table.find(f"{W}tr")
        assert first is not None
        if first.find(f"{W}trPr/{W}tblHeader") is not None:
            # 머리글 행 문단은 다음 행과 같은 페이지에 묶인다
            for paragraph in first.iter(f"{W}p"):
                assert paragraph.find(f"{W}pPr/{W}keepNext") is not None


def test_report_titles_and_korean_font(docx_files: dict[str, bytes]) -> None:
    assert "취약점 진단 상세 결과 보고서" in _text(docx_files["detailed"])
    assert "취약점 진단 결과 보고서" in _text(docx_files["summary"])
    assert "위험평가 결과 및 조치계획서" in _text(docx_files["risk_plan"])
    assert "ISMS-P 통제항목 이행 현황 보고서" in _text(docx_files["isms"])
    fonts = _xml(docx_files["summary"]).iter(f"{W}rFonts")
    assert any(f.get(f"{W}eastAsia") == "맑은 고딕" for f in fonts)


def test_detailed_report_lists_every_item_and_evidence(docx_files: dict[str, bytes]) -> None:
    text = _text(docx_files["detailed"])
    data = sample(3)
    for asset in data.assets:
        assert asset.hostname in text
        for item in asset.items:
            assert item.code in text
    assert "스크립트 원문 (" in text and "번째 줄" in text
    assert "조치 방법" in text


def test_long_snippets_are_truncated() -> None:
    data = sample(2)
    doc = detailed(data)
    codes = [b for b in doc.blocks if isinstance(b, Code)]
    assert codes
    for block in codes:
        assert len(block.text.splitlines()) <= SNIPPET_LINES + 1  # 생략 안내 한 줄 포함


def test_summary_has_charts_rankings_and_opinion(docs: dict[str, Document]) -> None:
    kinds = [type(b).__name__ for b in docs["summary"].blocks]
    assert kinds.count("Image") == 2
    text = _text(build_docx(docs["summary"]))
    assert "고위험 자산 순위" in text and "WIN-SRV-01" in text
    assert "양호율" in text and "7일 이내" in text


def test_risk_plan_appendix_contains_override_audit(docx_files: dict[str, bytes]) -> None:
    text = _text(docx_files["risk_plan"])
    assert "부록 A. 수동 판정 변경 감사 이력" in text
    assert "사내 보안 승인(SEC-2026-088)으로 예외" in text
    assert "홍길동 (owner@example.com)" in text
    assert "위험 매트릭스" in text and "조치 계획" in text


def test_risk_plan_without_overrides_says_so() -> None:
    data = replace(sample(2), overrides=[])
    text = _text(build_docx(risk_plan(data)))
    assert "판정 변경 이력이 없습니다" in text


def test_html_escapes_guideline_text(docs: dict[str, Document]) -> None:
    html = to_html(docs["detailed"])
    assert "양호 기준 &lt;원문&gt;" in html and "취약 기준 &amp; 원문" in html
    assert "<원문>" not in html


def test_pdf_is_generated(docs: dict[str, Document]) -> None:
    pdf = build_pdf(docs["summary"])
    assert pdf.startswith(b"%PDF") and len(pdf) > 10_000


# --- 집계 -----------------------------------------------------------------------------------


def test_totals_and_compliance_rate() -> None:
    data = sample(3)
    t = analysis.totals(data.assets, data.policy)
    assert t.checks == sum(len(a.items) for a in data.assets)
    assert t.good + t.vulnerable + t.na == t.checks
    assert t.critical + t.warning + t.caution == t.vulnerable
    expected = (Decimal(t.good) * 100 / (t.good + t.vulnerable)).quantize(Decimal("0.1"))
    assert t.compliance_rate == expected


def test_action_plan_due_dates_follow_risk_category() -> None:
    data = sample(2)
    today = date(2026, 11, 28)
    plan = analysis.action_plan(data.assets, data.policy, today)
    assert plan and plan == sorted(plan, key=lambda a: -a.item.score)
    for action in plan:
        days = {"critical": 7, "warning": 30, "caution": 90}[action.category]
        assert (action.due - today).days == days


def test_matrix_counts_vulnerable_items_by_importance_and_level() -> None:
    data = sample(3)
    cells = analysis.matrix(data.assets, data.policy)
    assert sum(cells.values()) == analysis.totals(data.assets, data.policy).vulnerable
    assert (9, "high") in cells and (6, "high") in cells
    assert analysis.matrix_score(9, "high", data.policy) == Decimal("27.00")


# --- 이전 진단 대비 변화 --------------------------------------------------------------------


def _comparison(rows: int = 3) -> Comparison:
    def row(change: Change, host: str, code: str, score: str | None) -> ChangeRow:
        base: Status | None = None if change == "new_vulnerable" else "good"
        target: Status | None = "vulnerable"
        if change == "improved":
            base, target = "vulnerable", "good"
        if change == "not_assessed":
            base, target = "vulnerable", None
        return ChangeRow(
            change,
            host,
            "10.0.0.1",
            code,
            f"{code} 항목",
            "high",
            base,
            target,
            None,
            Decimal(score) if score else None,
        )

    regressed = [row("regressed", "host-00", f"U-{i:02d}", f"{18 + i}") for i in range(rows)]
    return Comparison(
        "2026 상반기 정기 진단",
        GENERATED,
        [
            *regressed,
            row("new_vulnerable", "WIN-SRV-01", "W-01", "99"),
            row("still_vulnerable", "host-00", "U-30", "18"),
            row("improved", "host-01", "U-40", "0"),
            row("not_assessed", "db-01", "U-50", None),
        ],
    )


def test_reports_without_previous_run_say_first_assessment(docs: dict[str, Document]) -> None:
    for kind in ("detailed", "summary"):
        text = _text(build_docx(docs[kind]))
        assert "이전 진단 대비 변화" in text and "첫 진단" in text


def test_detailed_report_lists_changes_except_still_vulnerable() -> None:
    data = replace(sample(2), comparison=_comparison())
    text = _text(build_docx(detailed(data)))
    assert "비교 기준: 「2026 상반기 정기 진단」(2026-11-28 등록)" in text
    assert "서버별 변화" in text and "악화 항목 (3건)" in text
    assert "신규 취약 항목 (1건)" in text and "개선 항목 (1건)" in text
    assert "이번에 미확인 항목 (1건)" in text and "db-01 (10.0.0.1)" in text
    assert "계속 취약 1건은" in text and "계속 취약 항목" not in text
    assert "4. 자산별 점검 결과" in text and "4.1 WIN-SRV-01" in text


def test_summary_shows_top_worse_items_and_opinion() -> None:
    data = replace(sample(2), comparison=_comparison(rows=12))
    doc = summary(data)
    text = _text(build_docx(doc))
    assert "위험 점수 상위 10건" in text and "6. 종합 의견" in text
    assert "개선 1건, 악화 12건, 신규 취약 1건, 계속 취약 1건" in text
    assert "점검되지 않아" in text
    table = next(
        b
        for b in doc.blocks
        if isinstance(b, Table) and b.headers[0] == "구분" and len(b.headers) > 3
    )
    assert len(table.rows) == 10 and table.rows[0][2].text.startswith("W-01")


# --- 보고서 표기(회사명·보안등급·로고) ---------------------------------------------------------


def _logo_png(width: int = 400, height: int = 100) -> bytes:
    from PIL import Image as PILImage

    out = io.BytesIO()
    PILImage.new("RGB", (width, height), (200, 30, 30)).save(out, format="PNG")
    return out.getvalue()


def _footer_xml(docx: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(docx)) as archive:
        name = next(n for n in archive.namelist() if n.startswith("word/footer"))
        return archive.read(name).decode()


def test_branding_on_cover_header_and_footer() -> None:
    data = replace(
        sample(2),
        organization="한빛상사",
        classification="대외비",
        logo_png=normalize_logo(_logo_png()),
    )
    for kind in REPORT_TYPES:
        doc = BUILDERS[kind](data)
        assert doc.header == "한빛상사 · 2026 하반기 정기 진단"
        assert doc.footer == "한빛상사 · 대외비"
        docx = build_docx(doc)
        footer = _footer_xml(docx)
        assert "한빛상사 · 대외비 · " in footer and "NUMPAGES" in footer
        with zipfile.ZipFile(io.BytesIO(docx)) as archive:
            assert any(n.startswith("word/media/") for n in archive.namelist())
        assert ("회사", "한빛상사") in next(b for b in doc.blocks if isinstance(b, Cover)).meta
    html = to_html(detailed(data))
    assert 'content: "한빛상사 · 대외비 · " counter(page)' in html
    assert '<div class="mark">대외비</div>' in html and 'class="logo"' in html


def test_empty_classification_is_omitted() -> None:
    data = replace(sample(2), organization="한빛", classification="")
    doc = summary(data)
    assert doc.footer == "한빛"
    cover = next(b for b in doc.blocks if isinstance(b, Cover))
    assert cover.classification == "" and cover.logo_png is None
    assert 'class="mark"' not in to_html(doc)


def test_css_string_escapes_quotes_and_backslashes() -> None:
    assert css_string('A"B\\C') == '"A\\22 B\\5c C"'
    html = to_html(replace(detailed(sample(2)), header='x"} body{display:none', footer="a\\b"))
    assert 'content: "x\\22 } body{display:none"' in html
    assert "a\\5c b" in html


def test_normalize_logo_rejects_bad_images_and_shrinks_big_ones() -> None:
    from PIL import Image as PILImage

    assert normalize_logo(None) is None
    assert normalize_logo(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40) is None
    assert normalize_logo(b"<svg/>") is None
    big = normalize_logo(_logo_png(3000, 600))
    assert big is not None
    with PILImage.open(io.BytesIO(big)) as image:
        assert image.format == "PNG" and image.size == (1200, 240)


def test_pdf_with_logo_is_generated() -> None:
    data = replace(sample(2), organization="한빛상사", logo_png=normalize_logo(_logo_png()))
    assert build_pdf(summary(data)).startswith(b"%PDF")


def test_isms_report_lists_status_findings_and_mapping(docx_files: dict[str, bytes]) -> None:
    text = _text(docx_files["isms"])
    # 요약: 판정 대상 4개(해당없음 제외) 중 이행 1 → 25.0%, 대응표 수정 반영
    assert "이행 1 · 부분이행 2 · 미이행 1 · 해당없음 1" in text
    assert "25.0%" in text
    assert "워크스페이스 수정 2개 항목" in text
    # 미흡 사항: 부분이행·미이행 통제항목만, 조치 상태와 기한 초과 표시
    assert "2.5.4 비밀번호 관리 — 부분이행" in text
    assert "2.10.8 패치관리 — 미이행" in text
    assert "2.10.9 악성코드 통제 — " not in text
    assert "미조치 · 기한 초과" in text
    assert "위험 수용" in text and "조치 과제 없음" in text
    # 2.11.2 와 부록 대응표
    assert "5. 2.11.2 취약점 점검 및 조치 — 부분이행" in text
    assert "U-02, U-04, W-05" in text
    assert "보안 패치 <최신>" in text  # 원문 그대로(DOCX 는 XML 이스케이프)


def test_isms_report_without_data_explains() -> None:
    doc = isms(replace(sample(1), isms=None))
    texts = [getattr(b, "text", "") for b in doc.blocks]
    assert any("대응 정보를 불러오지 못해" in t for t in texts)
    assert build_pdf(doc)[:4] == b"%PDF"


def test_isms_pdf_escapes_text(docs: dict[str, Document]) -> None:
    html = to_html(docs["isms"])
    assert "보안 패치 &lt;최신&gt;" in html


def test_os_text_does_not_repeat_cloud_label() -> None:
    from modules.renderer.reports import _os_text

    assert _os_text("aws", "AWS account 111122223333") == "AWS account 111122223333"
    assert _os_text("oci", "OCI tenancy t1 home ap-seoul-1") == "OCI tenancy t1 home ap-seoul-1"
    assert _os_text("linux", "Ubuntu 22.04") == "Linux Ubuntu 22.04"
    assert _os_text("windows", None) == "Windows"


def _with_ai(data: ReportData, text: str) -> ReportData:
    """첫 자산의 취약 항목 하나에 LLM 맞춤 권고를 붙인다."""
    first = data.assets[0]
    index = next(n for n, i in enumerate(first.items) if i.final_status == "vulnerable")
    items = list(first.items)
    items[index] = replace(items[index], ai_remediation=text)
    return replace(data, assets=[replace(first, items=items), *data.assets[1:]])


def test_ai_remediation_appears_in_detailed_and_summary_when_present() -> None:
    plain = sample(2)
    assert "맞춤 조치 권고" not in _text(build_docx(detailed(plain)))
    assert "맞춤 조치 권고" not in _text(build_docx(summary(plain)))
    data = _with_ai(plain, "레지스트리 값을 0 으로 바꿉니다.\n\n조치 절차\n1. 백업")
    detailed_text = _text(build_docx(detailed(data)))
    assert "맞춤 조치 권고(LLM)" in detailed_text and "레지스트리 값을 0 으로" in detailed_text
    assert "조치 방법 설명" in detailed_text  # 표준 조치 방법은 그대로 남는다
    summary_text = _text(build_docx(summary(data)))
    assert "부록. 주요 취약 항목 맞춤 조치 권고" in summary_text
    assert "적용 전 담당자가 검토" in summary_text and "WIN-SRV-01" in summary_text
    assert b"%PDF" in build_pdf(summary(data))[:8]
    assert build_hwpx(summary(data))[:2] == b"PK"
