"""웹 취약점 진단 결과보고서 조판(DOCX·PDF), 화면 캡처 정규화."""

import dataclasses
import io
from datetime import UTC, datetime

from PIL import Image as PilImage

from modules.renderer.builders import BUILDERS
from modules.renderer.docx_builder import build_docx
from modules.renderer.logo import normalize_screenshot
from modules.renderer.model import (
    REPORT_TYPES,
    Heading,
    Image,
    Paragraph,
    Table,
    WebFinding,
    WebGuide,
    WebItemResult,
    WebReport,
    WebStep,
    WebTarget,
    report_types,
)
from modules.renderer.pdf_builder import build_pdf
from modules.renderer.web_report import web
from tests.renderer.sample import sample


def _png(width: int, height: int) -> bytes:
    out = io.BytesIO()
    PilImage.new("RGB", (width, height), (20, 90, 200)).save(out, format="PNG")
    return out.getvalue()


def _report() -> WebReport:
    guides = [
        WebGuide(f"WA-{n:02d}", ref, name, "점검 내용", "양호 기준", "취약 기준", "조치 방법")
        for n, ref, name in ((1, "CI", "코드 인젝션"), (2, "SI", "SQL 인젝션"))
    ]
    finding = WebFinding(
        code="WA-02",
        ref_code="SI",
        name="SQL 인젝션",
        page_menu="검색",
        uris="https://www.example.com/search",
        parameters="keyword",
        summary="SQL 쿼리 입력 검증 미흡",
        remediation="입력값 검증",
        note="",
        recheck=None,
        steps=[
            WebStep("검색란에 특수문자 입력", normalize_screenshot(_png(2400, 900))),
            WebStep("에러 메시지 확인", None, image_missing=True),
        ],
    )
    target = WebTarget(
        url="www.example.com",
        ip_address="203.0.113.10",
        service_name="고객 서비스",
        results=[
            WebItemResult("WA-01", "CI", "코드 인젝션", "good", "", None),
            WebItemResult("WA-02", "SI", "SQL 인젝션", "vulnerable", finding.summary, None),
        ],
        findings=[finding],
    )
    clean = WebTarget("www.example.com/admin", None, None, [], [])
    return WebReport(
        started_at=datetime(2026, 12, 1, tzinfo=UTC),
        completed_at=datetime(2026, 12, 5, tzinfo=UTC),
        targets=[target, clean],
        guides=guides,
    )


def test_report_types_add_web_only_for_web_runs() -> None:
    data = sample(1)
    assert report_types(data) == REPORT_TYPES
    web_data = dataclasses.replace(data, web=_report())
    assert report_types(web_data) == (*REPORT_TYPES, "web")
    assert set(BUILDERS) == {*REPORT_TYPES, "web"}


def test_web_report_structure_and_files() -> None:
    data = dataclasses.replace(sample(1), web=_report())
    doc = web(data)
    headings = [b.text for b in doc.blocks if isinstance(b, Heading) and b.level == 1]
    assert headings == ["1. 개요", "2. 점검 방법", "3. 점검 결과", "4. 상세 결과", "5. 조치 방안"]
    images = [b for b in doc.blocks if isinstance(b, Image)]
    assert len(images) == 1 and images[0].width_cm == 15.0
    texts = [b.text for b in doc.blocks if isinstance(b, Paragraph)]
    assert "(화면 캡처를 불러오지 못했습니다)" in texts
    criteria = next(b for b in doc.blocks if isinstance(b, Table) and b.headers[1] == "코드")
    assert [r[1].text for r in criteria.rows] == ["CI", "SI"]
    # 조치 방안은 취약 항목만
    guides = [b.text for b in doc.blocks if isinstance(b, Heading) and b.text.startswith("5.")]
    assert guides == ["5. 조치 방안", "5.1 SQL 인젝션 (SI)"]
    assert build_docx(doc)[:2] == b"PK"
    assert build_pdf(doc).startswith(b"%PDF")


def test_tall_screenshot_fits_page_height() -> None:
    report = _report()
    tall = normalize_screenshot(_png(800, 4000))
    assert tall is not None
    finding = dataclasses.replace(report.targets[0].findings[0], steps=[WebStep("긴 화면", tall)])
    target = dataclasses.replace(report.targets[0], findings=[finding])
    data = dataclasses.replace(sample(1), web=dataclasses.replace(report, targets=[target]))
    image = next(b for b in web(data).blocks if isinstance(b, Image))
    assert image.width_cm < 6


def test_without_web_results_explains() -> None:
    doc = web(sample(1))
    assert any(
        isinstance(b, Paragraph) and "웹 취약점 진단 결과가 없어" in b.text for b in doc.blocks
    )


def test_normalize_screenshot_rejects_bad_input() -> None:
    assert normalize_screenshot(b"not an image") is None
    assert normalize_screenshot(None) is None
    out = normalize_screenshot(_png(3200, 1600))
    assert out is not None
    with PilImage.open(io.BytesIO(out)) as image:
        assert (image.format, image.size) == ("PNG", (1600, 800))
