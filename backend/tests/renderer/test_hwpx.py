"""HWPX(아래아한글) 출력: 패키지 규칙, 표 레이아웃 불변식, 내용, 대용량 생성 시간."""

import io
import time
import zipfile
from pathlib import Path
from xml.etree import ElementTree as etree

import pytest
from hwpx import HwpxDocument
from hwpx.tools.package_validator import validate_editor_open_safety, validate_package
from hwpx.tools.validator import validate_document
from PIL import Image as PILImage

from modules.renderer.builders import BUILDERS
from modules.renderer.hwpx_builder import MIMETYPE, build_hwpx
from modules.renderer.logo import normalize_logo
from modules.renderer.model import Cell as TableCell
from modules.renderer.model import Code, Cover, Document, Heading, Image, PageBreak, Table
from modules.renderer.reports import detailed
from modules.worker.reports import HWPX_REPORT_TYPES
from tests.renderer.sample import sample

HP = "{http://www.hancom.co.kr/hwpml/2011/paragraph}"
HH = "{http://www.hancom.co.kr/hwpml/2011/head}"


def _part(hwpx: bytes, name: str) -> etree.Element:
    with zipfile.ZipFile(io.BytesIO(hwpx)) as archive:
        # 이 테스트가 방금 만든 문서만 읽는다(외부 입력 아님)
        return etree.fromstring(archive.read(name))  # noqa: S314


def _child(element: etree.Element, tag: str, name: str) -> str:
    child = element.find(tag)
    assert child is not None, tag
    value = child.get(name)
    assert value is not None, name
    return value


def _text(hwpx: bytes) -> str:
    return "".join(_part(hwpx, "Contents/section0.xml").itertext())


@pytest.fixture(scope="module")
def files() -> dict[str, bytes]:
    data = sample(3)
    return {kind: build_hwpx(BUILDERS[kind](data)) for kind in HWPX_REPORT_TYPES}


@pytest.mark.parametrize("kind", HWPX_REPORT_TYPES)
def test_package_passes_hwpx_validators(files: dict[str, bytes], kind: str, tmp_path: Path) -> None:
    path = tmp_path / f"{kind}.hwpx"
    path.write_bytes(files[kind])
    assert validate_package(path).ok
    assert validate_editor_open_safety(path).ok  # 한글이 열 수 있는 문서인지
    assert validate_document(path).ok  # OWPML 스키마
    assert HwpxDocument.open(path).validate().ok


@pytest.mark.parametrize("kind", HWPX_REPORT_TYPES)
def test_mimetype_is_first_and_stored(files: dict[str, bytes], kind: str) -> None:
    with zipfile.ZipFile(io.BytesIO(files[kind])) as archive:
        first = archive.infolist()[0]
        assert first.filename == "mimetype"
        assert first.compress_type == zipfile.ZIP_STORED
        assert archive.read("mimetype").decode() == MIMETYPE


@pytest.mark.parametrize("kind", HWPX_REPORT_TYPES)
def test_tables_flow_across_pages_without_splitting_rows(
    files: dict[str, bytes], kind: str
) -> None:
    section = _part(files[kind], "Contents/section0.xml")
    tables = list(section.iter(f"{HP}tbl"))
    assert tables
    for table in tables:
        assert _child(table, f"{HP}pos", "treatAsChar") == "0"  # 쪽을 넘어 이어짐
        rows = table.findall(f"{HP}tr")
        assert table.get("rowCnt") == str(len(rows))
        if table.get("colCnt") == "1":  # 코드 블록: 칸 안에서 나눔
            assert table.get("pageBreak") == "TABLE"
            continue
        assert table.get("pageBreak") == "CELL"  # 행 단위로만 나눔
        widths = [int(_child(c, f"{HP}cellSz", "width")) for c in rows[0]]
        assert sum(widths) == int(_child(table, f"{HP}sz", "width"))
        if table.get("repeatHeader") == "1":
            assert all(cell.get("header") == "1" for cell in rows[0])
            assert all(cell.get("header") == "0" for row in rows[1:] for cell in row)


def test_headings_keep_with_next_paragraph(files: dict[str, bytes]) -> None:
    header = _part(files["detailed"], "Contents/header.xml")
    keep = {
        para.get("id")
        for para in header.iter(f"{HH}paraPr")
        if _child(para, f"{HH}breakSetting", "keepWithNext") == "1"
    }
    section = _part(files["detailed"], "Contents/section0.xml")
    headings = [p for p in section.iter(f"{HP}p") if "".join(p.itertext()).startswith("1. ")]
    assert headings and all(p.get("paraPrIDRef") in keep for p in headings)


def test_header_definitions_match_references(files: dict[str, bytes]) -> None:
    header = _part(files["detailed"], "Contents/header.xml")
    for tag in ("charProperties", "paraProperties", "borderFills"):
        group = header.find(f".//{HH}{tag}")
        assert group is not None
        assert int(group.get("itemCnt", "-1")) == len(group)
    char_ids = {c.get("id") for c in header.iter(f"{HH}charPr")}
    para_ids = {p.get("id") for p in header.iter(f"{HH}paraPr")}
    section = _part(files["detailed"], "Contents/section0.xml")
    assert {r.get("charPrIDRef") for r in section.iter(f"{HP}run")} <= char_ids
    assert {p.get("paraPrIDRef") for p in section.iter(f"{HP}p")} <= para_ids
    faces = {f.get("face") for f in header.iter(f"{HH}font")}
    assert {"맑은 고딕", "Consolas"} <= faces


def test_content_matches_docx_reports(files: dict[str, bytes]) -> None:
    risk = _text(files["risk_plan"])
    assert "부록 A. 수동 판정 변경 감사 이력" in risk
    assert "사내 보안 승인(SEC-2026-088)으로 예외" in risk
    assert "홍길동 (owner@example.com)" in risk
    assert "위험 매트릭스" in risk and "조치 계획" in risk
    assert "양호 기준 <원문>" in _text(files["detailed"])  # 이스케이프 후 원문 그대로


def test_header_footer_and_page_numbers(files: dict[str, bytes]) -> None:
    doc = HwpxDocument.open(io.BytesIO(files["summary"]))
    expected = BUILDERS["summary"](sample(3))
    assert doc.page.headers()[0].text == expected.header
    assert doc.page.footers()[0].text.startswith(expected.footer)
    section = _part(files["summary"], "Contents/section0.xml")
    kinds = [n.get("numType") for n in section.iter(f"{HP}autoNum")]
    assert kinds == ["PAGE", "TOTAL_PAGE"]


def test_charts_and_logo_are_embedded(files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(io.BytesIO(files["summary"])) as archive:
        images = [n for n in archive.namelist() if n.startswith("BinData/")]
        manifest = archive.read("Contents/content.hpf").decode()
    assert images and all(name.endswith(".png") for name in images)
    for name in images:
        assert f'href="{name}"' in manifest
    section = _part(files["summary"], "Contents/section0.xml")
    assert len(list(section.iter(f"{HP}pic"))) == len(images)


def test_text_is_escaped_and_control_characters_dropped() -> None:
    doc = Document(
        title="t",
        header="머리 & <글>",
        blocks=[
            Cover("표지", "부제", [("기관", "A&B")]),
            Heading("제목 <1>"),
            PageBreak(),
            Table(["열"], [[TableCell("값\x01\x0b & <x>\n둘째 줄")]]),
            Code("line1\tTAB\nline2 </hp:t>"),
        ],
        footer="대외비",
    )
    hwpx = build_hwpx(doc)
    text = _text(hwpx)
    assert "값 & <x>" in text and "\x01" not in text
    assert "line2 </hp:t>" in text
    section = _part(hwpx, "Contents/section0.xml")
    assert section.find(f".//{HP}lineBreak") is not None
    assert any(p.get("pageBreak") == "1" for p in section.iter(f"{HP}p"))


def test_logo_cover_and_image_blocks() -> None:
    buffer = io.BytesIO()
    PILImage.new("RGB", (400, 100), "navy").save(buffer, format="PNG")
    logo = normalize_logo(buffer.getvalue())
    assert logo is not None
    doc = Document(
        title="t",
        header="h",
        blocks=[Cover("표지", "부제", [], logo_png=logo, classification="대외비"), Image(logo, 8)],
    )
    with zipfile.ZipFile(io.BytesIO(build_hwpx(doc))) as archive:
        assert len([n for n in archive.namelist() if n.startswith("BinData/")]) == 2


def test_large_detailed_report_renders_quickly() -> None:
    document = detailed(sample(60))  # 자산 60대 × 64항목
    started = time.monotonic()
    hwpx = build_hwpx(document)
    assert time.monotonic() - started < 15
    rows = list(_part(hwpx, "Contents/section0.xml").iter(f"{HP}tr"))
    assert len(rows) > 60 * 64


def test_code_block_keeps_long_evidence() -> None:
    long = "\n".join(f"line {i}" for i in range(200))
    hwpx = build_hwpx(Document("t", "h", [Code(long)]))
    assert "line 199" in _text(hwpx)
