"""중립 문서 → HWPX(아래아한글 표준 문서, KS X 6101 OWPML).

DOCX 출력기(docx_builder)와 같은 블록을 같은 모양으로 그린다. XML 을 직접 써서 자산 수백 대의
상세 보고서도 수 초 안에 만든다(python-hwpx 는 객체마다 검증을 돌려 대용량에서 느리다 —
테스트에서 결과 파일을 읽어 구조를 검증하는 데만 쓴다).

표 레이아웃 불변식: 표는 글자처럼 취급하지 않아 쪽을 넘어 이어지고, 셀 단위로만 나뉘며
(pageBreak="CELL": 행이 쪽 경계에서 쪼개지지 않음), 머리글 행은 쪽마다 반복한다
(repeatHeader="1" + header="1"). 코드 블록(한 칸짜리 표)만 길면 칸 안에서도 나뉜다(TABLE).
제목 문단은 다음 문단과 같은 쪽에 둔다(keepWithNext).

hwpx_header.xml(글꼴·기본 모양 정의)은 python-hwpx(Apache-2.0)의 빈 문서 틀
Skeleton.hwpx 의 Contents/header.xml 을 그대로 가져왔다. 여기에 글꼴·테두리·글자 모양·문단
모양을 덧붙인다.

구형 HWP(바이너리)는 만들지 않는다. 필요하면 한글 프로그램에서 열어 HWP 로 저장한다.
"""

import io
import re
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from modules.renderer.docx_builder import TONE_COLORS
from modules.renderer.fonts import DOCX_EAST_ASIA
from modules.renderer.logo import logo_aspect
from modules.renderer.model import (
    Cell,
    Code,
    Cover,
    Document,
    Heading,
    Image,
    KeyValues,
    PageBreak,
    Paragraph,
    Table,
    Tone,
)

MIMETYPE = "application/hwp+zip"
HEADER_TEMPLATE = Path(__file__).with_name("hwpx_header.xml")

# HWPUNIT: 1pt = 100, 1mm = 7200/25.4
MM = 7200 / 25.4
PAGE_WIDTH, PAGE_HEIGHT = 59528, 84188  # A4
MARGIN = round(20 * MM)
HEADER_FOOTER = round(10 * MM)
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN
CELL_MARGIN_X, CELL_MARGIN_Y = 510, 141
ROW_HEIGHT = 282  # 최소 높이. 실제 높이는 한글이 내용에 맞춰 다시 계산한다.

FONTS = (DOCX_EAST_ASIA, "Consolas")  # 틀의 글꼴 0·1(함초롬) 뒤에 2·3 으로 덧붙인다
FONT_ID = {name: 2 + index for index, name in enumerate(FONTS)}
MONO = "Consolas"
BORDER = "#C9CED6"
HEADER_FILL = "#EEF1F5"
CODE_FILL = "#F4F5F7"
MUTED = "#667085"
BLACK = "#000000"

NS = (
    'xmlns:ha="http://www.hancom.co.kr/hwpml/2011/app" '
    'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph" '
    'xmlns:hp10="http://www.hancom.co.kr/hwpml/2016/paragraph" '
    'xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
    'xmlns:hc="http://www.hancom.co.kr/hwpml/2011/core" '
    'xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head" '
    'xmlns:hhs="http://www.hancom.co.kr/hwpml/2011/history" '
    'xmlns:hm="http://www.hancom.co.kr/hwpml/2011/master-page" '
    'xmlns:hpf="http://www.hancom.co.kr/schema/2011/hpf" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:opf="http://www.idpf.org/2007/opf/" '
    'xmlns:ooxmlchart="http://www.hancom.co.kr/hwpml/2016/ooxmlchart" '
    'xmlns:hwpunitchar="http://www.hancom.co.kr/hwpml/2016/HwpUnitChar" '
    'xmlns:epub="http://www.idpf.org/2007/ops" '
    'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0"'
)
XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>'

# XML 1.0 에 쓸 수 없는 제어 문자(탭·줄바꿈 제외)
_INVALID = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def _hex(tone: Tone) -> str:
    color = TONE_COLORS[tone]
    return f"#{color}" if color is not None else BLACK


def _text(value: str) -> str:
    """hp:t 내용: 이스케이프하고 줄바꿈은 hp:lineBreak, 탭은 hp:tab 으로."""
    value = _INVALID.sub("", value.replace("\r\n", "\n").replace("\r", "\n"))
    lines = [escape(line).replace("\t", "<hp:tab/>") for line in value.split("\n")]
    return "<hp:lineBreak/>".join(lines)


def _widths(weights: list[int], total: int) -> list[int]:
    """비율 → 정수 너비(합계가 total 과 정확히 같게)."""
    weight_sum = sum(weights) or 1
    widths = [total * weight // weight_sum for weight in weights]
    widths[-1] += total - sum(widths)
    return widths


# --- 머리 정의(header.xml) ----------------------------------------------------------------------


@dataclass(frozen=True)
class CharStyle:
    size: float = 10
    bold: bool = False
    color: str = BLACK
    font: str = DOCX_EAST_ASIA


@dataclass(frozen=True)
class ParaStyle:
    align: str = "JUSTIFY"
    before: float = 0  # pt
    after: float = 0  # pt
    keep_with_next: bool = False


LANG_ATTRS = ("hangul", "latin", "hanja", "japanese", "other", "symbol", "user")


def _lang(value: object) -> str:
    return " ".join(f'{lang}="{value}"' for lang in LANG_ATTRS)


def _char_pr(id_: int, style: CharStyle) -> str:
    font = FONT_ID[style.font]
    bold = "<hh:bold/>" if style.bold else ""
    return (
        f'<hh:charPr id="{id_}" height="{round(style.size * 100)}" textColor="{style.color}" '
        'shadeColor="none" useFontSpace="0" useKerning="0" symMark="NONE" borderFillIDRef="2">'
        f"<hh:fontRef {_lang(font)}/><hh:ratio {_lang(100)}/><hh:spacing {_lang(0)}/>"
        f"<hh:relSz {_lang(100)}/><hh:offset {_lang(0)}/>{bold}"
        '<hh:underline type="NONE" shape="SOLID" color="#000000"/>'
        '<hh:strikeout shape="NONE" color="#000000"/><hh:outline type="NONE"/>'
        '<hh:shadow type="NONE" color="#C0C0C0" offsetX="10" offsetY="10"/></hh:charPr>'
    )


def _para_margin(style: ParaStyle, scale: int) -> str:
    # 한글은 HwpUnitChar 를 아는 판(case)에는 pt*100, 모르는 판(default)에는 pt*200 으로 쓴다.
    prev, nxt = round(style.before * scale), round(style.after * scale)
    return (
        '<hh:margin><hc:intent value="0" unit="HWPUNIT"/><hc:left value="0" unit="HWPUNIT"/>'
        '<hc:right value="0" unit="HWPUNIT"/>'
        f'<hc:prev value="{prev}" unit="HWPUNIT"/><hc:next value="{nxt}" unit="HWPUNIT"/>'
        '</hh:margin><hh:lineSpacing type="PERCENT" value="160" unit="HWPUNIT"/>'
    )


def _para_pr(id_: int, style: ParaStyle) -> str:
    keep = "1" if style.keep_with_next else "0"
    return (
        f'<hh:paraPr id="{id_}" tabPrIDRef="0" condense="0" fontLineHeight="0" snapToGrid="1" '
        'suppressLineNumbers="0" checked="0" textDir="LTR">'
        f'<hh:align horizontal="{style.align}" vertical="BASELINE"/>'
        '<hh:heading type="NONE" idRef="0" level="0"/>'
        '<hh:breakSetting breakLatinWord="KEEP_WORD" breakNonLatinWord="BREAK_WORD" '
        f'widowOrphan="0" keepWithNext="{keep}" keepLines="0" pageBreakBefore="0" '
        'lineWrap="BREAK"/><hh:autoSpacing eAsianEng="0" eAsianNum="0"/>'
        "<hp:switch><hp:case hp:required-namespace="
        '"http://www.hancom.co.kr/hwpml/2016/HwpUnitChar">'
        f"{_para_margin(style, 100)}</hp:case><hp:default>{_para_margin(style, 200)}"
        '</hp:default></hp:switch><hh:border borderFillIDRef="2" offsetLeft="0" '
        'offsetRight="0" offsetTop="0" offsetBottom="0" connect="0" ignoreMargin="0"/>'
        "</hh:paraPr>"
    )


def _border_fill(id_: int, fill: str | None) -> str:
    sides = "".join(
        f'<hh:{side}Border type="SOLID" width="0.12 mm" color="{BORDER}"/>'
        for side in ("left", "right", "top", "bottom")
    )
    brush = (
        f'<hc:fillBrush><hc:winBrush faceColor="{fill}" hatchColor="#999999" alpha="0"/>'
        "</hc:fillBrush>"
        if fill
        else ""
    )
    return (
        f'<hh:borderFill id="{id_}" threeD="0" shadow="0" centerLine="NONE" '
        'breakCellSeparateLine="0"><hh:slash type="NONE" Crooked="0" isCounter="0"/>'
        f'<hh:backSlash type="NONE" Crooked="0" isCounter="0"/>{sides}'
        f'<hh:diagonal type="SOLID" width="0.1 mm" color="#000000"/>{brush}</hh:borderFill>'
    )


# 틀의 테두리 1·2 뒤에 덧붙이는 표 테두리
BORDER_PLAIN, BORDER_HEADER, BORDER_CODE = 3, 4, 5
BORDER_FILLS = ((BORDER_PLAIN, None), (BORDER_HEADER, HEADER_FILL), (BORDER_CODE, CODE_FILL))


def _append(xml: str, tag: str, count: int, extra: str) -> str:
    """머리 틀의 정의 묶음(tag) 끝에 extra 를 덧붙이고 itemCnt 를 count 로 고친다."""
    xml, replaced = re.subn(
        rf'<hh:{tag} itemCnt="\d+">', f'<hh:{tag} itemCnt="{count}">', xml, count=1
    )
    closing = f"</hh:{tag}>"
    if replaced != 1 or closing not in xml:
        raise RuntimeError(f"HWPX 머리 틀에 {tag} 가 없습니다")
    return xml.replace(closing, f"{extra}{closing}", 1)


class _Header:
    """틀(hwpx_header.xml)에 글꼴·테두리·글자/문단 모양을 덧붙인다. 같은 모양은 한 번만 정의."""

    CHAR_BASE, PARA_BASE = 7, 20  # 틀에 이미 있는 개수

    def __init__(self) -> None:
        self.chars: dict[CharStyle, int] = {}
        self.paras: dict[ParaStyle, int] = {}

    def char(self, style: CharStyle) -> int:
        return self.chars.setdefault(style, self.CHAR_BASE + len(self.chars))

    def para(self, style: ParaStyle) -> int:
        return self.paras.setdefault(style, self.PARA_BASE + len(self.paras))

    def render(self) -> str:
        xml = HEADER_TEMPLATE.read_text(encoding="utf-8")
        fonts = "".join(
            f'<hh:font id="{FONT_ID[name]}" face={quoteattr(name)} type="TTF" isEmbedded="0"/>'
            for name in FONTS
        )
        xml = re.sub(
            r'(<hh:fontface lang="[A-Z]+" fontCnt=")2(">.*?)(</hh:fontface>)',
            lambda m: f"{m.group(1)}{2 + len(FONTS)}{m.group(2)}{fonts}{m.group(3)}",
            xml,
            flags=re.S,
        )
        borders = "".join(_border_fill(id_, fill) for id_, fill in BORDER_FILLS)
        chars = "".join(_char_pr(id_, style) for style, id_ in self.chars.items())
        paras = "".join(_para_pr(id_, style) for style, id_ in self.paras.items())
        for tag, count, extra in (
            ("borderFills", 2 + len(BORDER_FILLS), borders),
            ("charProperties", self.CHAR_BASE + len(self.chars), chars),
            ("paraProperties", self.PARA_BASE + len(self.paras), paras),
        ):
            xml = _append(xml, tag, count, extra)
        return xml


# --- 본문(section0.xml) -------------------------------------------------------------------------


class _Builder:
    def __init__(self, source: Document) -> None:
        self.source = source
        self.head = _Header()
        self.body: list[str] = []
        self.images: list[bytes] = []
        self.preview: list[str] = []
        self._next_id = 1
        self._page_break = False

    def _id(self) -> int:
        self._next_id += 1
        return self._next_id

    # 문단·런

    def _run(self, text: str, style: CharStyle) -> str:
        return f'<hp:run charPrIDRef="{self.head.char(style)}"><hp:t>{_text(text)}</hp:t></hp:run>'

    def _p(self, inner: str, para: ParaStyle = ParaStyle(), *, page_break: bool = False) -> str:
        return (
            f'<hp:p id="{self._id()}" paraPrIDRef="{self.head.para(para)}" styleIDRef="0" '
            f'pageBreak="{1 if page_break else 0}" columnBreak="0" merged="0">{inner}</hp:p>'
        )

    def _emit(self, inner: str, para: ParaStyle = ParaStyle()) -> None:
        self.body.append(self._p(inner, para, page_break=self._page_break))
        self._page_break = False

    def _para(self, text: str, char: CharStyle, para: ParaStyle) -> None:
        if text:
            self.preview.append(text)
            self._emit(self._run(text, char), para)
        else:
            self._emit(f'<hp:run charPrIDRef="{self.head.char(char)}"><hp:t/></hp:run>', para)

    def _blank(self, after: float = 0) -> None:
        self._para("", CharStyle(), ParaStyle(after=after))

    # 머리말·꼬리말과 구역 설정

    def _story(self, kind: str, align: str, runs: str, vert: str) -> str:
        paragraph = self._p(runs, ParaStyle(align=align))
        return (
            f'<hp:ctrl><hp:{kind} id="{self._id()}" applyPageType="BOTH">'
            f'<hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="{vert}" '
            'linkListIDRef="0" linkListNextIDRef="0" '
            f'textWidth="{CONTENT_WIDTH}" textHeight="{HEADER_FOOTER}" hasTextRef="0" '
            f'hasNumRef="0">{paragraph}</hp:subList></hp:{kind}></hp:ctrl>'
        )

    def _auto_num(self, kind: str, style: int) -> str:
        return (
            f'<hp:run charPrIDRef="{style}"><hp:ctrl><hp:autoNum num="1" numType="{kind}">'
            '<hp:autoNumFormat type="DIGIT" userChar="" prefixChar="" suffixChar="" '
            'supscript="0"/></hp:autoNum></hp:ctrl></hp:run>'
        )

    def _section_start(self) -> str:
        small = CharStyle(size=8, color=MUTED)
        small_id = self.head.char(small)
        header = self._story("header", "RIGHT", self._run(self.source.header, small), "TOP")
        footer_runs = (
            (self._run(f"{self.source.footer} · ", small) if self.source.footer else "")
            + self._auto_num("PAGE", small_id)
            + self._run(" / ", small)
            + self._auto_num("TOTAL_PAGE", small_id)
        )
        footer = self._story("footer", "CENTER", footer_runs, "BOTTOM")
        sec_pr = (
            '<hp:secPr id="" textDirection="HORIZONTAL" spaceColumns="1134" tabStop="8000" '
            'tabStopVal="4000" tabStopUnit="HWPUNIT" outlineShapeIDRef="1" memoShapeIDRef="0" '
            'textVerticalWidthHead="0" masterPageCnt="0">'
            '<hp:grid lineGrid="0" charGrid="0" wonggojiFormat="0"/>'
            '<hp:startNum pageStartsOn="BOTH" page="0" pic="0" tbl="0" equation="0"/>'
            '<hp:visibility hideFirstHeader="0" hideFirstFooter="0" hideFirstMasterPage="0" '
            'border="SHOW_ALL" fill="SHOW_ALL" hideFirstPageNum="0" hideFirstEmptyLine="0" '
            'showLineNumber="0"/>'
            '<hp:lineNumberShape restartType="0" countBy="0" distance="0" startNumber="0"/>'
            f'<hp:pagePr landscape="WIDELY" width="{PAGE_WIDTH}" height="{PAGE_HEIGHT}" '
            'gutterType="LEFT_ONLY">'
            f'<hp:margin header="{HEADER_FOOTER}" footer="{HEADER_FOOTER}" gutter="0" '
            f'left="{MARGIN}" right="{MARGIN}" top="{MARGIN}" bottom="{MARGIN}"/></hp:pagePr>'
            '<hp:footNotePr><hp:autoNumFormat type="DIGIT" userChar="" prefixChar="" '
            'suffixChar=")" supscript="0"/><hp:noteLine length="-1" type="SOLID" '
            'width="0.12 mm" color="#000000"/><hp:noteSpacing betweenNotes="283" '
            'belowLine="567" aboveLine="850"/><hp:numbering type="CONTINUOUS" newNum="1"/>'
            '<hp:placement place="EACH_COLUMN" beneathText="0"/></hp:footNotePr>'
            '<hp:endNotePr><hp:autoNumFormat type="DIGIT" userChar="" prefixChar="" '
            'suffixChar=")" supscript="0"/><hp:noteLine length="14692344" type="SOLID" '
            'width="0.12 mm" color="#000000"/><hp:noteSpacing betweenNotes="0" belowLine="567" '
            'aboveLine="850"/><hp:numbering type="CONTINUOUS" newNum="1"/>'
            '<hp:placement place="END_OF_DOCUMENT" beneathText="0"/></hp:endNotePr>'
            + "".join(
                f'<hp:pageBorderFill type="{kind}" borderFillIDRef="1" textBorder="PAPER" '
                'headerInside="0" footerInside="0" fillArea="PAPER">'
                '<hp:offset left="1417" right="1417" top="1417" bottom="1417"/>'
                "</hp:pageBorderFill>"
                for kind in ("BOTH", "EVEN", "ODD")
            )
            + "</hp:secPr>"
        )
        col_pr = (
            '<hp:ctrl><hp:colPr id="" type="NEWSPAPER" layout="LEFT" colCount="1" sameSz="1" '
            'sameGap="0"/></hp:ctrl>'
        )
        return self._p(
            f'<hp:run charPrIDRef="{self.head.char(CharStyle())}">{sec_pr}{col_pr}'
            f"{header}{footer}</hp:run>"
        )

    # 블록

    def build(self) -> bytes:
        first = self._section_start()
        for block in self.source.blocks:
            match block:
                case Cover():
                    self.cover(block)
                case Heading():
                    self.heading(block)
                case Paragraph():
                    self.paragraph(block)
                case Table():
                    self.table(block)
                case KeyValues():
                    self.key_values(block)
                case Code():
                    self.code(block)
                case Image():
                    self.image(block)
                case PageBreak():
                    self._page_break = True
        section = f"{XML_DECL}<hs:sec {NS}>{first}{''.join(self.body)}</hs:sec>"
        return _package(self.source.title, self.head.render(), section, self.images, self.preview)

    def cover(self, block: Cover) -> None:
        if block.classification:
            self._para(
                block.classification,
                CharStyle(size=10, bold=True, color=_hex("danger")),
                ParaStyle(align="RIGHT"),
            )
        if block.logo_png:
            # 가로 6cm·세로 3cm 안에 들어가게(비율 유지)
            aspect = max(logo_aspect(block.logo_png), 0.01)
            width_cm = min(6.0, 3.0 / aspect)
            for _ in range(2):
                self._blank()
            self._picture(block.logo_png, width_cm, width_cm * aspect)
            spacing = 2
        else:
            spacing = 6
        for _ in range(spacing):
            self._blank()
        self._para(block.title, CharStyle(size=24, bold=True), ParaStyle(align="CENTER"))
        self._para(block.subtitle, CharStyle(size=12, color=MUTED), ParaStyle(align="CENTER"))
        for _ in range(4):
            self._blank()
        self.key_values(KeyValues(block.meta))

    def heading(self, block: Heading) -> None:
        self._para(
            block.text,
            CharStyle(size={1: 15, 2: 12.5, 3: 10.5}[block.level], bold=True),
            ParaStyle(before={1: 14, 2: 10, 3: 8}[block.level], after=4, keep_with_next=True),
        )

    def paragraph(self, block: Paragraph) -> None:
        tone: Tone = "muted" if block.small and block.tone == "plain" else block.tone
        self._para(
            block.text,
            CharStyle(size=8.5 if block.small else 10, color=_hex(tone)),
            ParaStyle(after=4),
        )

    # 표

    def _cell(
        self,
        row: int,
        col: int,
        width: int,
        value: Cell,
        *,
        size: float,
        header: bool,
        border: int,
        font: str = DOCX_EAST_ASIA,
    ) -> str:
        if value.text:
            self.preview.append(value.text)
        style = CharStyle(size=size, bold=value.bold or header, color=_hex(value.tone), font=font)
        content = self._p(self._run(value.text, style), ParaStyle(align="LEFT"))
        return (
            f'<hp:tc name="" header="{1 if header else 0}" hasMargin="0" protect="0" '
            f'editable="0" dirty="0" borderFillIDRef="{border}">'
            '<hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" '
            'linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" '
            f'hasTextRef="0" hasNumRef="0">{content}</hp:subList>'
            f'<hp:cellAddr colAddr="{col}" rowAddr="{row}"/>'
            '<hp:cellSpan colSpan="1" rowSpan="1"/>'
            f'<hp:cellSz width="{width}" height="{ROW_HEIGHT}"/>'
            f'<hp:cellMargin left="{CELL_MARGIN_X}" right="{CELL_MARGIN_X}" '
            f'top="{CELL_MARGIN_Y}" bottom="{CELL_MARGIN_Y}"/></hp:tc>'
        )

    def _table(self, rows: list[str], cols: int, *, repeat_header: bool, split: str) -> None:
        tbl_id = self._id()
        table = (
            f'<hp:tbl id="{tbl_id}" zOrder="0" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" '
            'textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" '
            f'pageBreak="{split}" repeatHeader="{1 if repeat_header else 0}" '
            f'rowCnt="{len(rows)}" colCnt="{cols}" cellSpacing="0" '
            f'borderFillIDRef="{BORDER_PLAIN}" noAdjust="0">'
            f'<hp:sz width="{CONTENT_WIDTH}" widthRelTo="ABSOLUTE" '
            f'height="{ROW_HEIGHT * len(rows)}" heightRelTo="ABSOLUTE" protect="0"/>'
            '<hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" '
            'holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" '
            'horzAlign="LEFT" vertOffset="0" horzOffset="0"/>'
            '<hp:outMargin left="0" right="0" top="0" bottom="0"/>'
            f'<hp:inMargin left="{CELL_MARGIN_X}" right="{CELL_MARGIN_X}" '
            f'top="{CELL_MARGIN_Y}" bottom="{CELL_MARGIN_Y}"/>'
            f"{''.join(rows)}</hp:tbl>"
        )
        self._emit(f'<hp:run charPrIDRef="{self.head.char(CharStyle())}">{table}</hp:run>')

    def table(self, block: Table) -> None:
        cols = len(block.headers)
        widths = _widths(block.widths or [1] * cols, CONTENT_WIDTH)
        size = 8.0 if cols > 5 else 9.0
        rows = [
            "<hp:tr>"
            + "".join(
                self._cell(
                    0, col, widths[col], Cell(text), size=size, header=True, border=BORDER_HEADER
                )
                for col, text in enumerate(block.headers)
            )
            + "</hp:tr>"
        ]
        for row, values in enumerate(block.rows, start=1):
            padded = (values + [Cell("")] * cols)[:cols]
            rows.append(
                "<hp:tr>"
                + "".join(
                    self._cell(
                        row, col, widths[col], value, size=size, header=False, border=BORDER_PLAIN
                    )
                    for col, value in enumerate(padded)
                )
                + "</hp:tr>"
            )
        self._table(rows, cols, repeat_header=True, split="CELL")
        if block.caption:
            self.paragraph(Paragraph(block.caption, small=True))
        self._blank(after=2)

    def key_values(self, block: KeyValues) -> None:
        if not block.pairs:
            return
        key_width = round(36 * MM)
        widths = (key_width, CONTENT_WIDTH - key_width)
        rows = [
            "<hp:tr>"
            + self._cell(
                row, 0, widths[0], Cell(key, bold=True), size=9, header=False, border=BORDER_HEADER
            )
            + self._cell(row, 1, widths[1], Cell(value), size=9, header=False, border=BORDER_PLAIN)
            + "</hp:tr>"
            for row, (key, value) in enumerate(block.pairs)
        ]
        self._table(rows, 2, repeat_header=False, split="CELL")
        self._blank(after=2)

    def code(self, block: Code) -> None:
        if block.caption:
            self._para(
                block.caption,
                CharStyle(size=8, color=MUTED),
                ParaStyle(after=1, keep_with_next=True),
            )
        cell = self._cell(
            0,
            0,
            CONTENT_WIDTH,
            Cell(block.text),
            size=7.5,
            header=False,
            border=BORDER_CODE,
            font=MONO,
        )
        self._table([f"<hp:tr>{cell}</hp:tr>"], 1, repeat_header=False, split="TABLE")
        self._blank(after=6)

    # 그림

    def _picture(self, png: bytes, width_cm: float, height_cm: float) -> None:
        self.images.append(png)
        item = f"BIN{len(self.images):04d}"
        width, height = round(width_cm * 10 * MM), round(height_cm * 10 * MM)
        pic_id = self._id()
        pic = (
            f'<hp:pic id="{pic_id}" zOrder="{len(self.images)}" numberingType="PICTURE" '
            'textWrap="SQUARE" textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" href="" '
            f'groupLevel="0" instid="{pic_id}" reverse="0">'
            '<hp:offset x="0" y="0"/>'
            f'<hp:orgSz width="{width}" height="{height}"/>'
            f'<hp:curSz width="{width}" height="{height}"/>'
            '<hp:flip horizontal="0" vertical="0"/>'
            f'<hp:rotationInfo angle="0" centerX="{width // 2}" centerY="{height // 2}" '
            'rotateimage="1"/><hp:renderingInfo>'
            '<hc:transMatrix e1="1" e2="0" e3="0" e4="0" e5="1" e6="0"/>'
            '<hc:scaMatrix e1="1" e2="0" e3="0" e4="0" e5="1" e6="0"/>'
            '<hc:rotMatrix e1="1" e2="0" e3="0" e4="0" e5="1" e6="0"/></hp:renderingInfo>'
            f'<hp:imgRect><hc:pt0 x="0" y="0"/><hc:pt1 x="{width}" y="0"/>'
            f'<hc:pt2 x="{width}" y="{height}"/><hc:pt3 x="0" y="{height}"/></hp:imgRect>'
            f'<hp:imgClip left="0" right="{width}" top="0" bottom="{height}"/>'
            '<hp:inMargin left="0" right="0" top="0" bottom="0"/>'
            f'<hp:imgDim dimwidth="{width}" dimheight="{height}"/>'
            f'<hc:img binaryItemIDRef="{item}" bright="0" contrast="0" effect="REAL_PIC" '
            'alpha="0"/><hp:effects/>'
            f'<hp:sz width="{width}" widthRelTo="ABSOLUTE" height="{height}" '
            'heightRelTo="ABSOLUTE" protect="0"/>'
            '<hp:pos treatAsChar="1" affectLSpacing="0" flowWithText="1" allowOverlap="0" '
            'holdAnchorAndSO="0" vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" '
            'horzAlign="CENTER" vertOffset="0" horzOffset="0"/>'
            '<hp:outMargin left="0" right="0" top="0" bottom="0"/><hp:shapeComment/></hp:pic>'
        )
        self._emit(
            f'<hp:run charPrIDRef="{self.head.char(CharStyle())}">{pic}</hp:run>',
            ParaStyle(align="CENTER"),
        )

    def image(self, block: Image) -> None:
        self._picture(block.png, block.width_cm, block.width_cm * logo_aspect(block.png))
        if block.caption:
            self._para(block.caption, CharStyle(size=8, color=MUTED), ParaStyle(align="CENTER"))


# --- 묶음(zip) ------------------------------------------------------------------------------------


def _package(
    title: str, header: str, section: str, images: list[bytes], preview: list[str]
) -> bytes:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    bin_items = "".join(
        f'<opf:item id="BIN{index:04d}" href="BinData/BIN{index:04d}.png" '
        'media-type="image/png" isEmbeded="1"/>'
        for index in range(1, len(images) + 1)
    )
    content = (
        f'{XML_DECL}<opf:package {NS} version="" unique-identifier="" id="">'
        f"<opf:metadata><opf:title>{escape(title)}</opf:title>"
        "<opf:language>ko</opf:language>"
        '<opf:meta name="creator" content="text">HMS</opf:meta>'
        f'<opf:meta name="CreatedDate" content="text">{now}</opf:meta>'
        f'<opf:meta name="ModifiedDate" content="text">{now}</opf:meta>'
        "</opf:metadata><opf:manifest>"
        '<opf:item id="header" href="Contents/header.xml" media-type="application/xml"/>'
        '<opf:item id="section0" href="Contents/section0.xml" media-type="application/xml"/>'
        '<opf:item id="settings" href="settings.xml" media-type="application/xml"/>'
        f"{bin_items}</opf:manifest><opf:spine>"
        '<opf:itemref idref="header" linear="yes"/><opf:itemref idref="section0" linear="yes"/>'
        "</opf:spine></opf:package>"
    )
    version = (
        f'{XML_DECL}<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" '
        'tagetApplication="WORDPROCESSOR" major="5" minor="1" micro="1" buildNumber="0" '
        'os="1" xmlVersion="1.5" application="Hancom Office Hangul" appVersion="13, 0, 0, 1408 '
        'WIN32LEWindows_10"/>'
    )
    container = (
        f'{XML_DECL}<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container" '
        'xmlns:hpf="http://www.hancom.co.kr/schema/2011/hpf"><ocf:rootfiles>'
        '<ocf:rootfile full-path="Contents/content.hpf" '
        'media-type="application/hwpml-package+xml"/>'
        '<ocf:rootfile full-path="Preview/PrvText.txt" media-type="text/plain"/>'
        '<ocf:rootfile full-path="META-INF/container.rdf" media-type="application/rdf+xml"/>'
        "</ocf:rootfiles></ocf:container>"
    )
    manifest = (
        f'{XML_DECL}<odf:manifest xmlns:odf="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>'
    )
    pkg = "http://www.hancom.co.kr/hwpml/2016/meta/pkg#"
    rdf = (
        f'{XML_DECL}<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        + "".join(
            f'<rdf:Description rdf:about=""><ns0:hasPart xmlns:ns0="{pkg}" '
            f'rdf:resource="Contents/{part}.xml"/></rdf:Description>'
            f'<rdf:Description rdf:about="Contents/{part}.xml">'
            f'<rdf:type rdf:resource="{pkg}{kind}"/></rdf:Description>'
            for part, kind in (("header", "HeaderFile"), ("section0", "SectionFile"))
        )
        + f'<rdf:Description rdf:about=""><rdf:type rdf:resource="{pkg}Document"/>'
        "</rdf:Description></rdf:RDF>"
    )
    settings = (
        f'{XML_DECL}<ha:HWPApplicationSetting xmlns:ha="http://www.hancom.co.kr/hwpml/2011/app" '
        'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">'
        '<ha:CaretPosition listIDRef="0" paraIDRef="0" pos="0"/></ha:HWPApplicationSetting>'
    )
    preview_text = "\r\n".join(preview)[:1024]

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        # mimetype 은 첫 항목·무압축이어야 한다(OCF 규칙)
        archive.writestr(zipfile.ZipInfo("mimetype"), MIMETYPE, compress_type=zipfile.ZIP_STORED)
        archive.writestr("version.xml", version)
        archive.writestr("Contents/header.xml", header)
        archive.writestr("Contents/section0.xml", section)
        archive.writestr("Preview/PrvText.txt", preview_text)
        archive.writestr("settings.xml", settings)
        archive.writestr("META-INF/container.rdf", rdf)
        archive.writestr("Contents/content.hpf", content)
        archive.writestr("META-INF/container.xml", container)
        archive.writestr("META-INF/manifest.xml", manifest)
        for index, png in enumerate(images, start=1):
            archive.writestr(f"BinData/BIN{index:04d}.png", png, compress_type=zipfile.ZIP_STORED)
    return buffer.getvalue()


def build_hwpx(doc: Document) -> bytes:
    return _Builder(doc).build()
