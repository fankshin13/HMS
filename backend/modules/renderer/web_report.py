"""웹 취약점 진단 결과보고서: URL 별 화면 입력 결과(WA-01~WA-21) → 중립 문서.

구성(웹 취약점 진단 보고서 관행을 따름)
1. 개요: 목적, 수행 일정, 점검 대상(URL·공인 IP)
2. 점검 방법: 절차, 점검 기준(21개 항목)
3. 점검 결과: URL 별 요약, URL 별 항목 결과(초기점검·이행점검)
4. 상세 결과: URL·취약 항목마다 페이지 메뉴·URI·파라미터·내용 요약·해결 방안과 재현 절차(화면 캡처)
5. 조치 방안: 취약 항목별 점검 기준·판단 기준·조치 방법
"""

from collections import Counter

from modules.renderer.analysis import STATUS_LABELS
from modules.renderer.logo import logo_aspect
from modules.renderer.model import (
    Block,
    Cell,
    Document,
    Heading,
    Image,
    KeyValues,
    PageBreak,
    Paragraph,
    ReportData,
    Status,
    Table,
    WebFinding,
    WebGuide,
    WebReport,
    WebTarget,
)
from modules.renderer.reports import STANDARD, _cover, _date, _document, _status

WEB_STANDARD = f"{STANDARD} 10장 Web Application(웹)"
IMAGE_MAX_WIDTH_CM = 15.0
IMAGE_MAX_HEIGHT_CM = 20.0  # 세로로 긴 캡처도 한 쪽에 들어가게
PROCEDURE = [
    "1. 점검 대상 URL 과 서비스 범위를 확정하고, 운영 서비스 영향이 없도록 점검 일정을 협의합니다.",
    "2. 21개 점검 항목별로 진단 도구와 수동 점검을 병행해 URL 마다 취약 여부를 확인합니다.",
    "3. 취약 항목은 페이지 메뉴·URI·파라미터와 재현 절차를 화면 캡처와 함께 기록합니다.",
    "4. 조치 후 이행점검에서 같은 절차로 다시 확인해 조치 여부를 기록합니다.",
]


def _recheck(status: Status | None) -> Cell:
    return _status(status) if status is not None else Cell("-", "muted")


def _text(value: str) -> str:
    return value.strip() or "-"


def _target_name(target: WebTarget) -> str:
    return target.service_name or target.url


def _image(png: bytes, caption: str) -> Image:
    aspect = logo_aspect(png)
    width = min(IMAGE_MAX_WIDTH_CM, IMAGE_MAX_HEIGHT_CM / max(aspect, 0.01))
    return Image(png, round(width, 1), caption)


def _overview(data: ReportData, web: WebReport) -> list[Block]:
    period = "-"
    if web.started_at is not None:
        end = _date(web.completed_at) if web.completed_at is not None else "진행 중"
        period = f"{_date(web.started_at)} ~ {end}"
    return [
        Heading("1. 개요"),
        Heading("1.1 목적", 2),
        Paragraph(
            "이 보고서는 운영 중인 웹 서비스(URL)를 대상으로 웹 애플리케이션 취약점을 점검한 "
            "결과입니다. 외부 공격에 악용될 수 있는 취약점을 찾아 조치 방안을 제시하고, 조치 후 "
            "이행점검 결과를 함께 기록해 웹 서비스의 안전성을 높이는 데 목적이 있습니다."
        ),
        Heading("1.2 수행 개요", 2),
        KeyValues(
            [
                ("진단명", data.run_title),
                ("수행 일정", period),
                ("점검 대상", f"URL {len(web.targets)}개"),
                ("점검 기준", WEB_STANDARD),
                ("점검 항목", f"{len(web.guides)}개"),
            ]
        ),
        Heading("1.3 점검 대상", 2),
        Table(
            ["No", "서비스 명", "대상 URL", "공인 IP"],
            [
                [
                    Cell(str(i)),
                    Cell(_text(t.service_name or "")),
                    Cell(t.url),
                    Cell(_text(t.ip_address or "")),
                ]
                for i, t in enumerate(web.targets, start=1)
            ],
            widths=[1, 4, 7, 3],
        ),
    ]


def _method(web: WebReport) -> list[Block]:
    return [
        Heading("2. 점검 방법"),
        Heading("2.1 점검 절차", 2),
        *[Paragraph(line) for line in PROCEDURE],
        Heading("2.2 점검 기준", 2),
        Paragraph(f"{WEB_STANDARD}의 {len(web.guides)}개 항목을 기준으로 점검했습니다."),
        Table(
            ["No", "코드", "점검 항목", "중요도"],
            [
                [Cell(str(i)), Cell(g.ref_code or g.code), Cell(g.name), Cell("상")]
                for i, g in enumerate(web.guides, start=1)
            ],
            widths=[1, 2, 9, 2],
        ),
    ]


def _counts(target: WebTarget) -> Counter[Status]:
    return Counter(r.status for r in target.results)


def _results(web: WebReport) -> list[Block]:
    blocks: list[Block] = [
        Heading("3. 점검 결과"),
        Heading("3.1 URL 별 요약", 2),
    ]
    summary_rows: list[list[Cell]] = []
    for i, t in enumerate(web.targets, start=1):
        counts = _counts(t)
        fixed = sum(1 for r in t.results if r.status == "vulnerable" and r.recheck == "good")
        summary_rows.append(
            [
                Cell(str(i)),
                Cell(_target_name(t)),
                Cell(str(counts["good"]), "safe"),
                Cell(str(counts["vulnerable"]), "danger" if counts["vulnerable"] else "plain"),
                Cell(str(counts["na"]), "muted"),
                Cell(f"{fixed}/{counts['vulnerable']}" if counts["vulnerable"] else "-"),
            ]
        )
    total = Counter[Status]()
    for t in web.targets:
        total.update(_counts(t))
    blocks += [
        Table(
            ["No", "대상", "양호", "취약", "해당없음", "이행점검 조치"],
            summary_rows,
            widths=[1, 7, 2, 2, 2, 3],
        ),
        Paragraph(
            f"전체 {len(web.targets)}개 URL 에서 취약 {total['vulnerable']}건, "
            f"양호 {total['good']}건, 해당없음 {total['na']}건이 확인되었습니다."
        ),
        Heading("3.2 URL 별 항목 결과", 2),
    ]
    for i, t in enumerate(web.targets, start=1):
        blocks.append(Heading(f"3.2.{i} {_target_name(t)} ({t.url})", 3))
        blocks.append(
            Table(
                ["No", "점검 항목", "내용", "초기점검", "이행점검"],
                [
                    [
                        Cell(r.ref_code or r.code),
                        Cell(r.name),
                        Cell(_text(r.summary) if r.status == "vulnerable" else "-"),
                        _status(r.status),
                        _recheck(r.recheck) if r.status == "vulnerable" else Cell("-", "muted"),
                    ]
                    for r in t.results
                ],
                widths=[1, 5, 6, 2, 2],
            )
        )
    return blocks


def _finding(target: WebTarget, f: WebFinding, number: str) -> list[Block]:
    blocks: list[Block] = [
        Heading(f"{number} {f.name} ({f.ref_code or f.code})", 3),
        Table(
            ["구분", "내용"],
            [
                [Cell("대상 URL", bold=True), Cell(target.url)],
                [Cell("페이지 메뉴", bold=True), Cell(_text(f.page_menu))],
                [Cell("URI", bold=True), Cell(_text(f.uris))],
                [Cell("Parameter", bold=True), Cell(_text(f.parameters))],
                [Cell("내용 요약", bold=True), Cell(_text(f.summary))],
                [Cell("해결 방안", bold=True), Cell(_text(f.remediation))],
                [Cell("이행점검", bold=True), _recheck(f.recheck)],
                [Cell("비고", bold=True), Cell(_text(f.note))],
            ],
            widths=[2, 8],
        ),
    ]
    if f.steps:
        blocks.append(Paragraph("재현 절차", small=True))
    for n, step in enumerate(f.steps, start=1):
        blocks.append(Paragraph(f"{n}) {step.description}"))
        if step.image_png is not None:
            blocks.append(_image(step.image_png, f"[그림 {number}-{n}] {f.name}"))
        elif step.image_missing:
            blocks.append(Paragraph("(화면 캡처를 불러오지 못했습니다)", "muted", small=True))
    return blocks


def _details(web: WebReport) -> list[Block]:
    blocks: list[Block] = [Heading("4. 상세 결과")]
    any_finding = False
    for i, t in enumerate(web.targets, start=1):
        if not t.findings:
            continue
        any_finding = True
        blocks.append(Heading(f"4.{i} {_target_name(t)} ({t.url})", 2))
        for j, f in enumerate(t.findings, start=1):
            blocks += _finding(t, f, f"4.{i}.{j}")
    if not any_finding:
        blocks.append(Paragraph("취약으로 판정된 항목이 없습니다.", "muted"))
    return blocks


def _guide(g: WebGuide, number: str) -> list[Block]:
    return [
        Heading(f"{number} {g.name} ({g.ref_code or g.code})", 2),
        Table(
            ["구분", "내용"],
            [
                [Cell("점검 내용", bold=True), Cell(g.criteria)],
                [Cell("양호", bold=True), Cell(g.good_condition, "safe")],
                [Cell("취약", bold=True), Cell(g.vulnerable_condition, "danger")],
                [Cell("조치 방법", bold=True), Cell(g.remediation)],
            ],
            widths=[2, 8],
        ),
    ]


def _remediation(web: WebReport) -> list[Block]:
    vulnerable = {f.code for t in web.targets for f in t.findings} | {
        r.code for t in web.targets for r in t.results if r.status == "vulnerable"
    }
    guides = [g for g in web.guides if g.code in vulnerable]
    blocks: list[Block] = [Heading("5. 조치 방안")]
    if not guides:
        blocks.append(Paragraph("조치가 필요한 취약 항목이 없습니다.", "muted"))
    for i, g in enumerate(guides, start=1):
        blocks += _guide(g, f"5.{i}")
    return blocks


def web(data: ReportData) -> Document:
    view = data.web
    blocks: list[Block] = [
        _cover("web", data, "운영 웹 서비스(URL) 웹 애플리케이션 취약점 점검 결과"),
        PageBreak(),
    ]
    if view is None or not view.targets:
        blocks += [
            Heading("1. 개요"),
            Paragraph("웹 취약점 진단 결과가 없어 보고서를 만들지 않았습니다.", "muted"),
        ]
        return _document("web", data, blocks)
    blocks += _overview(data, view)
    blocks += [PageBreak(), *_method(view)]
    blocks += [PageBreak(), *_results(view)]
    blocks += [PageBreak(), *_details(view)]
    blocks += [PageBreak(), *_remediation(view)]
    blocks.append(
        Paragraph(
            f"판정 표기: {STATUS_LABELS['good']} · {STATUS_LABELS['vulnerable']} · "
            f"{STATUS_LABELS['na']}. 이행점검 '-' 는 아직 다시 점검하지 않은 항목입니다.",
            "muted",
            small=True,
        )
    )
    return _document("web", data, blocks)
