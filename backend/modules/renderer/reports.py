"""4종 보고서 구성: ReportData → 중립 문서(Document).

1. 취약점 진단 상세 결과 보고서: 자산별 전수 점검 결과, 취약·변경 항목의 판정 근거·원문·조치 방법
2. 취약점 진단 결과 보고서: 경영진·관리자용 요약(판정 비율, 분야별 분포, 고위험 자산, 종합 의견)
3. 위험평가 결과 및 조치계획서: 위험 매트릭스, 자산별 위험도, 조치 일정표, 판정 변경 감사 부록
4. ISMS-P 통제항목 이행 현황 보고서: 통제항목별 이행 판정, 미흡 사항, 2.11.2 조치 이행, 대응 부록
"""

from datetime import date, datetime
from zoneinfo import ZoneInfo

from modules.parser.log_parser import fit_evidence
from modules.renderer import analysis, charts
from modules.renderer.analysis import (
    ACTION_LABELS,
    CATEGORY_LABELS,
    CATEGORY_RISK_LABELS,
    RISK_LABELS,
    STATUS_LABELS,
)
from modules.renderer.model import (
    CHANGES,
    REPORT_TITLES,
    Block,
    Cell,
    Change,
    ChangeRow,
    Code,
    Comparison,
    Cover,
    Document,
    Heading,
    Image,
    IsmsControl,
    IsmsFinding,
    IsmsStatus,
    IsmsView,
    ItemRow,
    KeyValues,
    PageBreak,
    Paragraph,
    ReportData,
    ReportType,
    RiskCategory,
    Status,
    Table,
    TaskState,
    Tone,
)

SEOUL = ZoneInfo("Asia/Seoul")
STANDARD = "KISA 「2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」"
SNIPPET_LINES = 30

STATUS_TONES: dict[Status, Tone] = {"good": "safe", "vulnerable": "danger", "na": "muted"}
RISK_TONES: dict[RiskCategory, Tone] = {
    "critical": "danger",
    "warning": "warning",
    "caution": "muted",
}

OS_LABELS = {
    "linux": "Linux",
    "windows": "Windows",
    "oracle": "Oracle",
    "mssql": "MSSQL",
    "apache": "Apache",
    "tomcat": "Tomcat",
    "iis": "IIS",
    "jeus": "JEUS",
    "webtob": "WebtoB",
    "cisco": "Cisco",
    "fortigate": "FortiGate",
    "paloalto": "Palo Alto",
    "aix": "AIX",
    "hpux": "HP-UX",
    "solaris": "Solaris",
    "aws": "AWS",
    "azure": "Azure",
    "ncp": "NCP",
    "oci": "OCI",
    "tibero": "Tibero",
    "altibase": "Altibase",
    "db2": "Db2",
    "cubrid": "CUBRID",
    "windows_pc": "Windows PC",
    "webapp": "웹 애플리케이션",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgresql": "PostgreSQL",
}


CHANGE_LABELS: dict[Change, str] = {
    "regressed": "악화",
    "new_vulnerable": "신규 취약",
    "still_vulnerable": "계속 취약",
    "improved": "개선",
    "not_assessed": "이번에 미확인",
}
CHANGE_HELP: dict[Change, str] = {
    "regressed": "이전 양호·해당없음 → 이번 취약",
    "new_vulnerable": "이전 진단에 없던 서버·항목에서 취약",
    "still_vulnerable": "이전과 이번 모두 취약",
    "improved": "이전 취약 → 이번 양호",
    "not_assessed": "이전 취약, 이번엔 점검되지 않았거나 해당없음",
}
CHANGE_TONES: dict[Change, Tone] = {
    "regressed": "danger",
    "new_vulnerable": "danger",
    "still_vulnerable": "warning",
    "improved": "safe",
    "not_assessed": "muted",
}
SUMMARY_CHANGE_ROWS = 10


def _os_text(os_type: str, os_version: str | None) -> str:
    """'AWS' + 'AWS account 1234' 처럼 버전에 이미 종류 이름이 있으면 한 번만 쓴다."""
    label = OS_LABELS.get(os_type, os_type)
    if not os_version:
        return label
    if os_version.lower().startswith(label.lower()):
        return os_version
    return f"{label} {os_version}"


def _date(value: datetime) -> str:
    return value.astimezone(SEOUL).strftime("%Y-%m-%d")


def _datetime(value: datetime) -> str:
    return value.astimezone(SEOUL).strftime("%Y-%m-%d %H:%M")


def _status(status: Status) -> Cell:
    return Cell(STATUS_LABELS[status], STATUS_TONES[status], bold=status == "vulnerable")


def _risk(item: ItemRow, data: ReportData) -> Cell:
    category = analysis.risk_category(item, data.policy)
    if category is None:
        return Cell("-", "muted")
    return Cell(f"{CATEGORY_RISK_LABELS[category]} {item.score:.2f}", RISK_TONES[category], True)


def _cover(kind: ReportType, data: ReportData, subtitle: str) -> Cover:
    return Cover(
        title=REPORT_TITLES[kind],
        subtitle=subtitle,
        logo_png=data.logo_png,
        classification=data.classification,
        meta=[
            ("회사", data.organization),
            ("진단명", data.run_title),
            ("진단 등록일", _date(data.run_created_at)),
            ("보고서 작성일", _date(data.generated_at)),
            ("진단 기준", STANDARD),
        ],
    )


def _document(kind: ReportType, data: ReportData, blocks: list[Block]) -> Document:
    footer = " · ".join(p for p in (data.organization, data.classification) if p)
    return Document(
        REPORT_TITLES[kind], f"{data.organization} · {data.run_title}", blocks, footer=footer
    )


def _snippet(evidence: str, reason: str = "") -> str:
    return fit_evidence(evidence.splitlines(), reason, max_lines=SNIPPET_LINES)


def _overview(data: ReportData) -> list[Block]:
    t = analysis.totals(data.assets, data.policy)
    return [
        KeyValues(
            [
                ("진단 대상 자산", f"{t.assets}대"),
                ("점검 항목", f"{t.checks:,}건"),
                ("판정 결과", f"양호 {t.good:,} · 취약 {t.vulnerable:,} · 해당없음 {t.na:,}"),
                ("양호율", f"{t.compliance_rate}% (해당없음 제외)"),
                ("위험 등급", f"긴급 {t.critical} · 경고 {t.warning} · 주의 {t.caution}"),
                ("수동 검토 필요 로그", f"{len(data.quarantined)}건"),
            ]
        )
    ]


# --- 이전 진단 대비 변화 -------------------------------------------------------------------------


def _change_counts(comparison: Comparison) -> dict[Change, int]:
    counts: dict[Change, int] = dict.fromkeys(CHANGES, 0)
    for row in comparison.rows:
        counts[row.change] += 1
    return counts


def _no_comparison() -> Paragraph:
    return Paragraph(
        "같은 자산을 진단한 이전 완료 차수가 없어 비교하지 않았습니다(첫 진단).", "muted"
    )


def _comparison_intro(comparison: Comparison) -> list[Block]:
    counts = _change_counts(comparison)
    return [
        Paragraph(
            f"비교 기준: 「{comparison.base_title}」({_date(comparison.base_created_at)} 등록). "
            "같은 자산·같은 항목의 최종 판정을 비교했으며, 개선은 이번 진단에서 양호로 "
            "확인된 것만 셉니다.",
            small=True,
        ),
        Table(
            ["구분", "건수", "의미"],
            [
                [
                    Cell(CHANGE_LABELS[c], CHANGE_TONES[c], True),
                    Cell(f"{counts[c]:,}", CHANGE_TONES[c] if counts[c] else "muted", True),
                    Cell(CHANGE_HELP[c]),
                ]
                for c in CHANGES
            ],
            widths=[20, 12, 68],
        ),
    ]


def _status_or_none(status: Status | None) -> Cell:
    return _status(status) if status is not None else Cell("없음", "muted")


def _change_table(rows: list[ChangeRow], with_change: bool = False) -> Table:
    headers = ["호스트", "항목", "중요도", "이전", "이번", "위험 점수"]
    widths = [20, 38, 9, 10, 10, 13]
    if with_change:
        headers, widths = ["구분", *headers], [11, 17, 33, 8, 9, 9, 13]
    body: list[list[Cell]] = []
    for r in rows:
        score = r.target_score if r.target_score is not None else r.base_score
        cells = [
            Cell(r.hostname + (f" ({r.ip_address})" if r.ip_address else ""), bold=True),
            Cell(f"{r.code} {r.name}"),
            Cell(RISK_LABELS[r.risk_level]),
            _status_or_none(r.base_status),
            _status_or_none(r.target_status),
            Cell(f"{score:.2f}" if score is not None else "-"),
        ]
        if with_change:
            cells.insert(0, Cell(CHANGE_LABELS[r.change], CHANGE_TONES[r.change], True))
        body.append(cells)
    return Table(headers, body, widths=widths)


def _comparison_by_host(comparison: Comparison) -> Table:
    hosts: dict[str, dict[Change, int]] = {}
    for row in comparison.rows:
        hosts.setdefault(row.hostname, dict.fromkeys(CHANGES, 0))[row.change] += 1
    ordered = sorted(
        hosts.items(),
        key=lambda h: (-(h[1]["regressed"] + h[1]["new_vulnerable"]), h[0]),
    )
    return Table(
        ["호스트", *(CHANGE_LABELS[c] for c in CHANGES)],
        [
            [
                Cell(host, bold=True),
                *(
                    Cell(str(counts[c]), CHANGE_TONES[c] if counts[c] else "muted", counts[c] > 0)
                    for c in CHANGES
                ),
            ]
            for host, counts in ordered
        ],
        widths=[25, 15, 15, 15, 15, 15],
    )


def _detailed_comparison(comparison: Comparison | None, section: int) -> list[Block]:
    blocks: list[Block] = [PageBreak(), Heading(f"{section}. 이전 진단 대비 변화")]
    if comparison is None:
        return [*blocks, _no_comparison()]
    blocks += _comparison_intro(comparison)
    if not comparison.rows:
        return [*blocks, Paragraph("두 차수 모두 취약 항목이 없습니다.", "muted")]
    blocks += [Heading(f"{section}.1 서버별 변화", 2), _comparison_by_host(comparison)]
    n = 1
    for change in ("regressed", "new_vulnerable", "improved", "not_assessed"):
        rows = [r for r in comparison.rows if r.change == change]
        if not rows:
            continue
        n += 1
        blocks += [
            Heading(f"{section}.{n} {CHANGE_LABELS[change]} 항목 ({len(rows):,}건)", 2),
            _change_table(rows),
        ]
    still = sum(1 for r in comparison.rows if r.change == "still_vulnerable")
    if still:
        blocks.append(
            Paragraph(
                f"계속 취약 {still:,}건은 「자산별 점검 결과」의 취약 항목과 같으므로 "
                "목록을 따로 싣지 않습니다.",
                small=True,
            )
        )
    return blocks


def _summary_comparison(comparison: Comparison | None) -> list[Block]:
    if comparison is None:
        return [_no_comparison()]
    blocks = _comparison_intro(comparison)
    worse = [r for r in comparison.rows if r.change in ("regressed", "new_vulnerable")]
    if worse:
        shown = sorted(
            worse,
            key=lambda r: -(r.target_score if r.target_score is not None else 0),
        )[:SUMMARY_CHANGE_ROWS]
        caption = "악화·신규 취약 항목" + (
            f" (위험 점수 상위 {SUMMARY_CHANGE_ROWS}건, 전체는 상세 결과 보고서 참고)"
            if len(worse) > SUMMARY_CHANGE_ROWS
            else ""
        )
        blocks += [Paragraph(caption, small=True), _change_table(shown, with_change=True)]
    return blocks


def _comparison_opinion(comparison: Comparison | None) -> str | None:
    if comparison is None or not comparison.rows:
        return None
    c = _change_counts(comparison)
    line = (
        f"이전 진단(「{comparison.base_title}」) 대비 개선 {c['improved']:,}건, "
        f"악화 {c['regressed']:,}건, 신규 취약 {c['new_vulnerable']:,}건, "
        f"계속 취약 {c['still_vulnerable']:,}건입니다."
    )
    if c["regressed"]:
        line += " 양호였다가 취약으로 바뀐 항목은 설정 변경·신규 설치 경위를 확인하기 바랍니다."
    if c["not_assessed"]:
        line += (
            f" 이전에 취약이던 {c['not_assessed']:,}건은 이번에 점검되지 않아 "
            "조치 여부를 확인할 수 없습니다."
        )
    return line


# --- 1. 상세 결과 보고서 -----------------------------------------------------------------------


def detailed(data: ReportData) -> Document:
    blocks: list[Block] = [
        _cover("detailed", data, "자산별 전수 점검 결과와 판정 근거"),
        PageBreak(),
        Heading("1. 진단 개요"),
        Paragraph(
            f"본 보고서는 {STANDARD}의 판단 기준에 따라 표준 점검 스크립트로 수집한 결과를 "
            "자동 판정하고, 담당자가 검토·변경한 최종 판정을 자산별로 정리한 것입니다."
        ),
        *_overview(data),
        Heading("2. 진단 대상 자산"),
        Table(
            ["호스트", "운영체제·DBMS", "중요도(C·I·A)", "점검", "취약", "격리 오류"],
            [
                [
                    Cell(a.hostname, bold=True),
                    Cell(_os_text(a.os_type, a.os_version)),
                    Cell(f"{a.confidentiality}·{a.integrity}·{a.availability} (={a.importance})"),
                    Cell(str(len(a.items))),
                    Cell(
                        str(sum(1 for i in a.items if i.final_status == "vulnerable")),
                        "danger",
                        True,
                    ),
                    Cell(str(a.quarantined_errors), "warning" if a.quarantined_errors else "muted"),
                ]
                for a in data.assets
            ],
            widths=[22, 22, 20, 10, 10, 12],
        ),
        *_detailed_comparison(data.comparison, 3),
        Heading("4. 자산별 점검 결과"),
        Paragraph(
            "각 자산의 전 항목 판정을 표로 싣고, 취약 항목과 판정이 변경된 항목은 판정 근거, "
            f"스크립트 원문(최대 {SNIPPET_LINES}줄, 원본 파일 줄 번호 표시), 판단 기준, "
            "조치 방법을 이어서 싣습니다.",
            small=True,
        ),
    ]
    for index, asset in enumerate(data.assets, start=1):
        blocks.append(PageBreak())
        blocks.append(Heading(f"4.{index} {asset.hostname}", 2))
        blocks.append(
            Table(
                ["코드", "점검 항목", "분야", "중요도", "판정", "위험"],
                [
                    [
                        Cell(item.code),
                        Cell(item.name + (" (변경)" if item.overridden else "")),
                        Cell(CATEGORY_LABELS.get(item.category, item.category)),
                        Cell(RISK_LABELS[item.risk_level]),
                        _status(item.final_status),
                        _risk(item, data),
                    ]
                    for item in asset.items
                ],
                widths=[9, 40, 17, 8, 10, 14],
            )
        )
        for item in asset.items:
            if item.final_status != "vulnerable" and not item.overridden:
                continue
            blocks.append(Heading(f"{item.code} {item.name}", 3))
            judged = STATUS_LABELS[item.final_status]
            if item.overridden:
                judged += f" (자동 판정 {STATUS_LABELS[item.auto_status]}에서 변경)"
            lines = (
                f"{item.start_line}~{item.end_line}번째 줄"
                if item.start_line is not None
                else "줄 정보 없음"
            )
            blocks.append(
                KeyValues(
                    [
                        ("최종 판정", judged),
                        ("위험 점수", f"{item.score:.2f}"),
                        ("판정 근거", item.reason or "-"),
                        ("양호 기준", item.good_condition),
                        ("취약 기준", item.vulnerable_condition),
                        ("조치 방법", item.remediation),
                        *(
                            [(AI_LABEL, item.ai_remediation)]
                            if item.ai_remediation and item.final_status == "vulnerable"
                            else []
                        ),
                    ]
                )
            )
            if item.evidence.strip():
                blocks.append(
                    Code(_snippet(item.evidence, item.reason or ""), f"스크립트 원문 ({lines})")
                )
    if data.quarantined:
        blocks += [
            PageBreak(),
            Heading("5. 수동 검토 필요(격리) 결과 파일"),
            _quarantine_table(data),
        ]
    return _document("detailed", data, blocks)


def _quarantine_table(data: ReportData) -> Table:
    return Table(
        ["결과 파일", "호스트", "오류", "주요 내용"],
        [
            [
                Cell(q.file_name),
                Cell(q.hostname or "식별 불가", "warning" if q.hostname is None else "plain"),
                Cell(str(q.error_count)),
                Cell(" / ".join(q.first_errors[:3]) or "-"),
            ]
            for q in data.quarantined
        ],
        widths=[25, 18, 8, 49],
    )


# --- 2. 진단 결과(요약) 보고서 ------------------------------------------------------------------


def summary(data: ReportData) -> Document:
    t = analysis.totals(data.assets, data.policy)
    stats = analysis.category_stats(data.assets)
    risks = analysis.asset_risks(data.assets, data.policy)
    frequent = analysis.frequent_vulnerabilities(data.assets)
    blocks: list[Block] = [
        _cover("summary", data, "경영진·관리자용 진단 결과 요약"),
        PageBreak(),
        Heading("1. 진단 결과 요약"),
        *_overview(data),
        Image(charts.status_donut(t), 9.0, "전체 판정 비율"),
        Heading("2. 분야별 취약 분포"),
        Table(
            ["분야", "점검", "양호", "취약", "해당없음", "양호율"],
            [
                [
                    Cell(s.label, bold=True),
                    Cell(str(s.checks)),
                    Cell(str(s.good), "safe"),
                    Cell(str(s.vulnerable), "danger", True),
                    Cell(str(s.na), "muted"),
                    Cell(_rate(s.good, s.vulnerable)),
                ]
                for s in stats
            ],
            widths=[30, 14, 14, 14, 14, 14],
        ),
        Image(charts.category_bars(stats), 15.0, "분야별 판정 분포"),
        Heading("3. 고위험 자산 순위"),
        Table(
            ["순위", "호스트", "중요도", "취약", "긴급", "경고", "주의", "위험 점수 합계"],
            [
                [
                    Cell(str(rank)),
                    Cell(r.asset.hostname, bold=True),
                    Cell(str(r.asset.importance)),
                    Cell(str(r.vulnerable), "danger"),
                    Cell(str(r.critical), "danger" if r.critical else "muted", r.critical > 0),
                    Cell(str(r.warning), "warning" if r.warning else "muted"),
                    Cell(str(r.caution), "muted"),
                    Cell(f"{r.total_score:.2f}", bold=True),
                ]
                for rank, r in enumerate(risks[:10], start=1)
            ],
            widths=[8, 24, 10, 10, 10, 10, 10, 18],
        ),
        Heading("4. 다수 자산에서 발견된 취약 항목"),
        Table(
            ["코드", "점검 항목", "중요도", "취약 자산 수"],
            [
                [
                    Cell(f.code),
                    Cell(f.name),
                    Cell(RISK_LABELS[f.risk_level]),
                    Cell(f"{f.hosts} / {t.assets}", "danger", True),
                ]
                for f in frequent
            ]
            or [[Cell("취약 항목이 없습니다", "muted"), Cell(""), Cell(""), Cell("")]],
            widths=[12, 58, 12, 18],
        ),
        Heading("5. 이전 진단 대비 변화"),
        *_summary_comparison(data.comparison),
        Heading("6. 종합 의견"),
        *[Paragraph(line) for line in _opinion(data)],
        *_ai_recommendations(data),
    ]
    return _document("summary", data, blocks)


AI_LABEL = "맞춤 조치 권고(LLM)"
AI_NOTE = (
    "LLM 이 자산 환경(운영체제·버전·운영/테스트)에 맞춰 만든 권고입니다. "
    "표준 조치 방법(KISA)을 대체하지 않으며, 적용 전 담당자가 검토해 주세요."
)
AI_TOP = 10


def _ai_recommendations(data: ReportData) -> list[Block]:
    """요약 보고서 부록: 맞춤 권고가 있는 취약 항목 중 위험 점수 상위 10건. 없으면 넣지 않는다."""
    rows = sorted(
        (
            (item.score, asset.hostname, item)
            for asset in data.assets
            for item in asset.items
            if item.final_status == "vulnerable" and item.ai_remediation
        ),
        key=lambda r: (-r[0], r[1], r[2].code),
    )[:AI_TOP]
    if not rows:
        return []
    return [
        PageBreak(),
        Heading("부록. 주요 취약 항목 맞춤 조치 권고"),
        Paragraph(AI_NOTE, small=True),
        Table(
            ["호스트", "항목", "점수", "맞춤 조치 권고"],
            [
                [
                    Cell(host, bold=True),
                    Cell(f"{item.code} {item.name}"),
                    Cell(f"{score:.2f}"),
                    Cell(_short(item.ai_remediation, 400)),
                ]
                for score, host, item in rows
            ],
            widths=[18, 24, 8, 50],
        ),
    ]


def _rate(good: int, vulnerable: int) -> str:
    judged = good + vulnerable
    return f"{good * 100 / judged:.1f}%" if judged else "-"


def _opinion(data: ReportData) -> list[str]:
    t = analysis.totals(data.assets, data.policy)
    stats = sorted(analysis.category_stats(data.assets), key=lambda s: -s.vulnerable)
    lines = [
        f"진단 대상 {t.assets}대에서 {t.checks:,}개 항목을 점검한 결과 취약 {t.vulnerable:,}건이 "
        f"확인되었으며, 양호율은 {t.compliance_rate}%입니다."
    ]
    if t.critical:
        lines.append(
            "자산 중요도와 취약 등급을 결합한 위험 점수가 "
            f"{data.policy.critical}점 이상인 긴급 항목 "
            f"{t.critical}건은 7일 이내 조치를 권고합니다."
        )
    if t.warning:
        lines.append(
            f"경고 항목 {t.warning}건은 30일 이내, "
            f"주의 항목 {t.caution}건은 90일 이내 조치를 권고합니다."
        )
    if stats and stats[0].vulnerable:
        lines.append(
            f"분야별로는 {stats[0].label}에서 취약 항목이 가장 많아({stats[0].vulnerable}건) "
            "해당 분야의 표준 설정 기준 수립과 일괄 적용이 효과적입니다."
        )
    change_line = _comparison_opinion(data.comparison)
    if change_line:
        lines.append(change_line)
    if data.quarantined:
        lines.append(
            f"표준 형식과 다른 결과 파일 {len(data.quarantined)}건은 수동 검토가 필요하며, "
            "점검 스크립트를 다시 실행해 보완하기를 권고합니다."
        )
    lines.append("세부 조치 일정은 「위험평가 결과 및 조치계획서」를 참고하십시오.")
    return lines


# --- 3. 위험평가 결과 및 조치계획서 -------------------------------------------------------------


def risk_plan(data: ReportData) -> Document:
    p = data.policy
    cells = analysis.matrix(data.assets, p)
    importances = sorted({a.importance for a in data.assets}, reverse=True) or [9]
    today = data.generated_at.astimezone(SEOUL).date()
    actions = analysis.action_plan(data.assets, p, today)
    risks = analysis.asset_risks(data.assets, p)

    def matrix_cell(importance: int, level: str) -> Cell:
        score = analysis.matrix_score(importance, level, p)
        tone: Tone = (
            "danger" if score >= p.critical else "warning" if score >= p.warning else "muted"
        )
        count = cells.get((importance, level), 0)
        return Cell(f"{score:.0f}점 · {count}건", tone, count > 0)

    blocks: list[Block] = [
        _cover("risk_plan", data, "정량적 위험평가와 취약점 조치 계획"),
        PageBreak(),
        Heading("1. 위험평가 방법"),
        Paragraph(
            "위험 점수 = 자산 중요도 × 취약 등급 가중치. 자산 중요도는 기밀성·무결성·가용성 점수"
            f"(각 1~3점)에 가중치(기밀성 {p.weight_c}, 무결성 {p.weight_i}, 가용성 {p.weight_a})를 "
            "곱해 더한 값이며, 취약 등급 가중치는 KISA 중요도 상 3, 중 2, 하 1입니다. "
            "양호·해당없음 항목은 0점입니다."
        ),
        KeyValues(
            [
                ("긴급", f"{p.critical}점 이상 — {ACTION_LABELS['critical']} 조치"),
                (
                    "경고",
                    f"{p.warning}점 이상 {p.critical}점 미만 — {ACTION_LABELS['warning']} 조치",
                ),
                ("주의", f"{p.warning}점 미만 — {ACTION_LABELS['caution']} 조치"),
            ]
        ),
        Heading("2. 위험 매트릭스"),
        Paragraph(
            "행은 자산 중요도(기밀성+무결성+가용성), 열은 취약 등급입니다. "
            "칸마다 대표 위험 점수와 해당 취약 항목 수를 표시합니다.",
            small=True,
        ),
        Table(
            ["자산 중요도", "상 (×3)", "중 (×2)", "하 (×1)"],
            [
                [
                    Cell(str(imp), bold=True),
                    *(matrix_cell(imp, lv) for lv in ("high", "medium", "low")),
                ]
                for imp in importances
            ],
            widths=[22, 26, 26, 26],
        ),
        Heading("3. 자산별 위험도"),
        Table(
            ["호스트", "중요도(C·I·A)", "취약", "긴급", "경고", "주의", "최고 점수", "합계"],
            [
                [
                    Cell(r.asset.hostname, bold=True),
                    Cell(f"{r.asset.confidentiality}·{r.asset.integrity}·{r.asset.availability}"),
                    Cell(str(r.vulnerable)),
                    Cell(str(r.critical), "danger" if r.critical else "muted", r.critical > 0),
                    Cell(str(r.warning), "warning" if r.warning else "muted"),
                    Cell(str(r.caution), "muted"),
                    Cell(f"{r.max_score:.2f}"),
                    Cell(f"{r.total_score:.2f}", bold=True),
                ]
                for r in risks
            ],
            widths=[22, 16, 9, 9, 9, 9, 13, 13],
        ),
        PageBreak(),
        Heading("4. 조치 계획"),
        Paragraph(
            f"보고서 작성일({today.isoformat()}) 기준 위험 등급별 기한을 적용했습니다. "
            "담당자·완료일은 조치 후 기입합니다.",
            small=True,
        ),
        Table(
            ["순번", "등급", "점수", "호스트", "항목", "조치 방법", "기한", "담당"],
            [
                [
                    Cell(str(n)),
                    Cell(CATEGORY_RISK_LABELS[a.category], RISK_TONES[a.category], True),
                    Cell(f"{a.item.score:.2f}"),
                    Cell(a.hostname),
                    Cell(f"{a.item.code} {a.item.name}"),
                    Cell(_short(a.item.remediation)),
                    Cell(a.due.isoformat()),
                    Cell(""),
                ]
                for n, a in enumerate(actions, start=1)
            ]
            or [[Cell("조치가 필요한 취약 항목이 없습니다", "muted")] + [Cell("")] * 7],
            widths=[6, 7, 8, 13, 21, 23, 14, 8],
        ),
        PageBreak(),
        Heading("부록 A. 수동 판정 변경 감사 이력"),
        Paragraph(
            "자동 판정을 담당자가 변경한 내역입니다. 감사 기록은 수정·삭제할 수 없도록 보관됩니다.",
            small=True,
        ),
        Table(
            ["일시", "호스트", "항목", "변경 전", "변경 후", "변경 사유", "변경자"],
            [
                [
                    Cell(_datetime(o.created_at)),
                    Cell(o.hostname),
                    Cell(f"{o.code} {o.name}"),
                    _status(o.previous),
                    _status(o.new),
                    Cell(o.reason),
                    Cell(o.actor),
                ]
                for o in data.overrides
            ]
            or [[Cell("판정 변경 이력이 없습니다", "muted")] + [Cell("")] * 6],
            widths=[13, 12, 20, 8, 8, 27, 12],
        ),
    ]
    if data.quarantined:
        blocks += [Heading("부록 B. 수동 검토 필요(격리) 결과 파일"), _quarantine_table(data)]
    return _document("risk_plan", data, blocks)


def _short(text: str, limit: int = 160) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


# --- 4. ISMS-P 통제항목 이행 현황 보고서 ---------------------------------------------------------

ISMS_LABELS: dict[IsmsStatus, str] = {
    "compliant": "이행",
    "partial": "부분이행",
    "noncompliant": "미이행",
    "not_applicable": "해당없음",
}
ISMS_TONES: dict[IsmsStatus, Tone] = {
    "compliant": "safe",
    "partial": "warning",
    "noncompliant": "danger",
    "not_applicable": "muted",
}
ISMS_HELP: dict[IsmsStatus, str] = {
    "compliant": "연결된 진단 항목에 남은 취약이 없음(승인된 위험 수용 포함)",
    "partial": "양호·위험 수용과 취약이 섞여 있음",
    "noncompliant": "판정된 연결 항목이 모두 취약",
    "not_applicable": "연결된 판정 항목이 없거나 모두 해당없음",
}
ISMS_ORDER: tuple[IsmsStatus, ...] = ("noncompliant", "partial", "compliant", "not_applicable")
TASK_LABELS: dict[TaskState, str] = {
    "open": "미조치",
    "in_progress": "조치 중",
    "fixed_pending": "조치 완료(재진단 대기)",
    "verified": "재진단 확인",
    "risk_accepted": "위험 수용",
    "none": "조치 과제 없음",
}
ISMS_STANDARD = "정보보호 및 개인정보보호 관리체계 인증(ISMS-P) 인증기준 2.5~2.11"
ISMS_SUMMARY_ROW_LIMIT = 40


def _task_cell(f: IsmsFinding) -> Cell:
    if f.overdue:
        return Cell(f"{TASK_LABELS[f.task]} · 기한 초과", "danger", True)
    tone: Tone = "muted" if f.task in ("risk_accepted", "verified", "fixed_pending") else "plain"
    return Cell(TASK_LABELS[f.task], tone)


def _isms_counts(controls: list[IsmsControl]) -> dict[IsmsStatus, int]:
    counts: dict[IsmsStatus, int] = dict.fromkeys(ISMS_ORDER, 0)
    for c in controls:
        counts[c.status] += 1
    return counts


def _isms_rate(counts: dict[IsmsStatus, int]) -> str:
    judged = counts["compliant"] + counts["partial"] + counts["noncompliant"]
    return f"{counts['compliant'] * 100 / judged:.1f}%" if judged else "-"


def _isms_opinion(view: IsmsView) -> list[str]:
    counts = _isms_counts(view.controls)
    lines = [
        f"판정 대상 통제항목 {len(view.controls) - counts['not_applicable']}개 중 "
        f"이행 {counts['compliant']}개, 부분이행 {counts['partial']}개, "
        f"미이행 {counts['noncompliant']}개입니다(이행률 {_isms_rate(counts)})."
    ]
    weak = [
        c for c in view.controls if c.status in ("noncompliant", "partial") and c.code != "2.11.2"
    ]
    weak.sort(key=lambda c: (c.status != "noncompliant", -c.vulnerable_count))
    if weak:
        names = ", ".join(f"{c.code} {c.name}({c.vulnerable_count}건)" for c in weak[:3])
        lines.append(
            f"취약 판정이 많은 통제항목은 {names}입니다. 인증 심사 전 우선 조치를 권고합니다."
        )
    tracked = next((c for c in view.controls if c.code == "2.11.2"), None)
    if tracked and tracked.overdue_count:
        lines.append(
            f"조치 기한을 넘긴 미조치 취약 항목이 {tracked.overdue_count}건 있어 "
            "2.11.2(취약점 점검 및 조치)는 부분이행으로 판단했습니다. "
            "심사에서 조치 지연 사유와 보완 계획을 요구받을 수 있습니다."
        )
    else:
        lines.append("조치 기한을 넘긴 미조치 취약 항목은 없습니다.")
    lines.append(
        "본 보고서는 기술적 취약점 진단으로 확인할 수 있는 통제항목만 다룹니다. "
        "정책·절차·교육 등 관리적 통제의 이행 여부는 별도 증적으로 확인해야 합니다."
    )
    return lines


def isms(data: ReportData) -> Document:
    view = data.isms
    blocks: list[Block] = [
        _cover("isms", data, "기술적 취약점 진단 결과의 ISMS-P 인증기준 통제항목 대응"),
        PageBreak(),
        Heading("1. 개요"),
        Paragraph(
            "이 보고서는 KISA 기술적 취약점 진단 결과를 ISMS-P 인증기준의 기술 통제항목에 "
            "연결해, 통제항목별 이행 현황과 미흡 사항을 정리한 것입니다. 인증 심사·사후 심사 "
            "준비 시 결함 예상 항목을 미리 확인하는 용도로 사용합니다."
        ),
    ]
    if view is None or not view.controls:
        blocks.append(
            Paragraph(
                "ISMS-P 통제항목 대응 정보를 불러오지 못해 현황을 만들지 않았습니다.", "muted"
            )
        )
        return _document("isms", data, blocks)

    counts = _isms_counts(view.controls)
    blocks += [
        KeyValues(
            [
                ("인증기준", ISMS_STANDARD),
                ("진단 기준", STANDARD),
                (
                    "대응표",
                    "기본 대응표"
                    + (
                        f" + 워크스페이스 수정 {view.changed_items}개 항목"
                        if view.changed_items
                        else ""
                    ),
                ),
                ("진단 대상 자산", f"{len(data.assets)}대"),
                (
                    "통제항목 현황",
                    f"이행 {counts['compliant']} · 부분이행 {counts['partial']} · "
                    f"미이행 {counts['noncompliant']} · 해당없음 {counts['not_applicable']}",
                ),
                ("이행률", f"{_isms_rate(counts)} (해당없음 제외)"),
            ]
        ),
        Heading("판정 기준", 2),
        Table(
            ["구분", "의미"],
            [[Cell(ISMS_LABELS[s], ISMS_TONES[s], True), Cell(ISMS_HELP[s])] for s in ISMS_ORDER]
            + [
                [
                    Cell("2.11.2", bold=True),
                    Cell(
                        "진단 차수 전체 결과로 판단: 조치 기한을 넘긴 미조치 취약이 없으면 이행, "
                        "있으면 부분이행"
                    ),
                ]
            ],
            widths=[18, 82],
        ),
        Heading("2. 종합 의견"),
        *(Paragraph(line) for line in _isms_opinion(view)),
        PageBreak(),
        Heading("3. 통제항목별 이행 현황"),
        Paragraph(
            "연결 항목 수는 이번 차수에서 판정된 진단 결과(서버×항목) 건수입니다. "
            "위험 수용은 승인된 위험 수용 건으로 이행으로 봅니다.",
            small=True,
        ),
    ]
    for group in _isms_domains(view.controls):
        blocks += [
            Heading(group[0].domain, 2),
            Table(
                ["통제항목", "연결", "양호", "취약", "위험 수용", "해당없음", "기한 초과", "판정"],
                [
                    [
                        Cell(f"{c.code} {c.name}", bold=True),
                        Cell(f"{c.item_count:,}"),
                        Cell(f"{c.good_count:,}", "safe" if c.good_count else "muted"),
                        Cell(
                            f"{c.vulnerable_count:,}",
                            "danger" if c.vulnerable_count else "muted",
                            c.vulnerable_count > 0,
                        ),
                        Cell(f"{c.accepted_count:,}", "muted"),
                        Cell(f"{c.na_count:,}", "muted"),
                        Cell(f"{c.overdue_count:,}", "danger" if c.overdue_count else "muted"),
                        Cell(ISMS_LABELS[c.status], ISMS_TONES[c.status], True),
                    ]
                    for c in group
                ],
                widths=[30, 9, 9, 9, 10, 10, 10, 13],
            ),
        ]

    blocks += [PageBreak(), Heading("4. 통제항목별 미흡 사항")]
    weak = [
        c for c in view.controls if c.status in ("noncompliant", "partial") and c.code != "2.11.2"
    ]
    if not weak:
        blocks.append(Paragraph("부분이행·미이행 통제항목이 없습니다.", "muted"))
    by_control: dict[str, list[IsmsFinding]] = {}
    for f in view.findings:
        by_control.setdefault(f.control_code, []).append(f)
    for c in weak:
        rows = sorted(by_control.get(c.code, []), key=lambda f: (not f.overdue, f.hostname, f.code))
        blocks += [
            Heading(f"{c.code} {c.name} — {ISMS_LABELS[c.status]}", 2),
            Paragraph(c.description, small=True),
            Table(
                ["호스트", "진단 항목", "조치 상태", "조치 기한"],
                [
                    [
                        Cell(f.hostname),
                        Cell(f"{f.code} {f.name}"),
                        _task_cell(f),
                        Cell(f.due.isoformat() if f.due else "-"),
                    ]
                    for f in rows
                ]
                or [[Cell("취약 항목 정보가 없습니다", "muted"), Cell(""), Cell(""), Cell("")]],
                widths=[22, 44, 20, 14],
            ),
        ]

    tracked = next((c for c in view.controls if c.code == "2.11.2"), None)
    if tracked is not None:
        overdue_rows = _unique_overdue(view.findings)
        blocks += [
            Heading(f"5. 2.11.2 취약점 점검 및 조치 — {ISMS_LABELS[tracked.status]}"),
            KeyValues(
                [
                    (
                        "점검 결과",
                        f"양호 {tracked.good_count:,} · 취약 {tracked.vulnerable_count:,} · "
                        f"위험 수용 {tracked.accepted_count:,} · 해당없음 {tracked.na_count:,}",
                    ),
                    ("기한 초과 미조치", f"{tracked.overdue_count:,}건"),
                ]
            ),
            Table(
                ["호스트", "진단 항목", "조치 상태", "조치 기한"],
                [
                    [
                        Cell(f.hostname),
                        Cell(f"{f.code} {f.name}"),
                        _task_cell(f),
                        Cell(f.due.isoformat() if f.due else "-"),
                    ]
                    for f in overdue_rows[:ISMS_SUMMARY_ROW_LIMIT]
                ]
                or [
                    [
                        Cell("기한을 넘긴 미조치 취약 항목이 없습니다", "muted"),
                        Cell(""),
                        Cell(""),
                        Cell(""),
                    ]
                ],
                widths=[22, 44, 20, 14],
                caption=(
                    f"기한 초과 {len(overdue_rows)}건 중 {ISMS_SUMMARY_ROW_LIMIT}건만 표시"
                    if len(overdue_rows) > ISMS_SUMMARY_ROW_LIMIT
                    else None
                ),
            ),
        ]

    blocks += [
        PageBreak(),
        Heading("부록. 적용한 진단 항목과 통제항목 대응"),
        Paragraph(
            "이번 차수에서 판정된 진단 항목만 표시합니다. 대응 기준을 바꾼 이력은 "
            "HMS 설정 > ISMS-P 대응표의 변경 이력에 남아 있습니다.",
            small=True,
        ),
        Table(
            ["통제항목", "연결된 진단 항목"],
            [
                [Cell(f"{c.code} {c.name}", bold=True), Cell(", ".join(c.item_codes) or "-")]
                for c in view.controls
                if c.code != "2.11.2"
            ],
            widths=[30, 70],
        ),
    ]
    return _document("isms", data, blocks)


def _isms_domains(controls: list[IsmsControl]) -> list[list[IsmsControl]]:
    groups: list[list[IsmsControl]] = []
    for c in controls:
        if groups and groups[-1][0].domain == c.domain:
            groups[-1].append(c)
        else:
            groups.append([c])
    return groups


def _unique_overdue(findings: list[IsmsFinding]) -> list[IsmsFinding]:
    """여러 통제항목에 걸친 같은 취약(호스트·항목)은 한 번만."""
    seen: set[tuple[str, str]] = set()
    rows: list[IsmsFinding] = []
    for f in sorted(findings, key=lambda f: (f.due or date.max, f.hostname, f.code)):
        if f.overdue and (f.hostname, f.code) not in seen:
            seen.add((f.hostname, f.code))
            rows.append(f)
    return rows
