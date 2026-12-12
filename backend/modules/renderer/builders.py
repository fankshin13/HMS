"""보고서 유형 → 조판 함수."""

from collections.abc import Callable

from modules.renderer.model import Document, ReportData, ReportType
from modules.renderer.reports import detailed, isms, risk_plan, summary
from modules.renderer.web_report import web

BUILDERS: dict[ReportType, Callable[[ReportData], Document]] = {
    "detailed": detailed,
    "summary": summary,
    "risk_plan": risk_plan,
    "isms": isms,
    "web": web,
}
