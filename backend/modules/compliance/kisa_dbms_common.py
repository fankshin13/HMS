"""DBMS 판정 규칙 공용 도우미: 'KEY=값' 줄 해석, 조회 오류 처리, 이름 목록 요약."""

import re

from modules.compliance.judgement import Judgement, vulnerable
from modules.parser.log_parser import Section

MANUAL = "(수동 확인 필요: 담당자 확인 후 판정 변경으로 확정)"
_PAIR = re.compile(r"([A-Z_]+)=(\S*)")


def kv_rows(section: Section, first_key: str) -> list[dict[str, str]]:
    """'FIRST_KEY=...' 로 시작하는 줄을 키-값 사전으로."""
    return [dict(_PAIR.findall(line)) for line in section.lines if line.startswith(f"{first_key}=")]


def names(items: list[dict[str, str]], key: str, limit: int = 8) -> str:
    found = sorted({item.get(key, "") for item in items if item.get(key)})
    shown = ", ".join(found[:limit])
    return shown + (f" 외 {len(found) - limit}개" if len(found) > limit else "")


def query_error(section: Section) -> Judgement | None:
    """Oracle(ORA-·SP2-)·MSSQL(Msg n·Sqlcmd: Error) 조회 오류가 있으면 수동 확인으로 둔다."""
    for line in section.lines:
        text = line.strip()
        if text.startswith(("ORA-", "SP2-", "Sqlcmd: Error", "psql:")) or re.match(
            r"^(Msg \d+,|ERROR \d+ \(|ERROR:\s)", text
        ):
            return vulnerable(f"조회 오류로 판정하지 못했습니다: {text[:120]} {MANUAL}")
    return None
