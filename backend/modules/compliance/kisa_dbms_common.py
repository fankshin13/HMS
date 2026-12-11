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
    """ORA-·SP2-·TBR-·[ERR-(Altibase)·SQLnnnnN(Db2)·MSSQL(Msg n) 조회 오류는 수동 확인."""
    for line in section.lines:
        text = line.strip()
        if text.startswith(("ORA-", "SP2-", "TBR-", "[ERR-", "Sqlcmd: Error", "psql:")) or re.match(
            r"^(Msg \d+,|ERROR \d+ \(|ERROR:\s|SQL\d{4,5}[NC]\s|DB2\d{4,5}[EN]\s)", text
        ):
            return vulnerable(f"조회 오류로 판정하지 못했습니다: {text[:120]} {MANUAL}")
    return None


def flag_test_named(
    rows: list[dict[str, str]], key: str, pattern: re.Pattern[str]
) -> list[dict[str, str]]:
    """테스트·임시 계정: 스크립트가 남긴 TESTLIKE=1 표시(이름이 가려져도 유효) 또는 이름 패턴."""
    return [r for r in rows if r.get("TESTLIKE") == "1" or pattern.search(r.get(key, ""))]


def names_unjudgeable(rows: list[dict[str, str]], key: str) -> bool:
    """이름이 비식별화됐고 TESTLIKE 표시가 없는(이전 스크립트) 결과면 이름으로 판단할 수 없다."""
    return any("MASKED_USER" in r.get(key, "") and "TESTLIKE" not in r for r in rows)
