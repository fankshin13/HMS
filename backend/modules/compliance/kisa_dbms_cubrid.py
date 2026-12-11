"""KISA 2026 상세가이드 DBMS(D-01~D-26) CUBRID 판정 규칙.

표준 스크립트 kisa_check_cubrid.sh(csql + cubrid.conf·cubrid_broker.conf·파일 권한·프로세스)
출력 기준.
- D-01: DBA 가 빈 비밀번호로 접속되는지(설치 기본값) 실제 접속 1회로 확인
- D-03·D-05·D-09: CUBRID 에는 비밀번호 사용 기간·복잡도·재사용·실패 잠금 기능이 없어
  DB 접근제어 솔루션 등 별도 통제를 담당자가 확인(수동 확인)
- D-04: DBA 그룹에 속한 일반 사용자
- D-10: 서버 access_ip_control(+허용 IP 파일) 또는 브로커 ACCESS_CONTROL
- D-17·D-26: 별도 감사 기능 대신 브로커 SQL 로그(SQL_LOG)와 그 디렉터리 권한
- Oracle·MSSQL 전용 항목은 '해당없음'
"""

import re
from collections.abc import Callable

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import (
    MANUAL,
    flag_test_named,
    kv_rows,
    names,
    names_unjudgeable,
    query_error,
)
from modules.compliance.kisa_dbms_oracle import d07, d14
from modules.parser.log_parser import ParsedLog, Section

SUPPORTED_MAJOR = 10  # 9.x 이하는 지원 종료
_TEST_NAME = re.compile(r"(^|[_.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)
_MISSING = {
    "NO_PASSWORD_POLICY": "비밀번호 사용 기간·복잡도",
    "NO_PASSWORD_REUSE_POLICY": "비밀번호 재사용 제한",
    "NO_LOGIN_FAILURE_LOCK": "로그인 실패 시 잠금",
}


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def _params(section: Section, key: str) -> dict[str, str]:
    return {r.get(key, ""): r.get("VALUE", "") for r in kv_rows(section, key)}


def _version(section: Section, log: ParsedLog) -> tuple[str, int] | None:
    candidates = [r.get("DB_VERSION", "") for r in kv_rows(section, "DB_VERSION")]
    candidates += log.info.get("DB_VERSION", [])
    for value in candidates:
        match = re.match(r"(\d+)(?:\.\d+)+", value)
        if match:
            return match.group(0), int(match.group(1))
    return None


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def d01(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "DBA_EMPTY_PASSWORD")
    if not rows:
        return vulnerable(f"DBA 비밀번호 설정 여부를 확인하지 못했습니다 {MANUAL}")
    if rows[0].get("DBA_EMPTY_PASSWORD") == "1":
        return vulnerable(
            "관리자 계정 DBA 가 비밀번호 없이 접속됩니다(설치 기본값) — 비밀번호 설정 필요"
        )
    return good("관리자 계정 DBA 에 비밀번호가 설정되어 있습니다(빈 비밀번호 접속 거부)")


def d02(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    if not users:
        return vulnerable(f"계정 목록을 확인하지 못했습니다 {MANUAL}")
    normal = [u for u in users if u.get("SYSTEM") != "Y"]
    tests = flag_test_named(normal, "USER", _TEST_NAME)
    if tests:
        return vulnerable(f"불필요한 테스트·임시 계정이 있습니다: {names(tests, 'USER')}")
    if names_unjudgeable(normal, "USER"):
        return vulnerable(
            f"계정 {len(normal)}개의 이름이 비식별화되어 테스트·임시 계정 여부를 판단할 수 "
            f"없습니다 {MANUAL}"
        )
    return good(f"계정 {len(users)}개 중 테스트·임시 계정이 없습니다(용도는 담당자 확인)")


def _missing_feature(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "FEATURE")
    label = _MISSING.get(rows[0].get("FEATURE", "") if rows else "", "비밀번호 정책")
    return vulnerable(
        f"CUBRID 에는 {label} 기능이 없습니다. DB 접근제어 솔루션·운영 절차 등 별도 통제 "
        f"여부를 확인해야 합니다 {MANUAL}"
    )


def d04(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(f"DBA 그룹에 속한 일반 계정이 있습니다: {names(rows, 'GRANTEE')}")
    return good("DBA 그룹에 DBA 외 계정이 없습니다")


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"일반 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 자동으로 "
        f"판단할 수 없습니다 {MANUAL}"
    )


def d08(section: Section, log: ParsedLog) -> Judgement:
    found = _version(section, log)
    label = f" {found[0]}" if found else ""
    return vulnerable(
        f"CUBRID{label} 의 비밀번호 저장 해시 알고리즘은 카탈로그로 확인할 수 없습니다. "
        f"제조사 기술지원으로 SHA-256 이상인지 확인하세요 {MANUAL}"
    )


# --- 2. 접근 관리 ------------------------------------------------------------------------------


def d10(section: Section, _: ParsedLog) -> Judgement:
    if "CONF_FILE=NOT_FOUND" in section.text():
        return vulnerable(f"cubrid.conf 를 읽지 못해 접속 IP 제한을 확인하지 못했습니다 {MANUAL}")
    server = _params(section, "SERVER_PARAM")
    broker = _params(section, "BROKER_PARAM")
    allowed = [r.get("SERVER_ALLOW_IP", "") for r in kv_rows(section, "SERVER_ALLOW_IP")]
    if server.get("access_ip_control", "").lower() in ("yes", "true", "on", "1"):
        if "SERVER_ACL_FILE_READ=FAIL" in section.text():
            return vulnerable(
                f"access_ip_control_file 이 지정되었으나 파일 내용을 읽지 못했습니다 {MANUAL}"
            )
        if "*" in allowed:
            return vulnerable("access_ip_control 허용 목록에 모든 IP(*)가 들어 있습니다")
        if not server.get("access_ip_control_file"):
            return good("access_ip_control=yes 이고 허용 IP 파일이 없어 로컬 접속만 허용됩니다")
        shown = ", ".join(allowed[:6]) + (f" 외 {len(allowed) - 6}개" if len(allowed) > 6 else "")
        return good(f"access_ip_control 로 DB 접속 IP 를 제한합니다: {shown or '허용 IP 없음'}")
    if broker.get("ACCESS_CONTROL", "").upper() == "ON":
        return good(
            "브로커 ACCESS_CONTROL=ON 으로 접속 IP 를 제한합니다(서버 직접 접속은 별도 확인)"
        )
    return vulnerable(
        "서버 access_ip_control·브로커 ACCESS_CONTROL 이 모두 꺼져 있어 접속 IP 를 제한하지 "
        "않습니다 — 방화벽 등 다른 수단으로 제한하면 근거와 함께 판정 변경"
    )


def d11(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    if grants:
        detail = ", ".join(f"{g.get('GRANTEE')}({g.get('OBJECT', '')})" for g in grants[:6])
        return vulnerable(f"일반 계정에 시스템 테이블(_db_*) 권한이 있습니다: {detail}")
    return good(
        "일반 계정에 시스템 테이블(_db_*) 권한이 없습니다(db_* 카탈로그 뷰는 자기 정보만 조회)"
    )


# --- 3. 옵션 관리 ------------------------------------------------------------------------------


def d17(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "FILE_PERM")
    if not rows:
        return vulnerable(
            f"브로커 SQL 로그 디렉터리를 찾지 못해 접근 권한을 확인하지 못했습니다 {MANUAL}"
        )
    perm = rows[0].get("FILE_PERM", "")
    if len(perm) >= 10 and (perm[5] == "w" or perm[7] != "-" or perm[8] != "-"):
        return vulnerable(
            f"SQL 로그 디렉터리에 그룹 쓰기 또는 기타 사용자 접근 권한이 있습니다({perm})"
        )
    return good(f"SQL 로그 디렉터리 접근이 설치 계정·그룹으로 제한되어 있습니다({perm})")


def d18(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "PUBLIC_GRANT")
    if rows:
        shown = ", ".join(f"{r.get('OBJECT', '')}({r.get('PRIV', '')})" for r in rows[:6])
        more = f" 외 {len(rows) - 6}개" if len(rows) > 6 else ""
        return vulnerable(f"PUBLIC 에 업무 객체 권한이 부여되어 있습니다: {shown}{more}")
    return good("PUBLIC 에 부여된 업무 객체 권한이 없습니다")


def d20(section: Section, _: ParsedLog) -> Judgement:
    owners = kv_rows(section, "OWNER")
    if not owners:
        return good("DBA·PUBLIC 외에 테이블을 소유한 계정이 없습니다")
    return vulnerable(
        f"DBA 가 아닌 테이블 소유자 {len(owners)}개({names(owners, 'OWNER')}) — 인가된 업무 "
        f"스키마인지 확인이 필요합니다 {MANUAL}"
    )


def d21(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"일반 계정에 WITH GRANT OPTION 이 부여되어 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("일반 계정에 WITH GRANT OPTION 으로 부여된 객체 권한이 없습니다")


# --- 4. 패치 관리 ------------------------------------------------------------------------------


def d25(section: Section, log: ParsedLog) -> Judgement:
    found = _version(section, log)
    if found is None:
        return vulnerable(f"CUBRID 버전을 확인하지 못했습니다 {MANUAL}")
    full, major = found
    if major < SUPPORTED_MAJOR:
        return vulnerable(f"CUBRID {full} 은 지원 종료 버전입니다(10.2 이상·11.x 권장)")
    return vulnerable(
        f"CUBRID {full} — 최신 패치 적용 여부는 cubrid.org 릴리스 노트와 비교해 확인해야 "
        f"합니다 {MANUAL}"
    )


def d26(section: Section, _: ParsedLog) -> Judgement:
    if "BROKER_CONF=NOT_FOUND" in section.text():
        return vulnerable(
            f"cubrid_broker.conf 를 읽지 못해 SQL 로그 설정을 확인하지 못했습니다 {MANUAL}"
        )
    rows = kv_rows(section, "BROKER_SQL_LOG")
    off = [r for r in rows if r.get("VALUE", "ON") in ("OFF", "NO")]
    if off:
        return vulnerable(
            f"SQL 로그(SQL_LOG)가 꺼진 브로커가 있습니다: {names(off, 'BROKER_SQL_LOG')} "
            "— CUBRID 는 별도 감사 기능이 없어 SQL 로그로 접속·쿼리 기록을 남겨야 합니다"
        )
    return good("모든 브로커의 SQL 로그가 켜져 있습니다(기본값 ON) — 보관 주기는 담당자 확인")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("CUBRID 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "D-01": d01,
    "D-02": d02,
    "D-03": _missing_feature,
    "D-04": d04,
    "D-05": _missing_feature,
    "D-06": d06,
    "D-07": d07,
    "D-08": d08,
    "D-09": _missing_feature,
    "D-10": d10,
    "D-11": d11,
    "D-12": _not_applicable,
    "D-13": _not_applicable,
    "D-14": d14,
    "D-15": _not_applicable,
    "D-16": _not_applicable,
    "D-17": d17,
    "D-18": d18,
    "D-19": _not_applicable,
    "D-20": d20,
    "D-21": d21,
    "D-22": _not_applicable,
    "D-23": _not_applicable,
    "D-24": _not_applicable,
    "D-25": d25,
    "D-26": d26,
}

CUBRID_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
