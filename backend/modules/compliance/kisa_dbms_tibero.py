"""KISA 2026 상세가이드 DBMS(D-01~D-26) Tibero 판정 규칙.

표준 스크립트 kisa_check_tibero.sh(tbsql + .tip·파일 권한·프로세스) 출력 기준.
Tibero 는 Oracle 호환 딕셔너리(DBA_USERS·DBA_PROFILES·DBA_ROLE_PRIVS 등)를 쓰므로
프로파일·권한 판정은 Oracle 규칙을 그대로 쓰고, 다음은 Tibero 에 맞춘다.
- D-01: 초기 비밀번호 확인 뷰가 없어 예제 계정(TIBERO·TIBERO1) 열림은 취약,
  그 밖의 기본 계정(SYS 등) 비밀번호 변경 여부는 수동 확인
- D-03: 기본 검증 함수 NULL_VERIFY_FUNCTION 은 '복잡도 검증 없음'
- D-10: .tip 의 LSNR_INVITED_IP·LSNR_INVITED_IP_FILE(허용 IP 목록)
- D-26: .tip 의 AUDIT_TRAIL 과 감사 대상(문장·권한) 설정
- Oracle 전용 항목(리스너 비밀번호·리스너 로그, OS_ROLES, RESOURCE_LIMIT)은 '해당없음'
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
from modules.compliance.kisa_dbms_oracle import (
    MAX_PASSWORD_DAYS,
    _profiles,
    d05,
    d07,
    d09,
    d14,
    d18,
    d21,
)
from modules.parser.log_parser import ParsedLog, Section

# 설치 시 만들어지는 계정: 시스템 계정과 예제 계정(초기 비밀번호가 문서에 공개됨)
SYSTEM_ACCOUNTS = {"SYS", "SYSCAT", "SYSGIS", "OUTLN"}
SAMPLE_ACCOUNTS = {"TIBERO", "TIBERO1"}
NO_VERIFY = {"NULL", "NULL_VERIFY_FUNCTION", "", "UNLIMITED"}
SUPPORTED_MAJOR = 6
_TEST_NAME = re.compile(r"(^|[_.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def _major(section: Section, log: ParsedLog) -> int | None:
    candidates = [r.get("VALUE", "") for r in kv_rows(section, "VERSION_ROW")]
    candidates += log.info.get("DB_VERSION", [])
    for value in candidates:
        match = re.match(r"(?:Tibero_?)?(\d+)(?:\D|$)", value)
        if match:
            return int(match.group(1))
    return None


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def d01(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "DEFAULT_USER")
    if not rows:
        return vulnerable(f"기본 계정 상태를 확인하지 못했습니다 {MANUAL}")
    samples = [
        r for r in rows if r.get("DEFAULT_USER") in SAMPLE_ACCOUNTS and r.get("STATUS") == "OPEN"
    ]
    if samples:
        return vulnerable(
            "설치 시 공개된 초기 비밀번호로 만들어지는 예제 계정이 열려 있습니다(잠금·삭제 권장): "
            f"{names(samples, 'DEFAULT_USER')}"
        )
    opened = [r for r in rows if r.get("STATUS") == "OPEN"]
    return vulnerable(
        f"예제 계정은 잠겨 있습니다. 열린 기본 계정({names(opened, 'DEFAULT_USER')})의 초기 "
        f"비밀번호 변경 여부는 Tibero 가 조회 기능을 제공하지 않아 확인이 필요합니다 {MANUAL}"
    )


def d02(section: Section, _: ParsedLog) -> Judgement:
    users = [r for r in kv_rows(section, "USER") if r.get("STATUS") == "OPEN"]
    if not users:
        return vulnerable(f"계정 목록을 확인하지 못했습니다 {MANUAL}")
    samples = [u for u in users if u.get("USER", "").upper() in SAMPLE_ACCOUNTS]
    normal = [u for u in users if u.get("SYSTEM") != "Y"]
    tests = flag_test_named(normal, "USER", _TEST_NAME)
    if samples or tests:
        return vulnerable(
            f"불필요한 예제·테스트 계정이 열려 있습니다: {names(samples + tests, 'USER')}"
        )
    if names_unjudgeable(normal, "USER"):
        return vulnerable(
            f"계정 {len(normal)}개의 이름이 비식별화되어 테스트·임시 계정 여부를 판단할 수 "
            f"없습니다 {MANUAL}"
        )
    return good(f"열린 계정 {len(users)}개 중 예제·테스트 계정이 없습니다(용도는 담당자 확인)")


def d03(section: Section, _: ParsedLog) -> Judgement:
    profiles = _profiles(section)
    if not profiles:
        return vulnerable(f"비밀번호 정책(프로파일)을 확인하지 못했습니다 {MANUAL}")
    problems = []
    for name, limits in sorted(profiles.items()):
        life = limits.get("PASSWORD_LIFE_TIME", "UNLIMITED")
        verify = limits.get("PASSWORD_VERIFY_FUNCTION", "NULL")
        if not life.replace(".", "", 1).isdigit() or float(life) > MAX_PASSWORD_DAYS:
            problems.append(f"{name}: 사용 기간 {life}")
        if verify in NO_VERIFY:
            problems.append(f"{name}: 복잡도 검증 함수 없음({verify or 'NULL'})")
    if problems:
        return vulnerable(
            f"비밀번호 사용 기간({MAX_PASSWORD_DAYS}일 이하)·복잡도 정책 미흡: "
            + "; ".join(problems[:6])
        )
    return good(
        f"프로파일 {len(profiles)}개 모두 사용 기간 {MAX_PASSWORD_DAYS}일 이하·"
        "복잡도 검증 함수 적용"
    )


def d04(section: Section, _: ParsedLog) -> Judgement:
    extra = [
        r
        for r in kv_rows(section, "GRANTEE")
        if r.get("MAINTAINED") != "Y" and r.get("GRANTEE") not in SYSTEM_ACCOUNTS
    ]
    if extra:
        return vulnerable(
            "SYS 등 시스템 계정 외에 DBA 역할이 있습니다(필요 여부 확인): "
            f"{names(extra, 'GRANTEE')}"
        )
    return good("DBA 역할이 시스템 계정에만 부여되어 있습니다")


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"사용 중인 일반 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 "
        f"자동으로 판단할 수 없습니다 {MANUAL}"
    )


def d08(section: Section, log: ParsedLog) -> Judgement:
    major = _major(section, log)
    return vulnerable(
        f"Tibero{f' {major}' if major else ''} 의 비밀번호 저장 해시 알고리즘은 딕셔너리로 "
        f"확인할 수 없습니다. 제조사 기술지원으로 SHA-256 이상인지 확인하세요 {MANUAL}"
    )


# --- 2. 접근 관리 ------------------------------------------------------------------------------


def d10(section: Section, _: ParsedLog) -> Judgement:
    if "TIP_FILE=NOT_FOUND" in section.text():
        return vulnerable(
            f"설정 파일(.tip)을 읽지 못해 접속 IP 제한을 확인하지 못했습니다 {MANUAL}"
        )
    params = {r.get("TIP_PARAM", ""): r.get("VALUE", "") for r in kv_rows(section, "TIP_PARAM")}
    invited = params.get("LSNR_INVITED_IP", "")
    entries = [r.get("INVITED_IP_ENTRY", "") for r in kv_rows(section, "INVITED_IP_ENTRY")]
    if invited or entries:
        listed = [ip for ip in invited.split(";") if ip] + entries
        shown = ", ".join(listed[:6]) + (f" 외 {len(listed) - 6}개" if len(listed) > 6 else "")
        return good(f"LSNR_INVITED_IP 로 접속 허용 IP 를 제한합니다: {shown}")
    if params.get("LSNR_INVITED_IP_FILE"):
        return vulnerable(
            f"LSNR_INVITED_IP_FILE 이 지정되었으나 파일 내용을 읽지 못했습니다 {MANUAL}"
        )
    denied = " (LSNR_DENIED_IP 차단 목록만 있음)" if params.get("LSNR_DENIED_IP") else ""
    return vulnerable(
        f"LSNR_INVITED_IP(허용 IP 목록)가 설정되지 않았습니다{denied} — 방화벽 등 다른 수단으로 "
        "제한하면 근거와 함께 판정 변경"
    )


def d11(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    if grants:
        detail = ", ".join(
            f"{g.get('GRANTEE')}({g.get('PRIV') or g.get('OBJECT', '')})" for g in grants[:6]
        )
        return vulnerable(f"일반 계정·역할에 시스템 테이블 조회 권한이 있습니다: {detail}")
    return good("시스템 계정·DBA 외에는 시스템 테이블·딕셔너리 조회 권한이 없습니다")


# --- 3. 옵션 관리 ------------------------------------------------------------------------------


def d17(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"일반 계정·역할이 감사 테이블에 접근할 수 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("감사 테이블 접근 권한이 시스템 계정·DBA 에만 있습니다")


def d20(section: Section, _: ParsedLog) -> Judgement:
    owners = kv_rows(section, "OWNER")
    if not owners:
        return good("시스템 계정 외에 객체를 소유한 계정이 없습니다")
    return vulnerable(
        f"시스템 계정이 아닌 객체 소유자 {len(owners)}개({names(owners, 'OWNER')}) — 인가된 업무 "
        f"스키마인지 확인이 필요합니다 {MANUAL}"
    )


# --- 4. 패치 관리 ------------------------------------------------------------------------------


def d25(section: Section, log: ParsedLog) -> Judgement:
    major = _major(section, log)
    if major is None:
        return vulnerable(f"Tibero 버전을 확인하지 못했습니다 {MANUAL}")
    if major < SUPPORTED_MAJOR:
        return vulnerable(f"Tibero {major} 은 지원 종료 버전입니다(Tibero 6 FS07 이상·7 권장)")
    rows = kv_rows(section, "VERSION_ROW")
    build = next((r.get("VALUE") for r in rows if "BUILD" in r.get("VERSION_ROW", "")), None)
    detail = f"(빌드 {build})" if build else ""
    return vulnerable(
        f"Tibero {major}{detail} — 최신 Fix Set·보안 패치 적용 여부는 공개 목록이 없어 제조사 "
        f"기술지원으로 확인해야 합니다 {MANUAL}"
    )


def d26(section: Section, _: ParsedLog) -> Judgement:
    params = {r.get("TIP_PARAM", ""): r.get("VALUE", "") for r in kv_rows(section, "TIP_PARAM")}
    trail = params.get("AUDIT_TRAIL", "NONE")
    options = kv_rows(section, "STMT_AUDIT") + kv_rows(section, "PRIV_AUDIT")
    sys_ops = params.get("AUDIT_SYS_OPERATIONS", "N")
    if trail in ("NONE", "FALSE", ""):
        return vulnerable(f"AUDIT_TRAIL 이 꺼져 있습니다({trail}) — 감사 기록이 남지 않습니다")
    if not options and sys_ops not in ("Y", "YES", "TRUE"):
        return vulnerable(
            f"AUDIT_TRAIL={trail} 이지만 감사 대상(문장·권한)과 관리자 작업 감사가 "
            "설정되지 않았습니다"
        )
    detail = [f"AUDIT_TRAIL={trail}"]
    if options:
        detail.append(f"감사 대상 {len(options)}개")
    if sys_ops in ("Y", "YES", "TRUE"):
        detail.append("관리자 작업 감사")
    return good("감사 기록 설정 적용: " + ", ".join(detail))


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Tibero 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "D-01": d01,
    "D-02": d02,
    "D-03": d03,
    "D-04": d04,
    "D-05": d05,
    "D-06": d06,
    "D-07": d07,
    "D-08": d08,
    "D-09": d09,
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

TIBERO_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
