"""KISA 2026 상세가이드 DBMS(D-01~D-26) Altibase 판정 규칙.

표준 스크립트 kisa_check_altibase.sh(iSQL + altibase.properties·파일 권한·프로세스) 출력 기준.
Altibase 는 프로파일이 없고 비밀번호 정책을 계정마다(SYSTEM_.SYS_USERS_) 둔다.
- D-01: 관리자 SYS 의 초기 비밀번호(MANAGER) 변경 여부는 메타 테이블로 알 수 없어 수동 확인
- D-03·D-05·D-09: 열린 일반 계정마다 PASSWORD_LIMIT_FLAG(정책 적용)와 각 값 확인
  (SYS 에는 비밀번호 정책이 적용되지 않으므로 대상에서 뺀다)
- D-10: altibase.properties 의 ACCESS_LIST(·ACCESS_LIST_FILE). 일치하는 규칙이 없으면 허용되므로
  마지막에 전체 차단(deny, 0.0.0.0, 0.0.0.0)이 있어야 '허용 IP 만 접속'이 된다
- D-17: 감사 기록은 파일(AUDIT_LOG_DIR)이라 디렉터리 권한으로 판단
- D-26: 감사 시작(SYS_AUDIT_.IS_STARTED)과 감사 조건(SYS_AUDIT_OPTS_) 개수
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
from modules.compliance.kisa_dbms_oracle import MAX_PASSWORD_DAYS, d07, d14
from modules.parser.log_parser import ParsedLog, Section

SUPPORTED = (7, 1)
NO_VERIFY = {"", "NULL"}
ANY_MASK = "0.0.0.0"  # noqa: S104 - ACCESS_LIST 마스크(모든 주소), 바인딩 아님
_TEST_NAME = re.compile(r"(^|[_.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def _number(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None


def _version(section: Section, log: ParsedLog) -> tuple[int, int] | None:
    candidates = [r.get("PRODUCT_VERSION", "") for r in kv_rows(section, "PRODUCT_VERSION")]
    candidates += log.info.get("DB_VERSION", [])
    for value in candidates:
        match = re.match(r"(\d+)\.(\d+)", value)
        if match:
            return int(match.group(1)), int(match.group(2))
    return None


def _policy_users(section: Section, label: str) -> list[dict[str, str]] | Judgement:
    users = kv_rows(section, "USER")
    if not users:
        return good(f"SYS 외에 열린 일반 계정이 없어 {label} 대상이 없습니다")
    return users


def _limit_off(user: dict[str, str]) -> bool:
    return user.get("LIMIT_FLAG", "F") != "T"


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def d01(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "DEFAULT_USER")
    if not rows:
        return vulnerable(f"기본 계정 상태를 확인하지 못했습니다 {MANUAL}")
    props = {r.get("PROPERTY", ""): r.get("VALUE", "") for r in kv_rows(section, "PROPERTY")}
    remote = (
        " 원격 SYSDBA 접속도 허용되어 있습니다(REMOTE_SYSDBA_ENABLE=1)."
        if props.get("REMOTE_SYSDBA_ENABLE") == "1"
        else ""
    )
    opened = [r for r in rows if r.get("STATUS") == "OPEN"]
    return vulnerable(
        f"기본 관리자 계정({names(opened, 'DEFAULT_USER') or 'SYS'})의 초기 비밀번호(MANAGER) "
        f"변경 여부는 메타 테이블로 확인할 수 없습니다.{remote} 담당자 확인이 필요합니다 {MANUAL}"
    )


def d02(section: Section, _: ParsedLog) -> Judgement:
    users = [r for r in kv_rows(section, "USER") if r.get("STATUS") == "OPEN"]
    if not users:
        return vulnerable(f"계정 목록을 확인하지 못했습니다 {MANUAL}")
    normal = [u for u in users if u.get("SYSTEM") != "Y"]
    tests = flag_test_named(normal, "USER", _TEST_NAME)
    if tests:
        return vulnerable(f"불필요한 테스트·임시 계정이 열려 있습니다: {names(tests, 'USER')}")
    if names_unjudgeable(normal, "USER"):
        return vulnerable(
            f"계정 {len(normal)}개의 이름이 비식별화되어 테스트·임시 계정 여부를 판단할 수 "
            f"없습니다 {MANUAL}"
        )
    return good(f"열린 계정 {len(users)}개 중 테스트·임시 계정이 없습니다(용도는 담당자 확인)")


def d03(section: Section, _: ParsedLog) -> Judgement:
    users = _policy_users(section, "비밀번호 정책")
    if isinstance(users, Judgement):
        return users
    problems = []
    for u in users:
        name = u.get("USER", "")
        if _limit_off(u):
            problems.append(f"{name}: 비밀번호 정책 미적용")
            continue
        life = _number(u.get("LIFE_TIME"))
        if not life or life > MAX_PASSWORD_DAYS:
            problems.append(f"{name}: 사용 기간 {'무제한' if not life else f'{life}일'}")
        if u.get("VERIFY", "NULL") in NO_VERIFY:
            problems.append(f"{name}: 복잡도 검증 함수 없음")
    if problems:
        return vulnerable(
            f"비밀번호 사용 기간({MAX_PASSWORD_DAYS}일 이하)·복잡도 정책 미흡: "
            + "; ".join(problems[:6])
            + (f" 외 {len(problems) - 6}건" if len(problems) > 6 else "")
        )
    return good(
        f"열린 일반 계정 {len(users)}개 모두 사용 기간 {MAX_PASSWORD_DAYS}일 이하·"
        "복잡도 검증 함수 적용"
    )


def d04(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    if grants:
        detail = ", ".join(f"{g.get('GRANTEE')}({g.get('PRIV', '')})" for g in grants[:6])
        return vulnerable(
            f"SYS 외의 계정·역할에 관리자급 시스템 권한(ANY·사용자 관리 등)이 있습니다: {detail}"
        )
    return good("관리자급 시스템 권한이 SYS 에만 있습니다")


def d05(section: Section, _: ParsedLog) -> Judgement:
    users = _policy_users(section, "재사용 제한")
    if isinstance(users, Judgement):
        return users
    unset = [
        u
        for u in users
        if _limit_off(u) or not (_number(u.get("REUSE_TIME")) or _number(u.get("REUSE_MAX")))
    ]
    if unset:
        return vulnerable(
            "PASSWORD_REUSE_TIME·PASSWORD_REUSE_MAX 가 설정되지 않은(또는 정책 미적용) 계정: "
            f"{names(unset, 'USER')}"
        )
    return good(f"열린 일반 계정 {len(users)}개 모두 비밀번호 재사용 제한이 설정되어 있습니다")


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"사용 중인 일반 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 "
        f"자동으로 판단할 수 없습니다 {MANUAL}"
    )


def d08(section: Section, log: ParsedLog) -> Judgement:
    version = _version(section, log)
    label = f" {version[0]}.{version[1]}" if version else ""
    return vulnerable(
        f"Altibase{label} 의 비밀번호 저장 해시 알고리즘은 메타 테이블로 확인할 수 없습니다. "
        f"제조사 기술지원으로 SHA-256 이상인지 확인하세요 {MANUAL}"
    )


def d09(section: Section, _: ParsedLog) -> Judgement:
    users = _policy_users(section, "로그인 실패 잠금")
    if isinstance(users, Judgement):
        return users
    unset = [u for u in users if _limit_off(u) or not _number(u.get("FAILED_LOGIN_ATTEMPTS"))]
    if unset:
        return vulnerable(
            "로그인 실패 횟수 제한(FAILED_LOGIN_ATTEMPTS)이 없거나 정책 미적용인 계정: "
            f"{names(unset, 'USER')}"
        )
    values = sorted({u.get("FAILED_LOGIN_ATTEMPTS", "") for u in users}, key=int)
    return good(f"로그인 실패 시 잠금 설정({', '.join(values)}회)")


# --- 2. 접근 관리 ------------------------------------------------------------------------------


def _acl(entry: str) -> tuple[str, str, str]:
    parts = [p.strip() for p in entry.split(",")]
    parts += [""] * (3 - len(parts))
    return parts[0].upper(), parts[1], parts[2]


def d10(section: Section, _: ParsedLog) -> Judgement:
    text = section.text()
    if "PROPERTIES_FILE=NOT_FOUND" in text:
        return vulnerable(
            f"altibase.properties 를 읽지 못해 접속 IP 제한을 확인하지 못했습니다 {MANUAL}"
        )
    if "ACCESS_LIST_FILE_READ=FAIL" in text:
        return vulnerable(f"ACCESS_LIST_FILE 이 지정되었으나 파일 내용을 읽지 못했습니다 {MANUAL}")
    # ACCESS_LIST_FILE 을 쓰면 ACCESS_LIST 대신 파일 목록이 적용된다
    key = "ACCESS_LIST_ENTRY" if kv_rows(section, "ACCESS_LIST_FILE") else "ACCESS_LIST"
    entries = [_acl(line.split("=", 1)[1]) for line in section.lines if line.startswith(f"{key}=")]
    if not entries:
        return vulnerable(
            "ACCESS_LIST(접속 허용·차단 IP 목록)가 설정되지 않았습니다 — 방화벽 등 다른 수단으로 "
            "제한하면 근거와 함께 판정 변경"
        )
    permits = [e for e in entries if e[0] == "PERMIT"]
    deny_all = any(e[0] == "DENY" and e[2] in (ANY_MASK, "0") for e in entries)
    if permits and deny_all:
        shown = ", ".join(f"{e[1]}/{e[2]}" for e in permits[:6])
        more = f" 외 {len(permits) - 6}개" if len(permits) > 6 else ""
        return good(f"ACCESS_LIST 로 허용 IP 만 접속하고 나머지는 차단합니다: {shown}{more}")
    if permits:
        return vulnerable(
            "ACCESS_LIST 에 허용(permit) 규칙만 있고 전체 차단(deny, 0.0.0.0, 0.0.0.0)이 없어 "
            "목록에 없는 IP 도 접속할 수 있습니다"
        )
    return vulnerable(
        f"ACCESS_LIST 에 차단(deny) 규칙 {len(entries)}개만 있어 그 밖의 IP 는 모두 접속할 수 "
        "있습니다(허용 IP 목록 방식 권장)"
    )


def d11(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    if grants:
        detail = ", ".join(f"{g.get('GRANTEE')}({g.get('PRIV', '')})" for g in grants[:6])
        return vulnerable(f"일반 계정·역할에 전체 테이블 조회 권한이 있습니다: {detail}")
    return good(
        "SYS 외에 SELECT ANY TABLE 권한이 없습니다(메타 테이블 조회는 제품 기본 동작으로 "
        "모든 계정에 허용)"
    )


# --- 3. 옵션 관리 ------------------------------------------------------------------------------


def d17(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "FILE_PERM")
    if not rows:
        return vulnerable(
            "감사 로그 디렉터리(AUDIT_LOG_DIR)를 찾지 못해 접근 권한을 확인하지 못했습니다 "
            f"{MANUAL}"
        )
    perm = rows[0].get("FILE_PERM", "")
    if len(perm) >= 10 and (perm[5] == "w" or perm[7] != "-" or perm[8] != "-"):
        return vulnerable(
            f"감사 로그 디렉터리에 그룹 쓰기 또는 기타 사용자 접근 권한이 있습니다({perm})"
        )
    return good(f"감사 로그 디렉터리 접근이 설치 계정·그룹으로 제한되어 있습니다({perm})")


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
        return good("시스템 계정 외에 객체를 소유한 계정이 없습니다")
    return vulnerable(
        f"시스템 계정이 아닌 객체 소유자 {len(owners)}개({names(owners, 'OWNER')}) — 인가된 업무 "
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
    version = _version(section, log)
    if version is None:
        return vulnerable(f"Altibase 버전을 확인하지 못했습니다 {MANUAL}")
    rows = kv_rows(section, "PRODUCT_VERSION")
    full = rows[0].get("PRODUCT_VERSION") if rows else f"{version[0]}.{version[1]}"
    if version < SUPPORTED:
        return vulnerable(
            f"Altibase {full} 은 현재 지원 버전이 아닙니다(7.1 이상으로 업그레이드 권장)"
        )
    return vulnerable(
        f"Altibase {full} — 최신 패치 적용 여부는 공개 목록이 없어 제조사 기술지원으로 "
        f"확인해야 합니다 {MANUAL}"
    )


def d26(section: Section, _: ParsedLog) -> Judgement:
    started = kv_rows(section, "AUDIT_STARTED")
    if not started:
        return vulnerable(f"감사 설정을 확인하지 못했습니다 {MANUAL}")
    if started[0].get("AUDIT_STARTED") != "1":
        return vulnerable("감사(AUDIT)가 시작되지 않았습니다(ALTER SYSTEM START AUDIT 필요)")
    count = _number(next(iter(kv_rows(section, "AUDIT_OPTIONS")), {}).get("AUDIT_OPTIONS"))
    if not count:
        return vulnerable("감사는 시작되었으나 감사 조건(AUDIT 문)이 설정되지 않았습니다")
    return good(f"감사 시작·감사 조건 {count}개 설정")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Altibase 점검 대상이 아닙니다")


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

ALTIBASE_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
