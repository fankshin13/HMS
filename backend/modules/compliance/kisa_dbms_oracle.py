"""KISA 2026 상세가이드 DBMS(D-01~D-26) Oracle 판정 규칙.

표준 스크립트 kisa_check_oracle.sql 출력 기준. 줄은 'KEY=값 KEY=값' 형식(값에 공백 없음).
- 제품에 해당하지 않는 항목(MSSQL 전용 등)은 '해당없음'.
- 기관 정책 판단이 필요한 항목(D-06 공용 계정, D-20 객체 소유자)은 근거 목록과 함께
  '취약(수동 확인 필요)'으로
  두고, 담당자가 확인 후 판정 변경(사유 기록)으로 확정한다.
- 조회 오류(ORA-·SP2-)나 OS 확인 불가는 숨기지 않고 '취약(수동 확인 필요)'으로 둔다.
"""

import re
from collections.abc import Callable
from datetime import date

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows, names, query_error
from modules.parser.log_parser import ParsedLog, Section

MAX_PASSWORD_DAYS = 90
INACTIVE_DAYS = 90
SAMPLE_ACCOUNTS = {
    "SCOTT",
    "ADAMS",
    "BLAKE",
    "CLARK",
    "JONES",
    "HR",
    "OE",
    "SH",
    "PM",
    "IX",
    "BI",
    "OUTLN",
    "DEMO",
    "TEST",
    "TESTUSER",
}
ALLOWED_DBA = {"SYS", "SYSTEM"}


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def _profiles(section: Section) -> dict[str, dict[str, str]]:
    """프로파일별 자원 한도. LIMIT=DEFAULT 는 DEFAULT 프로파일 값으로 바꾼다."""
    table: dict[str, dict[str, str]] = {}
    for row in kv_rows(section, "PROFILE"):
        table.setdefault(row.get("PROFILE", ""), {})[row.get("RESOURCE", "")] = row.get(
            "LIMIT", ""
        ).upper()
    default = table.get("DEFAULT", {})
    for limits in table.values():
        for resource, value in list(limits.items()):
            if value == "DEFAULT":
                limits[resource] = default.get(resource, "UNLIMITED")
    return table


def _db_major(log: ParsedLog) -> tuple[int, int] | None:
    for value in log.info.get("DB_VERSION", []):
        match = re.match(r"(\d+)\.(\d+)", value)
        if match:
            return int(match.group(1)), int(match.group(2))
    return None


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def d01(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "DEFPWD_USER")
    opened = [r for r in rows if r.get("STATUS") == "OPEN"]
    if opened:
        return vulnerable(
            f"초기 비밀번호 그대로인 기본 계정이 열려 있습니다: {names(opened, 'DEFPWD_USER')}"
        )
    if rows:
        return good(f"초기 비밀번호 계정 {len(rows)}개는 모두 잠금 상태입니다")
    return good("초기 비밀번호를 그대로 쓰는 기본 계정이 없습니다")


def d02(section: Section, _: ParsedLog) -> Judgement:
    users = [r for r in kv_rows(section, "USER") if r.get("STATUS") == "OPEN"]
    if not users:
        return vulnerable(f"계정 목록을 확인하지 못했습니다 {MANUAL}")
    sample = [u for u in users if u.get("USER", "").upper() in SAMPLE_ACCOUNTS]
    maintained = [
        u
        for u in users
        if u.get("MAINTAINED") == "Y" and u.get("USER") not in ALLOWED_DBA | {"DBSNMP"}
    ]
    if sample or maintained:
        found = sample + maintained
        return vulnerable(f"사용하지 않는 기본·샘플 계정이 열려 있습니다: {names(found, 'USER')}")
    idle = [u for u in users if u.get("MAINTAINED") == "N" and u.get("LAST_LOGIN") == "NONE"]
    if idle:
        return vulnerable(
            f"로그인 기록이 없는 계정이 열려 있습니다(불필요 계정 여부 확인): {names(idle, 'USER')}"
        )
    return good(f"열린 계정 {len(users)}개 중 기본·샘플·미사용 계정이 없습니다")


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
        if verify in ("NULL", "", "UNLIMITED"):
            problems.append(f"{name}: 복잡도 검증 함수 없음")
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
    grants = [
        r
        for r in kv_rows(section, "GRANTEE")
        if r.get("ROLE") == "DBA"
        and r.get("MAINTAINED") != "Y"
        and r.get("GRANTEE") not in ALLOWED_DBA
    ]
    pwfile = [
        r
        for r in kv_rows(section, "PWFILE_USER")
        if r.get("PWFILE_USER") not in ALLOWED_DBA and r.get("SYSDBA") == "TRUE"
    ]
    found = [{"N": r.get("GRANTEE", "")} for r in grants] + [
        {"N": f"{r.get('PWFILE_USER', '')}(SYSDBA)"} for r in pwfile
    ]
    if found:
        return vulnerable(
            f"SYS·SYSTEM 외 계정에 관리자 권한이 있습니다(필요 여부 확인): {names(found, 'N')}"
        )
    return good("DBA·SYSDBA 권한이 SYS·SYSTEM 에만 부여되어 있습니다")


def d05(section: Section, _: ParsedLog) -> Judgement:
    profiles = _profiles(section)
    if not profiles:
        return vulnerable(f"비밀번호 재사용 정책을 확인하지 못했습니다 {MANUAL}")
    unset = [
        name
        for name, limits in sorted(profiles.items())
        if limits.get("PASSWORD_REUSE_TIME", "UNLIMITED") in ("UNLIMITED", "NULL")
        and limits.get("PASSWORD_REUSE_MAX", "UNLIMITED") in ("UNLIMITED", "NULL")
    ]
    if unset:
        return vulnerable(
            "PASSWORD_REUSE_TIME·PASSWORD_REUSE_MAX 가 모두 설정되지 않은 프로파일: "
            + ", ".join(unset)
        )
    return good("모든 프로파일에 비밀번호 재사용 제한이 설정되어 있습니다")


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"사용 중인 일반 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 "
        f"자동으로 판단할 수 없습니다 {MANUAL}"
    )


def d07(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "PROCESS_USER")
    if not rows:
        return vulnerable(f"DB·리스너 프로세스의 구동 계정을 확인하지 못했습니다 {MANUAL}")
    roots = [r for r in rows if r.get("PROCESS_USER") == "root"]
    if roots:
        return vulnerable(f"root 계정으로 구동 중인 프로세스가 있습니다: {names(roots, 'CMD')}")
    return good(f"DB·리스너가 root 가 아닌 계정({names(rows, 'PROCESS_USER')})으로 구동됩니다")


def d08(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    if not users:
        return good("비밀번호 인증을 쓰는 열린 계정이 없습니다")
    weak = [u for u in users if re.search(r"(^|_)(10G|11G)(_|$)", u.get("VERSIONS", ""))]
    if weak:
        return vulnerable(
            f"SHA-256 미만 해시(10G MD5·11G SHA-1)가 남아 있는 계정: {names(weak, 'USER')}"
        )
    return good("모든 계정 비밀번호가 12C(SHA-512) 해시만 사용합니다")


def d09(section: Section, _: ParsedLog) -> Judgement:
    profiles = _profiles(section)
    if not profiles:
        return vulnerable(f"로그인 실패 잠금 정책을 확인하지 못했습니다 {MANUAL}")
    unset = [
        f"{name}({limits.get('FAILED_LOGIN_ATTEMPTS', '없음')})"
        for name, limits in sorted(profiles.items())
        if not limits.get("FAILED_LOGIN_ATTEMPTS", "").isdigit()
    ]
    if unset:
        return vulnerable("로그인 실패 횟수 제한이 없는 프로파일: " + ", ".join(unset))
    values = sorted({limits["FAILED_LOGIN_ATTEMPTS"] for limits in profiles.values()})
    return good(f"로그인 실패 시 잠금 설정({', '.join(values)}회)")


# --- 2. 접근 관리 ------------------------------------------------------------------------------


def d10(section: Section, _: ParsedLog) -> Judgement:
    text = section.text().upper()
    if "SQLNET_FILE=NOT_FOUND" in text:
        return vulnerable(
            "sqlnet.ora 가 없어 접속 IP 제한을 확인하지 못했습니다"
            f"(방화벽 등으로 제한하면 근거와 함께 "
            f"판정 변경) {MANUAL}"
        )
    checking = re.search(r"TCP\.VALIDNODE_CHECKING\s*=\s*YES", text)
    invited = re.search(r"TCP\.INVITED_NODES\s*=", text)
    if checking and invited:
        return good(
            "sqlnet.ora 에 TCP.VALIDNODE_CHECKING=YES 와 허용 IP(TCP.INVITED_NODES)가 "
            "설정되어 있습니다"
        )
    return vulnerable(
        "sqlnet.ora 에 접속 IP 제한(TCP.VALIDNODE_CHECKING=YES, TCP.INVITED_NODES)이 없습니다"
        "(방화벽 등 다른 수단으로 제한하면 근거와 함께 판정 변경)"
    )


def d11(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    if grants:
        detail = ", ".join(
            f"{g.get('GRANTEE')}({g.get('PRIV') or g.get('OBJECT', '')})" for g in grants[:6]
        )
        return vulnerable(f"일반 계정·역할에 시스템 테이블 조회 권한이 있습니다: {detail}")
    return good("Oracle 관리 계정·역할 외에는 시스템 테이블·딕셔너리 조회 권한이 없습니다")


def d12(section: Section, log: ParsedLog) -> Judgement:
    major = _db_major(log)
    if major is not None and major >= (12, 2):
        return na(
            f"Oracle {major[0]}.{major[1]}: 12c R2 이후 리스너 비밀번호를 지원하지 않아 해당없음"
        )
    if any(line.startswith("LISTENER: ") for line in section.lines):
        return good("listener.ora 에 리스너 비밀번호(PASSWORDS_)가 설정되어 있습니다")
    return vulnerable("리스너 비밀번호(PASSWORDS_)가 설정되어 있지 않습니다")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Oracle 점검 대상이 아닙니다")


def _writable_by_others(perm: str) -> bool:
    # -rw-r----- 형식: 그룹(5번째)·기타(8번째) 쓰기 권한
    return len(perm) >= 9 and (perm[5] == "w" or perm[8] == "w")


def d14(section: Section, _: ParsedLog) -> Judgement:
    files = kv_rows(section, "FILE_PERM")
    if not files:
        return vulnerable(
            f"주요 파일 권한을 확인하지 못했습니다(DB 서버에서 실행했는지 확인) {MANUAL}"
        )
    loose = [f for f in files if _writable_by_others(f.get("FILE_PERM", ""))]
    pw_readable = [
        f
        for f in files
        if "orapw" in f.get("PATH", "")
        and len(f.get("FILE_PERM", "")) >= 9
        and f["FILE_PERM"][7] == "r"
    ]
    if loose or pw_readable:
        found = [
            {"P": f.get("PATH", "").rsplit("/", 1)[-1] + " " + f.get("FILE_PERM", "")}
            for f in loose + pw_readable
        ]
        return vulnerable(
            f"일반 사용자가 수정(비밀번호 파일은 읽기)할 수 있는 파일: {names(found, 'P')}"
        )
    return good(f"주요 파일 {len(files)}개 모두 일반 사용자 수정 권한이 없습니다")


def d15(section: Section, _: ParsedLog) -> Judgement:
    text = section.text().upper()
    if "LISTENER_FILE=NOT_FOUND" in text:
        return vulnerable(f"listener.ora 를 확인하지 못했습니다 {MANUAL}")
    restricted = re.search(r"ADMIN_RESTRICTIONS_\S+\s*=\s*ON", text)
    loose = [
        f
        for f in kv_rows(section, "FILE_PERM") + kv_rows(section, "LOG_DIR_PERM")
        if _writable_by_others(f.get("FILE_PERM") or f.get("LOG_DIR_PERM", ""))
    ]
    problems = []
    if not restricted:
        problems.append("ADMIN_RESTRICTIONS_<리스너>=ON 미설정")
    if loose:
        problems.append(f"일반 사용자 쓰기 가능: {names(loose, 'PATH')}")
    if problems:
        return vulnerable("리스너 설정·로그 보호 미흡: " + "; ".join(problems))
    return good("리스너 파라미터 변경 제한(ADMIN_RESTRICTIONS=ON)과 설정·로그 권한이 적절합니다")


# --- 3. 옵션 관리 ------------------------------------------------------------------------------


def d17(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"일반 계정·역할이 감사 테이블에 접근할 수 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("감사 테이블 접근 권한이 Oracle 관리 계정·역할에만 있습니다")


def d18(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "PUBLIC_ROLE")
    if rows:
        return vulnerable(f"PUBLIC 에 역할이 부여되어 있습니다: {names(rows, 'PUBLIC_ROLE')}")
    return good("PUBLIC 에 부여된 역할이 없습니다")


def d19(section: Section, _: ParsedLog) -> Judgement:
    params = {r.get("PARAM", ""): r.get("VALUE", "") for r in kv_rows(section, "PARAM")}
    on = [name for name, value in sorted(params.items()) if value == "TRUE"]
    if on:
        return vulnerable("TRUE 로 설정된 파라미터: " + ", ".join(on))
    return good("OS_ROLES·REMOTE_OS_AUTHENT·REMOTE_OS_ROLES 가 FALSE 입니다")


def d20(section: Section, _: ParsedLog) -> Judgement:
    owners = kv_rows(section, "OWNER")
    if not owners:
        return good("Oracle 관리 계정 외에 객체를 소유한 계정이 없습니다")
    return vulnerable(
        f"Oracle 관리 계정이 아닌 객체 소유자 {len(owners)}개({names(owners, 'OWNER')}) — 인가된 "
        f"업무 스키마인지 확인이 필요합니다 {MANUAL}"
    )


def d21(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"역할이 아닌 계정에 GRANT OPTION 이 직접 부여되어 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("GRANT OPTION 이 계정에 직접 부여되지 않았습니다(역할을 통해서만 부여)")


def d22(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "PARAM")
    value = rows[0].get("VALUE", "") if rows else ""
    if value == "TRUE":
        return good("RESOURCE_LIMIT 이 TRUE 입니다")
    return vulnerable(f"RESOURCE_LIMIT 이 TRUE 가 아닙니다({value or '확인 불가'})")


# --- 4. 패치 관리 ------------------------------------------------------------------------------

SUPPORTED_MAJOR = 19  # 19c(장기 지원) 이상
PATCH_MAX_AGE_DAYS = 200  # 분기별 Release Update 2회 이상 밀리면 취약


def d25(section: Section, log: ParsedLog) -> Judgement:
    major = _db_major(log)
    if major is None:
        return vulnerable(f"DB 버전을 확인하지 못했습니다 {MANUAL}")
    if major[0] < SUPPORTED_MAJOR:
        return vulnerable(
            f"Oracle {major[0]}.{major[1]} 은 지원 종료(또는 종료 예정) 버전입니다(19c 이상 권장)"
        )
    patches = kv_rows(section, "PATCH")
    applied = [p for p in patches if p.get("STATUS") == "SUCCESS"]
    if not applied:
        return vulnerable("적용된 Release Update 기록이 없습니다(dba_registry_sqlpatch)")
    latest = max(date.fromisoformat(p["PATCH"]) for p in applied)
    collected = log.info.get("DATE", [])
    today = date.fromisoformat(collected[0]) if collected else date.today()
    age = (today - latest).days
    if age > PATCH_MAX_AGE_DAYS:
        return vulnerable(
            f"마지막 패치 적용이 {latest}({age}일 전)입니다 — "
            "분기별 Release Update 적용이 밀려 있습니다"
        )
    return good(f"Oracle {major[0]}.{major[1]}, 최근 패치 {latest} 적용({age}일 전)")


def d26(section: Section, _: ParsedLog) -> Judgement:
    text = section.text().upper()
    policies = kv_rows(section, "ENABLED_POLICY")
    trail = re.search(r"PARAM=AUDIT_TRAIL VALUE=(\S+)", text)
    trail_on = bool(trail and trail.group(1) not in ("NONE", "FALSE"))
    if policies or trail_on:
        detail = []
        if policies:
            detail.append(
                f"통합 감사 정책 {len(policies)}개({names(policies, 'ENABLED_POLICY', 4)})"
            )
        if trail_on and trail:
            detail.append(f"AUDIT_TRAIL={trail.group(1)}")
        return good("감사 기록 설정 적용: " + ", ".join(detail))
    return vulnerable("통합 감사 정책과 AUDIT_TRAIL 이 모두 꺼져 있습니다")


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
    "D-12": d12,
    "D-13": _not_applicable,
    "D-14": d14,
    "D-15": d15,
    "D-16": _not_applicable,
    "D-17": d17,
    "D-18": d18,
    "D-19": d19,
    "D-20": d20,
    "D-21": d21,
    "D-22": d22,
    "D-23": _not_applicable,
    "D-24": _not_applicable,
    "D-25": d25,
    "D-26": d26,
}

ORACLE_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
