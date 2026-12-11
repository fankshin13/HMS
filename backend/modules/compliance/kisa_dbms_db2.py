"""KISA 2026 상세가이드 DBMS(D-01~D-26) Db2(LUW) 판정 규칙.

표준 스크립트 kisa_check_db2.sh(db2 CLP + get dbm/db cfg·db2audit·파일 권한·프로세스) 출력 기준.
Db2 는 DB 안에 비밀번호를 두지 않고 OS·LDAP 으로 인증한다.
- D-03·D-05·D-08·D-09(비밀번호 정책·해시·실패 잠금): 'OS 진단에서 판정'으로 해당없음
- D-01: Db2 자체 기본 계정이 없고 설치 OS 계정(인스턴스 소유·fenced·DAS)의 비밀번호는 수동 확인
- D-10: Db2 자체 접속 IP 제한 기능이 없어 원격 통신(DB2COMM)이 꺼져 있을 때만 양호
- D-11: PUBLIC 의 카탈로그(SYSCAT·SYSIBM·SYSSTAT) 조회 권한(RESTRICTIVE 로 만들지 않은 DB 기본값)
- D-18: PUBLIC 의 DB 권한(CONNECT 외 CREATETAB·BINDADD·IMPLICIT_SCHEMA 등)
- D-19: AUTHENTICATION·SRVCON_AUTH=CLIENT(클라이언트 인증 신뢰)는 원격 OS 인증 허용과 같다
- D-26: db2audit 시작 여부와 범주·감사 정책(SYSCAT.AUDITUSE)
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

SUPPORTED = (11, 5)  # 11.1 이하는 지원 종료
_TEST_NAME = re.compile(r"(^|[_.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def _cfg(section: Section) -> dict[str, str]:
    rows = kv_rows(section, "DBM_CFG") + kv_rows(section, "DB_CFG")
    return {r.get("DBM_CFG") or r.get("DB_CFG", ""): r.get("VALUE", "").upper() for r in rows}


def _version(section: Section, log: ParsedLog) -> tuple[str, tuple[int, int]] | None:
    candidates = [r.get("SERVICE_LEVEL", "") for r in kv_rows(section, "SERVICE_LEVEL")]
    candidates += [r.get("ENGINE_LEVEL", "") for r in kv_rows(section, "ENGINE_LEVEL")]
    candidates += log.info.get("DB_VERSION", [])
    for value in candidates:
        match = re.search(r"(\d+)\.(\d+)(?:\.\d+)*", value)
        if match:
            return match.group(0), (int(match.group(1)), int(match.group(2)))
    return None


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def d01(section: Section, _: ParsedLog) -> Judgement:
    accounts = kv_rows(section, "ACCOUNT")
    shown = ", ".join(f"{a.get('ACCOUNT')}({a.get('KIND', '')})" for a in accounts) or "확인 불가"
    return vulnerable(
        f"Db2 는 DB 자체 기본 계정이 없고 설치 OS 계정({shown})으로 인증합니다. 설치 시 정한 "
        f"비밀번호의 변경 여부는 OS 에서 확인해야 합니다 {MANUAL}"
    )


def d02(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    if not users:
        return vulnerable(f"권한을 가진 계정 목록을 확인하지 못했습니다 {MANUAL}")
    normal = [u for u in users if u.get("SYSTEM") != "Y"]
    tests = flag_test_named(normal, "USER", _TEST_NAME)
    if tests:
        return vulnerable(f"테스트·임시 계정에 DB 권한이 부여되어 있습니다: {names(tests, 'USER')}")
    if names_unjudgeable(normal, "USER"):
        return vulnerable(
            f"계정 {len(normal)}개의 이름이 비식별화되어 테스트·임시 계정 여부를 판단할 수 "
            f"없습니다 {MANUAL}"
        )
    return good(
        f"권한을 가진 계정 {len(users)}개 중 테스트·임시 계정이 없습니다(용도는 담당자 확인)"
    )


def d04(section: Section, _: ParsedLog) -> Judgement:
    grants = kv_rows(section, "GRANTEE")
    cfg = _cfg(section)
    group = cfg.get("SYSADM_GROUP") or "미지정"
    if grants:
        detail = ", ".join(
            f"{g.get('GRANTEE')}({g.get('AUTH', '').rstrip(',')})" for g in grants[:6]
        )
        return vulnerable(
            f"인스턴스 소유 계정 외에 DBADM·SECADM·ACCESSCTRL·DATAACCESS 권한이 있습니다: {detail} "
            f"(SYSADM 그룹 {group} 구성원도 담당자 확인)"
        )
    return good(
        f"관리 권한(DBADM·SECADM 등)이 인스턴스 소유 계정에만 있습니다(SYSADM 그룹 {group} "
        "구성원은 OS 에서 확인)"
    )


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"접속 권한이 있는 일반 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 "
        f"여부는 자동으로 판단할 수 없습니다 {MANUAL}"
    )


# --- 2. 접근 관리 ------------------------------------------------------------------------------


def d10(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "COMM_PROTOCOLS")
    comm = rows[0].get("COMM_PROTOCOLS", "").upper() if rows else ""
    if comm in ("", "NONE"):
        return good("원격 통신 프로토콜(DB2COMM)이 설정되지 않아 원격 접속을 받지 않습니다")
    port = _cfg(section).get("SVCENAME", "")
    return vulnerable(
        f"원격 접속 사용 중(DB2COMM={comm}{f', 서비스 {port}' if port else ''}) — Db2 에는 접속 IP "
        f"제한 기능이 없어 방화벽·DB 접근제어 솔루션의 허용 IP 설정을 확인해야 합니다 {MANUAL}"
    )


def d11(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "CATALOG_PUBLIC_SELECT")
    if not rows:
        return vulnerable(f"카탈로그 조회 권한을 확인하지 못했습니다 {MANUAL}")
    count = int(rows[0].get("CATALOG_PUBLIC_SELECT", "0") or 0)
    grants = kv_rows(section, "GRANTEE")
    restrict = _cfg(section).get("RESTRICT_ACCESS", "")
    problems = []
    if count:
        made = " — RESTRICTIVE 없이 만든 DB 의 기본값" if restrict == "NO" else ""
        problems.append(f"PUBLIC 이 카탈로그 뷰·테이블 {count}개를 조회할 수 있습니다{made}")
    if grants:
        problems.append(f"일반 계정의 카탈로그 조회 권한: {names(grants, 'GRANTEE')}")
    if problems:
        return vulnerable("; ".join(problems))
    return good("PUBLIC·일반 계정에 시스템 카탈로그 조회 권한이 없습니다")


# --- 3. 옵션 관리 ------------------------------------------------------------------------------


def d17(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "FILE_PERM")
    if not rows:
        return vulnerable(
            f"감사 로그 디렉터리를 찾지 못해 접근 권한을 확인하지 못했습니다 {MANUAL}"
        )
    loose = [
        r
        for r in rows
        if len(perm := r.get("FILE_PERM", "")) >= 10
        and (perm[5] == "w" or perm[7] != "-" or perm[8] != "-")
    ]
    if loose:
        shown = ", ".join(r.get("FILE_PERM", "") for r in loose)
        return vulnerable(
            f"감사 로그 디렉터리에 그룹 쓰기 또는 기타 사용자 접근 권한이 있습니다({shown})"
        )
    return good("감사 로그 디렉터리 접근이 인스턴스 소유 계정·그룹으로 제한되어 있습니다")


def d18(section: Section, _: ParsedLog) -> Judgement:
    auths = [r.get("PUBLIC_AUTH", "") for r in kv_rows(section, "PUBLIC_AUTH")]
    extra = [a for a in auths if a != "CONNECT"]
    if extra:
        return vulnerable(
            "PUBLIC 에 CONNECT 외 DB 권한이 부여되어 있습니다(REVOKE 권장): " + ", ".join(extra)
        )
    note = "CONNECT 만 부여" if auths else "부여된 DB 권한 없음"
    return good(f"PUBLIC 에 불필요한 DB 권한이 없습니다({note})")


def d19(section: Section, _: ParsedLog) -> Judgement:
    cfg = _cfg(section)
    auth = cfg.get("AUTHENTICATION", "")
    if not auth:
        return vulnerable(f"인증 방식(AUTHENTICATION)을 확인하지 못했습니다 {MANUAL}")
    srvcon = cfg.get("SRVCON_AUTH", "") or auth
    if "CLIENT" in (auth, srvcon):
        trust = cfg.get("TRUST_ALLCLNTS", "YES")
        return vulnerable(
            f"클라이언트 인증(AUTHENTICATION={auth}, SRVCON_AUTH={srvcon}, TRUST_ALLCLNTS={trust})"
            " — 서버가 비밀번호를 확인하지 않고 클라이언트 OS 인증을 믿습니다(SERVER_ENCRYPT 권장)"
        )
    return good(f"서버 측 인증을 사용합니다(AUTHENTICATION={auth})")


def d20(section: Section, _: ParsedLog) -> Judgement:
    owners = kv_rows(section, "OWNER")
    if not owners:
        return good("시스템 계정 외에 테이블을 소유한 계정이 없습니다")
    return vulnerable(
        f"인스턴스 소유 계정이 아닌 테이블 소유자 {len(owners)}개({names(owners, 'OWNER')}) — "
        f"인가된 "
        f"업무 스키마인지 확인이 필요합니다 {MANUAL}"
    )


def d21(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"일반 계정에 WITH GRANT OPTION 이 부여되어 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("일반 계정에 WITH GRANT OPTION 으로 부여된 테이블 권한이 없습니다")


# --- 4. 패치 관리 ------------------------------------------------------------------------------


def d25(section: Section, log: ParsedLog) -> Judgement:
    found = _version(section, log)
    if found is None:
        return vulnerable(f"Db2 버전을 확인하지 못했습니다 {MANUAL}")
    full, version = found
    if version < SUPPORTED:
        return vulnerable(f"Db2 {full} 은 지원 종료 버전입니다(11.5 이상으로 업그레이드 권장)")
    return vulnerable(
        f"Db2 {full} — 최신 Mod Pack·Fix Pack·보안 공지(Security Bulletin) 반영 여부는 IBM "
        f"Fix Central 에서 확인해야 합니다 {MANUAL}"
    )


def d26(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "AUDIT_ACTIVE")
    active = rows[0].get("AUDIT_ACTIVE", "UNKNOWN") if rows else "UNKNOWN"
    if active == "UNKNOWN":
        return vulnerable(f"감사 설정(db2audit describe)을 확인하지 못했습니다 {MANUAL}")
    if active != "TRUE":
        return vulnerable("감사 기능이 시작되지 않았습니다(db2audit start 필요)")
    categories = [
        r.get("AUDIT_CATEGORY", "")
        for r in kv_rows(section, "AUDIT_CATEGORY")
        if r.get("VALUE", "NONE") != "NONE"
    ]
    policies = kv_rows(section, "AUDIT_POLICIES")
    count = int(policies[0].get("AUDIT_POLICIES", "0") or 0) if policies else 0
    if not categories and not count:
        return vulnerable("감사는 시작되었으나 기록할 범주·감사 정책이 없습니다")
    detail = []
    if categories:
        detail.append(f"인스턴스 범주 {len(categories)}개")
    if count:
        detail.append(f"DB 감사 정책 {count}개")
    return good("감사 시작·" + "·".join(detail) + " 기록")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Db2 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "D-01": d01,
    "D-02": d02,
    "D-03": _not_applicable,
    "D-04": d04,
    "D-05": _not_applicable,
    "D-06": d06,
    "D-07": d07,
    "D-08": _not_applicable,
    "D-09": _not_applicable,
    "D-10": d10,
    "D-11": d11,
    "D-12": _not_applicable,
    "D-13": _not_applicable,
    "D-14": d14,
    "D-15": _not_applicable,
    "D-16": _not_applicable,
    "D-17": d17,
    "D-18": d18,
    "D-19": d19,
    "D-20": d20,
    "D-21": d21,
    "D-22": _not_applicable,
    "D-23": _not_applicable,
    "D-24": _not_applicable,
    "D-25": d25,
    "D-26": d26,
}

DB2_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
