"""KISA 2026 상세가이드 DBMS(D-01~D-26) MSSQL 판정 규칙.

표준 스크립트 kisa_check_mssql.sql(sqlcmd) 출력 기준. 줄은 'KEY=값 KEY=값' 형식.
- 가이드 점검 대상에 MSSQL 이 없는 항목은 '해당없음'.
- kisa_check_mssql.ps1(권장)로 실행하면 Windows 방화벽(D-10)·ODBC 데이터 원본(D-13)을 함께 모아
  자동 판정한다. .sql 만 실행한 결과와 공용 계정(D-06)은 '취약(수동 확인 필요)'으로 두고
  담당자가 판정 변경으로 확정한다.
"""

import re
from collections.abc import Callable
from datetime import date

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import (
    MANUAL,
    flag_test_named,
    kv_rows,
    names,
    names_unjudgeable,
    query_error,
)
from modules.parser.log_parser import ParsedLog, Section

DEFAULT_ADMINS = {"sa"}
SUPPORTED_MAJOR = 13  # SQL Server 2016 이상(2019 권장)
PATCH_MAX_AGE_DAYS = 200
_TEST_NAME = re.compile(r"(^|[_\\.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)


def _major(log: ParsedLog) -> int | None:
    for value in log.info.get("DB_VERSION", []):
        match = re.match(r"(\d+)\.", value)
        if match:
            return int(match.group(1))
    return None


def _sa(section: Section) -> dict[str, str] | None:
    rows = kv_rows(section, "SA_LOGIN")
    return rows[0] if rows else None


def _guarded(
    judge: Callable[[Section, ParsedLog], Judgement],
) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        return query_error(section) or judge(section, log)

    return wrapper


def d01(section: Section, _: ParsedLog) -> Judgement:
    sa = _sa(section)
    if sa is None:
        return vulnerable(f"sa(기본 관리자) 계정을 확인하지 못했습니다 {MANUAL}")
    if sa.get("DISABLED") == "1":
        return good(f"기본 관리자 계정({sa.get('SA_LOGIN')})이 비활성화되어 있습니다")
    if sa.get("BLANK_PASSWORD") == "1":
        return vulnerable("sa 계정이 활성화되어 있고 비밀번호가 비어 있습니다")
    if sa.get("POLICY") != "1":
        return vulnerable("sa 계정이 활성화되어 있고 비밀번호 정책(CHECK_POLICY)이 꺼져 있습니다")
    return good("sa 계정에 비밀번호가 설정되어 있고 비밀번호 정책이 적용되어 있습니다")


def d02(section: Section, _: ParsedLog) -> Judgement:
    logins = [r for r in kv_rows(section, "LOGIN") if r.get("DISABLED") == "0"]
    if not logins:
        return vulnerable(f"로그인 목록을 확인하지 못했습니다 {MANUAL}")
    suspicious = flag_test_named(logins, "LOGIN", _TEST_NAME)
    if suspicious:
        return vulnerable(
            f"테스트·임시로 보이는 로그인이 활성화되어 있습니다: {names(suspicious, 'LOGIN')}"
        )
    if names_unjudgeable(logins, "LOGIN"):
        # 업로드 전 비식별화로 이름이 가려지면 이름 기준 판단을 할 수 없다
        return vulnerable(
            f"활성 로그인 {len(logins)}개의 이름이 비식별화되어 테스트·임시 계정 여부를 "
            f"판단할 수 없습니다 {MANUAL}"
        )
    return good(f"활성 로그인 {len(logins)}개 중 테스트·임시 로그인이 없습니다(용도는 담당자 확인)")


def d03(section: Section, _: ParsedLog) -> Judgement:
    logins = kv_rows(section, "LOGIN")
    weak = [r for r in logins if r.get("POLICY") != "1" or r.get("EXPIRATION") != "1"]
    if weak:
        return vulnerable(f"비밀번호 정책·만료가 적용되지 않은 SQL 로그인: {names(weak, 'LOGIN')}")
    return good(f"활성 SQL 로그인 {len(logins)}개 모두 비밀번호 정책·만료가 적용되어 있습니다")


def d04(section: Section, _: ParsedLog) -> Judgement:
    members = [r for r in kv_rows(section, "SYSADMIN") if r.get("DISABLED") == "0"]
    extra = [
        r
        for r in members
        if r.get("SYSADMIN") not in DEFAULT_ADMINS
        and not r.get("SYSADMIN", "").upper().startswith(("NT_SERVICE\\", "NT_AUTHORITY\\"))
    ]
    if extra:
        return vulnerable(f"sysadmin 권한 보유 로그인(필요 여부 확인): {names(extra, 'SYSADMIN')}")
    return good("sysadmin 권한이 기본 관리자·서비스 계정에만 있습니다")


def d06(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "USER")
    return vulnerable(
        f"사용 중인 로그인 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 "
        f"자동으로 판단할 수 없습니다 {MANUAL}"
    )


def d08(_section: Section, log: ParsedLog) -> Judgement:
    major = _major(log)
    if major is None:
        return vulnerable(f"제품 버전을 확인하지 못했습니다 {MANUAL}")
    if major >= 11:
        return good("SQL Server 2012 이상: 로그인 비밀번호는 SHA-512(솔트) 해시로 저장됩니다")
    return vulnerable("SQL Server 2008 R2 이하: SHA-1 해시를 사용합니다")


def _os_collected(section: Section, *prefixes: str) -> bool:
    """kisa_check_mssql.ps1 로 실행해 Windows 설정을 함께 모았는지."""
    return any(line.startswith(prefixes) for line in section.lines)


def _rule_label(rule: dict[str, str]) -> str:
    return rule.get("NAME") or f"규칙 {rule.get('FW_RULE', '?')}"


def d10(section: Section, _: ParsedLog) -> Judgement:
    clients = kv_rows(section, "CLIENT_IP")
    seen = f" 최근 접속 IP: {names(clients, 'CLIENT_IP')}" if clients else ""
    if not _os_collected(section, "SQL_TCP=", "FW_PROFILE=", "FW_ERROR="):
        return vulnerable(
            "DB 접속 허용 IP 는 Windows 방화벽(인바운드 1433 규칙의 원격 IP 범위)에서 확인해야 "
            f"합니다(kisa_check_mssql.ps1 로 실행하면 자동 판정).{seen} {MANUAL}"
        )
    tcp = next(iter(kv_rows(section, "SQL_TCP")), {})
    if tcp.get("SQL_TCP") == "0":
        return good("SQL Server 의 TCP/IP 프로토콜이 꺼져 있어 원격에서 접속할 수 없습니다")
    ports = tcp.get("PORTS") or "1433"
    errors = kv_rows(section, "FW_ERROR")
    profiles = kv_rows(section, "FW_PROFILE")
    if errors or not profiles:
        return vulnerable(f"Windows 방화벽 설정을 읽지 못했습니다.{seen} {MANUAL}")
    off = [p for p in profiles if p.get("ENABLED") != "1"]
    allow_all = [
        p for p in profiles if p.get("ENABLED") == "1" and p.get("DEFAULT_INBOUND") == "Allow"
    ]
    rules = kv_rows(section, "FW_RULE")
    any_ip = [r for r in rules if r.get("REMOTE", "Any").lower() in ("any", "*", "")]
    problems = []
    if off:
        problems.append(f"방화벽이 꺼진 프로필: {names(off, 'FW_PROFILE')}")
    if allow_all:
        problems.append(f"기본 인바운드가 '허용'인 프로필: {names(allow_all, 'FW_PROFILE')}")
    if any_ip:
        labels = ", ".join(_rule_label(r) for r in any_ip[:5])
        problems.append(f"SQL 포트({ports})를 모든 IP 에 여는 인바운드 규칙: {labels}")
    if problems:
        note = (
            " — 네트워크 방화벽 등 다른 수단으로 접속 IP 를 제한한다면 증빙 후 판정 변경"
            if off or allow_all
            else ""
        )
        return vulnerable("; ".join(problems) + note + "." + seen)
    if rules:
        remotes = sorted({ip for r in rules for ip in r.get("REMOTE", "").split(",") if ip})
        shown = ", ".join(remotes[:6]) + (f" 외 {len(remotes) - 6}개" if len(remotes) > 6 else "")
        return good(
            f"SQL 포트({ports}) 허용 규칙 {len(rules)}개가 모두 원격 IP 를 제한합니다: {shown}"
        )
    return good(f"방화벽이 켜져 있고 SQL 포트({ports})를 여는 인바운드 허용 규칙이 없습니다")


def d11(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        detail = ", ".join(
            f"{r.get('GRANTEE')}({r.get('OBJECT') or r.get('PRIV', '')})" for r in rows[:6]
        )
        return vulnerable(f"sysadmin 외 계정에 시스템 객체·서버 정보 권한이 있습니다: {detail}")
    return good("시스템 객체·서버 수준 민감 권한이 sysadmin·기본 계정에만 있습니다")


# 파일형 드라이버(Access·Excel·텍스트·dBASE 등)는 DB 서버에서 쓸 일이 거의 없는 샘플성 원본이다
_FILE_DRIVER = re.compile(r"access|excel|text|dbase|foxpro|paradox|\*\.(mdb|xls|txt|csv|dbf)", re.I)


def d13(section: Section, _log: ParsedLog) -> Judgement:
    if not _os_collected(section, "ODBC_CHECKED="):
        return vulnerable(
            "ODBC/OLE-DB 데이터 소스는 Windows [ODBC 데이터 원본 관리자](odbcad32)의 "
            "시스템 DSN 에서 불필요한 항목이 없는지 확인해야 합니다"
            f"(kisa_check_mssql.ps1 로 실행하면 자동 수집) {MANUAL}"
        )
    dsns = kv_rows(section, "DSN")
    if not dsns:
        return good("등록된 시스템 ODBC 데이터 원본(DSN)이 없습니다")
    file_based = [d for d in dsns if _FILE_DRIVER.search(d.get("DRIVER", ""))]
    if file_based:
        return vulnerable(
            "DB 서버에 불필요한 파일형(Access·Excel·텍스트 등) ODBC 데이터 원본이 있습니다: "
            f"{names(file_based, 'DSN')}"
        )
    detail = ", ".join(f"{d.get('DSN')}({d.get('DRIVER', '')})" for d in dsns[:6])
    return vulnerable(
        f"시스템 ODBC 데이터 원본 {len(dsns)}개({detail}) — 응용 프로그램이 실제로 쓰는지 "
        f"확인해야 합니다 {MANUAL}"
    )


def d16(section: Section, _: ParsedLog) -> Judgement:
    text = section.text()
    integrated = "INTEGRATED_ONLY=1" in text
    sa = kv_rows(section, "SA_DISABLED")
    sa_disabled = bool(sa) and sa[0].get("SA_DISABLED") == "1"
    sa_policy = bool(sa) and sa[0].get("SA_POLICY") == "1"
    if integrated and sa_disabled:
        return good("Windows 인증 모드이며 sa 계정이 비활성화되어 있습니다")
    if sa_disabled or sa_policy:
        mode = "Windows 인증 모드" if integrated else "혼합 인증 모드"
        state = "비활성화" if sa_disabled else "활성(강력한 비밀번호 정책 적용)"
        return good(f"{mode}, sa 계정 {state}")
    return vulnerable("혼합 인증 모드이고 활성화된 sa 계정에 비밀번호 정책이 적용되지 않았습니다")


def d23(section: Section, _: ParsedLog) -> Judgement:
    if "XP_CMDSHELL=0" in section.text():
        return good("xp_cmdshell 이 비활성화되어 있습니다")
    if "XP_CMDSHELL=1" not in section.text():
        return vulnerable(f"xp_cmdshell 설정을 확인하지 못했습니다 {MANUAL}")
    if "PUBLIC_EXECUTE=1" in section.text():
        return vulnerable("xp_cmdshell 이 활성화되어 있고 public 에 실행 권한이 있습니다")
    admins = [
        r
        for r in kv_rows(section, "SYSADMIN")
        if r.get("SYSADMIN") not in DEFAULT_ADMINS
        and not r.get("SYSADMIN", "").upper().startswith(("NT_SERVICE\\", "NT_AUTHORITY\\"))
    ]
    if admins:
        return vulnerable(
            "xp_cmdshell 이 활성화되어 있고 서비스 계정일 수 있는 로그인에 sysadmin 이 있습니다: "
            f"{names(admins, 'SYSADMIN')}"
        )
    return good(
        "xp_cmdshell 이 활성화되어 있으나 public 실행 권한·서비스 계정 sysadmin 이 없습니다"
    )


def d24(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            "guest·public 에 레지스트리 확장 저장 프로시저 권한이 있습니다: "
            + ", ".join(f"{r.get('GRANTEE')}:{r.get('OBJECT')}" for r in rows[:6])
        )
    return good("레지스트리 확장 저장 프로시저 권한이 guest·public 에 없습니다")


def d25(section: Section, log: ParsedLog) -> Judgement:
    major = _major(log)
    if major is None:
        return vulnerable(f"제품 버전을 확인하지 못했습니다 {MANUAL}")
    if major < SUPPORTED_MAJOR:
        return vulnerable(f"SQL Server 메이저 버전 {major} 은 지원 종료 버전입니다(2016 이상 권장)")
    info = kv_rows(section, "DB_VERSION")
    update = info[0].get("UPDATE", "NONE") if info else "NONE"
    built = kv_rows(section, "BUILD_DATE")
    collected = log.info.get("DATE", [])
    if built and collected:
        age = (date.fromisoformat(collected[0]) - date.fromisoformat(built[0]["BUILD_DATE"])).days
        if age > PATCH_MAX_AGE_DAYS:
            return vulnerable(
                f"설치된 빌드가 {built[0]['BUILD_DATE']}({age}일 전) 것입니다 — "
                "누적 업데이트(CU)·보안 업데이트 적용이 밀려 있습니다"
            )
        return good(f"빌드 {built[0]['BUILD_DATE']}({age}일 전), 업데이트 {update}")
    if update == "NONE":
        return vulnerable("누적 업데이트(CU)가 적용되지 않았습니다")
    return good(f"누적 업데이트 {update} 적용(최신 여부는 담당자 확인)")


def d26(section: Section, _: ParsedLog) -> Judgement:
    level = next((r.get("LOGIN_AUDIT", "") for r in kv_rows(section, "LOGIN_AUDIT")), "").lower()
    audits = [r for r in kv_rows(section, "SERVER_AUDIT") if r.get("ENABLED") == "1"]
    if level == "all" or audits:
        detail = []
        if level == "all":
            detail.append("로그인 감사: 실패·성공 모두")
        if audits:
            detail.append(f"서버 감사 {len(audits)}개 사용")
        return good(", ".join(detail))
    return vulnerable(
        f"로그인 감사가 '실패·성공 모두'가 아니고(현재: {level or '확인 불가'}) "
        "사용 중인 서버 감사가 없습니다"
    )


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("MSSQL 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "D-01": d01,
    "D-02": d02,
    "D-03": d03,
    "D-04": d04,
    "D-05": _not_applicable,
    "D-06": d06,
    "D-07": _not_applicable,
    "D-08": d08,
    "D-09": _not_applicable,
    "D-10": d10,
    "D-11": d11,
    "D-12": _not_applicable,
    "D-13": d13,
    "D-14": _not_applicable,
    "D-15": _not_applicable,
    "D-16": d16,
    "D-17": _not_applicable,
    "D-18": _not_applicable,
    "D-19": _not_applicable,
    "D-20": _not_applicable,
    "D-21": _not_applicable,
    "D-22": _not_applicable,
    "D-23": d23,
    "D-24": d24,
    "D-25": d25,
    "D-26": d26,
}

MSSQL_RULES: list[Rule] = [Rule(code, code, _guarded(judge)) for code, judge in _JUDGES.items()]
