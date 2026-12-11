"""KISA 2026 상세가이드 DBMS(D-01~D-26) MySQL·MariaDB·PostgreSQL 판정 규칙.

표준 스크립트 kisa_check_mysql.sh·kisa_check_postgresql.sh 출력 기준(줄은 'KEY=값 KEY=값').
- 비밀번호 해시는 수집하지 않는다: MySQL 계열은 인증 플러그인·비어 있음 여부,
  PostgreSQL 은 저장 방식(SCRAM·MD5)만.
- 가이드 점검 대상이 아닌 항목은 스크립트가 NOT_APPLICABLE 로 남긴다.
- 공용 계정(D-06)·PostgreSQL 객체 소유자(D-20)는 자동 판정할 수 없어 '취약(수동 확인)'으로 둔다.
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
from modules.parser.log_parser import ParsedLog, Section

Judge = Callable[[Section, ParsedLog], Judgement]

MAX_PASSWORD_DAYS = 90
MIN_PASSWORD_LENGTH = 8
_TEST_NAME = re.compile(r"(^|[_.-])(test|temp|tmp|sample|demo)", re.IGNORECASE)

# --- 공통 ----------------------------------------------------------------------------------------


def _mode(value: str) -> int:
    try:
        return int(value, 8) & 0o777
    except ValueError:
        return 0


def _short(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("점검 대상이 아닙니다")


def _guarded(judge: Judge) -> Judge:
    def wrapper(section: Section, log: ParsedLog) -> Judgement:
        if any(line.startswith("NOT_APPLICABLE=") for line in section.lines):
            return _not_applicable(section, log)
        return query_error(section) or judge(section, log)

    return wrapper


def _version_tuple(text: str) -> tuple[tuple[int, int, int], str] | None:
    """(비교용 버전, 표시용 원문 '16.15'·'10.11.14')"""
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)), match.group(0)


def _patch(
    section: Section,
    log: ParsedLog,
    product: str,
    baselines: dict[tuple[int, int], tuple[int, int, int]],
    supported: str,
) -> Judgement:
    text = " ".join(log.info.get("PRODUCT_VERSION", [])) or section.text()
    parsed = _version_tuple(text.split(product, 1)[-1])
    if parsed is None:
        return vulnerable(f"{product} 버전을 확인하지 못했습니다 {MANUAL}")
    version, shown = parsed
    baseline = baselines.get(version[:2]) or baselines.get((version[0], -1))
    if baseline is None:
        return vulnerable(f"{product} {shown} 은 지원이 끝난 계열입니다({supported} 로 업그레이드)")
    target = ".".join(str(v) for v in baseline if v >= 0)
    if version >= baseline:
        return good(f"{product} {shown} (보안 기준 {target} 이상, 최신 여부는 주기적으로 확인)")
    package = next((line for line in section.lines if line.startswith("PACKAGE=")), "")
    if package:
        return vulnerable(
            f"{product} {shown} 은 보안 기준 {target} 보다 낮습니다. 배포판 패키지"
            f"({package.removeprefix('PACKAGE=')})는 보안 수정이 백포트되므로 최신 보안 업데이트 "
            f"적용 여부를 확인하세요 {MANUAL}"
        )
    return vulnerable(
        f"{product} {shown} 은 보안 기준 {target} 보다 낮습니다(최신 패치 버전으로 업데이트)"
    )


def _masked_names(count: int) -> Judgement:
    # 업로드 전 비식별화로 이름이 가려지면 테스트·임시 계정 여부를 이름으로 판단할 수 없다
    return vulnerable(
        f"계정 {count}개의 이름이 비식별화되어 테스트·임시 계정 여부를 판단할 수 없습니다 {MANUAL}"
    )


def _manual_accounts(section: Section, _: ParsedLog) -> Judgement:
    users = [u for u in kv_rows(section, "USER") if u.get("USER", "") not in MARIADB_ROLES]
    return vulnerable(
        f"사용 중인 계정 {len(users)}개({names(users, 'USER')}) — 공용 계정 사용 여부는 "
        f"자동으로 판단할 수 없습니다 {MANUAL}"
    )


# --- MySQL·MariaDB -------------------------------------------------------------------------------

SYSTEM_ACCOUNTS = {
    "mariadb.sys",
    "mysql.sys",
    "mysql.session",
    "mysql.infoschema",
    "debian-sys-maint",
}
SAFE_PLUGINS = {
    "caching_sha2_password",
    "sha256_password",
    "ed25519",
    "unix_socket",
    "auth_socket",
    "parsec",
}
MYSQL_BASELINES: dict[tuple[int, int], tuple[int, int, int]] = {
    (8, 4): (8, 4, 6),
    (9, -1): (9, 4, 0),
}
MARIADB_BASELINES: dict[tuple[int, int], tuple[int, int, int]] = {
    (10, 11): (10, 11, 14),
    (11, 4): (11, 4, 8),
    (11, 8): (11, 8, 3),
}


def _user(account: str) -> str:
    return account.rsplit("@", 1)[0]


# MariaDB 10.11+ 의 기본 역할 PUBLIC(호스트 빈칸)은 로그인할 수 없다.
# 스크립트 1.1.0 부터는 역할을 빼고 출력하지만, 이전 결과 파일에도 같은 판정을 내기 위해 거른다.
MARIADB_ROLES = {"PUBLIC@"}


def _accounts(section: Section) -> list[dict[str, str]]:
    return [
        a for a in kv_rows(section, "ACCOUNT")
        if _user(a.get("ACCOUNT", "")) not in SYSTEM_ACCOUNTS
        and a.get("ACCOUNT", "") not in MARIADB_ROLES
    ]  # fmt: skip


def my01(section: Section, _: ParsedLog) -> Judgement:
    accounts = _accounts(section)
    if not accounts:
        return vulnerable(f"계정 목록을 확인하지 못했습니다 {MANUAL}")
    empty = [a for a in accounts if a.get("EMPTY_PASSWORD") == "1" and a.get("LOCKED") != "Y"]
    if empty:
        return vulnerable(f"비밀번호 없이 접속할 수 있는 계정: {names(empty, 'ACCOUNT')}")
    roots = [a for a in accounts if _user(a.get("ACCOUNT", "")) == "root"]
    socket = all(a.get("SOCKET_AUTH") == "1" for a in roots) and roots
    return good(
        "root 를 포함한 모든 계정에 비밀번호가 설정되어 있습니다"
        + ("(root 는 OS 소켓 인증)" if socket else "")
    )


def my02(section: Section, _: ParsedLog) -> Judgement:
    accounts = _accounts(section)
    anonymous = [a for a in accounts if a.get("ACCOUNT", "").startswith("(anonymous)")]
    tests = [
        a for a in accounts
        if a.get("TESTLIKE") == "1" or _TEST_NAME.search(_user(a.get("ACCOUNT", "")))
    ]  # fmt: skip
    databases = [r.get("TEST_DATABASE", "") for r in kv_rows(section, "TEST_DATABASE")]
    problems = []
    if anonymous:
        problems.append(f"익명 계정 {names(anonymous, 'ACCOUNT')}")
    if tests:
        problems.append(f"테스트·임시 계정 {names(tests, 'ACCOUNT')}")
    if databases:
        problems.append(f"테스트 DB {', '.join(databases)}")
    if problems:
        return vulnerable(f"불필요한 계정·DB 가 있습니다: {'; '.join(problems)}")
    if names_unjudgeable(accounts, "ACCOUNT"):
        return _masked_names(len(accounts))
    return good(f"계정 {len(accounts)}개 중 익명·테스트 계정이 없습니다(용도는 담당자 확인)")


def my03(section: Section, _: ParsedLog) -> Judgement:
    variables = {r.get("VAR", ""): r.get("VALUE", "") for r in kv_rows(section, "VAR")}
    plugins = {r.get("PLUGIN", ""): r.get("STATUS", "") for r in kv_rows(section, "PLUGIN")}
    components = section.text()
    problems = []
    mysql_policy = variables.get("validate_password.policy") or variables.get(
        "validate_password_policy"
    )
    mysql_length = variables.get("validate_password.length") or variables.get(
        "validate_password_length"
    )
    maria_length = variables.get("simple_password_check_minimal_length")
    complexity = (
        (mysql_policy and mysql_policy.upper() in ("MEDIUM", "STRONG", "1", "2")
         and int(mysql_length or 0) >= MIN_PASSWORD_LENGTH)
        or (plugins.get("simple_password_check") == "ACTIVE"
            and int(maria_length or 0) >= MIN_PASSWORD_LENGTH)
        or plugins.get("cracklib_password_check") == "ACTIVE"
    )  # fmt: skip
    if not complexity:
        installed = "validate_password" in components or "simple_password_check" in plugins
        problems.append(
            "복잡도 검증(validate_password·simple_password_check) "
            + ("기준 미달" if installed else "미설치")
        )
    lifetime = int(variables.get("default_password_lifetime", "0") or 0)
    if lifetime == 0 or lifetime > MAX_PASSWORD_DAYS:
        problems.append(f"비밀번호 사용 기간(default_password_lifetime) {lifetime or '무제한'}")
    if problems:
        return vulnerable(f"비밀번호 정책이 미흡합니다: {', '.join(problems)}")
    return good(f"비밀번호 복잡도 검증 사용, 사용 기간 {lifetime}일")


def my04(section: Section, _: ParsedLog) -> Judgement:
    grantees = [
        r for r in kv_rows(section, "GRANTEE")
        if _user(r.get("GRANTEE", "")) not in SYSTEM_ACCOUNTS | {"root", "mysql"}
    ]  # fmt: skip
    if grantees:
        return vulnerable(
            f"root 외 관리자(SUPER 등) 권한 보유 계정(필요 여부 확인): {names(grantees, 'GRANTEE')}"
        )
    return good("관리자(SUPER) 권한이 root·시스템 계정에만 있습니다")


def my07(section: Section, _: ParsedLog) -> Judgement:
    procs = kv_rows(section, "PROCESS_USER")
    conf_root = [
        line for line in section.lines if re.match(r"^CONF_USER=\s*user\s*=\s*root\b", line)
    ]
    if any(p.get("PROCESS_USER") == "root" for p in procs) or conf_root:
        return vulnerable("DB 서버(mysqld·mariadbd)가 root 권한으로 구동됩니다")
    if not procs:
        return vulnerable(f"DB 서버 프로세스를 확인하지 못했습니다 {MANUAL}")
    return good(f"DB 서버가 관리자 아닌 계정({names(procs, 'PROCESS_USER')})으로 구동됩니다")


def my08(section: Section, _: ParsedLog) -> Judgement:
    accounts = [a for a in _accounts(section) if a.get("LOCKED") != "Y"]
    weak = [
        a for a in accounts
        if a.get("PLUGIN", "") not in SAFE_PLUGINS and a.get("SOCKET_AUTH") != "1"
    ]  # fmt: skip
    if weak:
        detail = ", ".join(f"{a.get('ACCOUNT')}({a.get('PLUGIN')})" for a in weak[:6])
        return vulnerable(f"SHA-256 미만 인증 방식(mysql_native_password 등)을 쓰는 계정: {detail}")
    return good("모든 계정이 SHA-256 이상 인증 방식(caching_sha2·ed25519·소켓 인증)을 씁니다")


def my10(section: Section, _: ParsedLog) -> Judgement:
    anywhere = [r for r in kv_rows(section, "ANY_HOST") if r.get("ANY_HOST") not in MARIADB_ROLES]
    if anywhere:
        return vulnerable(f"모든 호스트(%)에서 접속할 수 있는 계정: {names(anywhere, 'ANY_HOST')}")
    bind = next((r.get("BIND_ADDRESS", "") for r in kv_rows(section, "BIND_ADDRESS")), "")
    return good(f"모든 계정이 접속 호스트를 지정했습니다(bind_address {bind or '확인 불가'})")


def my11(section: Section, log: ParsedLog) -> Judgement:
    admins = (
        {r.get("GRANTEE", "") for r in kv_rows(log.sections["D-04"], "GRANTEE")}
        if "D-04" in log.sections
        else set()
    )
    rows = [
        r for r in kv_rows(section, "GRANTEE")
        if _user(r.get("GRANTEE", "")) not in SYSTEM_ACCOUNTS | {"root", "mysql"}
        and r.get("GRANTEE") not in admins
    ]  # fmt: skip
    if rows:
        detail = ", ".join(
            f"{r.get('GRANTEE')}({r.get('SCOPE')}:{r.get('PRIV')})" for r in rows[:6]
        )
        return vulnerable(
            f"일반 계정이 전체 DB·mysql 시스템 스키마에 데이터 권한을 가집니다: {detail}"
        )
    return good("mysql 시스템 스키마·전체 DB 데이터 권한이 관리 계정에만 있습니다")


def _config_files(section: Section, file_max: int, dir_max: int, hint: str) -> Judgement:
    files = kv_rows(section, "FILE")
    if not files:
        return vulnerable(f"주요 파일 권한을 확인하지 못했습니다 {MANUAL}")
    loose = []
    for f in files:
        path, mode = f.get("FILE", ""), _mode(f.get("MODE", ""))
        is_dir = path.endswith("/") or not re.search(r"\.\w+$", _short(path))
        allowed = 0o600 if path.endswith(".psql_history") else dir_max if is_dir else file_max
        if mode & ~allowed:
            loose.append(f"{_short(path)}({f.get('MODE')})")
    if loose:
        return vulnerable(f"권장 권한({hint})보다 넓은 파일: {', '.join(loose[:6])}")
    return good(f"주요 파일 {len(files)}개 권한이 권장 기준({hint}) 이하입니다")


def my14(section: Section, _: ParsedLog) -> Judgement:
    return _config_files(section, 0o640, 0o750, "설정 640·데이터 디렉터리 750")


def my21(section: Section, _: ParsedLog) -> Judgement:
    rows = [
        r for r in kv_rows(section, "GRANT_OPTION")
        if _user(r.get("GRANT_OPTION", "")) not in SYSTEM_ACCOUNTS | {"root", "mysql"}
    ]  # fmt: skip
    if rows:
        return vulnerable(f"root 외 GRANT OPTION 보유 계정: {names(rows, 'GRANT_OPTION')}")
    return good("GRANT OPTION 이 root·시스템 계정에만 있습니다")


def mysql25(section: Section, log: ParsedLog) -> Judgement:
    return _patch(section, log, "MySQL", MYSQL_BASELINES, "8.4 LTS")


def maria25(section: Section, log: ParsedLog) -> Judgement:
    return _patch(section, log, "MariaDB", MARIADB_BASELINES, "10.11·11.4·11.8 LTS")


def _mysql_judges(patch: Judge) -> dict[str, Judge]:
    return {
        "D-01": my01, "D-02": my02, "D-03": my03, "D-04": my04, "D-06": _manual_accounts,
        "D-07": my07, "D-08": my08, "D-10": my10, "D-11": my11, "D-14": my14, "D-21": my21,
        "D-25": patch,
    }  # fmt: skip


# --- PostgreSQL ----------------------------------------------------------------------------------

PG_BASELINES: dict[tuple[int, int], tuple[int, int, int]] = {
    (14, -1): (14, 20, -1),
    (15, -1): (15, 15, -1),
    (16, -1): (16, 11, -1),
    (17, -1): (17, 7, -1),
    (18, -1): (18, 1, -1),
}
ADMIN_ATTRS = ("SUPER", "CREATEROLE", "REPLICATION", "BYPASSRLS")
OPEN_ADDRESSES = {"0.0.0.0/0", "::/0", "all", "0.0.0.0/0.0.0.0"}


def _roles(section: Section) -> list[dict[str, str]]:
    return kv_rows(section, "ROLE")


def pg01(section: Section, _: ParsedLog) -> Judgement:
    trust = [line for line in section.lines if line.startswith("HBA=") and "METHOD=trust" in line]
    if trust:
        return vulnerable(
            f"비밀번호 없이 접속을 허용(trust)하는 접속 규칙 {len(trust)}개: "
            f"{trust[0].removeprefix('HBA=')}"
        )
    if not any(line.startswith("HBA=") for line in section.lines):
        return vulnerable(f"pg_hba.conf 접속 규칙을 확인하지 못했습니다 {MANUAL}")
    return good("모든 접속 규칙이 비밀번호(SCRAM 등) 또는 OS(peer) 인증을 요구합니다")


def pg02(section: Section, _: ParsedLog) -> Judgement:
    roles = kv_rows(section, "LOGIN_ROLE")
    tests = flag_test_named(roles, "LOGIN_ROLE", _TEST_NAME)
    if tests:
        return vulnerable(f"테스트·임시로 보이는 로그인 역할: {names(tests, 'LOGIN_ROLE')}")
    if names_unjudgeable(roles, "LOGIN_ROLE"):
        return _masked_names(len(roles))
    return good(f"로그인 역할 {len(roles)}개 중 테스트·임시 역할이 없습니다(용도는 담당자 확인)")


def pg03(section: Section, _: ParsedLog) -> Judgement:
    preload = next((r.get("PRELOAD", "") for r in kv_rows(section, "PRELOAD")), "")
    roles = [
        r for r in _roles(section) if r.get("CAN_LOGIN") == "1" and r.get("PASSWORD") != "NONE"
    ]
    problems = []
    if not re.search(r"passwordcheck|credcheck", preload):
        problems.append("복잡도 검증 모듈(passwordcheck·credcheck) 미사용")
    unlimited = [r for r in roles if r.get("VALID_UNTIL") == "NONE"]
    if unlimited:
        problems.append(f"비밀번호 유효 기간 없는 역할 {names(unlimited, 'ROLE')}")
    if problems:
        return vulnerable(f"비밀번호 정책이 미흡합니다: {'; '.join(problems)}")
    return good("비밀번호 복잡도 검증 모듈과 역할별 유효 기간이 설정되어 있습니다")


def pg04(section: Section, _: ParsedLog) -> Judgement:
    risky = [
        r for r in _roles(section)
        if r.get("ROLE") != "postgres" and r.get("CAN_LOGIN") == "1"
        and any(r.get(k) == "1" for k in ADMIN_ATTRS)
    ]  # fmt: skip
    if risky:
        detail = ", ".join(
            f"{r.get('ROLE')}({'·'.join(k for k in ADMIN_ATTRS if r.get(k) == '1')})"
            for r in risky[:6]
        )
        return vulnerable(f"postgres 외 관리 권한을 가진 로그인 역할(필요 여부 확인): {detail}")
    return good("관리 권한(SUPERUSER 등)이 postgres 에만 있습니다")


def pg08(section: Section, _: ParsedLog) -> Judgement:
    encryption = next(
        (r.get("PASSWORD_ENCRYPTION", "") for r in kv_rows(section, "PASSWORD_ENCRYPTION")), ""
    )
    md5 = [r for r in _roles(section) if r.get("PASSWORD") == "MD5"]
    if encryption.lower() == "md5" or md5:
        detail = f"password_encryption={encryption}" + (
            f", MD5 저장 역할 {names(md5, 'ROLE')}" if md5 else ""
        )
        return vulnerable(f"MD5 로 저장된 비밀번호가 있습니다(SCRAM-SHA-256 으로 재설정): {detail}")
    return good(f"비밀번호를 SCRAM-SHA-256 으로 저장합니다(password_encryption={encryption})")


def pg10(section: Section, _: ParsedLog) -> Judgement:
    rules = [line for line in section.lines if line.startswith("HBA=")]
    open_rules = [line for line in rules if any(f"ADDR={a} " in f"{line} " for a in OPEN_ADDRESSES)]
    listen = next((r.get("LISTEN_ADDRESSES", "") for r in kv_rows(section, "LISTEN_ADDRESSES")), "")
    if open_rules:
        return vulnerable(
            f"모든 IP 에서 접속을 허용하는 규칙이 있습니다: {open_rules[0].removeprefix('HBA=')}"
        )
    return good(
        "접속 허용 IP 가 pg_hba.conf 로 제한되어 있습니다"
        f"(listen_addresses={listen or '확인 불가'})"
    )


def pg11(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "GRANTEE")
    if rows:
        return vulnerable(
            f"일반 역할에 시스템 카탈로그 직접 권한이 있습니다: {names(rows, 'GRANTEE')}"
        )
    return good("시스템 카탈로그에 기본(PUBLIC) 외 직접 권한이 없습니다")


def pg14(section: Section, _: ParsedLog) -> Judgement:
    return _config_files(section, 0o640, 0o750, "설정·로그 640, history 600, 디렉터리 750")


def pg20(section: Section, _: ParsedLog) -> Judgement:
    owners = kv_rows(section, "OWNER")
    if not owners:
        return good("수퍼유저가 아닌 역할이 소유한 업무 객체가 없습니다")
    detail = ", ".join(f"{o.get('OWNER')}({o.get('DB')}:{o.get('OBJECTS')})" for o in owners[:6])
    return vulnerable(
        f"수퍼유저가 아닌 객체 소유자 {len(owners)}개({detail}) — "
        "인가된 업무 스키마 소유자인지 확인이 필요합니다 "
        f"{MANUAL}"
    )


def pg25(section: Section, log: ParsedLog) -> Judgement:
    return _patch(section, log, "PostgreSQL", PG_BASELINES, "14 이상")


def pg26(section: Section, _: ParsedLog) -> Judgement:
    settings = {r.get("SETTING", ""): r.get("VALUE", "") for r in kv_rows(section, "SETTING")}
    if settings.get("logging_collector") == "on":
        extra = [k for k in ("log_connections", "log_disconnections") if settings.get(k) == "on"]
        return good(
            "감사 로그 수집(logging_collector)이 켜져 있습니다"
            + (f"({', '.join(extra)})" if extra else "")
        )
    return vulnerable("logging_collector 가 꺼져 있어 접속·변경 기록이 파일로 남지 않습니다")


_PG: dict[str, Judge] = {
    "D-01": pg01, "D-02": pg02, "D-03": pg03, "D-04": pg04, "D-06": _manual_accounts,
    "D-08": pg08, "D-10": pg10, "D-11": pg11, "D-14": pg14, "D-20": pg20, "D-25": pg25,
    "D-26": pg26,
}  # fmt: skip


def _rules(judges: dict[str, Judge]) -> list[Rule]:
    codes = [f"D-{n:02d}" for n in range(1, 27)]
    return [Rule(code, code, _guarded(judges.get(code, _not_applicable))) for code in codes]


MYSQL_RULES = _rules(_mysql_judges(mysql25))
MARIADB_RULES = _rules(_mysql_judges(maria25))
POSTGRES_RULES = _rules(_PG)
