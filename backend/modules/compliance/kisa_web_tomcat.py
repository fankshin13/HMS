"""KISA 2026 상세가이드 웹 서비스(WEB-01~WEB-26) Apache Tomcat 판정 규칙.

표준 스크립트 kisa_check_tomcat.sh(Linux)·kisa_check_tomcat.ps1(Windows) 출력 기준.
- XML 요소: 'XML=<파일> <요소 속성="값" ...>' (주석 제외, 비밀번호 속성은 '(가림)')
- 관리자 계정: 'TOMCAT_USER=<이름> ROLES=<역할> PASSWORD_WEAK=0|1 PASSWORD_HASHED=0|1'
  (비밀번호 값은 수집 안 함)
- 매핑: 'MAPPING=<서블릿·필터 이름> URL=<패턴>', 파일 권한: 'FILE=<경로> OWNER= GROUP= MODE='
- Windows('[INFO] PLATFORM=Windows'): 파일 권한은 'ACL=<경로> ID=<계정> SID=<SID> RIGHTS= TYPE=',
  실행 계정은 서비스 StartName(LocalSystem 이면 관리자 권한). 경로는 '/'·공백은 '_' 로 바뀌어 온다.
- 가이드 점검 대상에 Tomcat 이 없는 항목(WEB-18·20·21)은 '해당없음'.
- 업로드 경로(WEB-24)는 수동 확인.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows, names
from modules.parser.log_parser import ParsedLog, Section

# 알려진 취약점이 수정된 지원 계열별 기준(2025-08 보안 릴리스). 새 보안 릴리스가 나오면 올린다.
MIN_SAFE: dict[tuple[int, int], tuple[int, int, int]] = {
    (9, 0): (9, 0, 108),
    (10, 1): (10, 1, 44),
    (11, 0): (11, 0, 10),
}
DEFAULT_ADMIN_NAMES = {"admin", "tomcat", "manager", "root", "administrator", "role1", "both"}
ADMIN_ROLE_PREFIXES = ("manager", "admin")
SAMPLE_APPS = ("docs", "examples", "manager", "host-manager")
STANDARD_MAPPINGS = {"default", "jsp"}
REQUIRED_ERROR_CODES = ("400", "401", "403", "404", "500")
# 일반 사용자 그룹: Everyone·Users·Authenticated Users (한국어 Windows 이름 차이는 SID 로 맞춘다)
BROAD_SIDS = {"S-1-1-0", "S-1-5-32-545", "S-1-5-11"}
BROAD_NAMES = {"everyone", "builtin\\users", "nt_authority\\authenticated_users"}
# 관리자 권한 계정: Linux root, Windows LocalSystem·SYSTEM·Administrator
ADMIN_ACCOUNTS = {"root", "localsystem", "nt_authority\\system", "system"}
SAFE_DIGESTS = re.compile(r"^(SHA-?(256|384|512)|SHA3-(256|384|512)|PBKDF2.*)$", re.IGNORECASE)


@dataclass(frozen=True)
class Element:
    file: str
    tag: str
    attrs: dict[str, str]

    @property
    def text(self) -> str:
        shown = " ".join(f'{k}="{v}"' for k, v in self.attrs.items())
        return f"{self.file.rsplit('/', 1)[-1]} <{self.tag} {shown}>".replace(" >", ">")


_XML = re.compile(r"^XML=(\S+)\s+<([A-Za-z][\w.-]*)(.*?)/?>\s*$")
_ATTR = re.compile(r'([\w.:-]+)\s*=\s*"([^"]*)"')


def _elements(section: Section, *tags: str) -> list[Element]:
    wanted = set(tags)
    found = []
    for line in section.lines:
        match = _XML.match(line.strip())
        if match and (not wanted or match.group(2) in wanted):
            found.append(
                Element(match.group(1), match.group(2), dict(_ATTR.findall(match.group(3))))
            )
    return found


def _where(items: list[Element], limit: int = 4) -> str:
    shown = "; ".join(e.text for e in items[:limit])
    return shown + (f" 외 {len(items) - limit}건" if len(items) > limit else "")


def _mode(value: str) -> int:
    try:
        return int(value, 8) & 0o777
    except ValueError:
        return 0


def _windows(log: ParsedLog) -> bool:
    return any(v.lower() == "windows" for v in log.info.get("PLATFORM", []))


def _acl_checked(section: Section) -> bool:
    """Windows 권한 결과가 있는지(ACL 줄 또는 확인 실패 표시)."""
    return bool(kv_rows(section, "ACL")) or "ACL_ERROR=" in section.text()


def _broad_aces(section: Section) -> list[dict[str, str]]:
    """일반 사용자 그룹에 허용된 권한 항목."""
    return [
        a
        for a in kv_rows(section, "ACL")
        if a.get("TYPE", "Allow").lower() == "allow"
        and (a.get("SID", "") in BROAD_SIDS or a.get("ID", "").lower() in BROAD_NAMES)
    ]


def _acl_judgement(section: Section, what: str) -> Judgement:
    """Windows: 일반 사용자 그룹(Everyone·Users·Authenticated Users)에 권한이 있으면 취약."""
    if "ACL_ERROR=" in section.text() or not kv_rows(section, "ACL"):
        return vulnerable(f"{what} 권한(ACL)을 확인하지 못했습니다 {MANUAL}")
    broad = _broad_aces(section)
    if broad:
        detail = ", ".join(
            f"{a.get('ACL', '').rsplit('/', 1)[-1]}:{a.get('ID')}({a.get('RIGHTS')})"
            for a in broad[:5]
        )
        return vulnerable(
            f"{what}에 일반 사용자 그룹(Everyone·Users·Authenticated Users) 권한이 있습니다: "
            f"{detail} (Administrators·SYSTEM·Tomcat 실행 계정만 허용 권고)"
        )
    files = len({a.get("ACL") for a in kv_rows(section, "ACL")})
    return good(f"{what} {files}개에 일반 사용자 그룹 권한이 없습니다")


def _admins(section: Section) -> list[dict[str, str]]:
    return [
        u
        for u in kv_rows(section, "TOMCAT_USER")
        if any(role.startswith(ADMIN_ROLE_PREFIXES) for role in u.get("ROLES", "").split(","))
    ]


def _version(text: str) -> tuple[int, int, int] | None:
    match = re.search(r"Apache Tomcat/(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


# --- 항목별 판정 ---------------------------------------------------------------------------------


def web01(section: Section, _: ParsedLog) -> Judgement:
    admins = _admins(section)
    if not admins:
        return good(
            "tomcat-users.xml 에 관리자 역할(manager·admin) 계정이 없어 "
            "관리자 페이지를 쓸 수 없습니다"
        )
    default = [u for u in admins if u.get("TOMCAT_USER", "").lower() in DEFAULT_ADMIN_NAMES]
    if default:
        return vulnerable(f"기본·추측 쉬운 관리자 계정명을 씁니다: {names(default, 'TOMCAT_USER')}")
    return good(f"관리자 계정 {len(admins)}개가 기본 계정명이 아닙니다")


def web02(section: Section, _: ParsedLog) -> Judgement:
    admins = _admins(section)
    if not admins:
        return good("관리자 역할 계정이 없습니다")
    weak = [u for u in admins if u.get("PASSWORD_WEAK") == "1"]
    if weak:
        return vulnerable(
            "추측하기 쉬운 비밀번호(기본값·계정명과 같음·8자 미만)를 쓰는 관리자 계정: "
            f"{names(weak, 'TOMCAT_USER')}"
        )
    hashed = [u for u in admins if u.get("PASSWORD_HASHED") == "1"]
    if len(hashed) == len(admins):
        return good("관리자 비밀번호가 모두 해시로 저장되어 있습니다")
    return good(
        f"관리자 계정 {len(admins)}개의 비밀번호가 약하지 않습니다"
        "(평문 저장이면 CredentialHandler 로 해시 저장 권고)"
    )


def web03(section: Section, _: ParsedLog) -> Judgement:
    if _acl_checked(section):
        return _acl_judgement(section, "tomcat-users.xml")
    rows = kv_rows(section, "FILE")
    if not rows:
        return vulnerable(f"tomcat-users.xml 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [r for r in rows if _mode(r.get("MODE", "")) & ~0o600]
    if loose:
        return vulnerable(f"tomcat-users.xml 권한이 600 보다 넓습니다: {loose[0].get('MODE')}")
    return good(f"tomcat-users.xml 권한 {rows[0].get('MODE')} (600 이하)")


def web04(section: Section, _: ParsedLog) -> Judgement:
    values = [r.get("LISTINGS", "").lower() for r in kv_rows(section, "LISTINGS")]
    if "true" in values:
        return vulnerable("DefaultServlet listings 가 true 입니다(디렉터리 목록 노출)")
    return good("DefaultServlet listings 가 false(기본값)입니다")


def _mappings(section: Section, prefix: str) -> list[dict[str, str]]:
    return [
        r for r in kv_rows(section, "MAPPING") if r.get("MAPPING", "").lower().startswith(prefix)
    ]


def web05(section: Section, _: ParsedLog) -> Judgement:
    cgi = _mappings(section, "cgi")
    if cgi:
        urls = ", ".join(r.get("URL", "") for r in cgi)
        return vulnerable(f"CGI 서블릿 매핑이 켜져 있습니다: {urls}")
    return good("CGI 서블릿 매핑이 없습니다(기본 주석 처리)")


def _linking(section: Section) -> Judgement:
    on = [e for e in _elements(section) if e.attrs.get("allowLinking", "").lower() == "true"]
    if on:
        return vulnerable(
            f"allowLinking 이 true 입니다(심볼릭 링크로 웹 경로 밖 접근 가능): {_where(on)}"
        )
    return good("allowLinking 을 켠 Context·Resources 가 없습니다(기본값 false)")


def web06(section: Section, _: ParsedLog) -> Judgement:
    return _linking(section)


def web07(section: Section, _: ParsedLog) -> Judgement:
    found = [r.get("EXISTS", "") for r in kv_rows(section, "EXISTS")] + [
        r.get("DEPLOYED", "") for r in kv_rows(section, "DEPLOYED")
    ]
    if found:
        shown = ", ".join(p.rsplit("/", 1)[-1] for p in found[:8])
        return vulnerable(
            f"기본 설치 웹앱·문서(매뉴얼·예제·관리자 페이지)가 남아 있습니다: {shown}"
        )
    return good("docs·examples·manager·host-manager 웹앱과 안내 문서가 없습니다")


def web08(section: Section, _: ParsedLog) -> Judgement:
    connectors = _elements(section, "Connector")
    unlimited = [c for c in connectors if c.attrs.get("maxPostSize", "").startswith("-")]
    if unlimited:
        return vulnerable(f"maxPostSize 가 음수(무제한)입니다: {_where(unlimited)}")
    explicit = [c for c in connectors if c.attrs.get("maxPostSize")]
    multipart = kv_rows(section, "MULTIPART")
    if explicit or multipart:
        return good("업로드 용량을 제한합니다(maxPostSize·multipart-config)")
    return good(
        "maxPostSize 를 따로 정하지 않아 기본값 2MB 로 제한됩니다(업무 기준에 맞게 지정 권고)"
    )


def _admin_account(account: str) -> bool:
    name = account.lower()
    return name in ADMIN_ACCOUNTS or name.endswith("\\administrator")


def web09(section: Section, _: ParsedLog) -> Judgement:
    procs = kv_rows(section, "PROCESS_USER")
    if not procs:
        return vulnerable(f"실행 중인 Tomcat 프로세스를 확인하지 못했습니다 {MANUAL}")
    admin = [p for p in procs if _admin_account(p.get("PROCESS_USER", ""))]
    if admin:
        account = admin[0].get("PROCESS_USER", "")
        if account == "root":
            return vulnerable("Tomcat 이 root 권한으로 구동됩니다")
        service = admin[0].get("SERVICE")
        where = f" 서비스({service})" if service else ""
        return vulnerable(
            f"Tomcat{where}이 관리자 권한 계정({account})으로 구동됩니다"
            "(전용 저권한 계정 또는 NT AUTHORITY\\LocalService 권고)"
        )
    return good(f"Tomcat 이 관리자 아닌 계정({names(procs, 'PROCESS_USER')})으로 구동됩니다")


def web10(section: Section, _: ParsedLog) -> Judgement:
    proxied = [
        c
        for c in _elements(section, "Connector")
        if "proxyName" in c.attrs or "proxyPort" in c.attrs
    ]
    if proxied:
        return vulnerable(f"Connector 에 Proxy 설정이 있습니다(불필요하면 제거): {_where(proxied)}")
    return good("Connector 에 Proxy 설정이 없습니다")


def web11(section: Section, log: ParsedLog) -> Judgement:
    windows = _windows(log)

    def norm(path: str) -> str:
        path = path.replace("\\", "/").replace(" ", "_").rstrip("/")
        return path.lower() if windows else path

    base = norm((log.info.get("CATALINA_BASE") or [""])[0])
    hosts = _elements(section, "Host")
    default = [
        h
        for h in hosts
        if norm(h.attrs.get("appBase", "webapps")) in ("webapps", f"{base}/webapps")
    ]
    if default:
        return vulnerable(
            "웹 애플리케이션 경로(appBase)가 설치 기본 경로 webapps 입니다"
            "(업무 영역과 분리된 경로 권고): "
            f"{_where(default)}"
        )
    return good(f"appBase 가 별도 경로로 지정되어 있습니다: {_where(hosts)}")


def web12(section: Section, _: ParsedLog) -> Judgement:
    return _linking(section)


def web13(section: Section, _: ParsedLog) -> Judgement:
    files = kv_rows(section, "DB_RESOURCE_FILE")
    if not files:
        return good("Tomcat 설정 파일에 DB 연결 비밀번호(Resource)가 없습니다")
    if _acl_checked(section):
        return _acl_judgement(section, "DB 연결 정보가 있는 설정 파일")
    loose = [f for f in files if _mode(f.get("MODE", "")) & ~0o600]
    if loose:
        detail = ", ".join(
            f"{f.get('DB_RESOURCE_FILE', '').rsplit('/', 1)[-1]}({f.get('MODE')})" for f in loose
        )
        return vulnerable(f"DB 연결 정보가 있는 설정 파일 권한이 600 보다 넓습니다: {detail}")
    return good("DB 연결 정보가 있는 설정 파일 권한이 600 이하입니다")


def web14(section: Section, _: ParsedLog) -> Judgement:
    if _acl_checked(section):
        return _acl_judgement(section, "conf 설정 파일")
    files = kv_rows(section, "FILE")
    if not files:
        return vulnerable(f"설정 파일 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _mode(f.get("MODE", "")) & 0o007]
    if loose:
        detail = ", ".join(
            f"{f.get('FILE', '').rsplit('/', 1)[-1]}({f.get('MODE')})" for f in loose
        )
        return vulnerable(f"일반 사용자 권한이 있는 설정 파일: {detail} (권고 750 이하)")
    return good(f"conf 설정 파일 {len(files)}개에 일반 사용자 권한이 없습니다")


def web15(section: Section, _: ParsedLog) -> Judgement:
    extra = [
        r
        for r in kv_rows(section, "MAPPING")
        if r.get("MAPPING", "").lower() not in STANDARD_MAPPINGS
    ]
    if extra:
        detail = ", ".join(f"{r.get('MAPPING')}({r.get('URL')})" for r in extra[:6])
        return vulnerable(
            f"기본(default·jsp) 외 스크립트 매핑이 있습니다(필요 여부 확인): {detail}"
        )
    return good("conf/web.xml 에 기본(default·jsp) 외 스크립트 매핑이 없습니다")


def _error_valve(section: Section) -> list[Element]:
    return [
        e
        for e in _elements(section, "Valve")
        if e.attrs.get("className", "").endswith("ErrorReportValve")
    ]


def web16(section: Section, _: ParsedLog) -> Judgement:
    valves = _error_valve(section)
    hidden = [v for v in valves if v.attrs.get("showServerInfo", "true").lower() == "false"]
    leaking = [
        c
        for c in _elements(section, "Connector")
        if re.search(r"tomcat|coyote|\d+\.\d+", c.attrs.get("server", ""), re.I)
    ]
    if leaking:
        return vulnerable(f"Connector server 속성에 제품·버전 정보가 있습니다: {_where(leaking)}")
    if not hidden:
        return vulnerable(
            'ErrorReportValve showServerInfo="false" 가 없어 오류 페이지에 Tomcat 버전이 노출됩니다'
        )
    return good("오류 페이지의 서버 정보 표시(showServerInfo)를 껐습니다")


def web17(section: Section, _: ParsedLog) -> Judgement:
    contexts = [c for c in _elements(section, "Context") if c.attrs.get("path")]
    sample = [c for c in contexts if c.attrs.get("path", "").strip("/") in SAMPLE_APPS]
    if sample:
        return vulnerable(f"기본 가상 디렉터리(Context)가 남아 있습니다: {_where(sample)}")
    if contexts:
        return good(f"기본 가상 디렉터리는 없습니다(업무 필요 여부 확인): {_where(contexts, 3)}")
    return good("별도로 지정한 가상 디렉터리(Context path)가 없습니다")


def web19(section: Section, _: ParsedLog) -> Judgement:
    ssi = _mappings(section, "ssi")
    if ssi:
        return vulnerable(
            f"SSI 서블릿·필터 매핑이 켜져 있습니다: {', '.join(r.get('URL', '') for r in ssi)}"
        )
    return good("SSI 서블릿·필터 매핑이 없습니다(기본 주석 처리)")


def web22(section: Section, _: ParsedLog) -> Judgement:
    codes = {r.get("ERROR_CODE", "") for r in kv_rows(section, "ERROR_CODE")}
    missing = [c for c in REQUIRED_ERROR_CODES if c not in codes]
    if missing:
        return vulnerable(f"conf/web.xml 에 오류 페이지를 지정하지 않은 코드: {', '.join(missing)}")
    return good(f"주요 오류 코드({', '.join(REQUIRED_ERROR_CODES)})에 오류 페이지를 지정했습니다")


def web23(section: Section, _: ParsedLog) -> Judgement:
    realms = [
        e for e in _elements(section, "Realm") if e.attrs.get("className", "").endswith("JNDIRealm")
    ]
    if not realms:
        return good("LDAP 인증(JNDIRealm)을 쓰지 않습니다")
    algorithms = [e.attrs.get("digest", "") for e in realms] + [
        e.attrs.get("algorithm", "") for e in _elements(section, "CredentialHandler")
    ]
    algorithms = [a for a in algorithms if a]
    if algorithms and all(SAFE_DIGESTS.match(a) for a in algorithms):
        return good(f"LDAP 비밀번호 다이제스트: {', '.join(algorithms)}")
    shown = ", ".join(algorithms) or "미지정"
    return vulnerable(f"LDAP 비밀번호 다이제스트가 SHA-256 미만이거나 지정되지 않았습니다: {shown}")


def web24(section: Section, _: ParsedLog) -> Judgement:
    found = _elements(section)
    detail = f" 업로드 관련 설정: {_where(found, 3)}" if found else ""
    return vulnerable(
        "업로드 파일이 웹 경로와 분리되고 실행·일반 사용자 접근이 막혀 있는지는 "
        f"애플리케이션 구성에 따라 달라 자동 판정할 수 없습니다.{detail} {MANUAL}"
    )


def web25(section: Section, log: ParsedLog) -> Judgement:
    version = _version(" ".join(log.info.get("PRODUCT_VERSION", [])) + " " + section.text())
    if version is None:
        return vulnerable(f"Tomcat 버전을 확인하지 못했습니다 {MANUAL}")
    shown = ".".join(map(str, version))
    baseline = MIN_SAFE.get(version[:2])
    if baseline is None:
        return vulnerable(
            f"Tomcat {shown} 은 지원이 끝난 계열입니다(9.0·10.1·11.0 최신으로 업그레이드)"
        )
    if version >= baseline:
        return good(
            f"Tomcat {shown} (보안 기준 {'.'.join(map(str, baseline))} 이상, "
            "최신 여부는 주기적으로 확인)"
        )
    target = ".".join(map(str, baseline))
    if kv_rows(section, "PACKAGE"):
        pkg = section.text().split("PACKAGE=", 1)[1].splitlines()[0]
        return vulnerable(
            f"Tomcat {shown} 은 보안 기준 {target} 보다 낮습니다. 배포판 패키지({pkg})는 "
            f"보안 수정이 백포트되므로 최신 보안 업데이트 적용 여부를 확인하세요 {MANUAL}"
        )
    return vulnerable(
        f"Tomcat {shown} 은 보안 기준 {target} 보다 낮습니다(최신 패치 버전으로 업데이트)"
    )


def web26(section: Section, _: ParsedLog) -> Judgement:
    if _acl_checked(section):
        return _acl_judgement(section, "로그 폴더·파일")
    files = kv_rows(section, "FILE")
    if not files:
        return vulnerable(f"로그 경로 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _mode(f.get("MODE", "")) & 0o007]
    if loose:
        detail = ", ".join(f"{f.get('FILE')}({f.get('MODE')})" for f in loose[:5])
        return vulnerable(f"일반 사용자가 접근할 수 있는 로그 경로: {detail}")
    return good(f"로그 디렉터리·파일 {len(files)}개에 일반 사용자 권한이 없습니다")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Tomcat 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "WEB-01": web01,
    "WEB-02": web02,
    "WEB-03": web03,
    "WEB-04": web04,
    "WEB-05": web05,
    "WEB-06": web06,
    "WEB-07": web07,
    "WEB-08": web08,
    "WEB-09": web09,
    "WEB-10": web10,
    "WEB-11": web11,
    "WEB-12": web12,
    "WEB-13": web13,
    "WEB-14": web14,
    "WEB-15": web15,
    "WEB-16": web16,
    "WEB-17": web17,
    "WEB-18": _not_applicable,
    "WEB-19": web19,
    "WEB-20": _not_applicable,
    "WEB-21": _not_applicable,
    "WEB-22": web22,
    "WEB-23": web23,
    "WEB-24": web24,
    "WEB-25": web25,
    "WEB-26": web26,
}

TOMCAT_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _JUDGES.items()]
