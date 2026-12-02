"""KISA 2026 상세가이드 웹 서비스(WEB-01~WEB-26) IIS 판정 규칙.

표준 스크립트 kisa_check_iis.ps1 출력 기준.
- 설정 요소: 'CONF=<파일>|<location 경로> <요소> 속성="값" ...'
  (applicationHost.config 와 각 사이트 루트 web.config, 비밀번호 속성은 가림)
- ACL: 'ACL=<경로> ID=<계정> RIGHTS=<권한> TYPE=Allow|Deny' (공백은 '_')
- 사이트: 'SITE_PATH=<이름> PATH="<실제 경로>"',
  'SITE_BINDING=<이름> BINDINGS=<프로토콜:바인딩,...>'
- 가이드 점검 대상에 IIS 가 없는 항목(WEB-01·17·23)은 '해당없음', 업로드 경로(WEB-24)는 수동 확인.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows, names
from modules.parser.log_parser import ParsedLog, Section

# Windows 는 매월 누적 보안 업데이트가 나오므로 마지막 설치 후 90일이 지나면 밀린 것으로 본다
PATCH_MAX_AGE_DAYS = 90
SAM_ALLOWED = {"nt_authority\\system", "builtin\\administrators"}
BROAD_GROUPS = {"everyone", "builtin\\users", "nt_authority\\authenticated_users"}
WRITE_RIGHTS = re.compile(
    r"FullControl|Modify|Write|ChangePermissions|TakeOwnership", re.IGNORECASE
)
MAX_UNSIGNED = 4294967295


@dataclass(frozen=True)
class Conf:
    source: str
    location: str
    element: str
    attrs: dict[str, str]

    @property
    def text(self) -> str:
        where = f"{self.source}{'(' + self.location + ')' if self.location else ''}"
        shown = " ".join(f'{k}="{v}"' for k, v in self.attrs.items())
        return f"{where} {self.element} {shown}".strip()


_CONF = re.compile(r"^CONF=([^|]*)\|(\S*)\s+(\S+)\s*(.*)$")
_ATTR = re.compile(r'([\w.:-]+)="([^"]*)"')


def _confs(section: Section, *elements: str) -> list[Conf]:
    wanted = {e.lower() for e in elements}
    found = []
    for line in section.lines:
        match = _CONF.match(line.strip())
        if match and (not wanted or match.group(3).lower() in wanted):
            found.append(
                Conf(
                    match.group(1),
                    match.group(2),
                    match.group(3),
                    dict(_ATTR.findall(match.group(4))),
                )
            )
    return found


def _true(conf: Conf, attr: str) -> bool:
    return conf.attrs.get(attr, "").lower() == "true"


def _where(items: list[Conf], limit: int = 4) -> str:
    shown = "; ".join(c.text for c in items[:limit])
    return shown + (f" 외 {len(items) - limit}건" if len(items) > limit else "")


def _acl(section: Section) -> list[dict[str, str]]:
    return [r for r in kv_rows(section, "ACL") if r.get("TYPE", "Allow").lower() == "allow"]


def _sites(section: Section) -> dict[str, list[str]]:
    return {
        r.get("SITE_BINDING", ""): [b for b in r.get("BINDINGS", "").split(",") if b]
        for r in kv_rows(section, "SITE_BINDING")
    }


# --- 항목별 판정 ---------------------------------------------------------------------------------


def web02(section: Section, _: ParsedLog) -> Judgement:
    users = kv_rows(section, "IIS_MANAGER_USER")
    if users:
        return good(
            f"IIS 관리자 사용자 {len(users)}개({names(users, 'IIS_MANAGER_USER')})의 비밀번호는 "
            "해시로 저장됩니다(원격 관리 서비스가 필요 없으면 중지 권고)"
        )
    return good(
        "IIS 는 별도 관리자 비밀번호 없이 Windows 계정으로 관리합니다(계정 정책은 W 항목에서 점검)"
    )


def web03(section: Section, _: ParsedLog) -> Judgement:
    if "ACL_ERROR=" in section.text() or "MISSING=" in section.text():
        return vulnerable(f"SAM 파일 권한을 확인하지 못했습니다 {MANUAL}")
    aces = _acl(section)
    if not aces:
        return vulnerable(f"SAM 파일 권한을 확인하지 못했습니다 {MANUAL}")
    extra = [a for a in aces if a.get("ID", "").lower() not in SAM_ALLOWED]
    if extra:
        detail = ", ".join(f"{a.get('ID')}({a.get('RIGHTS')})" for a in extra[:5])
        return vulnerable(f"SAM 파일에 Administrators·SYSTEM 외 권한이 있습니다: {detail}")
    return good("SAM 파일 권한이 Administrators·SYSTEM 에만 있습니다")


def web04(section: Section, _: ParsedLog) -> Judgement:
    on = [c for c in _confs(section, "directoryBrowse") if _true(c, "enabled")]
    if on:
        return vulnerable(f"디렉터리 검색이 켜져 있습니다: {_where(on)}")
    return good("디렉터리 검색이 꺼져 있습니다(기본값)")


def web05(section: Section, _: ParsedLog) -> Judgement:
    restriction = _confs(section, "isapiCgiRestriction")
    open_list = [
        c
        for c in restriction
        if _true(c, "notListedIsapisAllowed") or _true(c, "notListedCgisAllowed")
    ]
    if open_list:
        return vulnerable(f"목록에 없는 ISAPI·CGI 실행을 허용합니다: {_where(open_list)}")
    cgi = [
        c
        for c in _confs(section, "add")
        if _true(c, "allowed") and c.attrs.get("path", "").lower().endswith(".exe")
    ]
    if cgi:
        return vulnerable(f"CGI 실행 파일이 허용되어 있습니다(사용하지 않으면 해제): {_where(cgi)}")
    allowed = [c for c in _confs(section, "add") if _true(c, "allowed")]
    return good(f"지정한 ISAPI {len(allowed)}개만 허용하고 목록 외 실행은 막혀 있습니다")


def web06(section: Section, _: ParsedLog) -> Judgement:
    on = [c for c in _confs(section, "asp") if _true(c, "enableParentPaths")]
    if on:
        return vulnerable(f"ASP 부모 경로(..) 사용이 켜져 있습니다: {_where(on)}")
    return good("ASP 부모 경로 사용이 꺼져 있습니다(기본값 False)")


def web07(section: Section, _: ParsedLog) -> Judgement:
    found = [r.get("EXISTS", "") for r in kv_rows(section, "EXISTS")]
    if found:
        return vulnerable(f"IIS 샘플·예제 디렉터리가 남아 있습니다: {', '.join(found)}")
    return good("IIS 샘플·예제 디렉터리가 없습니다")


def web08(section: Section, _: ParsedLog) -> Judgement:
    limits = _confs(section, "requestLimits")
    unlimited = [
        c
        for c in limits
        if c.attrs.get("maxAllowedContentLength", "0").isdigit()
        and int(c.attrs["maxAllowedContentLength"]) >= MAX_UNSIGNED
    ]
    if unlimited:
        return vulnerable(
            f"업로드 용량 제한을 사실상 무제한(4GB)으로 풀었습니다: {_where(unlimited)}"
        )
    explicit = [c for c in limits if "maxAllowedContentLength" in c.attrs]
    if explicit:
        return good(f"요청 크기를 제한합니다: {_where(explicit, 3)}")
    return good(
        "maxAllowedContentLength 를 따로 정하지 않아 기본값 30MB 로 제한됩니다"
        "(업무 기준에 맞게 지정 권고)"
    )


def web09(section: Section, _: ParsedLog) -> Judgement:
    defaults = _confs(section, "processModel")
    default_type = (
        defaults[-1].attrs.get("identityType", "ApplicationPoolIdentity")
        if defaults
        else ("ApplicationPoolIdentity")
    )
    pools = kv_rows(section, "POOL")
    if not pools:
        return vulnerable(f"응용 프로그램 풀을 확인하지 못했습니다 {MANUAL}")
    effective = [
        (
            p.get("POOL", ""),
            default_type if p.get("IDENTITY") == "DEFAULT" else p.get("IDENTITY", ""),
            p,
        )
        for p in pools
    ]
    system = [name for name, kind, _ in effective if kind.lower() == "localsystem"]
    if system:
        return vulnerable(
            f"LocalSystem(관리자 권한)으로 구동되는 응용 프로그램 풀: {', '.join(system)}"
        )
    specific = [
        f"{name}({p.get('USER')})" for name, kind, p in effective if kind.lower() == "specificuser"
    ]
    if specific:
        return vulnerable(
            f"지정 계정으로 구동되는 풀이 있어 관리자 그룹 소속 여부를 "
            f"확인해야 합니다: {', '.join(specific)} "
            f"{MANUAL}"
        )
    kinds = sorted({kind for _, kind, _ in effective})
    return good(
        f"응용 프로그램 풀 {len(pools)}개가 최소 권한 계정({', '.join(kinds)})으로 구동됩니다"
    )


def web10(section: Section, _: ParsedLog) -> Judgement:
    on = [c for c in _confs(section, "proxy") if _true(c, "enabled")]
    if on:
        return vulnerable(f"ARR 프록시가 켜져 있습니다(불필요하면 해제): {_where(on)}")
    return good("프록시(ARR) 설정이 없습니다")


def web11(section: Section, _: ParsedLog) -> Judgement:
    paths: dict[str, str] = {}
    for line in section.lines:
        match = re.match(r'^SITE_PATH=(\S+) PATH="([^"]*)"', line.strip())
        if match:
            paths[match.group(1)] = match.group(2)
    if not paths:
        return vulnerable(f"사이트 실제 경로를 확인하지 못했습니다 {MANUAL}")
    default = [
        f"{n}({p})"
        for n, p in paths.items()
        if p.lower().rstrip("\\").endswith("\\inetpub\\wwwroot")
    ]
    if default:
        return vulnerable(
            f"사이트 실제 경로가 기본 경로(inetpub\\wwwroot)입니다: {', '.join(default)}"
        )
    return good(f"사이트 {len(paths)}개가 기본 경로가 아닌 별도 경로를 씁니다")


def web12(section: Section, _: ParsedLog) -> Judgement:
    found = [r.get("SHORTCUT", "") for r in kv_rows(section, "SHORTCUT")]
    if found:
        return vulnerable(f"웹 경로에 바로가기(.lnk) 파일이 있습니다: {', '.join(found[:5])}")
    return good("웹 경로에 바로가기(.lnk) 파일이 없습니다")


def web13(section: Section, _: ParsedLog) -> Judgement:
    filters = [c for c in _confs(section, "add") if "fileExtension" in c.attrs]
    allowed = [c for c in filters if _true(c, "allowed")]
    if allowed:
        return vulnerable(f"요청 필터링에서 .asa·.asax 요청을 허용합니다: {_where(allowed)}")
    denied = {
        c.attrs["fileExtension"].lower()
        for c in filters
        if c.attrs.get("allowed", "").lower() == "false"
    }
    handlers = [
        c
        for c in _confs(section, "add")
        if "path" in c.attrs
        and "HttpForbiddenHandler" not in c.attrs.get("type", "")
        and c.attrs["path"].lower().lstrip("*") not in denied
    ]
    if handlers:
        return vulnerable(
            ".asa·.asax 요청을 처리하는 매핑이 있고 요청 필터링으로 거부하지 않습니다: "
            f"{_where(handlers)}"
        )
    return good(".asa·.asax 요청은 요청 필터링으로 거부되거나 처리 매핑이 없습니다")


def web14(section: Section, _: ParsedLog) -> Judgement:
    aces = _acl(section)
    if not aces:
        return good("사이트 루트에 web.config 가 없습니다")
    loose = [
        a
        for a in aces
        if a.get("ID", "").lower() == "everyone"
        or (a.get("ID", "").lower() in BROAD_GROUPS and WRITE_RIGHTS.search(a.get("RIGHTS", "")))
    ]
    if loose:
        detail = ", ".join(f"{a.get('ACL')}:{a.get('ID')}({a.get('RIGHTS')})" for a in loose[:5])
        return vulnerable(
            f"web.config 에 일반 사용자(Everyone·Users) 쓰기·전체 권한이 있습니다: {detail}"
        )
    return good("사이트 web.config 에 일반 사용자 쓰기 권한이 없습니다")


def web15(section: Section, _: ParsedLog) -> Judgement:
    handlers = {c.attrs.get("path", ""): c for c in _confs(section, "add")}
    if handlers:
        return vulnerable(f"취약한 확장자 매핑이 있습니다: {', '.join(sorted(handlers))}")
    return good("취약한 확장자(.htr·.idc·.stm·.shtml·.printer·.htw·.ida·.idq) 매핑이 없습니다")


def web16(section: Section, _: ParsedLog) -> Judgement:
    problems = []
    detailed = [
        c
        for c in _confs(section, "httpErrors")
        if c.attrs.get("errorMode", "").lower() == "detailed"
    ]
    if detailed:
        problems.append("오류 페이지에 상세 정보(Detailed) 표시")
    powered = [
        c for c in _confs(section, "add") if c.attrs.get("name", "").lower() == "x-powered-by"
    ]
    removed = [
        c
        for c in _confs(section, "remove", "clear")
        if c.element == "clear" or c.attrs.get("name", "").lower() == "x-powered-by"
    ]
    if powered and not removed:
        problems.append("X-Powered-By 헤더 전송")
    filtering = _confs(section, "requestFiltering")
    if not any(_true(c, "removeServerHeader") for c in filtering):
        problems.append("Server 헤더 전송(removeServerHeader 미설정)")
    if problems:
        return vulnerable(f"응답에 서버 정보가 노출됩니다: {', '.join(problems)}")
    return good("Server·X-Powered-By 헤더와 상세 오류 정보를 노출하지 않습니다")


def web18(section: Section, _: ParsedLog) -> Judgement:
    authoring = [c for c in _confs(section, "authoring") if _true(c, "enabled")]
    if authoring:
        return vulnerable(f"WebDAV 작성 기능이 켜져 있습니다: {_where(authoring)}")
    installed = _confs(section, "add")
    if installed:
        return good(
            "WebDAV 모듈은 설치되어 있으나 작성 기능은 꺼져 있습니다"
            "(사용하지 않으면 기능 제거 권고)"
        )
    return good("WebDAV 를 쓰지 않습니다")


def web19(section: Section, _: ParsedLog) -> Judgement:
    handlers = {c.attrs.get("path", ""): c for c in _confs(section, "add")}
    if handlers:
        return vulnerable(f"SSI 확장자 매핑이 있습니다: {', '.join(sorted(handlers))}")
    return good("SSI(.shtml·.shtm·.stm) 매핑이 없습니다")


def web20(section: Section, _: ParsedLog) -> Judgement:
    sites = _sites(section)
    if not sites:
        return vulnerable(f"사이트 바인딩을 확인하지 못했습니다 {MANUAL}")
    plain = [n for n, b in sites.items() if not any(x.lower().startswith("https:") for x in b)]
    if plain:
        return vulnerable(f"HTTPS 바인딩이 없는 사이트: {', '.join(plain)}")
    return good(f"사이트 {len(sites)}개 모두 HTTPS 바인딩이 있습니다")


def web21(section: Section, _: ParsedLog) -> Judgement:
    sites = _sites(section)
    http_sites = [n for n, b in sites.items() if any(x.lower().startswith("http:") for x in b)]
    if not http_sites:
        return good("HTTP(평문) 바인딩이 있는 사이트가 없습니다")
    redirect = [
        c
        for c in _confs(section, "httpRedirect")
        if _true(c, "enabled") and c.attrs.get("destination", "").lower().startswith("https://")
    ]
    rewrite = [
        c
        for c in _confs(section, "action")
        if c.attrs.get("type", "").lower() == "redirect"
        and "https://" in c.attrs.get("url", "").lower()
    ]
    require_ssl = [
        c for c in _confs(section, "access") if "ssl" in c.attrs.get("sslFlags", "").lower()
    ]
    if redirect or rewrite or require_ssl:
        return good(
            f"HTTP 요청을 HTTPS 로 전환하거나 SSL 을 요구합니다: "
            f"{_where(redirect + rewrite + require_ssl, 3)}"
        )
    return vulnerable(
        f"HTTP 바인딩 사이트에 HTTPS 전환(리디렉션·SSL 필수) 설정이 없습니다: "
        f"{', '.join(http_sites)}"
    )


def web22(section: Section, _: ParsedLog) -> Judgement:
    modes = [
        c.attrs.get("errorMode", "")
        for c in _confs(section, "httpErrors")
        if c.attrs.get("errorMode")
    ]
    effective = modes[-1] if modes else "DetailedLocalOnly"
    if any(m.lower() != "custom" for m in modes) or not modes:
        return vulnerable(
            f"오류 페이지 모드가 '사용자 지정 오류 페이지(Custom)'가 아닙니다(현재: {effective})"
        )
    return good("오류 페이지 모드가 '사용자 지정 오류 페이지(Custom)'입니다")


def web24(section: Section, _: ParsedLog) -> Judgement:
    found = [r.get("UPLOAD_DIR", "") for r in kv_rows(section, "UPLOAD_DIR")]
    detail = f" 웹 경로 안 업로드로 보이는 폴더: {', '.join(found[:3])}." if found else ""
    return vulnerable(
        "업로드 파일이 웹 경로 밖에 저장되고 실행·일반 사용자 접근이 막혀 있는지는 "
        f"애플리케이션 구성에 따라 달라 자동 판정할 수 없습니다.{detail} {MANUAL}"
    )


def web25(section: Section, log: ParsedLog) -> Judgement:
    version = re.search(r"(\d+)\.(\d+)", section.text().split("IIS_VERSION=", 1)[-1])
    if version and int(version.group(1)) < 10:
        return vulnerable(
            f"IIS {version.group(0)} 은 지원이 끝난 Windows Server 버전에 포함됩니다"
            "(2016 이상으로 업그레이드)"
        )
    hotfix = kv_rows(section, "LATEST_HOTFIX")
    collected = log.info.get("DATE", [])
    if not hotfix or not collected:
        return vulnerable(f"최근 보안 업데이트 설치일을 확인하지 못했습니다 {MANUAL}")
    installed = date.fromisoformat(hotfix[0]["INSTALLED"])
    age = (date.fromisoformat(collected[0]) - installed).days
    if age > PATCH_MAX_AGE_DAYS:
        return vulnerable(
            f"마지막 Windows 업데이트({hotfix[0].get('LATEST_HOTFIX')}, {installed})가 {age}일 "
            "전입니다"
            "(IIS 보안 수정은 Windows 누적 업데이트로 배포)"
        )
    return good(f"최근 Windows 업데이트 {hotfix[0].get('LATEST_HOTFIX')}({installed}, {age}일 전)")


def web26(section: Section, _: ParsedLog) -> Judgement:
    if "MISSING=" in section.text() and not _acl(section):
        return vulnerable(f"IIS 로그 폴더를 찾지 못했습니다 {MANUAL}")
    broad = [a for a in _acl(section) if a.get("ID", "").lower() in BROAD_GROUPS]
    if broad:
        detail = ", ".join(f"{a.get('ID')}({a.get('RIGHTS')})" for a in broad[:5])
        return vulnerable(f"IIS 로그 폴더에 일반 사용자 권한이 있습니다: {detail}")
    return good("IIS 로그 폴더에 Everyone·Users 권한이 없습니다")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("IIS 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "WEB-01": _not_applicable,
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
    "WEB-17": _not_applicable,
    "WEB-18": web18,
    "WEB-19": web19,
    "WEB-20": web20,
    "WEB-21": web21,
    "WEB-22": web22,
    "WEB-23": _not_applicable,
    "WEB-24": web24,
    "WEB-25": web25,
    "WEB-26": web26,
}

IIS_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _JUDGES.items()]
