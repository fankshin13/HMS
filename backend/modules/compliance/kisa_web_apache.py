"""KISA 2026 상세가이드 웹 서비스(WEB-01~WEB-26) Apache HTTP Server 판정 규칙.

표준 스크립트 kisa_check_apache.sh 출력 기준.
- 설정 지시자: 'CONF=<파일>:<줄> <지시자> <값...>' (주석 제외, Include 된 파일 전체)
- 모듈: 'MODULE=<이름> LOADED=0|1', 파일 권한: 'FILE=<경로> OWNER= GROUP= MODE= TYPE='
- 가이드 점검 대상에 Apache 가 없는 항목은 '해당없음', 업로드 경로(WEB-24)는 수동 확인.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows
from modules.parser.log_parser import ParsedLog, Section

# 알려진 취약점이 수정된 2.4 최신 계열 기준(2025-07 2.4.65). 새 보안 릴리스가 나오면 올린다.
MIN_SAFE_VERSION = (2, 4, 65)
REQUIRED_ERROR_CODES = ("400", "401", "403", "404", "500")
DEFAULT_ALIASES = ("/icons", "/manual")
DEFAULT_DOCROOTS = {
    "/var/www/html",
    "/var/www",
    "/var/www/htdocs",
    "/usr/local/apache/htdocs",
    "/usr/local/apache2/htdocs",
    "/usr/local/httpd/htdocs",
}


@dataclass(frozen=True)
class Directive:
    where: str  # 파일:줄
    name: str
    args: list[str]

    @property
    def text(self) -> str:
        return f"{self.where} {self.name} {' '.join(self.args)}".strip()


_CONF = re.compile(r"^CONF=(\S+)\s+(\S+)\s*(.*)$")


def _directives(section: Section, *wanted: str) -> list[Directive]:
    lowered = {w.lower() for w in wanted}
    found = []
    for line in section.lines:
        match = _CONF.match(line.strip())
        if not match:
            continue
        name = match.group(2).rstrip(">")
        if not lowered or name.lower() in lowered:
            args = [a.strip("\"'") for a in match.group(3).rstrip(">").split()]
            found.append(Directive(match.group(1), name, args))
    return found


def _loaded(section: Section, *module: str) -> bool:
    rows = {r.get("MODULE", ""): r.get("LOADED") for r in kv_rows(section, "MODULE")}
    return any(rows.get(m) == "1" for m in module)


def _module_known(section: Section) -> bool:
    return bool(kv_rows(section, "MODULE"))


def _option_on(directive: Directive, *option: str) -> bool:
    """Options 지시자에서 해당 옵션(또는 All)이 켜져 있는지. '-옵션'은 끈 것."""
    wanted = {o.lower() for o in option}
    for arg in directive.args:
        word = arg.lower()
        if word.startswith("-"):
            continue
        word = word.lstrip("+")
        if word in wanted or (word == "all" and "multiviews" not in wanted):
            return True
    return False


def _where(items: list[Directive], limit: int = 5) -> str:
    shown = "; ".join(d.text for d in items[:limit])
    return shown + (f" 외 {len(items) - limit}건" if len(items) > limit else "")


def _short(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _version(text: str) -> tuple[int, ...] | None:
    match = re.search(r"Apache/(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(g) for g in match.groups()) if match else None


def _other_bits(mode: str) -> int:
    try:
        return int(mode, 8) & 0o007
    except ValueError:
        return 0


# --- 항목별 판정 ---------------------------------------------------------------------------------


def web04(section: Section, _: ParsedLog) -> Judgement:
    if _module_known(section) and not _loaded(section, "autoindex_module"):
        return good("디렉터리 리스팅 모듈(mod_autoindex)을 쓰지 않습니다")
    on = [d for d in _directives(section, "Options") if _option_on(d, "Indexes")]
    if on:
        return vulnerable(f"Options 에 Indexes 가 켜져 있습니다: {_where(on)}")
    return good("모든 Options 지시자에 Indexes 가 없습니다")


def web05(section: Section, _: ParsedLog) -> Judgement:
    if _module_known(section) and not _loaded(section, "cgi_module", "cgid_module"):
        return good("CGI 모듈(mod_cgi·mod_cgid)을 쓰지 않습니다")
    exec_cgi = [d for d in _directives(section, "Options") if _option_on(d, "ExecCGI")]
    handlers = [
        d
        for d in _directives(section, "AddHandler", "SetHandler")
        if any(a.lower() == "cgi-script" for a in d.args)
    ]
    if handlers:
        return vulnerable(f"확장자·위치 단위로 CGI 실행을 허용합니다: {_where(handlers)}")
    aliases = _directives(section, "ScriptAlias", "ScriptAliasMatch")
    if exec_cgi and not aliases:
        return vulnerable(f"Options 에 ExecCGI 가 켜져 있습니다: {_where(exec_cgi)}")
    if aliases:
        return good(f"CGI 실행이 지정 디렉터리로 제한되어 있습니다: {_where(aliases)}")
    return good("CGI 실행 설정이 없습니다")


def web06(section: Section, _: ParsedLog) -> Judgement:
    overrides = _directives(section, "AllowOverride")
    auth = [d for d in overrides if any(a.lower() in ("authconfig", "all") for a in d.args)]
    if auth:
        return good(f"AllowOverride 로 디렉터리 사용자 인증을 쓸 수 있습니다: {_where(auth)}")
    current = _where(overrides) if overrides else "설정 없음(기본값 None)"
    return vulnerable(
        "KISA 기준: 웹 디렉터리에 AllowOverride AuthConfig 를 설정해 상위 디렉터리 접근을 "
        f"사용자 인증으로 제한해야 합니다. 현재: {current}"
    )


def web07(section: Section, _: ParsedLog) -> Judgement:
    exists = [r.get("EXISTS", "") for r in kv_rows(section, "EXISTS")]
    manual_alias = [
        d for d in _directives(section, "Alias") if d.args and d.args[0].rstrip("/") == "/manual"
    ]
    if exists or manual_alias:
        found = exists + [d.text for d in manual_alias]
        return vulnerable(f"기본 매뉴얼 파일·경로가 남아 있습니다: {', '.join(found[:5])}")
    return good("기본 매뉴얼·샘플 디렉터리가 없습니다")


def web08(section: Section, _: ParsedLog) -> Judgement:
    limits = [
        d
        for d in _directives(section, "LimitRequestBody")
        if d.args and d.args[0].isdigit() and int(d.args[0]) > 0
    ]
    if limits:
        return good(f"요청 본문 크기를 제한합니다: {_where(limits)}")
    return vulnerable(
        "LimitRequestBody 로 업로드 용량을 제한하지 않았습니다(0 은 무제한, 미설정 시 기본 1GiB)"
    )


def web09(section: Section, _: ParsedLog) -> Judgement:
    procs = kv_rows(section, "PROCESS_USER")
    pids = {p.get("PID") for p in procs}
    workers = [p for p in procs if p.get("PPID") in pids]
    configured = [d for d in _directives(section, "User") if d.args]
    env_user = [
        r.get("ENVVARS_APACHE_RUN_USER", "") for r in kv_rows(section, "ENVVARS_APACHE_RUN_USER")
    ]
    root_workers = [p for p in workers if p.get("PROCESS_USER") == "root"]
    root_conf = [d for d in configured if d.args[0] == "root"]
    if "root" in env_user:
        root_conf.append(Directive("envvars", "APACHE_RUN_USER", ["root"]))
    if root_workers or root_conf:
        return vulnerable("요청을 처리하는 Apache 자식 프로세스가 root 권한으로 구동됩니다")
    users = sorted({p.get("PROCESS_USER", "") for p in workers} | {d.args[0] for d in configured})
    if not users:
        return vulnerable(f"Apache 구동 계정을 확인하지 못했습니다 {MANUAL}")
    return good(
        f"요청 처리 프로세스가 관리자 아닌 계정({', '.join(u for u in users if u)})으로 구동됩니다"
        "(부모 프로세스의 root 는 포트 바인딩용)"
    )


def web10(section: Section, _: ParsedLog) -> Judgement:
    forward = [
        d
        for d in _directives(section, "ProxyRequests", "AllowCONNECT")
        if d.name.lower() == "allowconnect" or (d.args and d.args[0].lower() == "on")
    ]
    if forward and (not _module_known(section) or _loaded(section, "proxy_module")):
        return vulnerable(f"정방향 프록시(Forward Proxy)가 켜져 있습니다: {_where(forward)}")
    reverse = _directives(section, "ProxyPass")
    if reverse:
        return good(
            "정방향 프록시는 꺼져 있고 역방향 프록시만 씁니다(업무 필요 여부 확인): "
            f"{_where(reverse, 3)}"
        )
    return good("프록시 설정이 없습니다")


def web11(section: Section, log: ParsedLog) -> Judgement:
    roots = _directives(section, "DocumentRoot")
    server_root = (log.info.get("SERVER_ROOT") or [""])[0]
    defaults = DEFAULT_DOCROOTS | ({f"{server_root.rstrip('/')}/htdocs"} if server_root else set())
    if not roots:
        return vulnerable("DocumentRoot 를 지정하지 않아 기본 경로(htdocs)를 씁니다")
    default_used = [d for d in roots if d.args and d.args[0].rstrip("/") in defaults]
    if default_used:
        return vulnerable(
            "DocumentRoot 가 설치 기본 경로입니다(별도 업무 경로로 분리 권고): "
            f"{_where(default_used)}"
        )
    return good(f"DocumentRoot 가 별도 경로로 지정되어 있습니다: {_where(roots, 3)}")


def web12(section: Section, _: ParsedLog) -> Judgement:
    on = [d for d in _directives(section, "Options") if _option_on(d, "FollowSymLinks")]
    if on:
        return vulnerable(
            f"Options 에 FollowSymLinks(심볼릭 링크 허용)가 켜져 있습니다: {_where(on)}"
        )
    return good("FollowSymLinks 가 켜진 디렉터리가 없습니다")


def web14(section: Section, _: ParsedLog) -> Judgement:
    files = kv_rows(section, "FILE")
    if not files:
        return vulnerable(f"설정 파일 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _other_bits(f.get("MODE", "")) or f.get("OWNER") != "root"]
    if loose:
        detail = ", ".join(
            f"{_short(f.get('FILE', ''))}({f.get('OWNER')}:{f.get('MODE')})" for f in loose[:6]
        )
        more = f" 외 {len(loose) - 6}개" if len(loose) > 6 else ""
        return vulnerable(
            f"일반 사용자 권한이 있거나 root 소유가 아닌 설정 파일: {detail}{more} (권고 750 이하)"
        )
    return good(f"설정 파일 {len(files)}개 모두 root 소유이고 일반 사용자 권한이 없습니다")


def _last_value(section: Section, name: str) -> str | None:
    found = _directives(section, name)
    return found[-1].args[0] if found and found[-1].args else None


def web16(section: Section, _: ParsedLog) -> Judgement:
    tokens = _last_value(section, "ServerTokens")
    signature = _last_value(section, "ServerSignature")
    problems = []
    if (tokens or "Full").lower() not in ("prod", "productonly"):
        problems.append(f"ServerTokens {tokens or '미설정(기본 Full)'}")
    if (signature or "Off").lower() != "off":
        problems.append(f"ServerSignature {signature}")
    if problems:
        return vulnerable(f"응답 헤더·오류 페이지에 버전 정보가 노출됩니다: {', '.join(problems)}")
    return good(f"ServerTokens {tokens}, ServerSignature {signature or 'Off(기본)'}")


def web17(section: Section, _: ParsedLog) -> Judgement:
    aliases = _directives(section, "Alias", "AliasMatch", "ScriptAlias")
    default = [d for d in aliases if d.args and d.args[0].rstrip("/") in DEFAULT_ALIASES]
    if default:
        return vulnerable(f"설치 기본 가상 디렉터리가 남아 있습니다: {_where(default)}")
    if aliases:
        return good(f"기본 가상 디렉터리는 없습니다(업무 필요 여부 확인): {_where(aliases, 3)}")
    return good("가상 디렉터리(Alias)가 없습니다")


def web18(section: Section, _: ParsedLog) -> Judgement:
    on = [d for d in _directives(section, "Dav") if d.args and d.args[0].lower() != "off"]
    if on and (not _module_known(section) or _loaded(section, "dav_module")):
        return vulnerable(f"WebDAV 가 켜져 있습니다: {_where(on)}")
    return good("WebDAV 를 쓰지 않습니다")


def web19(section: Section, _: ParsedLog) -> Judgement:
    if _module_known(section) and not _loaded(section, "include_module"):
        return good("SSI 모듈(mod_include)을 쓰지 않습니다")
    on = [d for d in _directives(section, "Options") if _option_on(d, "Includes", "IncludesNOEXEC")]
    filters = [
        d
        for d in _directives(section, "AddOutputFilter")
        if any(a.upper() == "INCLUDES" for a in d.args)
    ]
    if on or filters:
        return vulnerable(f"SSI(Server Side Includes)가 켜져 있습니다: {_where(on + filters)}")
    return good("SSI 를 켠 디렉터리가 없습니다")


def _ssl_on(section: Section) -> list[Directive]:
    if _module_known(section) and not _loaded(section, "ssl_module"):
        return []
    return [d for d in _directives(section, "SSLEngine") if d.args and d.args[0].lower() == "on"]


def web20(section: Section, _: ParsedLog) -> Judgement:
    on = _ssl_on(section)
    if on:
        return good(f"SSL/TLS 가 켜져 있습니다: {_where(on, 3)}")
    return vulnerable("SSL/TLS(mod_ssl, SSLEngine on)를 쓰지 않습니다")


def web21(section: Section, log: ParsedLog) -> Judgement:
    ssl_section = log.sections.get("WEB-20")
    if ssl_section is not None and not _ssl_on(ssl_section):
        return vulnerable("HTTPS 를 쓰지 않아 HTTP 접속을 HTTPS 로 전환하지 않습니다")
    redirects = [
        d
        for d in _directives(section, "Redirect", "RedirectMatch", "RewriteRule")
        if any(a.lower().startswith("https://") for a in d.args)
    ]
    if redirects:
        return good(f"HTTP 요청을 HTTPS 로 전환합니다: {_where(redirects, 3)}")
    return vulnerable("HTTP 요청을 HTTPS 로 전환하는 Redirect·RewriteRule 이 없습니다")


def web22(section: Section, _: ParsedLog) -> Judgement:
    codes = {d.args[0] for d in _directives(section, "ErrorDocument") if d.args}
    missing = [c for c in REQUIRED_ERROR_CODES if c not in codes]
    if missing:
        return vulnerable(
            f"오류 페이지를 따로 지정하지 않은 코드: {', '.join(missing)} "
            "(기본 페이지에 서버 정보 노출 가능)"
        )
    return good(
        f"주요 오류 코드({', '.join(REQUIRED_ERROR_CODES)})에 별도 오류 페이지를 지정했습니다"
    )


def web24(section: Section, _: ParsedLog) -> Judgement:
    found = _directives(section)
    detail = f" 업로드 관련 경로: {_where(found, 3)}" if found else ""
    return vulnerable(
        "업로드 파일이 웹 경로와 분리되고 실행·일반 사용자 접근이 막혀 있는지는 "
        "애플리케이션 구성에 따라 "
        f"달라 자동 판정할 수 없습니다.{detail} {MANUAL}"
    )


def web25(section: Section, log: ParsedLog) -> Judgement:
    text = " ".join(log.info.get("PRODUCT_VERSION", [])) + " " + section.text()
    version = _version(text)
    if version is None:
        return vulnerable(f"Apache 버전을 확인하지 못했습니다 {MANUAL}")
    shown = ".".join(map(str, version))
    if version[:2] < (2, 4):
        return vulnerable(f"Apache {shown} 은 지원이 끝난 버전입니다(2.4 최신으로 업그레이드)")
    baseline = ".".join(map(str, MIN_SAFE_VERSION))
    if version >= MIN_SAFE_VERSION:
        return good(f"Apache {shown} (보안 기준 {baseline} 이상, 최신 여부는 주기적으로 확인)")
    package = kv_rows(section, "PACKAGE")
    if package:
        pkg = section.text().split("PACKAGE=", 1)[1].splitlines()[0]
        return vulnerable(
            f"Apache {shown} 은 보안 기준 {baseline} 보다 낮습니다. "
            f"배포판 패키지({pkg})는 보안 수정이 "
            f"백포트되므로 배포판 최신 보안 업데이트 적용 여부를 확인하세요 {MANUAL}"
        )
    return vulnerable(f"Apache {shown} 은 보안 기준 {baseline} 보다 낮습니다(최신 2.4 로 업데이트)")


def web26(section: Section, _: ParsedLog) -> Judgement:
    files = kv_rows(section, "FILE")
    if not files:
        return vulnerable(f"로그 경로 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _other_bits(f.get("MODE", ""))]
    if loose:
        detail = ", ".join(f"{f.get('FILE')}({f.get('MODE')})" for f in loose[:5])
        return vulnerable(f"일반 사용자가 접근할 수 있는 로그 경로: {detail}")
    return good(f"로그 디렉터리·파일 {len(files)}개에 일반 사용자 권한이 없습니다")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("Apache 점검 대상이 아닙니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "WEB-01": _not_applicable,
    "WEB-02": _not_applicable,
    "WEB-03": _not_applicable,
    "WEB-04": web04,
    "WEB-05": web05,
    "WEB-06": web06,
    "WEB-07": web07,
    "WEB-08": web08,
    "WEB-09": web09,
    "WEB-10": web10,
    "WEB-11": web11,
    "WEB-12": web12,
    "WEB-13": _not_applicable,
    "WEB-14": web14,
    "WEB-15": _not_applicable,
    "WEB-16": web16,
    "WEB-17": web17,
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

APACHE_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _JUDGES.items()]
