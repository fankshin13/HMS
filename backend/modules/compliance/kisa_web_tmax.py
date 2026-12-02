"""KISA 2026 상세가이드 웹 서비스(WEB-01~WEB-26) JEUS 8·WebtoB 5 판정 규칙.

표준 스크립트 kisa_check_jeus.sh·kisa_check_webtob.sh 출력 기준.
- JEUS: 'JEUS_USER=<이름> GROUPS=<그룹> PASSWORD_SCHEME=<{SHA-256} 등>'(비밀번호 값은 수집 안 함),
  'ALLOW_INDEXING=', 'ALIAS=', 'MAPPING=', 'ERROR_CODE=', 'APP_PATH=', 'FILE=... MODE=' 등
- WebtoB: 'HTTPM=*<절> <이름> 속성 = 값, ...' (http.m 항목을 한 줄로 편 것, # 주석 제외)
- 가이드 점검 대상에 제품이 없는 항목은 '해당없음'.
- 업로드 경로(WEB-24)·제품 패치 수준(WEB-25)은 수동 확인.
  TmaxSoft 제품은 공개된 최신 Fix 목록이 없어 버전만 남기고 기술지원 확인으로 둔다.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from modules.compliance.judgement import Judgement, Rule, good, na, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows, names
from modules.parser.log_parser import ParsedLog, Section

REQUIRED_ERROR_CODES = ("400", "401", "403", "404", "500")
DEFAULT_ADMIN_NAMES = {"administrator", "admin", "jeus", "root", "manager"}
SAFE_SCHEMES = re.compile(r"^\{S?SHA-?(256|384|512)\}$", re.IGNORECASE)
STANDARD_MAPPINGS = {"jsp", "default", "jspx"}
WEBDAV_METHODS = re.compile(
    r"\b(PROPFIND|PROPPATCH|PUT|DELETE|MKCOL|COPY|MOVE|LOCK|UNLOCK)\b", re.I
)


def _mode(value: str) -> int:
    try:
        return int(value, 8) & 0o777
    except ValueError:
        return 0


def _files(section: Section) -> list[dict[str, str]]:
    return kv_rows(section, "FILE")


def _short(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _other_access(section: Section, what: str, hint: str) -> Judgement:
    files = _files(section)
    if not files:
        return vulnerable(f"{what} 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _mode(f.get("MODE", "")) & 0o007]
    if loose:
        detail = ", ".join(f"{_short(f.get('FILE', ''))}({f.get('MODE')})" for f in loose[:6])
        return vulnerable(f"일반 사용자 권한이 있는 {what}: {detail} ({hint})")
    return good(f"{what} {len(files)}개에 일반 사용자 권한이 없습니다")


def _error_codes(found: set[str]) -> Judgement:
    missing = [c for c in REQUIRED_ERROR_CODES if c not in found]
    if missing:
        return vulnerable(f"오류 페이지를 따로 지정하지 않은 코드: {', '.join(missing)}")
    return good(f"주요 오류 코드({', '.join(REQUIRED_ERROR_CODES)})에 오류 페이지를 지정했습니다")


def _upload_manual(found: list[str]) -> Judgement:
    detail = f" 업로드 관련 설정: {', '.join(found[:3])}." if found else ""
    return vulnerable(
        "업로드 파일이 웹 경로와 분리되고 실행·일반 사용자 접근이 막혀 있는지는 "
        f"애플리케이션 구성에 따라 달라 자동 판정할 수 없습니다.{detail} {MANUAL}"
    )


def _process(section: Section, product: str) -> Judgement:
    procs = kv_rows(section, "PROCESS_USER")
    configured = [line for line in section.lines if re.match(r"^NODE_user *= *\"?root", line, re.I)]
    if not procs and not configured:
        return vulnerable(f"실행 중인 {product} 프로세스를 확인하지 못했습니다 {MANUAL}")
    if any(p.get("PROCESS_USER") == "root" for p in procs) or configured:
        return vulnerable(f"{product} 가 root 권한으로 구동됩니다")
    return good(f"{product} 가 관리자 아닌 계정({names(procs, 'PROCESS_USER')})으로 구동됩니다")


def _not_applicable(section: Section, _: ParsedLog) -> Judgement:
    for line in section.lines:
        if line.startswith("NOT_APPLICABLE="):
            return na(line.removeprefix("NOT_APPLICABLE=").strip())
    return na("점검 대상이 아닙니다")


# --- JEUS ---------------------------------------------------------------------------------------


def _jeus_admins(section: Section) -> list[dict[str, str]]:
    return [
        u for u in kv_rows(section, "JEUS_USER") if "administrators" in u.get("GROUPS", "").lower()
    ]


def jeus01(section: Section, _: ParsedLog) -> Judgement:
    admins = _jeus_admins(section)
    if not admins:
        return vulnerable(f"accounts.xml 에서 관리자 계정을 확인하지 못했습니다 {MANUAL}")
    default = [u for u in admins if u.get("JEUS_USER", "").lower() in DEFAULT_ADMIN_NAMES]
    if default:
        return vulnerable(f"기본·추측 쉬운 관리자 계정명을 씁니다: {names(default, 'JEUS_USER')}")
    return good(f"관리자 계정 {len(admins)}개가 기본 계정명이 아닙니다")


def jeus02(section: Section, _: ParsedLog) -> Judgement:
    admins = _jeus_admins(section)
    if not admins:
        return vulnerable(f"accounts.xml 에서 관리자 계정을 확인하지 못했습니다 {MANUAL}")
    weak = [u for u in admins if not SAFE_SCHEMES.match(u.get("PASSWORD_SCHEME", ""))]
    if weak:
        detail = ", ".join(f"{u.get('JEUS_USER')}({u.get('PASSWORD_SCHEME')})" for u in weak[:5])
        return vulnerable(f"관리자 비밀번호가 SHA-256 이상 해시로 저장되지 않았습니다: {detail}")
    return good(
        "관리자 비밀번호가 SHA-256 이상 해시로 저장되어 있습니다(복잡도는 비밀번호 정책으로 관리)"
    )


def jeus03(section: Section, _: ParsedLog) -> Judgement:
    files = _files(section)
    if not files:
        return vulnerable(f"accounts.xml·policies.xml 권한을 확인하지 못했습니다 {MANUAL}")
    loose = [f for f in files if _mode(f.get("MODE", "")) & ~0o600]
    if loose:
        detail = ", ".join(f"{_short(f.get('FILE', ''))}({f.get('MODE')})" for f in loose)
        return vulnerable(f"비밀번호·역할 파일 권한이 600 보다 넓습니다: {detail}")
    return good("accounts.xml·policies.xml 권한이 600 이하입니다")


def jeus04(section: Section, _: ParsedLog) -> Judgement:
    on = [
        r
        for r in kv_rows(section, "ALLOW_INDEXING")
        if r.get("ALLOW_INDEXING", "").lower() == "true"
    ]
    if on:
        return vulnerable(
            f"allow-indexing 이 true 입니다: {', '.join(_short(r.get('FILE', '')) for r in on)}"
        )
    return good("allow-indexing 을 켠 설정이 없습니다(기본값 false)")


def _exists(section: Section, what: str) -> Judgement:
    found = [r.get("EXISTS", "") for r in kv_rows(section, "EXISTS")]
    if found:
        return vulnerable(f"{what}가 남아 있습니다: {', '.join(found)}")
    return good(f"{what}가 없습니다")


def jeus07(section: Section, _: ParsedLog) -> Judgement:
    return _exists(section, "기본 매뉴얼·샘플 디렉터리")


def jeus08(section: Section, _: ParsedLog) -> Judgement:
    apps = {r.get("APP_WEB_XML", "") for r in kv_rows(section, "APP_WEB_XML")}
    limited = {r.get("FILE", "") for r in kv_rows(section, "MAX_FILE_SIZE")}
    if not apps:
        return vulnerable(
            "압축 해제된 애플리케이션 web.xml 이 없어 "
            f"업로드 용량 제한을 확인하지 못했습니다 {MANUAL}"
        )
    missing = sorted(apps - limited)
    if missing:
        shown = ", ".join(p.split("/WEB-INF")[0].rsplit("/", 1)[-1] for p in missing[:5])
        return vulnerable(
            f"multipart-config max-file-size 로 업로드 용량을 제한하지 않은 애플리케이션: {shown}"
        )
    return good(f"애플리케이션 {len(apps)}개 모두 업로드 용량을 제한합니다")


def jeus09(section: Section, _: ParsedLog) -> Judgement:
    return _process(section, "JEUS")


def jeus10(section: Section, _: ParsedLog) -> Judgement:
    found = [r.get("PROXY", "") for r in kv_rows(section, "PROXY")] + [
        r.get("PROXY_APP", "") for r in kv_rows(section, "PROXY_APP")
    ]
    if found:
        return vulnerable(
            "프록시 설정·ReverseProxy 애플리케이션이 있습니다"
            f"(불필요하면 제거): {', '.join(found[:3])}"
        )
    return good("프록시 설정이 없습니다")


def jeus11(section: Section, log: ParsedLog) -> Judgement:
    home = (log.info.get("JEUS_HOME") or [""])[0].rstrip("/")
    paths = [r.get("APP_PATH", "") for r in kv_rows(section, "APP_PATH")]
    if not paths:
        return good("배포된 애플리케이션이 없습니다")
    inside = [p for p in paths if home and p.startswith(f"{home}/")]
    if inside:
        return vulnerable(
            "애플리케이션이 JEUS 설치 경로 안에 있습니다"
            f"(별도 업무 경로 권고): {', '.join(inside[:3])}"
        )
    return good(f"애플리케이션 {len(paths)}개가 JEUS 설치 경로 밖의 별도 경로에 있습니다")


def jeus12(section: Section, _: ParsedLog) -> Judgement:
    aliases = kv_rows(section, "ALIAS")
    if aliases:
        return vulnerable(
            f"jeus-web-dd.xml 에 aliasing(경로 별칭)이 있습니다: {names(aliases, 'ALIAS')}"
        )
    return good("aliasing 설정이 없습니다")


def jeus13(section: Section, _: ParsedLog) -> Judgement:
    files = kv_rows(section, "DB_RESOURCE_FILE")
    if not files:
        return good("설정 파일에 DB 연결 비밀번호가 없습니다")
    loose = [f for f in files if _mode(f.get("MODE", "")) & ~0o600]
    if loose:
        detail = ", ".join(
            f"{_short(f.get('DB_RESOURCE_FILE', ''))}({f.get('MODE')})" for f in loose
        )
        return vulnerable(f"DB 연결 정보가 있는 설정 파일 권한이 600 보다 넓습니다: {detail}")
    return good("DB 연결 정보가 있는 설정 파일 권한이 600 이하입니다")


def jeus14(section: Section, _: ParsedLog) -> Judgement:
    return _other_access(section, "주요 설정 파일", "권고 750 이하")


def jeus15(section: Section, _: ParsedLog) -> Judgement:
    extra = [
        r
        for r in kv_rows(section, "MAPPING")
        if r.get("MAPPING", "").lower() not in STANDARD_MAPPINGS
    ]
    if extra:
        detail = ", ".join(f"{r.get('MAPPING')}({r.get('URL')})" for r in extra[:6])
        return vulnerable(f"기본(jsp) 외 공통 스크립트 매핑이 있습니다(필요 여부 확인): {detail}")
    return good("webcommon.xml 에 기본(jsp) 외 스크립트 매핑이 없습니다")


def jeus16(section: Section, _: ParsedLog) -> Judgement:
    options = [r.get("SERVER_INFO_OPTION", "") for r in kv_rows(section, "SERVER_INFO_OPTION")]
    domain = [r.get("DOMAIN_JVM_OPTION", "") for r in kv_rows(section, "DOMAIN_JVM_OPTION")]
    if (options and all(o.lower() == "false" for o in options)) or (
        not options and any(d.lower().endswith("=false") for d in domain)
    ):
        return good(
            "jeus.servlet.response.header.serverInfo=false 로 응답 헤더의 서버 정보를 숨깁니다"
        )
    return vulnerable(
        "JVM 옵션 -Djeus.servlet.response.header.serverInfo=false 가 없어 서버 정보가 노출됩니다"
    )


def jeus22(section: Section, _: ParsedLog) -> Judgement:
    return _error_codes({r.get("ERROR_CODE", "") for r in kv_rows(section, "ERROR_CODE")})


def jeus24(section: Section, _: ParsedLog) -> Judgement:
    return _upload_manual(
        [f"{r.get('UPLOAD_PARAM')}={r.get('PATH')}" for r in kv_rows(section, "UPLOAD_PARAM")]
    )


def _tmax_version(product: str, text: str, eol_major: int) -> Judgement:
    match = re.search(rf"{product}\D{{0,12}}(\d+)(?:\.(\d+))?", text, re.IGNORECASE)
    if not match:
        return vulnerable(f"{product} 버전을 확인하지 못했습니다 {MANUAL}")
    major = int(match.group(1))
    if major < eol_major:
        return vulnerable(f"{product} {major} 은 지원이 끝난 버전입니다(최신 버전으로 업그레이드)")
    shown = text.strip().splitlines()[0][:80]
    return vulnerable(
        f"{shown} — 최신 Fix 적용 여부는 TmaxSoft 기술지원(TechNet)에서 확인해야 합니다 {MANUAL}"
    )


def jeus25(section: Section, log: ParsedLog) -> Judgement:
    text = " ".join(log.info.get("PRODUCT_VERSION", [])) or section.text()
    return _tmax_version("JEUS", text, 7)


def jeus26(section: Section, _: ParsedLog) -> Judgement:
    return _other_access(section, "로그 디렉터리·파일", "권고: 디렉터리 750, 파일 640")


# --- WebtoB -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    section: str
    name: str
    attrs: dict[str, str]

    @property
    def text(self) -> str:
        return f"{self.section} {self.name}"


_ENTRY = re.compile(r"^HTTPM=(\*\S+)\s+(\S+)\s*(.*)$")
_PAIR = re.compile(r'(\w+)\s*=\s*("([^"]*)"|[^,\s]+)')


def _entries(section: Section, wanted: str | None = None) -> list[Entry]:
    found = []
    for line in section.lines:
        match = _ENTRY.match(line.strip())
        if not match or (wanted and match.group(1).upper() != f"*{wanted}"):
            continue
        attrs = {
            k.lower(): (quoted if quoted or raw.startswith('"') else raw)
            for k, raw, quoted in _PAIR.findall(match.group(3))
        }
        found.append(Entry(match.group(1).upper(), match.group(2), attrs))
    return found


def _with(section: Section, key: str) -> list[Entry]:
    return [e for e in _entries(section) if key in e.attrs]


def _list(items: list[Entry], limit: int = 4) -> str:
    return ", ".join(e.text for e in items[:limit])


def wtb04(section: Section, _: ParsedLog) -> Judgement:
    on = [
        e
        for e in _with(section, "options")
        if re.search(r"(^|[\s,+])Indexes", e.attrs["options"])
        and "-Indexes" not in e.attrs["options"]
    ]
    if on:
        return vulnerable(f"Options 에 Indexes 가 설정되어 있습니다: {_list(on)}")
    return good("Indexes 옵션을 켠 NODE·VHOST·URI 가 없습니다")


def wtb05(section: Section, _: ParsedLog) -> Judgement:
    cgi = _entries(section)
    if cgi:
        return vulnerable(f"CGI 서버 그룹·URI 가 활성화되어 있습니다: {_list(cgi)}")
    return good("CGI 서버 그룹·URI 가 없습니다")


def wtb06(section: Section, _: ParsedLog) -> Judgement:
    off = [
        e
        for e in _with(section, "upperdirrestrict")
        if e.attrs["upperdirrestrict"].upper().startswith("N")
    ]
    if off:
        return vulnerable(
            f"UpperDirRestrict = N 으로 상위 디렉터리 접근을 허용합니다: {_list(off)}"
        )
    return good("상위 디렉터리 접근 제한(UpperDirRestrict)이 기본값(Y)입니다")


def wtb07(section: Section, _: ParsedLog) -> Judgement:
    return _exists(section, "기본 매뉴얼·샘플 디렉터리")


def wtb08(section: Section, _: ParsedLog) -> Judgement:
    limited = [
        e
        for e in _with(section, "limitrequestbody")
        if e.attrs["limitrequestbody"].isdigit() and int(e.attrs["limitrequestbody"]) > 0
    ]
    if limited:
        return good(f"LimitRequestBody 로 요청 크기를 제한합니다: {_list(limited)}")
    return vulnerable(
        "LimitRequestBody 로 업로드·다운로드 용량을 제한하지 않았습니다(5MB 이하 권고)"
    )


def wtb09(section: Section, _: ParsedLog) -> Judgement:
    return _process(section, "WebtoB")


def wtb10(section: Section, _: ParsedLog) -> Judgement:
    proxies = _entries(section, "REVERSE_PROXY") + [
        e for e in _entries(section) if "reverse_proxy" in e.attrs
    ]
    if proxies:
        return vulnerable(f"Reverse Proxy 설정이 있습니다(불필요하면 제거): {_list(proxies)}")
    return good("Proxy 설정이 없습니다")


def wtb11(section: Section, log: ParsedLog) -> Judgement:
    roots = _with(section, "docroot")
    if not roots:
        return vulnerable("DOCROOT 를 지정하지 않았습니다")
    homes = {e.attrs.get("webtobdir", "").rstrip("/") for e in roots} | {
        (log.info.get("WEBTOBDIR") or [""])[0].rstrip("/")
    }
    default = [
        e for e in roots if e.attrs["docroot"].rstrip("/") in {f"{h}/docs" for h in homes if h}
    ]
    if default:
        return vulnerable(f"DOCROOT 가 설치 기본 경로(WEBTOBDIR/docs)입니다: {_list(default)}")
    return good(f"DOCROOT 가 별도 경로로 지정되어 있습니다: {_list(roots)}")


def wtb12(section: Section, _: ParsedLog) -> Judgement:
    aliases = _entries(section, "ALIAS")
    if aliases:
        detail = ", ".join(f"{e.name}({e.attrs.get('uri', '')})" for e in aliases[:5])
        return vulnerable(f"ALIAS 절에 경로 별칭이 있습니다(불필요하면 제거): {detail}")
    return good("ALIAS 설정이 없습니다")


def wtb14(section: Section, _: ParsedLog) -> Judgement:
    return _other_access(section, "설정 파일", "권고 750 이하")


def wtb16(section: Section, _: ParsedLog) -> Judgement:
    tokens = [e.attrs["servertokens"] for e in _with(section, "servertokens")]
    if tokens and all(t.lower() in ("prod", "productonly", "off") for t in tokens):
        return good(f"ServerTokens {', '.join(tokens)}")
    return vulnerable(
        "ServerTokens 가 Prod 가 아니어서 버전 정보가 노출됩니다"
        f"(현재: {', '.join(tokens) or '미설정'})"
    )


def wtb17(section: Section, _: ParsedLog) -> Judgement:
    aliases = _entries(section, "ALIAS")
    default = [
        e for e in aliases if re.search(r"/(cgi-bin|manual|samples?)/?$", e.attrs.get("uri", ""))
    ]
    if default:
        return vulnerable(f"기본·불필요 가상 디렉터리(ALIAS)가 있습니다: {_list(default)}")
    if aliases:
        return good(f"기본 가상 디렉터리는 없습니다(업무 필요 여부 확인): {_list(aliases)}")
    return good("가상 디렉터리(ALIAS)가 없습니다")


def wtb18(section: Section, _: ParsedLog) -> Judgement:
    dav = [e for e in _with(section, "method") if WEBDAV_METHODS.search(e.attrs["method"])]
    if dav:
        methods = sorted(
            {m.upper() for e in dav for m in WEBDAV_METHODS.findall(e.attrs["method"])}
        )
        return vulnerable(f"WebDAV 메서드를 허용합니다({', '.join(methods)}): {_list(dav)}")
    return good("WebDAV 메서드를 허용하지 않습니다")


def wtb19(section: Section, _: ParsedLog) -> Judgement:
    ssi = _entries(section)
    if ssi:
        return vulnerable(f"SSI 서버 그룹이 활성화되어 있습니다: {_list(ssi)}")
    return good("SSI 서버 그룹이 없습니다")


def _ssl(section: Section) -> list[Entry]:
    return [e for e in _with(section, "sslflag") if e.attrs["sslflag"].upper().startswith("Y")]


def wtb20(section: Section, _: ParsedLog) -> Judgement:
    on = _ssl(section)
    if on:
        return good(f"SSL/TLS(SSLFLAG = Y)를 씁니다: {_list(on)}")
    return vulnerable("SSLFLAG = Y 인 NODE·VHOST 가 없어 SSL/TLS 를 쓰지 않습니다")


def wtb21(section: Section, log: ParsedLog) -> Judgement:
    ssl_section = log.sections.get("WEB-20")
    if ssl_section is not None and not _ssl(ssl_section):
        return vulnerable("HTTPS 를 쓰지 않아 HTTP 접속을 HTTPS 로 전환하지 않습니다")
    rules = [
        line for line in section.lines if line.startswith("REWRITE=") and "https://" in line.lower()
    ]
    if rules:
        return good(
            "URLRewrite 로 HTTP 요청을 HTTPS 로 전환합니다: "
            f"{rules[0].removeprefix('REWRITE=')[:80]}"
        )
    return vulnerable("URLRewrite 로 HTTP 요청을 HTTPS 로 전환하는 규칙이 없습니다")


def wtb22(section: Section, _: ParsedLog) -> Judgement:
    codes = {e.attrs.get("status", e.name) for e in _entries(section, "ERRORDOCUMENT")}
    for e in _with(section, "errordocument"):
        codes |= {c.strip() for c in e.attrs["errordocument"].split(",")}
    return _error_codes(codes)


def wtb24(section: Section, _: ParsedLog) -> Judgement:
    return _upload_manual([f"{e.name}({e.attrs.get('uri', '')})" for e in _entries(section)])


def wtb25(section: Section, log: ParsedLog) -> Judgement:
    text = " ".join(log.info.get("PRODUCT_VERSION", [])) or section.text()
    return _tmax_version("WebtoB", text, 4)


def wtb26(section: Section, _: ParsedLog) -> Judgement:
    return _other_access(section, "로그 디렉터리·파일", "권고: 디렉터리 750, 파일 640")


_JEUS: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "WEB-01": jeus01, "WEB-02": jeus02, "WEB-03": jeus03, "WEB-04": jeus04,
    "WEB-05": _not_applicable, "WEB-06": _not_applicable, "WEB-07": jeus07, "WEB-08": jeus08,
    "WEB-09": jeus09, "WEB-10": jeus10, "WEB-11": jeus11, "WEB-12": jeus12,
    "WEB-13": jeus13, "WEB-14": jeus14, "WEB-15": jeus15, "WEB-16": jeus16,
    "WEB-17": _not_applicable, "WEB-18": _not_applicable, "WEB-19": _not_applicable,
    "WEB-20": _not_applicable, "WEB-21": _not_applicable, "WEB-22": jeus22,
    "WEB-23": _not_applicable, "WEB-24": jeus24, "WEB-25": jeus25, "WEB-26": jeus26,
}  # fmt: skip

_WEBTOB: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "WEB-01": _not_applicable, "WEB-02": _not_applicable, "WEB-03": _not_applicable,
    "WEB-04": wtb04, "WEB-05": wtb05, "WEB-06": wtb06, "WEB-07": wtb07, "WEB-08": wtb08,
    "WEB-09": wtb09, "WEB-10": wtb10, "WEB-11": wtb11, "WEB-12": wtb12,
    "WEB-13": _not_applicable, "WEB-14": wtb14, "WEB-15": _not_applicable, "WEB-16": wtb16,
    "WEB-17": wtb17, "WEB-18": wtb18, "WEB-19": wtb19, "WEB-20": wtb20, "WEB-21": wtb21,
    "WEB-22": wtb22, "WEB-23": _not_applicable, "WEB-24": wtb24, "WEB-25": wtb25, "WEB-26": wtb26,
}  # fmt: skip

JEUS_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _JEUS.items()]
WEBTOB_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _WEBTOB.items()]
