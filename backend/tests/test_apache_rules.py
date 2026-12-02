"""Apache(WEB-01~WEB-26) 판정 규칙: 실제 Ubuntu apache2 기본·보안 설정 수집 결과와 예외 상황."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
NA = ["WEB-01", "WEB-02", "WEB-03", "WEB-13", "WEB-15", "WEB-23"]


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _replace(name: str, section: str, body: str) -> str:
    text = _fixture(name)
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_asset_name() -> None:
    log = parse_log(_fixture("apache_ubuntu_default.txt"))
    assert (log.os_type, log.hostname, log.script_version) == ("apache", "apache@web-01", (1, 0, 0))
    assert log.info["PRODUCT_VERSION"] == ["Apache/2.4.58 (Ubuntu)"]
    assert log.info["SERVER_ROOT"] == ["/etc/apache2"]


def test_ubuntu_default_install() -> None:
    s = _statuses(_fixture("apache_ubuntu_default.txt"))
    assert len(s) == 26
    assert sorted(code for code, (status, _) in s.items() if status == "na") == NA
    vulnerable = sorted(code for code, (status, _) in s.items() if status == "vulnerable")
    assert vulnerable == [
        "WEB-04", "WEB-06", "WEB-08", "WEB-11", "WEB-12", "WEB-14", "WEB-16",
        "WEB-17", "WEB-20", "WEB-21", "WEB-22", "WEB-24", "WEB-25",
    ]  # fmt: skip
    assert "apache2.conf:171" in s["WEB-04"][1]
    assert "/var/www/html" in s["WEB-11"][1]
    assert "ServerTokens OS" in s["WEB-16"][1] and "ServerSignature On" in s["WEB-16"][1]
    assert "/icons/" in s["WEB-17"][1]
    assert "400, 401, 403, 404, 500" in s["WEB-22"][1]
    assert "www-data" in s["WEB-09"][1] and s["WEB-09"][0] == "good"
    assert s["WEB-05"][0] == "good"  # serve-cgi-bin 설정은 있으나 mod_cgi 미사용


def test_hardened_install_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("apache_ubuntu_hardened.txt"))
    vulnerable = sorted(code for code, (status, _) in s.items() if status == "vulnerable")
    # 업로드 경로(WEB-24)는 애플리케이션 구성, 배포판 패키지 버전(WEB-25)은 백포트 확인이 필요
    assert vulnerable == ["WEB-24", "WEB-25"]
    assert "수동 확인" in s["WEB-25"][1] and "apache2 2.4.58-1ubuntu8.20" in s["WEB-25"][1]
    assert s["WEB-21"][0] == "good" and "https://" in s["WEB-21"][1]


MODS = "MODULE=autoindex_module LOADED=1"


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        ("WEB-04", f"{MODS}\nCONF=/x/httpd.conf:1 Options -Indexes +FollowSymLinks", "good"),
        ("WEB-04", f"{MODS}\nCONF=/x/httpd.conf:1 Options All", "vulnerable"),
        ("WEB-04", f"{MODS}\nCONF=/x/httpd.conf:1 Options +Indexes", "vulnerable"),
        # 모듈 목록을 못 읽으면(설정 오류) 지시자로만 판단한다
        ("WEB-04", "MODULE_LIST=UNAVAILABLE\nCONF=/x/httpd.conf:1 Options Indexes", "vulnerable"),
        (
            "WEB-05",
            "MODULE=cgi_module LOADED=1\nCONF=/x/h.conf:3 AddHandler cgi-script .cgi",
            "vulnerable",
        ),
        ("WEB-05", "MODULE=cgid_module LOADED=1\nCONF=/x/h.conf:3 Options ExecCGI", "vulnerable"),
        (
            "WEB-05",
            "MODULE=cgid_module LOADED=1\nCONF=/x/h.conf:3 ScriptAlias /cgi-bin/ /srv/cgi/",
            "good",
        ),
        ("WEB-08", "CONF=/x/h.conf:3 LimitRequestBody 0", "vulnerable"),
        (
            "WEB-09",
            "PROCESS_USER=root PID=10 PPID=1\nPROCESS_USER=root PID=11 PPID=10",
            "vulnerable",
        ),
        ("WEB-09", "PROCESS_USER=root PID=10 PPID=1\nENVVARS_APACHE_RUN_USER=root", "vulnerable"),
        ("WEB-09", "", "vulnerable"),
        ("WEB-10", "MODULE=proxy_module LOADED=1\nCONF=/x/h.conf:3 ProxyRequests On", "vulnerable"),
        (
            "WEB-10",
            "MODULE=proxy_module LOADED=1\nCONF=/x/h.conf:3 ProxyPass /api http://b/",
            "good",
        ),
        ("WEB-11", "", "vulnerable"),
        ("WEB-16", "CONF=/x/h.conf:3 ServerTokens Prod", "good"),
        (
            "WEB-16",
            "CONF=/x/h.conf:3 ServerTokens Prod\nCONF=/x/h.conf:9 ServerTokens Full",
            "vulnerable",
        ),
        ("WEB-18", "MODULE=dav_module LOADED=1\nCONF=/x/h.conf:3 Dav On", "vulnerable"),
        (
            "WEB-19",
            "MODULE=include_module LOADED=1\nCONF=/x/h.conf:3 AddOutputFilter INCLUDES .shtml",
            "vulnerable",
        ),
        ("WEB-25", "VERSION=Apache/2.2.34 (Unix)", "vulnerable"),
        ("WEB-26", "FILE=/var/log/httpd OWNER=root GROUP=root MODE=755 TYPE=dir", "vulnerable"),
    ],
)
def test_edge_cases(section: str, body: str, expected: str) -> None:
    text = _replace("apache_ubuntu_hardened.txt", section, body)
    if section == "WEB-25":
        text = text.replace(
            "[INFO] PRODUCT_VERSION=Apache/2.4.58 (Ubuntu)", "[INFO] PRODUCT_VERSION="
        )
    assert _statuses(text)[section][0] == expected


def test_source_build_version_compares_with_baseline() -> None:
    text = _replace("apache_ubuntu_hardened.txt", "WEB-25", "VERSION=Apache/2.4.66 (Unix)")
    text = text.replace("[INFO] PRODUCT_VERSION=Apache/2.4.58 (Ubuntu)", "[INFO] PRODUCT_VERSION=")
    status, reason = _statuses(text)["WEB-25"]
    assert status == "good" and "2.4.66" in reason
    old = _replace("apache_ubuntu_hardened.txt", "WEB-25", "VERSION=Apache/2.4.62 (Unix)")
    old = old.replace("[INFO] PRODUCT_VERSION=Apache/2.4.58 (Ubuntu)", "[INFO] PRODUCT_VERSION=")
    status, reason = _statuses(old)["WEB-25"]
    assert status == "vulnerable" and "수동 확인" not in reason
