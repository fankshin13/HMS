"""IIS(WEB-01~WEB-26) 판정 규칙: IIS 10 기본 구성·보안 설정 구성 결과(BOM·CRLF 포함)와 예외 상황."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
AH = "CONF=applicationHost.config|"
SAM = "ACL=C:\\Windows\\System32\\config\\SAM"
WC = "ACL=D:\\WebRoot\\erp\\web.config"


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _replace(section: str, body: str) -> str:
    text = _fixture("iis_2022_hardened.txt").replace("\r\n", "\n")
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_with_bom_and_crlf() -> None:
    log = parse_log(_fixture("iis_2022_default.txt"))
    assert (log.os_type, log.hostname) == ("iis", "iis@WEB-WIN-01")
    assert log.info["PRODUCT_VERSION"] == ["IIS 10.0"] and log.info["DATE"] == ["2026-12-03"]


def test_default_site_findings() -> None:
    s = _statuses(_fixture("iis_2022_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == ["WEB-01", "WEB-17", "WEB-23"]
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    assert vulnerable == [
        "WEB-04", "WEB-06", "WEB-09", "WEB-11", "WEB-16", "WEB-20",
        "WEB-21", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
    ]  # fmt: skip
    assert "Default_Web_Site/legacy" in s["WEB-04"][1]
    assert "LegacyPool" in s["WEB-09"][1]
    assert "X-Powered-By" in s["WEB-16"][1] and "Server" in s["WEB-16"][1]
    assert "DetailedLocalOnly" in s["WEB-22"][1]
    assert "175일" in s["WEB-25"][1]
    assert "BUILTIN\\Users" in s["WEB-26"][1]
    # 기본 ASP.NET 매핑이 있어도 요청 필터링이 .asa·.asax 를 거부하면 양호
    assert s["WEB-13"][0] == "good"


def test_hardened_site_leaves_only_upload_path() -> None:
    s = _statuses(_fixture("iis_2022_hardened.txt"))
    assert sorted(c for c, (st, _) in s.items() if st == "vulnerable") == ["WEB-24"]


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        (
            "WEB-03",
            f"{SAM} ID=BUILTIN\\Users RIGHTS=ReadAndExecute TYPE=Allow",
            "vulnerable",
        ),
        ("WEB-03", "ACL_ERROR=C:\\Windows\\System32\\config\\SAM", "vulnerable"),
        (
            "WEB-05",
            f'{AH} isapiCgiRestriction notListedIsapisAllowed="true" notListedCgisAllowed="false"',
            "vulnerable",
        ),
        ("WEB-05", f'{AH} add path="C:\\php\\php-cgi.exe" allowed="true"', "vulnerable"),
        ("WEB-08", f'{AH} requestLimits maxAllowedContentLength="4294967295"', "vulnerable"),
        ("WEB-09", "POOL=App IDENTITY=SpecificUser USER=CORP\\svc_web", "vulnerable"),
        ("WEB-09", "POOL=App IDENTITY=NetworkService USER=", "good"),
        ("WEB-10", f'{AH} proxy enabled="true"', "vulnerable"),
        ("WEB-12", "SHORTCUT=D:\\WebRoot\\erp\\backup.lnk", "vulnerable"),
        ("WEB-13", f'{AH} add fileExtension=".asax" allowed="true"', "vulnerable"),
        ("WEB-13", f'{AH} add name="ASA" path="*.asa" scriptProcessor="asp.dll"', "vulnerable"),
        (
            "WEB-14",
            f"{WC} ID=Everyone RIGHTS=ReadAndExecute TYPE=Allow",
            "vulnerable",
        ),
        (
            "WEB-14",
            f"{WC} ID=BUILTIN\\Users RIGHTS=Modify,Synchronize TYPE=Allow",
            "vulnerable",
        ),
        (
            "WEB-15",
            f'{AH} add name="SSINC-shtml" path="*.shtml" modules="ServerSideIncludeModule"',
            "vulnerable",
        ),
        (
            "WEB-16",
            f'{AH} httpErrors errorMode="Detailed"\n'
            f'{AH} requestFiltering removeServerHeader="true"',
            "vulnerable",
        ),
        (
            "WEB-18",
            f'{AH}Default_Web_Site webdav/authoring enabled="true"'.replace(
                "webdav/authoring", "authoring"
            ),
            "vulnerable",
        ),
        (
            "WEB-19",
            f'{AH} add name="SSINC-stm" path="*.stm" modules="ServerSideIncludeModule"',
            "vulnerable",
        ),
        ("WEB-21", "SITE_BINDING=ERP_Portal BINDINGS=https:*:443:erp.example.com", "good"),
        ("WEB-25", "IIS_VERSION=Version_8.5\nLATEST_HOTFIX=KB1 INSTALLED=2026-11-30", "vulnerable"),
        ("WEB-25", "IIS_VERSION=Version_10.0", "vulnerable"),
        ("WEB-26", "MISSING=D:\\IISLogs", "vulnerable"),
    ],
)
def test_edge_cases(section: str, body: str, expected: str) -> None:
    assert _statuses(_replace(section, body))[section][0] == expected
