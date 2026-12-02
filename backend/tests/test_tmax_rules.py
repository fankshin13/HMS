"""JEUS 8·WebtoB 5(WEB-01~WEB-26) 판정 규칙: 가이드 예시 구조의 기본·보안 설정 결과와 예외 상황."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"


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


def _vulnerable(s: dict[str, tuple[str, str]]) -> list[str]:
    return sorted(c for c, (st, _) in s.items() if st == "vulnerable")


def test_jeus_header_and_no_secret_values() -> None:
    text = _fixture("jeus8_default.txt")
    log = parse_log(text)
    assert (log.os_type, log.hostname) == ("jeus", "jeus@was-11")
    assert log.info["PRODUCT_VERSION"] == ["JEUS 8 Fix#2 (8.0.0.2-b39)"]
    # 관리자·DB 비밀번호 값은 남기지 않는다(저장 방식 접두어만)
    assert "amV1c2FkbWlu" not in text and "AbCdEf" not in text


def test_jeus_default() -> None:
    s = _statuses(_fixture("jeus8_default.txt"))
    assert len(s) == 26
    na = ["WEB-05", "WEB-06", "WEB-17", "WEB-18", "WEB-19", "WEB-20", "WEB-21", "WEB-23"]
    assert sorted(c for c, (st, _) in s.items() if st == "na") == na
    assert _vulnerable(s) == [
        "WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-07", "WEB-08", "WEB-11", "WEB-12",
        "WEB-13", "WEB-14", "WEB-15", "WEB-16", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
    ]  # fmt: skip
    assert "administrator" in s["WEB-01"][1] and "ops_kim" not in s["WEB-01"][1]
    assert "{base64}" in s["WEB-02"][1]
    assert "welcome" in s["WEB-15"][1]
    assert s["WEB-09"][0] == "good" and "jeus" in s["WEB-09"][1]


def test_jeus_hardened_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("jeus8_hardened.txt"))
    assert _vulnerable(s) == ["WEB-24", "WEB-25"]
    assert "TechNet" in s["WEB-25"][1]


def test_webtob_header() -> None:
    log = parse_log(_fixture("webtob5_default.txt"))
    assert (log.os_type, log.hostname) == ("webtob", "webtob@web-11")
    assert "(가림)" in _fixture("webtob5_default.txt")  # SSL PassPhraseDialog 가림


def test_webtob_default() -> None:
    s = _statuses(_fixture("webtob5_default.txt"))
    assert len(s) == 26
    na = ["WEB-01", "WEB-02", "WEB-03", "WEB-13", "WEB-15", "WEB-23"]
    assert sorted(c for c, (st, _) in s.items() if st == "na") == na
    assert _vulnerable(s) == [
        "WEB-04", "WEB-05", "WEB-07", "WEB-08", "WEB-11", "WEB-12", "WEB-14", "WEB-16",
        "WEB-17", "WEB-18", "WEB-19", "WEB-21", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
    ]  # fmt: skip
    assert "PROPFIND" in s["WEB-18"][1]
    assert s["WEB-20"][0] == "good"  # VHOST SSLFLAG = Y


def test_webtob_hardened_leaves_only_manual_items() -> None:
    s = _statuses(_fixture("webtob5_hardened.txt"))
    assert _vulnerable(s) == ["WEB-24", "WEB-25"]
    assert "https://" in s["WEB-21"][1]


@pytest.mark.parametrize(
    ("name", "section", "body", "expected"),
    [
        (
            "jeus8_hardened.txt",
            "WEB-02",
            "JEUS_USER=wasadm01 GROUPS=Administrators PASSWORD_SCHEME=PLAIN",
            "vulnerable",
        ),
        (
            "jeus8_hardened.txt",
            "WEB-02",
            "JEUS_USER=wasadm01 GROUPS=Administrators PASSWORD_SCHEME={SHA-512}",
            "good",
        ),
        (
            "jeus8_hardened.txt",
            "WEB-09",
            "PROCESS_USER=root PID=1 SERVER=adminServer",
            "vulnerable",
        ),
        ("jeus8_hardened.txt", "WEB-16", "SERVER_INFO_OPTION=unset PID=1", "vulnerable"),
        ("jeus8_hardened.txt", "WEB-16", "SERVER_INFO_OPTION=false PID=1", "good"),
        ("jeus8_hardened.txt", "WEB-08", "", "vulnerable"),
        ("jeus8_hardened.txt", "WEB-25", "VERSION=JEUS 6.0", "vulnerable"),
        ("webtob5_hardened.txt", "WEB-06", "HTTPM=*NODE mynode UpperDirRestrict = N", "vulnerable"),
        ("webtob5_hardened.txt", "WEB-06", "HTTPM=*NODE mynode UpperDirRestrict = Y", "good"),
        ("webtob5_hardened.txt", "WEB-09", "PROCESS_USER=root PID=1 NAME=hth", "vulnerable"),
        (
            "webtob5_hardened.txt",
            "WEB-10",
            'HTTPM=*REVERSE_PROXY rproxy1 PathPrefix = "/p/", ServerAddress = "127.0.0.1:8088"',
            "vulnerable",
        ),
        ("webtob5_hardened.txt", "WEB-16", "HTTPM=*NODE mynode ServerTokens = Full", "vulnerable"),
    ],
)
def test_edge_cases(name: str, section: str, body: str, expected: str) -> None:
    text = _replace(name, section, body)
    if section == "WEB-25":
        text = text.replace(
            "[INFO] PRODUCT_VERSION=JEUS 8 Fix#2 (8.0.0.2-b39)", "[INFO] PRODUCT_VERSION="
        )
    if name.startswith("jeus") and section == "WEB-16":
        text = text.replace("DOMAIN_JVM_OPTION=", "X_DOMAIN_JVM_OPTION=")
    assert _statuses(text)[section][0] == expected
