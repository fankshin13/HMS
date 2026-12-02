"""Cisco IOS(N-01~N-38) 판정 규칙: 업로드 화면이 감싼 running-config(지사 라우터·경계 라우터)."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.compliance.kisa_network_cisco import parse_config
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"


def _statuses(text: str) -> dict[str, tuple[str, str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason, r.stdout_snippet) for r in mapped.results}


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _with_config(extra_global: str = "", replace: tuple[str, str] | None = None) -> str:
    text = _fixture("cisco_ios_hardened.txt")
    if replace:
        assert replace[0] in text
        text = text.replace(replace[0], replace[1])
    return text.replace("hostname EDGE-RTR-01\n", f"hostname EDGE-RTR-01\n{extra_global}\n")


def test_header_and_secrets_never_stored() -> None:
    text = _fixture("cisco_ios_default.txt")
    log = parse_log(text)
    assert (log.os_type, log.hostname) == ("cisco", "BR-RTR-01")
    assert log.info["PRODUCT_VERSION"] == ["Cisco IOS 15.2(4)M6"]
    for secret in ("Cisco123", "admin123", "$1$mERr", "0822455D0A16", "public RO", "Wr1te"):
        assert secret not in text


def test_branch_router_default() -> None:
    s = _statuses(_fixture("cisco_ios_default.txt"))
    assert len(s) == 38
    vulnerable = sorted(c for c, (st, _, _) in s.items() if st == "vulnerable")
    assert vulnerable == [
        "N-01", "N-02", "N-03", "N-04", "N-05", "N-06", "N-08", "N-09", "N-11", "N-12",
        "N-13", "N-14", "N-15", "N-16", "N-18", "N-19", "N-20", "N-22", "N-23", "N-24",
        "N-25", "N-27", "N-29", "N-30", "N-32", "N-33", "N-34", "N-36", "N-37",
    ]  # fmt: skip
    assert "admin" in s["N-01"][1]
    assert "enable password" in s["N-03"][1]
    assert "GigabitEthernet0/2" in s["N-24"][1]
    # 근거는 설정 전체가 아니라 해당 줄만
    assert "line vty 0 4" in s["N-08"][2] and "interface GigabitEthernet0/0" not in s["N-08"][2]
    assert "RW" in s["N-20"][2]


def test_hardened_border_router_leaves_only_patch_review() -> None:
    s = _statuses(_fixture("cisco_ios_hardened.txt"))
    assert sorted(c for c, (st, _, _) in s.items() if st == "vulnerable") == ["N-12"]
    assert "PSIRT" in s["N-12"][1]


def test_banner_body_is_not_parsed_as_commands() -> None:
    config = parse_config(
        [
            "banner motd ^C",
            "no service pad",
            "ip http server",
            "^C",
            "hostname R1",
            "no ip source-route",
        ]
    )
    assert config.glob(r"^ip http server") == []
    assert config.glob(r"^no ip source-route") == ["no ip source-route"]


@pytest.mark.parametrize(
    ("item", "extra", "replace", "expected"),
    [
        (
            "N-02",
            "",
            ("security passwords min-length 10", "security passwords min-length 6"),
            "vulnerable",
        ),
        (
            "N-07",
            "",
            (
                " exec-timeout 5 0\n transport input ssh\nline vty 5",
                " exec-timeout 0 0\n transport input ssh\nline vty 5",
            ),
            "vulnerable",
        ),
        (
            "N-07",
            "",
            (
                " exec-timeout 5 0\n transport input ssh\nline vty 5",
                " exec-timeout 30 0\n transport input ssh\nline vty 5",
            ),
            "vulnerable",
        ),
        ("N-08", "", ("ip ssh version 2\n", ""), "vulnerable"),
        ("N-10", "", ("banner login ^C", "banner-x login ^C"), "vulnerable"),
        (
            "N-18",
            "",
            ("(가림:len=12,classes=4,default=0)", "(가림:len=12,classes=2,default=0)"),
            "vulnerable",
        ),
        ("N-19", "", ("RO 20", "RO"), "vulnerable"),
        ("N-21", "service tftp", None, "vulnerable"),
        ("N-26", "ip finger", None, "vulnerable"),
        ("N-28", "service tcp-small-servers", None, "vulnerable"),
        (
            "N-31",
            "",
            (
                " no ip proxy-arp\n ip verify",
                " no ip proxy-arp\n ip directed-broadcast\n ip verify",
            ),
            "vulnerable",
        ),
        ("N-35", "ip identd", None, "vulnerable"),
        (
            "N-38",
            "",
            (" no ip proxy-arp\n ip verify", " no ip proxy-arp\n ip mask-reply\n ip verify"),
            "vulnerable",
        ),
        ("N-33", "ip arp proxy disable", (" no ip proxy-arp\n ip verify", " ip verify"), "good"),
    ],
)
def test_edge_cases(item: str, extra: str, replace: tuple[str, str] | None, expected: str) -> None:
    assert _statuses(_with_config(extra, replace))[item][0] == expected
