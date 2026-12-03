"""보안 장비(S-01~S-23) FortiGate·Palo Alto 판정 규칙: 업로드 화면이 평탄하게 감싼 설정 원문.

fixtures/raw 의 원문을 frontend/lib/upload/firewall.ts 로 감싼 결과가 fixtures/*.txt 이다.
"""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.compliance.kisa_security_firewall import FlatConfig
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
CODES = [f"S-{n:02d}" for n in range(1, 24)]
# 설정만으로 판정할 수 없어 담당자 확인으로 확정하는 항목
MANUAL_ALWAYS = {"S-04", "S-09", "S-12", "S-16", "S-19", "S-20"}


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _statuses(text: str) -> dict[str, tuple[str, str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason, r.stdout_snippet) for r in mapped.results}


@pytest.mark.parametrize(
    ("name", "os_type", "hostname", "version"),
    [
        ("fortigate_default.txt", "fortigate", "FGT-EDGE-01", "FortiOS 7.2.5 build1517 (FG100F)"),
        ("paloalto_default.txt", "paloalto", "PA-EDGE-01", "PAN-OS 10.2.4"),
    ],
)
def test_header_and_secrets_never_stored(
    name: str, os_type: str, hostname: str, version: str
) -> None:
    text = _fixture(name)
    log = parse_log(text)
    assert (log.os_type, log.hostname) == (os_type, hostname)
    assert log.info["PRODUCT_VERSION"] == [version]
    assert log.has_end and log.error_lines == []
    raw = (FIXTURES / "raw").glob(name.replace(".txt", ".*"))
    assert next(raw).exists()
    for secret in (
        "SH2nlSm9",
        "kQ7cBf7Y",
        "BEGIN ENCRYPTED",
        "$5$abcdefgh",
        "EncryptedKey",
        "public",
    ):
        assert secret not in text


@pytest.mark.parametrize("name", ["fortigate_default.txt", "paloalto_default.txt"])
def test_default_configs_are_vulnerable_except_snmp_usage(name: str) -> None:
    s = _statuses(_fixture(name))
    assert sorted(s) == CODES
    assert {code for code, (status, _, _) in s.items() if status == "good"} == {"S-21"}


@pytest.mark.parametrize("name", ["fortigate_hardened.txt", "paloalto_hardened.txt"])
def test_hardened_configs_are_good_except_manual_items(name: str) -> None:
    s = _statuses(_fixture(name))
    manual = {code for code, (status, reason, _) in s.items() if "수동 확인" in reason}
    vulnerable = {code for code, (status, _, _) in s.items() if status == "vulnerable"}
    assert vulnerable == manual
    assert manual >= MANUAL_ALWAYS
    # FortiGate 는 장비 디스크 보관 기간으로 S-11 을 판정, Palo Alto 는 원격 서버 보관 확인
    assert manual - MANUAL_ALWAYS == ({"S-15"} if "forti" in name else {"S-11", "S-15"})


def test_fortigate_reasons_and_evidence() -> None:
    s = _statuses(_fixture("fortigate_default.txt"))
    assert "admin" in s["S-01"][1]
    assert "10회" in s["S-05"][1]
    assert "admin, netops" in s["S-06"][1]
    assert "wan1(telnet)" in s["S-07"][1] and "internal(http)" in s["S-07"][1]
    assert "30분" in s["S-08"][1]
    assert "1(any-any)" in s["S-10"][1] and "1(any-any)" in s["S-18"][1]
    assert "사용 중지 정책 1개(4)" in s["S-15"][1] and "2=3" in s["S-15"][1]
    # 근거는 해당 설정 줄만
    assert s["S-07"][2].splitlines()[1:] == [
        "system global admin-https-redirect disable",
        "system interface wan1 allowaccess ping https ssh http telnet",
        "system interface internal allowaccess ping https ssh http",
    ]
    assert "(가림:len=6,classes=1,default=1)" in s["S-22"][2]


def test_paloalto_reasons() -> None:
    s = _statuses(_fixture("paloalto_default.txt"))
    assert "관리 포트 telnet" in s["S-07"][1] and "allow-all(http)" in s["S-07"][1]
    assert "60분" in s["S-08"][1]
    assert "allow-any" in s["S-10"][1] and "allow-any" in s["S-18"][1]
    assert "legacy" in s["S-15"][1] and "web=web-copy" in s["S-15"][1]


def test_fortigate_defaults_when_settings_are_omitted() -> None:
    """'show'(기본값 생략) 출력: 잠금·유휴 시간·NTP 는 FortiOS 기본값으로 판단한다."""
    text = _fixture("fortigate_hardened.txt")
    for line in (
        "system global admintimeout 5\n",
        "system global admin-lockout-threshold 3\n",
        "system ntp ntpsync enable\n",
    ):
        assert line in text
        text = text.replace(line, "")
    s = _statuses(text)
    assert s["S-05"][0] == s["S-08"][0] == s["S-14"][0] == "good"
    assert "기본값" in s["S-05"][1] and "기본값" in s["S-08"][1]


def test_fortigate_local_in_policy_and_https_redirect() -> None:
    text = _fixture("fortigate_default.txt").replace(
        "==== CONFIG END ====",
        'firewall local-in-policy 1\nfirewall local-in-policy 1 intf "wan1"\n==== CONFIG END ====',
    )
    assert _statuses(text)["S-06"][0] == "good"
    redirect = _fixture("fortigate_hardened.txt").replace(
        "system interface mgmt allowaccess ping https ssh",
        "system interface mgmt allowaccess ping https ssh http",
    )
    assert _statuses(redirect)["S-07"][0] == "good"
    no_redirect = redirect.replace("admin-https-redirect enable", "admin-https-redirect disable")
    assert _statuses(no_redirect)["S-07"][0] == "vulnerable"


def test_single_admin_is_not_a_privilege_finding() -> None:
    text = "\n".join(
        line
        for line in _fixture("fortigate_default.txt").splitlines()
        if not line.startswith("system admin netops")
    )
    assert _statuses(text)["S-03"][0] == "good"


def test_flat_config_tokens_and_entries() -> None:
    c = FlatConfig(
        [
            'firewall policy 2 service "HTTP" "HTTPS"',
            'firewall policy 2 name "web out"',
            'system admin "a b" accprofile "x\\"y"',
        ]
    )
    assert c.entries("firewall", "policy") == {
        "2": {"service": ["HTTP", "HTTPS"], "name": ["web out"]}
    }
    assert c.values("system", "admin", "a b", "accprofile") == ['x"y']


def test_missing_config_section_needs_manual_review() -> None:
    text = (
        "[START] OS=FortiGate HOSTNAME=FGT-X DATE=2026-12-03 "
        "SCRIPT=fortigate_config VERSION=1.0.0\n"
        "==== CONFIG BEGIN ====\n==== CONFIG END ====\n[END]\n"
    )
    s = _statuses(text)
    assert s["S-01"][0] == "vulnerable" and "수동 확인" in s["S-01"][1]
