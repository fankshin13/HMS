"""상용 Unix(AIX·HP-UX·Solaris) U-01~U-67 판정: kisa_check_unix.sh 출력 형식."""

from pathlib import Path

import pytest

from modules.compliance.guideline_mapper import map_log
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_unix.sh"
CODES = [f"U-{n:02d}" for n in range(1, 68)]
OSES = ["aix", "hpux", "solaris"]
# 설정만으로 확정할 수 없어 담당자가 확인하는 항목(패치 수준, AIX 외 장기 미사용 계정)
MANUAL = {"aix": {"U-64"}, "hpux": {"U-07", "U-64"}, "solaris": {"U-07", "U-64"}}


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(os_key: str, kind: str) -> str:
    return (FIXTURES / f"{os_key}_{kind}.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("os_key", "token"), [("aix", "AIX"), ("hpux", "HPUX"), ("solaris", "Solaris")]
)
def test_header_and_all_sections(os_key: str, token: str) -> None:
    text = _fixture(os_key, "default")
    log = parse_log(text)
    assert text.startswith(f"[START] OS={token} ")
    assert log.os_type == os_key and log.has_end and log.error_lines == []
    assert sorted(_statuses(text)) == CODES


@pytest.mark.parametrize("os_key", OSES)
def test_default_configs_are_mostly_vulnerable(os_key: str) -> None:
    s = _statuses(_fixture(os_key, "default"))
    vulnerable = {c for c, (status, _) in s.items() if status == "vulnerable"}
    for code in ("U-01", "U-02", "U-03", "U-04", "U-13", "U-14", "U-28", "U-30", "U-52", "U-66"):
        assert code in vulnerable, (code, s[code])
    assert len(vulnerable) >= 50


@pytest.mark.parametrize("os_key", OSES)
def test_hardened_configs_leave_only_manual_items(os_key: str) -> None:
    s = _statuses(_fixture(os_key, "hardened"))
    vulnerable = {c for c, (status, _) in s.items() if status == "vulnerable"}
    assert vulnerable == MANUAL[os_key], {c: s[c][1] for c in vulnerable}


def test_os_specific_reasons() -> None:
    aix = _statuses(_fixture("aix", "default"))
    assert "root rlogin = false" in aix["U-01"][1]
    assert "loginretries" in aix["U-03"][1]
    assert "pwd_algorithm" in aix["U-13"][1] or "DES" in aix["U-13"][1]
    assert "90일 넘게" in aix["U-07"][1] and "olduser" in aix["U-07"][1]
    sol = _statuses(_fixture("solaris", "default"))
    assert "CONSOLE=/dev/console" in sol["U-01"][1]
    assert "LOCK_AFTER_RETRIES" in sol["U-03"][1]
    assert "__unix__" in sol["U-13"][1]
    assert "/export/home(접근 호스트 미지정)" in sol["U-40"][1]
    hp = _statuses(_fixture("hpux", "default"))
    assert "미설정(기본값 허용)" in hp["U-01"][1] or "Telnet" in hp["U-01"][1]
    assert "AUTH_MAXTRIES" in hp["U-03"][1]
    assert hp["U-63"][0] == "na"


def test_aix_password_policy_follows_kisa_example() -> None:
    """KISA AIX 예시(minalpha 2, minother 2, minspecialchar 1, minage 1, maxage 12, histsize 4)."""
    s = _statuses(_fixture("aix", "hardened"))
    assert s["U-02"][0] == "good"
    weak = _fixture("aix", "hardened").replace("PW_MAX_DAYS=84", "PW_MAX_DAYS=91")
    assert "최대 사용 기간 90일" in _statuses(weak)["U-02"][1]


def test_solaris_wrappers_must_be_enabled_for_hosts_deny() -> None:
    text = _fixture("solaris", "hardened").replace("TCP_WRAPPERS=TRUE", "TCP_WRAPPERS=FALSE")
    status, reason = _statuses(text)["U-28"]
    assert status == "vulnerable" and "tcp_wrappers" in reason


def test_ssh_default_is_not_treated_as_blocked() -> None:
    text = _fixture("hpux", "hardened").replace("PERMIT_ROOT_LOGIN=no", "PERMIT_ROOT_LOGIN=default")
    assert "미설정" in _statuses(text)["U-01"][1]


def test_script_is_read_only_and_never_collects_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert script.startswith("#!/bin/ksh")
    assert 'SCRIPT_VERSION="1.0.0"' in script
    assert "SCRIPT=kisa_check_unix" in script
    for code in CODES:
        assert f'begin "{code}"' in script and f'end "{code}"' in script
    # 설정 변경 명령을 쓰지 않는다
    changes = ["chsec ", "chuser ", "passwd -", "svcadm ", "inetadm -m", "chmod 4"]
    changes += ["rm -f", "rm -r"]
    for forbidden in changes:
        assert forbidden not in script
    # 비밀번호 해시는 알고리즘 개수만, 커뮤니티 문자열은 가린다
    assert "HASH_ALGO=" in script and "MASKED" in script
