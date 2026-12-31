"""Tomcat(WEB-01~WEB-26) 판정 규칙: 실제 Ubuntu tomcat10 기본·보안 설정 수집 결과와 예외 상황."""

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


def _replace(section: str, body: str) -> str:
    text = _fixture("tomcat_ubuntu_hardened.txt")
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_header_and_no_password_values_collected() -> None:
    text = _fixture("tomcat_ubuntu_default.txt")
    log = parse_log(text)
    assert (log.os_type, log.hostname) == ("tomcat", "tomcat@was-01")
    assert log.info["PRODUCT_VERSION"] == ["Apache Tomcat/10.1.61 (Ubuntu)"]
    # 관리자 비밀번호 값은 결과 파일에 남지 않는다(약함·해시 여부만)
    assert "password=" not in text.lower() and "Dp!x" not in text


def test_ubuntu_default_with_weak_manager_account() -> None:
    s = _statuses(_fixture("tomcat_ubuntu_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == ["WEB-18", "WEB-20", "WEB-21"]
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    assert vulnerable == [
        "WEB-01", "WEB-02", "WEB-03", "WEB-06", "WEB-07", "WEB-11", "WEB-12",
        "WEB-14", "WEB-16", "WEB-17", "WEB-22", "WEB-24",
    ]  # fmt: skip
    assert "tomcat" in s["WEB-01"][1] and "deploy01" not in s["WEB-01"][1]
    assert "tomcat" in s["WEB-02"][1] and "deploy01" not in s["WEB-02"][1]
    assert "644" in s["WEB-03"][1]
    assert "examples.xml" in s["WEB-06"][1]
    assert "manager.xml" in s["WEB-07"][1]
    assert "/docs" in s["WEB-17"][1]
    assert s["WEB-08"][0] == "good" and "2MB" in s["WEB-08"][1]
    assert s["WEB-25"][0] == "good"


def test_hardened_install_leaves_only_upload_path() -> None:
    s = _statuses(_fixture("tomcat_ubuntu_hardened.txt"))
    assert sorted(c for c, (st, _) in s.items() if st == "vulnerable") == ["WEB-24"]
    assert "/srv/tomcat/webapps" in s["WEB-11"][1]


X = "XML=/opt/tomcat/conf/server.xml"


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        (
            "WEB-01",
            "TOMCAT_USER=admin ROLES=manager-gui PASSWORD_WEAK=0 PASSWORD_HASHED=1",
            "vulnerable",
        ),
        (
            "WEB-01",
            "TOMCAT_USER=MASKED_USER_001 ROLES=manager-gui PASSWORD_WEAK=0 PASSWORD_HASHED=0",
            "good",
        ),
        ("WEB-01", "TOMCAT_USER=role1 ROLES=role1 PASSWORD_WEAK=1 PASSWORD_HASHED=0", "good"),
        ("WEB-02", "TOMCAT_USER=ops ROLES=admin-gui PASSWORD_WEAK=0 PASSWORD_HASHED=1", "good"),
        (
            "WEB-03",
            "FILE=/opt/tomcat/conf/tomcat-users.xml OWNER=tomcat GROUP=tomcat MODE=600",
            "good",
        ),
        (
            "WEB-03",
            "FILE=/opt/tomcat/conf/tomcat-users.xml OWNER=tomcat GROUP=tomcat MODE=700",
            "vulnerable",
        ),
        ("WEB-04", "LISTINGS=true", "vulnerable"),
        ("WEB-05", "MAPPING=cgi URL=/cgi-bin/* FILE=/opt/tomcat/conf/web.xml", "vulnerable"),
        ("WEB-08", f'{X} <Connector port="8080" maxPostSize="-1" />', "vulnerable"),
        ("WEB-09", "PROCESS_USER=root PID=100", "vulnerable"),
        ("WEB-09", "PROCESS=NOT_RUNNING", "vulnerable"),
        (
            "WEB-10",
            f'{X} <Connector port="8080" proxyName="proxy.example.com" proxyPort="80" />',
            "vulnerable",
        ),
        (
            "WEB-13",
            "DB_RESOURCE_FILE=/opt/tomcat/conf/context.xml OWNER=tomcat MODE=640",
            "vulnerable",
        ),
        ("WEB-13", "DB_RESOURCE_FILE=/opt/tomcat/conf/context.xml OWNER=tomcat MODE=600", "good"),
        ("WEB-15", "MAPPING=invoker URL=/servlet/* FILE=/opt/tomcat/conf/web.xml", "vulnerable"),
        ("WEB-16", f'{X} <Connector port="8080" server="Apache-Coyote/1.1" />', "vulnerable"),
        ("WEB-19", "MAPPING=ssi URL=*.shtml FILE=/opt/tomcat/conf/web.xml", "vulnerable"),
        (
            "WEB-23",
            f'{X} <Realm className="org.apache.catalina.realm.JNDIRealm" digest="SSHA" />',
            "vulnerable",
        ),
        (
            "WEB-23",
            f'{X} <Realm className="org.apache.catalina.realm.JNDIRealm" digest="SHA-256" />',
            "good",
        ),
        ("WEB-26", "FILE=/opt/tomcat/logs OWNER=tomcat GROUP=tomcat MODE=755", "vulnerable"),
    ],
)
def test_edge_cases(section: str, body: str, expected: str) -> None:
    assert _statuses(_replace(section, body))[section][0] == expected


@pytest.mark.parametrize(
    ("version", "package", "expected", "manual"),
    [
        ("Apache Tomcat/8.5.100", "", "vulnerable", False),
        ("Apache Tomcat/10.0.27", "", "vulnerable", False),
        ("Apache Tomcat/9.0.90", "", "vulnerable", False),
        ("Apache Tomcat/9.0.90", "PACKAGE=tomcat9 9.0.90-1", "vulnerable", True),
        ("Apache Tomcat/11.0.12", "", "good", False),
    ],
)
def test_version_baseline(version: str, package: str, expected: str, manual: bool) -> None:
    text = _replace("WEB-25", f"VERSION={version}\n{package}".strip())
    text = text.replace(
        "[INFO] PRODUCT_VERSION=Apache Tomcat/10.1.61 (Ubuntu)", "[INFO] PRODUCT_VERSION="
    )
    status, reason = _statuses(text)["WEB-25"]
    assert status == expected and ("수동 확인" in reason) == manual


# --- Windows(kisa_check_tomcat.ps1): 파일 권한은 ACL, 실행 계정은 서비스 StartName ---------------


def _replace_win(section: str, body: str) -> str:
    text = _fixture("tomcat_windows_hardened.txt")
    begin, end = f"==== {section} BEGIN ====\n", f"==== {section} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def test_windows_header() -> None:
    log = parse_log(_fixture("tomcat_windows_default.txt"))
    assert (log.os_type, log.hostname) == ("tomcat", "tomcat@WIN-WAS01")
    assert log.info["PLATFORM"] == ["Windows"]


def test_windows_default_install() -> None:
    s = _statuses(_fixture("tomcat_windows_default.txt"))
    assert len(s) == 26
    assert sorted(c for c, (st, _) in s.items() if st == "na") == ["WEB-18", "WEB-20", "WEB-21"]
    vulnerable = sorted(c for c, (st, _) in s.items() if st == "vulnerable")
    assert vulnerable == [
        "WEB-01", "WEB-02", "WEB-03", "WEB-07", "WEB-09", "WEB-11", "WEB-13", "WEB-14",
        "WEB-16", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
    ]  # fmt: skip
    # Program Files 기본 권한: Users 읽기·실행이 상속되어 비밀번호 파일을 일반 사용자가 읽을 수 있다
    assert "BUILTIN\\Users" in s["WEB-03"][1] and "tomcat-users.xml" in s["WEB-03"][1]
    assert "LocalSystem" in s["WEB-09"][1] and "Tomcat9" in s["WEB-09"][1]
    assert "webapps" in s["WEB-11"][1]
    assert "examples" in s["WEB-07"][1]
    assert "9.0.85" in s["WEB-25"][1]


def test_windows_hardened_install_leaves_only_upload_path() -> None:
    s = _statuses(_fixture("tomcat_windows_hardened.txt"))
    assert sorted(c for c, (st, _) in s.items() if st == "vulnerable") == ["WEB-24"]
    assert "LocalService" in s["WEB-09"][1]
    assert "D:/was/apps" in s["WEB-11"][1]


W = "D:/was/tomcat9/conf/tomcat-users.xml"


@pytest.mark.parametrize(
    ("section", "body", "expected"),
    [
        # 한국어 Windows 처럼 그룹 이름이 달라도 SID 로 일반 사용자 그룹을 알아본다
        (
            "WEB-03",
            f"ACL={W} ID=BUILTIN\\사용자 SID=S-1-5-32-545 RIGHTS=Read TYPE=Allow",
            "vulnerable",
        ),
        ("WEB-03", f"ACL={W} ID=Everyone SID=S-1-1-0 RIGHTS=Read TYPE=Deny", "good"),
        ("WEB-03", f"ACL_ERROR={W}", "vulnerable"),
        ("WEB-09", "PROCESS_USER=.\\Administrator PID=1 SERVICE=Tomcat9", "vulnerable"),
        ("WEB-09", "PROCESS_USER=NT_AUTHORITY\\SYSTEM PID=1", "vulnerable"),
        ("WEB-09", "PROCESS_USER=.\\svc_tomcat PID=1 SERVICE=Tomcat9", "good"),
        (
            "WEB-11",
            '<Host name="localhost" appBase="D:/WAS/Tomcat9/webapps">',
            "vulnerable",
        ),
        (
            "WEB-26",
            "ACL=D:/was/tomcat9/logs ID=NT_AUTHORITY\\Authenticated_Users SID=S-1-5-11 "
            "RIGHTS=Modify,Synchronize TYPE=Allow",
            "vulnerable",
        ),
    ],
)
def test_windows_edge_cases(section: str, body: str, expected: str) -> None:
    if body.startswith("<Host"):
        body = f"XML=D:/was/tomcat9/conf/server.xml {body}"
    assert _statuses(_replace_win(section, body))[section][0] == expected
