"""사용자 PC(Windows 10·11) PC-01~PC-18 판정: kisa_check_pc.ps1 출력 형식."""

import re
from pathlib import Path

from modules.compliance.guideline_mapper import map_log
from modules.compliance.judgement import TenantOptions
from modules.parser.log_parser import parse_log

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT = Path(__file__).parents[2] / "frontend" / "public" / "scripts" / "kisa_check_pc.ps1"
CODES = [f"PC-{n:02d}" for n in range(1, 19)]


def _statuses(text: str) -> dict[str, tuple[str, str]]:
    mapped = map_log(parse_log(text))
    assert mapped.errors == []
    return {r.item_code: (r.status, r.reason) for r in mapped.results}


def _fixture(kind: str) -> str:
    return (FIXTURES / f"pc_{kind}.txt").read_text(encoding="utf-8")


def _replace_section(text: str, code: str, body: str) -> str:
    begin, end = f"==== {code} BEGIN ====\n", f"==== {code} END ===="
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}{body}\n{end}{tail}"


def _judge(code: str, body: str, kind: str = "hardened") -> tuple[str, str]:
    return _statuses(_replace_section(_fixture(kind), code, body))[code]


def test_header_and_all_sections() -> None:
    text = _fixture("default")
    log = parse_log(text)
    assert log.os_type == "windows_pc" and log.hostname == "DESKTOP-7Q2K9LM"
    assert log.has_end and log.error_lines == []
    assert log.info["DISTRO"] == ["Windows 11 Professional 23H2 build 22631.4460"]
    assert log.script_version == (1, 0, 1)
    assert sorted(_statuses(text)) == CODES


def test_default_pc_findings() -> None:
    s = _statuses(_fixture("default"))
    assert {c for c, (status, _) in s.items() if status != "vulnerable"} == {"PC-03"}
    assert "pcuser" in s["PC-01"][1]
    assert "최소 암호 길이 0자" in s["PC-02"][1] and "복잡성" in s["PC-02"][1]
    assert "ADMIN$, C$" in s["PC-04"][1] and "공유문서(Everyone Full)" in s["PC-04"][1]
    assert "IPC$" not in s["PC-04"][1]
    # 가상 프린터만 있으면 Print Spooler 도 불필요한 서비스로 본다
    assert "Print Spooler" in s["PC-05"][1] and "Remote Registry" not in s["PC-05"][1]
    assert "카카오톡" in s["PC-06"][1] and "Telegram" in s["PC-06"][1]
    assert "Microsoft Teams 는 기관 인가 여부" in s["PC-06"][1]
    assert "E:(FAT32)" in s["PC-07"][1] and "C:" not in s["PC-07"][1]
    assert "ubuntu" in s["PC-08"][1] and "Recovery" not in s["PC-08"][1]
    assert "Chrome" in s["PC-09"][1]
    assert "NoAutoUpdate=1" in s["PC-10"][1] and "149일 전" in s["PC-10"][1]
    assert "새 보안 패치가 나오지 않음" in s["PC-10"][1]
    assert "Windows 11 23H2 Home·Pro" in s["PC-11"][1] and "2025-11-11" in s["PC-11"][1]
    assert "평문" in s["PC-12"][1]
    assert "21일 전" in s["PC-13"][1]
    assert "실시간 보호가 꺼져" in s["PC-14"][1]
    assert "Public" in s["PC-15"][1] and "Domain" not in s["PC-15"][1]
    assert "화면보호기 없음" in s["PC-16"][1] and "로그온 화면 표시 안 함" in s["PC-16"][1]
    assert "pcuser" in s["PC-17"][1]
    assert "시스템 속성" in s["PC-18"][1]


def test_hardened_pc_is_good() -> None:
    s = _statuses(_fixture("hardened"))
    assert {c for c, (status, _) in s.items() if status != "good"} == set()
    assert "Print Spooler 는 제외" in s["PC-05"][1]
    assert "AhnLab" in s["PC-13"][1] and "AhnLab" in s["PC-14"][1]
    # 설정만 보고 판정하는 항목은 내부 관리 절차를 담당자가 확인하도록 남긴다
    assert all("담당자 확인" in s[c][1] for c in ("PC-10", "PC-11", "PC-17"))


def test_password_age_unlimited_and_over_limit() -> None:
    assert "제한 없음" in _judge("PC-01", "POLICY=MaximumPasswordAge VALUE=-1")[1]
    status, reason = _judge("PC-01", "POLICY=MaximumPasswordAge VALUE=120")
    assert status == "vulnerable" and "120일" in reason
    status, reason = _judge("PC-01", "POLICY=MaximumPasswordAge VALUE=NOT_SET")
    assert status == "vulnerable" and "수동 확인" in reason
    # 꺼진 계정·Microsoft 계정은 '암호 사용 기간 제한 없음' 이어도 문제 삼지 않는다
    body = (
        "POLICY=MaximumPasswordAge VALUE=60\n"
        "ACCOUNT=old ENABLED=False SOURCE=Local PASSWORD_EXPIRES=False\n"
        "ACCOUNT=me ENABLED=True SOURCE=MicrosoftAccount PASSWORD_EXPIRES=False"
    )
    assert _judge("PC-01", body)[0] == "good"


def test_shares_without_admin_shares_and_open_access() -> None:
    body = "SHARE=IPC$ SPECIAL=True PATH=\nREG=AutoShareWks SCOPE=HKLM VALUE=0"
    assert _judge("PC-04", body) == (
        "good",
        "기본 공유와 사용자 공유 폴더가 없습니다(AutoShareWks=0)",
    )
    status, reason = _judge("PC-04", "UNAVAILABLE=Get-SmbShare")
    assert status == "vulnerable" and "수동 확인" in reason
    body = (
        "SHARE=IPC$ SPECIAL=True PATH=\n"
        "SHARE=pub SPECIAL=False PATH=D:\\pub\n"
        "SHARE_ACCESS=pub ACCOUNT=모든_사람 SID=S-1-1-0 RIGHT=Read TYPE=Allow\n"
        "REG=AutoShareWks SCOPE=HKLM VALUE=0"
    )
    # 계정 이름이 한국어로 나와도 SID 로 Everyone 을 알아본다
    status, reason = _judge("PC-04", body)
    assert status == "vulnerable" and "pub(모든_사람 Read)" in reason


def test_build_support_table() -> None:
    body = "OS_BUILD={} UBR=1 EDITION={} DISPLAY_VERSION=x INSTALLATION_TYPE=Client"
    # Windows 10 22H2 는 2025-10-14 에 끝났고 ESU 가입 여부는 담당자 확인
    status, reason = _judge("PC-11", body.format(19045, "Professional"))
    assert status == "vulnerable" and "ESU" in reason
    # 같은 빌드라도 LTSC 는 장기 지원
    status, reason = _judge("PC-11", body.format(17763, "EnterpriseS"))
    assert status == "good" and "LTSC 2019" in reason and "2029-01-09" in reason
    status, reason = _judge("PC-11", body.format(19044, "IoTEnterpriseS"))
    assert status == "good" and "IoT Enterprise LTSC 2021" in reason
    # 23H2 Enterprise 는 2026-11-10 에 끝났다(수집일 2026-12-05)
    status, reason = _judge("PC-11", body.format(22631, "Enterprise"))
    assert status == "vulnerable" and "2026-11-10" in reason and "ESU" not in reason
    status, reason = _judge("PC-11", body.format(26200, "Core"))
    assert status == "good" and "Home·Pro" in reason
    # 표에 없는 새 빌드는 최신으로, 표 사이의 모르는 빌드는 수동 확인
    assert _judge("PC-11", body.format(28000, "Professional"))[0] == "good"
    status, reason = _judge("PC-11", body.format(22635, "Professional"))
    assert status == "vulnerable" and "수동 확인" in reason


def test_antivirus_states() -> None:
    status, reason = _judge("PC-13", "AV_PRODUCTS=0\nUNAVAILABLE=Get-MpComputerStatus")
    assert status == "vulnerable" and "설치되어 있지 않습니다" in reason
    # 보안 센터 조회가 안 되면 Defender 상태로 판정한다
    body = "DEFENDER=Microsoft_Defender AV_ENABLED=True RTP=True SIGNATURE_AGE=0 MODE=Normal"
    assert _judge("PC-13", body)[0] == "good"
    assert _judge("PC-14", body)[0] == "good"
    # 타사 백신이 꺼져 있고(0x060100) 최신 아님(0x10)
    status, reason = _judge("PC-14", "AV=Vaccine STATE=393488")
    assert status == "vulnerable" and "Vaccine" in reason
    status, reason = _judge("PC-13", "AV=Vaccine STATE=397584")
    assert status == "vulnerable" and "Vaccine" in reason


def test_firewall_third_party_product_counts() -> None:
    body = "FW_PROFILE=Domain ENABLED=False\nFW_PRODUCT=Corp_FW STATE=266240"
    assert _judge("PC-15", body) == ("good", "다른 방화벽 제품을 사용합니다: Corp_FW")


def test_screen_lock_rules() -> None:
    # 컴퓨터 비활성 한도 정책이 있으면 사용자별 화면보호기와 관계없이 양호
    body = "REG=InactivityTimeoutSecs SCOPE=HKLM_POLICY VALUE=300"
    assert _judge("PC-16", body)[0] == "good"
    # 가이드의 양호 기준은 10분 이하 '그리고' 암호 보호이므로 하나만 빠져도 취약
    body = "SCREENSAVER=a ACTIVE=1 SECURE=1 TIMEOUT=900 EXE=True"
    status, reason = _judge("PC-16", body)
    assert status == "vulnerable" and "대기 시간 15분" in reason
    body = "SCREENSAVER=a ACTIVE=1 SECURE=0 TIMEOUT=300 EXE=True"
    assert _judge("PC-16", body)[0] == "vulnerable"
    status, reason = _judge("PC-16", "NO_LOGGED_ON_USER=True")
    assert status == "vulnerable" and "수동 확인" in reason
    # 로그온한 사용자가 없으면(SYSTEM 실행) 인터넷 옵션도 수동 확인
    status, reason = _judge("PC-09", "REG=Persistent SCOPE=HKLM_POLICY VALUE=NOT_SET")
    assert status == "vulnerable" and "수동 확인" in reason


def test_autorun_and_remote_assistance() -> None:
    body = "REG=NoDriveTypeAutoRun SCOPE=HKLM_POLICY VALUE=145\nAUTOPLAY=a DISABLE_AUTOPLAY=1"
    assert _judge("PC-17", body)[0] == "good"
    body = "REG=NoDriveTypeAutoRun SCOPE=HKLM_POLICY VALUE=145\nAUTOPLAY=a DISABLE_AUTOPLAY=0"
    assert _judge("PC-17", body)[0] == "vulnerable"
    # 정책이 시스템 속성보다 우선하고, '원격 지원 제공' 정책이 켜져 있어도 취약
    body = (
        "REG=fAllowToGetHelp SCOPE=HKLM_POLICY VALUE=0\n"
        "REG=fAllowUnsolicited SCOPE=HKLM_POLICY VALUE=1\n"
        "REG=fAllowToGetHelp SCOPE=HKLM VALUE=1"
    )
    status, reason = _judge("PC-18", body)
    assert status == "vulnerable" and "원격 지원 제공" in reason and "요청 허용" not in reason


def test_pilot_calibration() -> None:
    """실제 PC(Windows 11 Pro 22H2) 결과에서 찾은 오판 보정."""
    # 지원 종료 빌드는 최근 HotFix 설치일과 관계없이 패치가 밀린 것으로 본다
    text = _replace_section(
        _fixture("hardened"),
        "PC-11",
        "OS_BUILD=22621 UBR=4317 EDITION=Professional DISPLAY_VERSION=22H2",
    )
    status, reason = _statuses(text)["PC-10"]
    assert status == "vulnerable" and "2024-10-08" in reason
    # 1.0.0 의 '마지막 설치 성공일'은 Defender 정의 업데이트를 포함하므로 쓰지 않는다
    body = "LATEST_HOTFIX=KB5044285 INSTALLED=2026-07-09\nWU_LAST_INSTALL=2026-12-05"
    status, reason = _judge("PC-10", body)
    assert status == "vulnerable" and "2026-07-09" in reason
    # 한컴 PDF 같은 가상 프린터만 있으면 Print Spooler 를 불필요한 서비스로 본다
    body = "SERVICE=Spooler STATUS=Running START=Auto\nPRINTER=Hancom_PDF PORT=Hancom_PDF_Port"
    status, reason = _judge("PC-05", body)
    assert status == "vulnerable" and "Print Spooler" in reason
    # USB 로 연결된 외장 디스크는 NTFS 판정에서 뺀다(이동식 미디어는 PC-17)
    body = "VOLUME=C: FS=NTFS BUS=NVMe\nVOLUME=G: FS=FAT32 BUS=USB"
    status, reason = _judge("PC-07", body)
    assert status == "good" and "G:(FAT32, USB) 는 제외" in reason
    # Google Drive 가상 드라이브(파티션 없음)도 뺀다. 이름표가 없으면 예전처럼 판정
    body = "VOLUME=C: FS=NTFS BUS=NVMe LABEL=\nVOLUME=G: FS=FAT32 BUS=UNKNOWN LABEL=Google_Drive"
    status, reason = _judge("PC-07", body)
    assert status == "good" and "G:(FAT32, Google_Drive) 는 제외" in reason
    assert _judge("PC-07", "VOLUME=G: FS=FAT32 BUS=UNKNOWN")[0] == "vulnerable"
    # 디스크 이름표만 Google Drive 인 실제 내장 디스크는 제외하지 않는다
    assert _judge("PC-07", "VOLUME=G: FS=FAT32 BUS=SATA LABEL=Google_Drive")[0] == "vulnerable"
    # 1.0.0 결과(BUS 없음)는 예전처럼 판정한다
    assert _judge("PC-07", "VOLUME=C: FS=NTFS\nVOLUME=G: FS=FAT32")[0] == "vulnerable"


def test_script_is_read_only_and_keeps_no_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8-sig")
    assert "$ScriptVersion = '1.1.0'" in script and "# SCRIPT_VERSION=1.1.0" in script
    assert "OS=WindowsPC" in script
    # Entra ID 계정(S-1-12-1) 하이브도 읽고, 하나도 없으면 실행한 사용자(HKCU)로 대신한다
    assert "^S-1-(5-21|12-1)-" in script and "Registry::HKEY_CURRENT_USER" in script
    # NAC 등 SYSTEM 실행: HKCU 로 대신하지 않고, 저장 폴더를 지정할 수 있다
    assert "$Users.Count -eq 0 -and -not $RunAsSystem" in script
    assert "param([string]$OutputDir = '')" in script and "RUN_AS=" in script
    # PowerShell 7.3+ 에서 'clean' 은 예약어라 함수 이름으로 쓰면 스크립트 전체가 해석되지 않는다
    assert not re.search(r"\bClean\b(?!-)", script)
    # 설정을 바꾸는 명령을 쓰지 않는다(secedit 은 내보내기만, 임시 파일만 지운다)
    for verb in (
        "Set-ItemProperty",
        "New-ItemProperty",
        "Remove-ItemProperty",
        "Set-Service",
        "Stop-Service",
        "Set-NetFirewallProfile",
        "Remove-SmbShare",
        "secedit.exe /configure",
        "bcdedit.exe /set",
        "bcdedit.exe /delete",
        "reg add",
        "reg delete",
    ):
        assert verb.lower() not in script.lower(), verb
    assert re.findall(r"Remove-Item\b[^\n]*", script) == [
        "Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue"
    ]
    # 자동 로그인 비밀번호는 있는지만 확인하고 값을 남기지 않는다
    assert "DEFAULT_PASSWORD_SET=" in script and "'DefaultPassword')))" in script
    assert "Out-Reg 'HKLM' $winlogon 'DefaultPassword'" not in script


def test_authorized_messengers_from_settings() -> None:
    body = (
        "APP=CompanyMessenger_3.5.65 SOURCE=machine\n"
        "APP=MSTeams SOURCE=appx\n"
        "APP=Microsoft_Teams_Meeting_Add-in_for_Microsoft_Office SOURCE=machine\n"
        "APP=Slack SOURCE=user"
    )
    text = _replace_section(_fixture("hardened"), "PC-06", body)
    options = TenantOptions(authorized_messengers=("Company Messenger", "Teams"))
    results = {r.item_code: r for r in map_log(parse_log(text), options).results}
    pc06 = results["PC-06"]
    assert pc06.status == "good"
    assert "인가 메신저(설정 등록): Company Messenger, Teams." in pc06.reason
    # 인가하지 않은 업무용 메신저는 여전히 담당자 확인
    assert "Slack 는 기관 인가 여부" in pc06.reason and "Microsoft Teams" not in pc06.reason
    # 설정이 없으면 기존 판정 그대로
    assert "Microsoft Teams" in _judge("PC-06", body)[1]


def test_authorized_consumer_messenger_and_short_names() -> None:
    body = "APP=카카오톡 SOURCE=machine\nAPP=Telegram_Desktop SOURCE=user"
    text = _replace_section(_fixture("hardened"), "PC-06", body)
    # 소유자가 카카오톡을 인가하면 그것만 빠지고 Telegram 은 취약. 2자 이하 이름은 무시
    options = TenantOptions(authorized_messengers=("카카오톡", "Te"))
    pc06 = next(r for r in map_log(parse_log(text), options).results if r.item_code == "PC-06")
    assert pc06.status == "vulnerable"
    assert "Telegram" in pc06.reason and "카카오톡." in pc06.reason
    assert "상용 메신저가 설치되어 있습니다: Telegram." in pc06.reason


def test_hangul_computer_name_is_accepted_for_windows_only() -> None:
    text = _fixture("default").replace("HOSTNAME=DESKTOP-7Q2K9LM", "HOSTNAME=홍길동-PC1", 1)
    log = parse_log(text)
    assert log.hostname == "홍길동-PC1" and log.os_type == "windows_pc"
    assert sorted(_statuses(text)) == CODES
    linux = parse_log("[START] OS=Linux HOSTNAME=홍길동 DATE=2026-12-10\n[END]\n")
    assert linux.hostname is None
