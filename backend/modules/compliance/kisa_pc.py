"""KISA 2026 상세가이드 PC(PC-01~PC-18) Windows 10·11 판정 규칙.

표준 스크립트 kisa_check_pc.ps1 출력 기준.
- 보안 정책: 'POLICY=<secedit 키> VALUE=<값|NOT_SET>'
- 레지스트리: 'REG=<값 이름> SCOPE=<HKLM|HKLM_POLICY|EDGE_POLICY> VALUE=<값|NOT_SET>'
- 로그온 사용자별 설정: 'SCREENSAVER=<프로필>', 'AUTOPLAY=<프로필>', 'IE_CACHE=<프로필>'
  (정책 값 우선)
- 백신·방화벽: Windows 보안 센터 productState(가운데 바이트 0x10 = 켜짐, 마지막 바이트 0x00 = 최신)

가이드가 '내부적으로 관리 절차 수립·이행'을 함께 요구하는 항목(PC-10·11·17)은 설정만 판정하고
절차는 담당자 확인으로 남긴다.
"""

import re
from collections.abc import Callable
from datetime import date

from modules.compliance.judgement import Judgement, Rule, good, int_or_none, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL, kv_rows
from modules.parser.log_parser import ParsedLog, Section

MAX_PASSWORD_AGE_DAYS = 90
MIN_PASSWORD_LENGTH = 8
# Windows 는 매월 누적 보안 업데이트가 나오므로 마지막 설치 후 90일이 지나면 밀린 것으로 본다
# (서버·IIS 와 같은 기준)
PATCH_MAX_AGE_DAYS = 90
SIGNATURE_MAX_AGE_DAYS = 7
SCREENSAVER_MAX_SECONDS = 600
AUTORUN_ALL_DRIVES = 0xFF
PROCEDURE = "내부 관리 절차 수립·이행 여부는 담당자 확인"

# 공유 권한에 있으면 비밀번호 없이 접근할 수 있는 계정(Everyone·ANONYMOUS LOGON·Guests)
OPEN_SIDS = {"S-1-1-0", "S-1-5-7", "S-1-5-32-546"}
OPEN_NAMES = {"everyone", "anonymous_logon", "nt_authority\\anonymous_logon", "builtin\\guests"}
EXTERNAL_BUS = {"USB", "SD", "MMC"}
# 클라우드 동기화 프로그램이 만든 가상 드라이브
# (실제 디스크 파티션이 없음, 예: Google Drive 의 FAT32 G:)
VIRTUAL_DRIVE_LABEL = re.compile(r"google_?drive|구글_?드라이브|dropbox|box_?drive", re.I)
ADMIN_SHARE = re.compile(r"^([A-Z]\$|ADMIN\$)$", re.IGNORECASE)

# 가이드 '일반적으로 불필요한 서비스' 목록을 Windows 서비스 이름으로 옮긴 것.
# 가이드 목록 중 Automatic Updates(PC-10 과 충돌)·Cryptographic Services·DHCP Client·DNS Client
# (OS 동작에 필요)·Wireless Zero Configuration(무선 PC 에 필요한 WLAN 서비스로 바뀜)은
# 판정에서 뺀다.
UNNEEDED_SERVICES = {
    "alerter": "Alerter",
    "clipsrv": "Clipbook",
    "browser": "Computer Browser",
    "trkwks": "Distributed Link Tracking Client",
    "wersvc": "Windows Error Reporting Service",
    "hidserv": "Human Interface Device Access",
    "imapiservice": "IMAPI CD-Burning COM Service",
    "irmon": "Infrared Monitor",
    "messenger": "Messenger",
    "mnmsrvc": "NetMeeting Remote Desktop Sharing",
    "wmdmpmsn": "Portable Media Serial Number",
    "spooler": "Print Spooler",
    "remoteregistry": "Remote Registry",
    "simptcp": "Simple TCP/IP Services",
    "upnphost": "Universal Plug and Play Device Host",
}
# 실제 인쇄 장치가 아닌 Windows 기본 가상 프린터 포트
VIRTUAL_PRINTER_PORT = re.compile(
    r"^(PORTPROMPT:|nul:|SHRFAX:|FILE:|XPS|Microsoft|.*OneNote|.*PDF)", re.I
)

# 개인용 상용 메신저(설치되어 있으면 취약)와 업무용 협업 메신저(기관 인가 여부를 담당자가 확인)
CONSUMER_MESSENGERS: list[tuple[str, re.Pattern[str]]] = [
    ("카카오톡", re.compile(r"kakaotalk|카카오톡", re.I)),
    ("네이트온", re.compile(r"nate_?on|네이트온", re.I)),
    ("Skype", re.compile(r"skype", re.I)),
    ("Telegram", re.compile(r"telegram", re.I)),
    ("WhatsApp", re.compile(r"whatsapp", re.I)),
    ("Discord", re.compile(r"discord", re.I)),
    ("WeChat", re.compile(r"wechat|weixin", re.I)),
    ("LINE", re.compile(r"^line(_|$)", re.I)),
    ("Signal", re.compile(r"^signal", re.I)),
    ("Viber", re.compile(r"viber", re.I)),
    ("Facebook Messenger", re.compile(r"facebook.*messenger|^messenger$", re.I)),
]
BUSINESS_MESSENGERS: list[tuple[str, re.Pattern[str]]] = [
    ("Microsoft Teams", re.compile(r"teams", re.I)),
    ("Slack", re.compile(r"slack", re.I)),
    ("Zoom", re.compile(r"zoom", re.I)),
    ("카카오워크", re.compile(r"kakaowork|카카오워크", re.I)),
    ("잔디", re.compile(r"jandi|잔디", re.I)),
    ("두레이", re.compile(r"dooray|두레이", re.I)),
    ("네이버웍스", re.compile(r"naver_?works|네이버_?웍스|라인웍스", re.I)),
]

# 다른 OS 부트로더로 보이는 UEFI 펌웨어 항목 이름
OTHER_OS_LOADER = re.compile(
    r"ubuntu|debian|fedora|red_?hat|rhel|centos|rocky|alma|suse|mint|manjaro|arch|kali|"
    r"linux|grub|refind|elementary|pop!?_os|mac_?os|freebsd",
    re.I,
)
WINDOWS_RECOVERY = re.compile(r"recovery|복구|winre", re.I)

# Microsoft 수명 주기(2026-12 기준): 빌드 → (Home·Pro 종료일, Enterprise·Education 종료일).
# 새 기능 업데이트가 나오면 이 표에 추가한다. 표에 없는 더 높은 빌드는 최신으로 본다.
WINDOWS_SUPPORT: dict[int, tuple[str, date, date]] = {
    10240: ("Windows 10 1507", date(2017, 5, 9), date(2017, 5, 9)),
    10586: ("Windows 10 1511", date(2017, 10, 10), date(2018, 4, 10)),
    14393: ("Windows 10 1607", date(2018, 4, 10), date(2019, 4, 9)),
    15063: ("Windows 10 1703", date(2018, 10, 9), date(2019, 10, 8)),
    16299: ("Windows 10 1709", date(2019, 4, 9), date(2020, 10, 13)),
    17134: ("Windows 10 1803", date(2019, 11, 12), date(2021, 5, 11)),
    17763: ("Windows 10 1809", date(2020, 11, 10), date(2021, 5, 11)),
    18362: ("Windows 10 1903", date(2020, 12, 8), date(2020, 12, 8)),
    18363: ("Windows 10 1909", date(2021, 5, 11), date(2022, 5, 10)),
    19041: ("Windows 10 2004", date(2021, 12, 14), date(2021, 12, 14)),
    19042: ("Windows 10 20H2", date(2022, 5, 10), date(2023, 5, 9)),
    19043: ("Windows 10 21H1", date(2022, 12, 13), date(2022, 12, 13)),
    19044: ("Windows 10 21H2", date(2023, 6, 13), date(2024, 6, 11)),
    19045: ("Windows 10 22H2", date(2025, 10, 14), date(2025, 10, 14)),
    22000: ("Windows 11 21H2", date(2023, 10, 10), date(2024, 10, 8)),
    22621: ("Windows 11 22H2", date(2024, 10, 8), date(2025, 10, 14)),
    22631: ("Windows 11 23H2", date(2025, 11, 11), date(2026, 11, 10)),
    26100: ("Windows 11 24H2", date(2026, 10, 13), date(2027, 10, 12)),
    26200: ("Windows 11 25H2", date(2027, 10, 12), date(2028, 10, 10)),
}
# 장기 서비스 채널(LTSB·LTSC): 빌드 → (이름, Enterprise LTSC 종료일, IoT Enterprise LTSC 종료일)
WINDOWS_LTSC: dict[int, tuple[str, date, date]] = {
    10240: ("Windows 10 Enterprise LTSB 2015", date(2025, 10, 14), date(2025, 10, 14)),
    14393: ("Windows 10 Enterprise LTSB 2016", date(2026, 10, 13), date(2026, 10, 13)),
    17763: ("Windows 10 Enterprise LTSC 2019", date(2029, 1, 9), date(2029, 1, 9)),
    19044: ("Windows 10 Enterprise LTSC 2021", date(2027, 1, 12), date(2032, 1, 13)),
    26100: ("Windows 11 Enterprise LTSC 2024", date(2029, 10, 9), date(2034, 10, 10)),
}
# Home·Pro 수명 주기를 따르는 에디션(그 밖의 Enterprise·Education 계열은 기업용 수명 주기)
HOME_PRO_EDITION = re.compile(r"^(Core|Professional)", re.I)


# --- 공통 도우미 ------------------------------------------------------------------------------


def _reg(section: Section, name: str, scope: str = "") -> str | None:
    for row in kv_rows(section, "REG"):
        if row.get("REG", "").lower() == name.lower() and (not scope or row.get("SCOPE") == scope):
            value = row.get("VALUE", "NOT_SET")
            return None if value == "NOT_SET" else value
    return None


def _policy(section: Section, name: str) -> str | None:
    for row in kv_rows(section, "POLICY"):
        if row.get("POLICY") == name:
            value = row.get("VALUE", "NOT_SET")
            return None if value == "NOT_SET" else value.strip('"')
    return None


def _number(value: str | None) -> int | None:
    """'1'·'0x91'·'145' 같은 레지스트리 값을 정수로."""
    if value is None:
        return None
    text = value.strip().lower()
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def _unavailable(section: Section, what: str) -> bool:
    return any(line.strip() == f"UNAVAILABLE={what}" for line in section.lines)


def _listing(values: list[str], limit: int = 6) -> str:
    shown = ", ".join(values[:limit])
    return shown + (f" 외 {len(values) - limit}개" if len(values) > limit else "")


def _collected(log: ParsedLog) -> date | None:
    dates = log.info.get("DATE", [])
    return date.fromisoformat(dates[0]) if dates else None


def _yes(value: str | None) -> bool:
    return (value or "").lower() == "true"


# --- 1. 계정 관리 ------------------------------------------------------------------------------


def pc01(section: Section, _: ParsedLog) -> Judgement:
    age = int_or_none(_policy(section, "MaximumPasswordAge"))
    if age is None:
        return vulnerable(f"최대 암호 사용 기간을 확인하지 못했습니다 {MANUAL}")
    # secedit 은 '제한 없음'을 -1(또는 0)으로 내보낸다
    if age <= 0:
        return vulnerable("최대 암호 사용 기간이 '제한 없음'입니다(90일 이하로 설정)")
    if age > MAX_PASSWORD_AGE_DAYS:
        return vulnerable(f"최대 암호 사용 기간이 {age}일입니다(90일 이하로 설정)")
    never = [
        r.get("ACCOUNT", "")
        for r in kv_rows(section, "ACCOUNT")
        if _yes(r.get("ENABLED"))
        and r.get("SOURCE", "Local").lower() == "local"
        and r.get("PASSWORD_EXPIRES", "").lower() == "false"
    ]
    if never:
        return vulnerable(
            f"최대 암호 사용 기간은 {age}일이지만 '암호 사용 기간 제한 없음'인 "
            f"사용 중인 로컬 계정이 있습니다: {_listing(never)}"
        )
    return good(f"최대 암호 사용 기간 {age}일")


def pc02(section: Section, _: ParsedLog) -> Judgement:
    length = int_or_none(_policy(section, "MinimumPasswordLength"))
    complexity = int_or_none(_policy(section, "PasswordComplexity"))
    if length is None or complexity is None:
        return vulnerable(f"암호 정책(최소 길이·복잡성)을 확인하지 못했습니다 {MANUAL}")
    problems = []
    if length < MIN_PASSWORD_LENGTH:
        problems.append(f"최소 암호 길이 {length}자(8자 이상)")
    if complexity != 1:
        problems.append("암호 복잡성 '사용 안 함'")
    if problems:
        return vulnerable(f"비밀번호 정책이 약합니다: {', '.join(problems)}")
    return good(f"최소 암호 길이 {length}자, 암호 복잡성 '사용'")


def pc03(section: Section, _: ParsedLog) -> Judgement:
    level = _number(_reg(section, "SecurityLevel"))
    if level == 1:
        return vulnerable("'복구 콘솔: 자동 관리 로그온 허용'이 '사용'입니다")
    return good("'복구 콘솔: 자동 관리 로그온 허용'이 '사용 안 함'입니다")


# --- 2. 서비스 관리 ----------------------------------------------------------------------------


def pc04(section: Section, _: ParsedLog) -> Judgement:
    if _unavailable(section, "Get-SmbShare"):
        return vulnerable(f"공유 폴더 목록을 조회하지 못했습니다 {MANUAL}")
    shares = [r.get("SHARE", "") for r in kv_rows(section, "SHARE")]
    admin = [s for s in shares if ADMIN_SHARE.match(s)]
    user_shares = [s for s in shares if s.upper() != "IPC$" and not ADMIN_SHARE.match(s)]
    open_access = sorted(
        {
            f"{r.get('SHARE_ACCESS')}({r.get('ACCOUNT')} {r.get('RIGHT')})"
            for r in kv_rows(section, "SHARE_ACCESS")
            if r.get("TYPE", "Allow").lower() == "allow"
            and (r.get("SID") in OPEN_SIDS or r.get("ACCOUNT", "").lower() in OPEN_NAMES)
        }
    )
    auto_share = _number(_reg(section, "AutoShareWks"))
    problems = []
    if admin:
        problems.append(f"기본 공유 {', '.join(admin)}")
    if auto_share != 0:
        problems.append("AutoShareWks 가 0이 아니어서 재부팅 시 기본 공유가 다시 생김")
    if open_access:
        problems.append(f"Everyone 등 비밀번호 없이 접근 가능한 공유 {_listing(open_access)}")
    if problems:
        return vulnerable(f"불필요하거나 열린 공유 폴더가 있습니다: {'; '.join(problems)}")
    if user_shares:
        return good(
            f"기본 공유가 없고 공유 폴더({_listing(user_shares)})에 Everyone 권한이 없습니다"
            "(업무상 필요한 공유인지 담당자 확인)"
        )
    return good("기본 공유와 사용자 공유 폴더가 없습니다(AutoShareWks=0)")


def _real_printers(section: Section) -> list[str]:
    return [
        r.get("PRINTER", "")
        for r in kv_rows(section, "PRINTER")
        if not VIRTUAL_PRINTER_PORT.match(r.get("PORT", ""))
    ]


def pc05(section: Section, _: ParsedLog) -> Judgement:
    rows = kv_rows(section, "SERVICE")
    if not rows:
        return vulnerable(f"서비스 상태를 확인하지 못했습니다 {MANUAL}")
    printers = _real_printers(section)
    running = []
    for r in rows:
        name = r.get("SERVICE", "").lower()
        if name not in UNNEEDED_SERVICES or r.get("STATUS", "").lower() != "running":
            continue
        if name == "spooler" and printers:
            continue
        running.append(UNNEEDED_SERVICES[name])
    if running:
        return vulnerable(f"불필요한 서비스가 실행 중입니다: {_listing(running, 8)}")
    note = f"(프린터 {len(printers)}대가 있어 Print Spooler 는 제외)" if printers else ""
    return good(f"가이드의 불필요한 서비스가 모두 중지되어 있습니다{note}")


def messenger_key(name: str) -> str:
    """인가 메신저 비교 기준: 영문 소문자·숫자·한글만 남긴다(DB 의 match_key 와 같은 규칙)."""
    return re.sub(r"[^0-9a-z가-힣]", "", name.lower())


def _pc06(section: Section, authorized: tuple[str, ...]) -> Judgement:
    apps = [r.get("APP", "") for r in kv_rows(section, "APP")]
    pairs = [(n, k) for n in authorized if len(k := messenger_key(n)) >= 3]
    allowed = sorted({n for n, k in pairs for a in apps if k in messenger_key(a)})
    rest = [a for a in apps if not any(k in messenger_key(a) for _, k in pairs)]
    consumer = sorted({label for label, p in CONSUMER_MESSENGERS for a in rest if p.search(a)})
    business = sorted(
        {
            label
            for label, p in BUSINESS_MESSENGERS
            for a in rest
            if p.search(a) and not any(c.search(a) for _, c in CONSUMER_MESSENGERS)
        }
    )
    other = (
        f" 업무용 메신저 {', '.join(business)} 는 기관 인가 여부 담당자 확인." if business else ""
    )
    if allowed:
        other += f" 인가 메신저(설정 등록): {', '.join(allowed)}."
    if consumer:
        return vulnerable(f"상용 메신저가 설치되어 있습니다: {', '.join(consumer)}.{other}")
    if _unavailable(section, "Get-AppxPackage"):
        other += " 앱 패키지(Microsoft Store) 목록은 조회하지 못했습니다."
    return good(f"개인용 상용 메신저가 설치되어 있지 않습니다.{other}".strip())


def pc06(section: Section, _: ParsedLog) -> Judgement:
    return _pc06(section, ())


def pc07(section: Section, _: ParsedLog) -> Judgement:
    volumes = kv_rows(section, "VOLUME")
    if not volumes:
        return vulnerable(f"디스크 볼륨을 확인하지 못했습니다 {MANUAL}")
    # USB·SD 로 연결된 외장 디스크는 이동식 미디어(PC-17)로, 클라우드 가상 드라이브는 디스크가
    # 아니므로 이 항목에서 뺀다
    external = [
        v
        for v in volumes
        if v.get("BUS", "").upper() in EXTERNAL_BUS
        or (
            v.get("BUS", "").upper() in {"", "UNKNOWN"}
            and VIRTUAL_DRIVE_LABEL.search(v.get("LABEL", ""))
        )
    ]
    internal = [v for v in volumes if v not in external]
    shown_external = ", ".join(
        f"{v.get('VOLUME')}({v.get('FS')}, "
        f"{v.get('BUS') if v.get('BUS', '').upper() in EXTERNAL_BUS else v.get('LABEL')})"
        for v in external
    )
    note = f" 외장·가상 드라이브 {shown_external} 는 제외." if external else ""
    other = [
        f"{v.get('VOLUME')}({v.get('FS')})"
        for v in internal
        if v.get("FS", "").upper() not in {"NTFS", "REFS"}
    ]
    if other:
        return vulnerable(f"NTFS 가 아닌 디스크 볼륨이 있습니다: {', '.join(other)}.{note}")
    shown = ", ".join(v.get("VOLUME", "") for v in internal) or "없음"
    return good(f"모든 내장 디스크 볼륨이 NTFS 입니다({shown}).{note}")


def pc08(section: Section, _: ParsedLog) -> Judgement:
    loaders = [
        r.get("BOOT_LOADER", "")
        for r in kv_rows(section, "BOOT_LOADER")
        if not WINDOWS_RECOVERY.search(r.get("BOOT_LOADER", ""))
    ]
    firmware = [
        r.get("FIRMWARE_APP", "")
        for r in kv_rows(section, "FIRMWARE_APP")
        if OTHER_OS_LOADER.search(r.get("FIRMWARE_APP", ""))
    ]
    if not loaders:
        return vulnerable(f"부팅 항목을 확인하지 못했습니다 {MANUAL}")
    if len(loaders) > 1 or firmware:
        found = loaders if len(loaders) > 1 else []
        return vulnerable(
            f"PC 에 2개 이상의 OS 가 설치되어 있습니다: {', '.join(found + firmware)}"
        )
    return good(f"부팅 항목이 하나입니다({loaders[0]})")


def pc09(section: Section, _: ParsedLog) -> Judgement:
    edge = [
        name
        for name in ("ClearCachedImagesAndFilesOnExit", "ClearBrowsingDataOnExit")
        if _number(_reg(section, name, "EDGE_POLICY")) == 1
    ]
    machine = _number(_reg(section, "Persistent", "HKLM_POLICY")) == 0
    users = kv_rows(section, "IE_CACHE")
    user_on = bool(users) and all(_number(u.get("PERSISTENT")) == 0 for u in users)
    chrome = ""
    if any(
        _yes(line.split("=", 1)[1])
        for line in section.lines
        if line.startswith("CHROME_INSTALLED=")
    ):
        listed = "".join(
            r.get("CHROME_CLEAR_ON_EXIT", "") for r in kv_rows(section, "CHROME_CLEAR_ON_EXIT")
        )
        if "cached_images_and_files" not in listed:
            chrome = (
                " Chrome 은 종료 시 캐시 삭제 정책이 없습니다"
                "(Chrome 을 업무에 쓰면 함께 설정 권고)."
            )
    if edge or machine or user_on:
        how = (
            f"Edge 종료 시 캐시 삭제 정책({', '.join(edge)}) 사용"
            if edge
            else "인터넷 옵션 '브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' 사용"
        )
        return good(f"{how}.{chrome}".strip())
    if not users:
        return vulnerable(
            "컴퓨터 정책에 종료 시 임시 인터넷 파일 삭제 설정이 없고 로그온한 사용자가 없어 "
            f"사용자 설정을 확인하지 못했습니다 {MANUAL}"
        )
    off = [u.get("IE_CACHE", "") for u in users if _number(u.get("PERSISTENT")) != 0]
    who = f"(사용자 {_listing(off)})" if off else ""
    return vulnerable(
        "'브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기'가 '사용'이 아니고 "
        f"Edge 종료 시 캐시 삭제 정책도 없습니다{who}. "
        "Edge 설정(개인 정보 > 닫을 때 검색 데이터 지우기)으로만 켠 경우는 "
        f"수집하지 못하므로 담당자 확인.{chrome}"
    )


# --- 3. 패치 관리 ------------------------------------------------------------------------------


_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _support(section: Section) -> tuple[str, str, date | None] | None:
    """(이름, 빌드 표시, 지원 종료일). 표보다 새 빌드는 종료일 None, 빌드를 모르면 None."""
    rows = kv_rows(section, "OS_BUILD")
    build = int_or_none(rows[0].get("OS_BUILD")) if rows else None
    if build is None:
        return None
    edition = rows[0].get("EDITION", "")
    ubr = rows[0].get("UBR", "")
    shown = f"빌드 {build}.{ubr}" if ubr else f"빌드 {build}"
    if "enterprises" in edition.lower() and build in WINDOWS_LTSC:
        name, ent_end, iot_end = WINDOWS_LTSC[build]
        iot = edition.lower().startswith("iot")
        return (
            (name.replace("Enterprise", "IoT Enterprise") if iot else name),
            shown,
            (iot_end if iot else ent_end),
        )
    if build in WINDOWS_SUPPORT:
        name, home_end, ent_end = WINDOWS_SUPPORT[build]
        home = bool(HOME_PRO_EDITION.match(edition))
        track = "Home·Pro" if home else "Enterprise·Education"
        return f"{name} {track}", shown, (home_end if home else ent_end)
    if build > max(WINDOWS_SUPPORT):
        return f"Windows({edition})", shown, None
    return f"Windows({edition}) 표에 없는 빌드", shown, date.min


def pc10(section: Section, log: ParsedLog) -> Judgement:
    problems = []
    if _number(_reg(section, "NoAutoUpdate", "HKLM_POLICY")) == 1:
        problems.append("자동 업데이트가 정책으로 꺼져 있음(NoAutoUpdate=1)")
    for r in kv_rows(section, "SERVICE"):
        if r.get("SERVICE", "").lower() == "wuauserv" and r.get("START", "").lower() == "disabled":
            problems.append("Windows Update 서비스가 '사용 안 함'")
    collected = _collected(log)
    # 지원이 끝난 빌드는 새 보안 패치가 나오지 않으므로 최근에 무엇을 설치했든 밀린 것이다
    build = log.sections.get("PC-11")
    support = _support(build) if build else None
    if support and support[2] and support[2] != date.min and collected and collected > support[2]:
        problems.append(
            f"{support[0]}({support[1]}) 지원이 {support[2]} 에 끝나 새 보안 패치가 나오지 않음"
        )
    # Windows Update '마지막 설치 성공일'(1.0.0 의 WU_LAST_INSTALL)은 Defender 정의 업데이트도
    # 포함하므로 쓰지 않고, 누적 업데이트 기록과 HotFix 설치일만 본다
    installed = [
        date.fromisoformat(r["INSTALLED"])
        for key in ("WU_LAST_CUMULATIVE", "LATEST_HOTFIX")
        for r in kv_rows(section, key)
        if _DATE.fullmatch(r.get("INSTALLED", ""))
    ]
    latest = max(installed) if installed else None
    age = (collected - latest).days if latest and collected else None
    if age is None:
        problems.append(f"최근 보안 업데이트 설치일을 확인하지 못함 {MANUAL}")
    elif age > PATCH_MAX_AGE_DAYS:
        problems.append(f"마지막 누적 업데이트 설치({latest})가 {age}일 전")
    if problems:
        return vulnerable(f"보안 패치 적용이 미흡합니다: {'; '.join(problems)}")
    return good(f"최근 누적 업데이트 설치 {latest}({age}일 전), 자동 업데이트 사용. {PROCEDURE}")


def pc11(section: Section, log: ParsedLog) -> Judgement:
    support = _support(section)
    collected = _collected(log)
    if support is None or collected is None:
        return vulnerable(f"Windows 빌드를 확인하지 못했습니다 {MANUAL}")
    name, shown, end = support
    if end is None:
        return good(f"{shown}({name})은 수명 주기 표보다 새 빌드입니다. {PROCEDURE}")
    if end == date.min:
        return vulnerable(f"{shown}({name})의 지원 종료일을 알 수 없습니다 {MANUAL}")
    if collected > end:
        esu = " 확장 보안 업데이트(ESU)에 가입한 PC 는 담당자 확인." if "Windows 10" in name else ""
        return vulnerable(
            f"{name}({shown}) 지원이 {end} 에 종료되었습니다(지원 중인 빌드로 업그레이드).{esu}"
        )
    return good(f"{name}({shown}) 지원 종료일 {end}. {PROCEDURE}")


# --- 4. 보안 관리 ------------------------------------------------------------------------------


def pc12(section: Section, _: ParsedLog) -> Judgement:
    auto = (_reg(section, "AutoAdminLogon") or "").strip('"')
    stored = any(line.strip().lower() == "default_password_set=true" for line in section.lines)
    if auto == "1":
        extra = "(DefaultPassword 에 비밀번호가 평문으로 저장됨)" if stored else ""
        return vulnerable(f"Windows 자동 로그인이 켜져 있습니다(AutoAdminLogon=1){extra}")
    note = " 다만 DefaultPassword 값이 남아 있어 삭제를 권고합니다." if stored else ""
    return good(f"Windows 자동 로그인이 꺼져 있습니다.{note}".strip())


def _products(section: Section, key: str) -> list[tuple[str, bool, bool]]:
    """(이름, 켜짐, 최신) 목록. productState 가운데 바이트 0x10 = 켜짐, 마지막 바이트 0 = 최신."""
    found = []
    for r in kv_rows(section, key):
        state = int_or_none(r.get("STATE"))
        if state is None:
            continue
        found.append((r.get(key, ""), bool((state >> 8) & 0x10), (state & 0xFF) == 0))
    return found


def _defender(section: Section) -> dict[str, str] | None:
    rows = kv_rows(section, "DEFENDER")
    return rows[0] if rows else None


def _is_defender(name: str) -> bool:
    return bool(re.search(r"defender|windows_보안|windows_security", name, re.I))


def pc13(section: Section, _: ParsedLog) -> Judgement:
    products = _products(section, "AV")
    defender = _defender(section)
    if not products and defender:
        # 보안 센터 조회가 안 될 때는 Defender 상태로 대신한다
        products = [("Microsoft_Defender", _yes(defender.get("AV_ENABLED")), True)]
    active = [p for p in products if p[1]]
    if not products:
        return vulnerable(
            "백신 프로그램이 설치되어 있지 않습니다(Windows 보안 센터에 등록된 백신 없음)"
        )
    if not active:
        names = ", ".join(p[0] for p in products) or "Microsoft Defender"
        return vulnerable(f"백신({names})이 꺼져 있습니다")
    if defender and all(_is_defender(p[0]) for p in active):
        age = int_or_none(defender.get("SIGNATURE_AGE"))
        late = age is not None and age > SIGNATURE_MAX_AGE_DAYS
        if late or any(not p[2] for p in active):
            when = f"{age}일 전" if age is not None else "날짜 확인 불가"
            return vulnerable(
                "Microsoft Defender 엔진이 최신이 아닙니다(마지막 업데이트 "
                f"{defender.get('SIGNATURE_UPDATED') or '?'}, {when})"
            )
        return good(f"Microsoft Defender 사용, 엔진 업데이트 {age}일 전")
    stale = [p[0] for p in active if not p[2]]
    if stale:
        return vulnerable(f"백신 엔진이 최신이 아닙니다: {', '.join(stale)}")
    return good(f"백신 설치·최신 업데이트: {', '.join(p[0] for p in active)}")


def pc14(section: Section, _: ParsedLog) -> Judgement:
    products = _products(section, "AV")
    defender = _defender(section)
    active = [p[0] for p in products if p[1]]
    if not products and not defender:
        return vulnerable("백신 프로그램이 설치되어 있지 않습니다")
    if defender and (not active or all(_is_defender(a) for a in active)):
        if not _yes(defender.get("RTP")):
            return vulnerable("Microsoft Defender 실시간 보호가 꺼져 있습니다")
        return good("Microsoft Defender 실시간 보호가 켜져 있습니다")
    if not active:
        return vulnerable(
            f"백신({', '.join(p[0] for p in products)})의 실시간 감시가 꺼져 있습니다"
        )
    return good(f"실시간 감시 사용 중: {', '.join(active)}")


def pc15(section: Section, _: ParsedLog) -> Judgement:
    profiles = kv_rows(section, "FW_PROFILE")
    off = [p.get("FW_PROFILE", "") for p in profiles if not _yes(p.get("ENABLED"))]
    third = [
        name for name, on, _ in _products(section, "FW_PRODUCT") if on and not _is_defender(name)
    ]
    if profiles and not off:
        return good("Windows 방화벽이 모든 프로필(도메인·개인·공용)에서 켜져 있습니다")
    if third:
        return good(f"다른 방화벽 제품을 사용합니다: {', '.join(third)}")
    if not profiles:
        return vulnerable(f"방화벽 상태를 확인하지 못했습니다 {MANUAL}")
    return vulnerable(f"Windows 방화벽이 꺼진 프로필이 있습니다: {', '.join(off)}")


def pc16(section: Section, _: ParsedLog) -> Judgement:
    # 컴퓨터 비활성 한도(대화형 로그온: 컴퓨터 비활성 한도)가 10분 이하면 화면이 잠기므로
    # 양호로 본다
    inactivity = _number(_reg(section, "InactivityTimeoutSecs", "HKLM_POLICY"))
    if inactivity is not None and 0 < inactivity <= SCREENSAVER_MAX_SECONDS:
        return good(f"컴퓨터 비활성 한도 {inactivity}초 후 화면이 잠깁니다")
    users = kv_rows(section, "SCREENSAVER")
    if not users:
        return vulnerable(f"로그온한 사용자가 없어 화면보호기 설정을 확인하지 못했습니다 {MANUAL}")
    failed = []
    for u in users:
        problems = []
        timeout = _number(u.get("TIMEOUT"))
        if _number(u.get("ACTIVE")) != 1 or not _yes(u.get("EXE")):
            problems.append("화면보호기 없음")
        elif timeout is None or timeout <= 0 or timeout > SCREENSAVER_MAX_SECONDS:
            shown = "미설정" if timeout is None else f"{timeout // 60}분"
            problems.append(f"대기 시간 {shown}")
        if _number(u.get("SECURE")) != 1:
            problems.append("다시 시작할 때 로그온 화면 표시 안 함")
        if problems:
            failed.append(f"{u.get('SCREENSAVER')}({', '.join(problems)})")
    if failed:
        return vulnerable(
            f"화면보호기 10분 이하·암호 보호가 설정되지 않은 사용자가 있습니다: {_listing(failed)}"
        )
    return good("로그온한 모든 사용자의 화면보호기가 10분 이하, 암호 보호로 설정되어 있습니다")


def pc17(section: Section, _: ParsedLog) -> Judgement:
    machine = _number(_reg(section, "NoDriveTypeAutoRun", "HKLM_POLICY"))
    if machine is not None and machine & AUTORUN_ALL_DRIVES == AUTORUN_ALL_DRIVES:
        return good(f"'자동 실행 끄기'가 모든 드라이브에 적용되어 있습니다. {PROCEDURE}")
    users = kv_rows(section, "AUTOPLAY")
    if not users:
        return vulnerable(
            "컴퓨터 정책에 '자동 실행 끄기(모든 드라이브)'가 없고 로그온한 사용자가 없어 "
            f"사용자 설정을 확인하지 못했습니다 {MANUAL}"
        )
    on = [
        u.get("AUTOPLAY", "")
        for u in users
        if not (
            (_number(u.get("NO_DRIVE_TYPE_AUTORUN")) or 0) & AUTORUN_ALL_DRIVES
            == AUTORUN_ALL_DRIVES
            or _number(u.get("DISABLE_AUTOPLAY")) == 1
        )
    ]
    if on:
        return vulnerable(
            f"이동식 미디어 자동 실행이 켜져 있습니다(사용자 {_listing(on)}). "
            "'자동 실행 끄기'를 모든 드라이브에 적용 권고"
        )
    return good(f"로그온한 모든 사용자의 자동 실행이 꺼져 있습니다. {PROCEDURE}")


def pc18(section: Section, _: ParsedLog) -> Judgement:
    policy = _number(_reg(section, "fAllowToGetHelp", "HKLM_POLICY"))
    system = _number(_reg(section, "fAllowToGetHelp", "HKLM"))
    unsolicited = _number(_reg(section, "fAllowUnsolicited", "HKLM_POLICY")) == 1
    # 정책이 없으면 시스템 속성 값, 둘 다 없으면 Windows 기본값(허용)
    solicited = (policy if policy is not None else system if system is not None else 1) == 1
    problems = []
    if solicited:
        where = "정책" if policy is not None else "시스템 속성 > 원격"
        problems.append(f"원격 지원 요청 허용({where})")
    if unsolicited:
        problems.append("'원격 지원 제공' 정책 사용")
    if problems:
        return vulnerable(f"원격 지원이 '사용'입니다: {', '.join(problems)}")
    return good("원격 지원이 '사용 안 함'입니다")


_JUDGES: dict[str, Callable[[Section, ParsedLog], Judgement]] = {
    "PC-01": pc01,
    "PC-02": pc02,
    "PC-03": pc03,
    "PC-04": pc04,
    "PC-05": pc05,
    "PC-06": pc06,
    "PC-07": pc07,
    "PC-08": pc08,
    "PC-09": pc09,
    "PC-10": pc10,
    "PC-11": pc11,
    "PC-12": pc12,
    "PC-13": pc13,
    "PC-14": pc14,
    "PC-15": pc15,
    "PC-16": pc16,
    "PC-17": pc17,
    "PC-18": pc18,
}

PC_RULES: list[Rule] = [Rule(code, code, judge) for code, judge in _JUDGES.items()]


def pc_rules(authorized_messengers: tuple[str, ...]) -> list[Rule]:
    """워크스페이스의 인가 메신저(소유자가 등록한 이름)를 반영한 규칙 목록."""

    def pc06_authorized(section: Section, _: ParsedLog) -> Judgement:
        return _pc06(section, authorized_messengers)

    return [
        Rule(r.item_code, r.section, pc06_authorized) if r.item_code == "PC-06" else r
        for r in PC_RULES
    ]
