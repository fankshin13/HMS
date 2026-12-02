"""KISA 2026 상세가이드 네트워크 장비(N-01~N-38) Cisco IOS 판정 규칙.

업로드 화면이 'show running-config'(앞에 'show version' 이 있으면 함께) 원문을 표준 형식으로 감싼다.
- [START] OS=Cisco HOSTNAME=<hostname>, [INFO] PRODUCT_VERSION=<IOS 버전>
- 'CONFIG' 구간 하나에 설정 전체(비밀번호·키·Community 값은 업로드 전에 가림)
  Community 는 '(가림:len=12,classes=3,default=0)' 처럼 복잡도 특성만 남는다.
- 항목마다 판정 근거 줄만 보여준다(Judgement.evidence).
- 경계 라우터 전용 항목(N-22 스푸핑 방지·N-23 DDoS)은 내부 스위치면
  담당자가 해당없음으로 판정 변경한다.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from modules.compliance.judgement import Judgement, Rule, good, vulnerable
from modules.compliance.kisa_dbms_common import MANUAL
from modules.parser.log_parser import ParsedLog, Section

CONFIG = "CONFIG"
MAX_TIMEOUT_SECONDS = 600  # 10분
MIN_LOG_BUFFER = 16000
MIN_PASSWORD_LENGTH = 8
CRITICAL_COMMANDS = ("connect", "telnet", "rlogin", "show ip access-list", "show logging")
DEFAULT_USERS = {"cisco", "admin", "root", "user", "guest"}
SPOOF_BLOCKS = {
    ("10.0.0.0", "0.255.255.255"),
    ("172.16.0.0", "0.15.255.255"),
    ("192.168.0.0", "0.0.255.255"),
    ("127.0.0.0", "0.255.255.255"),
    ("0.0.0.0", "0.255.255.255"),  # noqa: S104 - 스푸핑 차단 대상 대역(바인딩 아님)
    ("169.254.0.0", "0.0.255.255"),
}
PRIVATE_WILDCARDS = {"0.255.255.255", "0.15.255.255", "0.0.255.255"}


@dataclass
class Block:
    header: str
    lines: list[str] = field(default_factory=list)

    def has(self, pattern: str) -> list[str]:
        return [line for line in self.lines if re.search(pattern, line)]


@dataclass
class IosConfig:
    globals: list[str] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)

    def glob(self, pattern: str) -> list[str]:
        return [line for line in self.globals if re.search(pattern, line)]

    def blocks_of(self, prefix: str) -> list[Block]:
        return [b for b in self.blocks if b.header.startswith(prefix)]

    @property
    def interfaces(self) -> list[Block]:
        return self.blocks_of("interface ")

    @property
    def l3_interfaces(self) -> list[Block]:
        return [
            b for b in self.interfaces
            if b.has(r"^ip address \d") and not b.has(r"^shutdown$") and "Loopback" not in b.header
        ]  # fmt: skip


def parse_config(lines: list[str]) -> IosConfig:
    config = IosConfig()
    current: Block | None = None
    banner_end: str | None = None
    for raw in lines:
        line = raw.rstrip()
        if banner_end is not None:
            if banner_end in line:
                banner_end = None
            continue
        if not line.strip() or line.strip() == "!":
            current = None if not line.startswith(" ") else current
            continue
        if line.startswith(" "):
            if current is not None:
                current.lines.append(line.strip())
            continue
        banner = re.match(r"^banner \S+ (\S{1,2})(.*)$", line)
        if banner:
            config.globals.append(line)
            delimiter, rest = banner.group(1)[:2], banner.group(2)
            delimiter = "^C" if delimiter.startswith("^C") else delimiter[0]
            if delimiter not in rest:
                banner_end = delimiter
            current = None
            continue
        config.globals.append(line)
        current = Block(line)
        config.blocks.append(current)
    return config


def _config(log: ParsedLog) -> IosConfig:
    section = log.sections.get(CONFIG)
    return parse_config(section.lines if section else [])


def _ev(lines: list[str]) -> str:
    shown = lines[:20]
    return (
        "\n".join(shown) + (f"\n…(외 {len(lines) - 20}줄)" if len(lines) > 20 else "")
        if shown
        else ("(관련 설정 없음)")
    )


def _seconds(line: str) -> int | None:
    match = re.match(r"^exec-timeout (\d+)(?: (\d+))?", line)
    if not match:
        return None
    return int(match.group(1)) * 60 + int(match.group(2) or 0)


def _with_header(block: Block, lines: list[str]) -> list[str]:
    return [block.header, *(f" {line}" for line in lines)]


def _lines(config: IosConfig, prefix: str) -> list[Block]:
    return config.blocks_of(f"line {prefix}")


# --- 항목별 판정 ---------------------------------------------------------------------------------
Judge = Callable[[IosConfig, ParsedLog], Judgement]


def n01(c: IosConfig, _: ParsedLog) -> Judgement:
    enable = c.glob(r"^enable (secret|password)")
    no_login = [b for b in _lines(c, "vty") + _lines(c, "con") if b.has(r"^no login$")]
    defaults = [u for u in c.glob(r"^username ") if u.split()[1].lower() in DEFAULT_USERS]
    evidence = enable + [b.header + " / no login" for b in no_login] + defaults
    if not enable:
        return vulnerable("enable 비밀번호가 설정되어 있지 않습니다", _ev(evidence))
    if no_login:
        return vulnerable("인증 없이(no login) 접속할 수 있는 라인이 있습니다", _ev(evidence))
    if defaults:
        return vulnerable(
            f"기본·추측 쉬운 계정이 있습니다: {', '.join(u.split()[1] for u in defaults)}"
            "(초기 비밀번호 변경 여부 확인)",
            _ev(evidence),
        )
    return good("enable 비밀번호가 설정되어 있고 모든 접속 라인에 인증이 적용됩니다", _ev(evidence))


def n02(c: IosConfig, _: ParsedLog) -> Judgement:
    lines = c.glob(r"^security passwords min-length")
    length = int(lines[-1].split()[-1]) if lines else 0
    if length >= MIN_PASSWORD_LENGTH:
        return good(f"비밀번호 최소 길이 {length}자", _ev(lines))
    return vulnerable(
        f"비밀번호 최소 길이(security passwords min-length)가 {length or '미설정'}"
        f"입니다({MIN_PASSWORD_LENGTH}자 이상 권고)",
        _ev(lines),
    )


def n03(c: IosConfig, _: ParsedLog) -> Judgement:
    problems = []
    enable_pw = c.glob(r"^enable password")
    if enable_pw and not c.glob(r"^enable secret"):
        problems.append("enable secret 대신 enable password 사용")
    user_pw = [u for u in c.glob(r"^username ") if re.search(r" password ", u)]
    if user_pw:
        problems.append(f"계정 {len(user_pw)}개가 secret 대신 password 사용")
    line_pw = [b for b in c.blocks_of("line ") if b.has(r"^password ")]
    encryption = c.glob(r"^service password-encryption")
    if (line_pw or user_pw or enable_pw) and not encryption:
        problems.append("service password-encryption 미설정")
    evidence = enable_pw + c.glob(r"^enable secret") + user_pw + encryption
    if problems:
        return vulnerable(
            f"비밀번호가 안전하게 암호화되지 않습니다: {', '.join(problems)}", _ev(evidence)
        )
    return good("enable secret·username secret 으로 비밀번호를 일방향 암호화합니다", _ev(evidence))


def n04(c: IosConfig, _: ParsedLog) -> Judgement:
    lines = c.glob(r"^login block-for|^aaa local authentication attempts max-fail")
    if lines:
        return good("로그인 실패 시 차단(login block-for·max-fail)이 설정되어 있습니다", _ev(lines))
    return vulnerable("로그인 실패 임계값(login block-for)이 설정되어 있지 않습니다", _ev(lines))


def n05(c: IosConfig, _: ParsedLog) -> Judgement:
    authz = c.glob(r"^aaa authorization (commands|exec)")
    privileged = c.glob(r"^privilege exec level")
    users = c.glob(r"^username ")
    evidence = authz + privileged + users
    if authz:
        return good(
            "AAA 명령 권한 부여(aaa authorization)로 사용자별 권한을 관리합니다", _ev(evidence)
        )
    covered = [cmd for cmd in CRITICAL_COMMANDS if any(f"level 15 {cmd}" in p for p in privileged)]
    levels = {m.group(1) for u in users if (m := re.search(r"privilege (\d+)", u))}
    if len(covered) == len(CRITICAL_COMMANDS) or len(levels) > 1:
        return good("사용자·명령어별 권한 수준이 차등 설정되어 있습니다", _ev(evidence))
    return vulnerable(
        "사용자·명령어별 권한 차등이 없습니다(중요 명령 privilege exec level 15 미지정, "
        "관리자 1명이면 해당없음)",
        _ev(evidence),
    )


def n06(c: IosConfig, _: ParsedLog) -> Judgement:
    vty = _lines(c, "vty")
    missing = [b for b in vty if not b.has(r"^access-class \S+ in")]
    evidence = [line for b in vty for line in _with_header(b, b.has(r"^access-class"))]
    if not vty:
        return vulnerable(f"VTY 라인 설정을 확인하지 못했습니다 {MANUAL}")
    if missing:
        return vulnerable(
            f"접속 허용 IP(access-class)가 없는 VTY: {', '.join(b.header for b in missing)}",
            _ev(evidence),
        )
    return good("모든 VTY 라인에 접속 허용 IP(access-class)가 적용되어 있습니다", _ev(evidence))


def n07(c: IosConfig, _: ParsedLog) -> Judgement:
    bad, evidence = [], []
    for b in _lines(c, "con") + _lines(c, "vty") + _lines(c, "aux"):
        timeouts = [s for line in b.lines if (s := _seconds(line)) is not None]
        evidence += _with_header(b, b.has(r"^exec-timeout"))
        if not timeouts:
            continue  # 미설정 시 기본 10분
        if timeouts[-1] == 0 or timeouts[-1] > MAX_TIMEOUT_SECONDS:
            bad.append(
                f"{b.header}({'무제한' if timeouts[-1] == 0 else f'{timeouts[-1] // 60}분'})"
            )
    if bad:
        return vulnerable(
            f"Session Timeout 이 없거나 10분을 넘습니다: {', '.join(bad)}", _ev(evidence)
        )
    return good(
        "모든 접속 라인의 Session Timeout 이 10분 이하(미설정은 기본 10분)입니다", _ev(evidence)
    )


def n08(c: IosConfig, _: ParsedLog) -> Judgement:
    vty = _lines(c, "vty")
    insecure = []
    evidence = c.glob(r"^ip ssh version")
    for b in vty:
        transport = b.has(r"^transport input")
        evidence += _with_header(b, transport)
        value = transport[-1] if transport else "transport input (기본값)"
        if not transport or re.search(r"\b(telnet|all)\b", value):
            insecure.append(b.header)
    if insecure:
        return vulnerable(
            "Telnet 등 평문 접속을 허용하는 VTY: "
            f"{', '.join(insecure)}(transport input ssh 로 제한)",
            _ev(evidence),
        )
    if not c.glob(r"^ip ssh version 2"):
        return vulnerable(
            "VTY 는 SSH 만 허용하지만 SSH 버전 2 로 고정(ip ssh version 2)하지 않았습니다",
            _ev(evidence),
        )
    return good("VTY 가 SSH 버전 2 로만 접속을 허용합니다", _ev(evidence))


def n09(c: IosConfig, _: ParsedLog) -> Judgement:
    aux = _lines(c, "aux")
    if not aux:
        return good("보조(AUX) 포트 설정이 없습니다")
    open_aux = [b for b in aux if not (b.has(r"^no exec$") or b.has(r"^transport input none$"))]
    evidence = [line for b in aux for line in _with_header(b, b.lines)]
    if open_aux:
        return vulnerable(
            "AUX 포트가 차단되지 않았습니다(no exec·transport input none 미설정)", _ev(evidence)
        )
    return good("AUX 포트 접속이 차단되어 있습니다", _ev(evidence))


def n10(c: IosConfig, _: ParsedLog) -> Judgement:
    banners = c.glob(r"^banner (motd|login|exec)")
    if banners:
        return good("접속 경고 메시지(banner)가 설정되어 있습니다", _ev(banners))
    return vulnerable("접속 경고 메시지(banner motd·login)가 없습니다")


def _log_hosts(c: IosConfig) -> list[str]:
    return c.glob(r"^logging (host )?\d+\.\d+\.\d+\.\d+|^logging (host )?MASKED_IP|^logging host ")


def n11(c: IosConfig, _: ParsedLog) -> Judgement:
    hosts = _log_hosts(c)
    if c.glob(r"^no logging on"):
        return vulnerable("로깅이 꺼져 있습니다(no logging on)")
    if hosts:
        return good(
            "원격 로그(syslog) 서버로 로그를 보냅니다", _ev(hosts + c.glob(r"^logging trap"))
        )
    return vulnerable("원격 로그(syslog) 서버가 설정되어 있지 않습니다")


def n12(c: IosConfig, log: ParsedLog) -> Judgement:
    version = " ".join(log.info.get("PRODUCT_VERSION", [])) or " ".join(c.glob(r"^version "))
    match = re.search(r"(\d+)\.(\d+)", version)
    if not match:
        return vulnerable(f"IOS 버전을 확인하지 못했습니다 {MANUAL}")
    if int(match.group(1)) < 15:
        return vulnerable(
            f"IOS {version.strip()} 은 지원이 끝난 계열입니다(15.x 이상·IOS XE 로 업그레이드)"
        )
    return vulnerable(
        f"{version.strip()} — Cisco 보안 권고(PSIRT)·최신 권장 릴리스와 비교해 "
        "패치 여부를 확인해야 합니다 "
        f"{MANUAL}"
    )


def n13(c: IosConfig, _: ParsedLog) -> Judgement:
    lines = c.glob(r"^logging buffered")
    sizes = [int(m.group(1)) for line in lines if (m := re.search(r"\b(\d{4,})\b", line))]
    if sizes and max(sizes) >= MIN_LOG_BUFFER:
        return good(f"로깅 버퍼 {max(sizes)}바이트", _ev(lines))
    current = f"{max(sizes)}바이트" if sizes else "기본값(4~8KB)"
    return vulnerable(f"로깅 버퍼가 {current}입니다({MIN_LOG_BUFFER}바이트 이상 권고)", _ev(lines))


def n14(c: IosConfig, _: ParsedLog) -> Judgement:
    if c.glob(r"^no logging on"):
        return vulnerable("로깅이 꺼져 있습니다(no logging on)")
    policy = c.glob(r"^logging (trap|buffered|console|monitor|facility)")
    if policy and (_log_hosts(c) or c.glob(r"^logging buffered")):
        return good("로그 수준·저장 위치가 설정되어 있습니다", _ev(policy + _log_hosts(c)))
    return vulnerable("로그 수준(logging trap·buffered)과 저장 위치 설정이 미흡합니다", _ev(policy))


def n15(c: IosConfig, _: ParsedLog) -> Judgement:
    servers = c.glob(r"^ntp server")
    if servers:
        return good("NTP 서버로 시각을 동기화합니다", _ev(servers))
    return vulnerable("NTP 서버가 설정되어 있지 않습니다")


def n16(c: IosConfig, _: ParsedLog) -> Judgement:
    lines = c.glob(r"^service timestamps log datetime")
    if lines:
        return good("로그에 날짜·시각(timestamp)을 기록합니다", _ev(lines))
    return vulnerable("로그 timestamp(service timestamps log datetime)가 설정되어 있지 않습니다")


def _communities(c: IosConfig) -> list[str]:
    return c.glob(r"^snmp-server community ")


def n17(c: IosConfig, _: ParsedLog) -> Judgement:
    snmp = c.glob(r"^snmp-server (community|user|group|host|enable)")
    if not snmp:
        return good("SNMP 서비스를 쓰지 않습니다")
    return good(
        "SNMP 를 사용 중입니다(사용하지 않는 장비면 no snmp-server 로 비활성화). "
        "설정은 N-18~N-20 에서 점검",
        _ev(snmp),
    )


_FEATURES = re.compile(r"\(가림:len=(\d+),classes=(\d+),default=([01])\)")


def n18(c: IosConfig, _: ParsedLog) -> Judgement:
    communities = _communities(c)
    if not communities:
        return good("SNMP Community 를 쓰지 않습니다(또는 SNMPv3)")
    weak = []
    for line in communities:
        match = _FEATURES.search(line)
        if not match:
            weak.append(line)
            continue
        length, classes, default = (int(g) for g in match.groups())
        if default or length < 8 or classes < 3:
            weak.append(line)
    if weak:
        return vulnerable(
            "기본값(public·private)이거나 복잡성 기준(3종류 이상·8자 이상)에 맞지 않는 "
            f"Community {len(weak)}개",
            _ev(weak),
        )
    return good("Community String 이 모두 복잡성 기준을 만족합니다", _ev(communities))


def n19(c: IosConfig, _: ParsedLog) -> Judgement:
    communities = _communities(c)
    if not communities:
        return good("SNMP Community 를 쓰지 않습니다")
    open_ = [line for line in communities if not re.search(r"\b(RO|RW)\b\s+(ipv4\s+)?\S+", line)]
    if open_:
        return vulnerable("접근 허용 ACL 이 없는 SNMP Community 가 있습니다", _ev(open_))
    return good("모든 SNMP Community 에 ACL 이 적용되어 있습니다", _ev(communities))


def n20(c: IosConfig, _: ParsedLog) -> Judgement:
    rw = [line for line in _communities(c) if re.search(r"\bRW\b", line)]
    if rw:
        return vulnerable("쓰기(RW) 권한 SNMP Community 가 있습니다", _ev(rw))
    return good("SNMP Community 가 읽기(RO) 전용입니다", _ev(_communities(c)))


def n21(c: IosConfig, _: ParsedLog) -> Judgement:
    tftp = c.glob(r"^(service tftp|tftp-server)")
    if tftp:
        return vulnerable("TFTP 서비스가 켜져 있습니다", _ev(tftp))
    return good("TFTP 서비스를 쓰지 않습니다")


def n22(c: IosConfig, _: ParsedLog) -> Judgement:
    entries = c.glob(r"^access-list \d+ deny\s+ip ") + [
        line for b in c.blocks_of("ip access-list") for line in b.has(r"^(\d+ )?deny\s+ip ")
    ]
    found = set()
    for line in entries:
        match = re.search(r"deny\s+ip\s+(\S+)\s+(\S+)\s+any", line)
        if not match:
            continue
        addr, wildcard = match.groups()
        if (addr, wildcard) in SPOOF_BLOCKS or (
            addr.startswith("MASKED_IP") and wildcard in PRIVATE_WILDCARDS
        ):
            found.add((addr, wildcard))
    applied = [b for b in c.interfaces if b.has(r"^ip access-group \S+ in")]
    if len(found) >= 3 and applied:
        return good(
            f"사설·예약 대역 차단(스푸핑 방지) ACL {len(found)}개 대역이 "
            "인터페이스에 적용되어 있습니다",
            _ev(entries),
        )
    return vulnerable(
        "스푸핑 방지 ACL(사설·루프백·예약 대역 차단)이 없거나 인터페이스에 적용되지 않았습니다"
        f"(경계 라우터가 아니면 해당없음으로 판정 변경) {MANUAL}",
        _ev(entries),
    )


def n23(c: IosConfig, _: ParsedLog) -> Judgement:
    defenses = c.glob(r"^(ip tcp intercept|ip verify unicast)")
    # control-plane 블록은 기본 설정에도 있으므로 CoPP 정책(service-policy)이 있을 때만 방어로 본다
    defenses += [
        f"{b.header} / {line}"
        for b in c.blocks_of("control-plane")
        for line in b.has(r"^service-policy")
    ]
    defenses += [
        f"{b.header} / {line}"
        for b in c.interfaces
        for line in b.has(r"^(rate-limit|storm-control|ip verify unicast)")
    ]
    if defenses:
        return good(
            "DDoS 방어 설정(TCP Intercept·uRPF·CoPP·rate-limit·storm-control 등)이 있습니다",
            _ev(defenses),
        )
    return vulnerable(
        "DDoS 방어 설정이 없습니다(별도 DDoS 대응 장비를 쓰거나 경계 라우터가 아니면 판정 변경) "
        + MANUAL
    )


def n24(c: IosConfig, _: ParsedLog) -> Judgement:
    idle = [
        b.header
        for b in c.interfaces
        if not b.has(r"^shutdown$")
        and not b.has(
            r"^(description|ip address|switchport|channel-group|encapsulation|ipv6 address)"
        )
        and not re.search(r"Loopback|Vlan1$|Null", b.header)
    ]
    if idle:
        shown = ", ".join(h.removeprefix("interface ") for h in idle[:10])
        return vulnerable(
            f"설정 없이 켜져 있는(미사용 추정) 인터페이스 {len(idle)}개: {shown} "
            f"(show interface 로 사용 여부 확인 후 shutdown) {MANUAL}",
            _ev(idle),
        )
    return good("설정 없이 켜져 있는 인터페이스가 없습니다(미사용 포트는 shutdown)")


def n25(c: IosConfig, _: ParsedLog) -> Judgement:
    lines = c.glob(r"^service tcp-keepalives-(in|out)")
    kinds = {line.split("-")[-1] for line in lines}
    if {"in", "out"} <= kinds:
        return good("TCP Keepalive(in·out)가 설정되어 있습니다", _ev(lines))
    return vulnerable("service tcp-keepalives-in·out 이 설정되어 있지 않습니다", _ev(lines))


def _enabled_global(c: IosConfig, pattern: str, what: str) -> Judgement:
    on = c.glob(rf"^({pattern})")
    if on:
        return vulnerable(f"{what}: 켜져 있습니다", _ev(on))
    return good(f"{what}: 꺼져 있습니다(기본값)")


def _disabled_required(c: IosConfig, pattern: str, what: str) -> Judgement:
    off = c.glob(rf"^({pattern})")
    if off:
        return good(f"{what}: 차단했습니다", _ev(off))
    return vulnerable(f"{what}: 기본값(켜짐) 그대로입니다(차단 설정 없음)")


def n26(c: IosConfig, _: ParsedLog) -> Judgement:
    return _enabled_global(c, r"ip finger|service finger", "Finger 서비스")


def n27(c: IosConfig, _: ParsedLog) -> Judgement:
    on = c.glob(r"^ip http (server|secure-server)$")
    if on:
        acl = c.glob(r"^ip http access-class")
        return vulnerable(
            "장비 웹 관리(HTTP·HTTPS) 서비스가 켜져 있습니다"
            + (" (접근 ACL 있음, 사용하지 않으면 차단)" if acl else ""),
            _ev(on + acl),
        )
    return good("장비 웹 관리 서비스가 꺼져 있습니다")


def n28(c: IosConfig, _: ParsedLog) -> Judgement:
    return _enabled_global(
        c, r"service tcp-small-servers|service udp-small-servers", "TCP/UDP small 서비스"
    )


def n29(c: IosConfig, _: ParsedLog) -> Judgement:
    return _disabled_required(c, r"no ip bootp server|ip dhcp bootp ignore", "BOOTP 서비스")


def n30(c: IosConfig, _: ParsedLog) -> Judgement:
    return _disabled_required(c, r"no cdp run", "CDP")


def _interfaces_with(c: IosConfig, pattern: str) -> list[str]:
    return [f"{b.header} / {line}" for b in c.interfaces for line in b.has(pattern)]


def n31(c: IosConfig, _: ParsedLog) -> Judgement:
    on = _interfaces_with(c, r"^ip directed-broadcast")
    if on:
        return vulnerable("Directed-broadcast 를 허용하는 인터페이스가 있습니다", _ev(on))
    return good("Directed-broadcast 를 허용하는 인터페이스가 없습니다(기본값 차단)")


def n32(c: IosConfig, _: ParsedLog) -> Judgement:
    return _disabled_required(c, r"no ip source-route", "Source Routing")


def _l3_missing(c: IosConfig, *required: str) -> list[str]:
    return [
        b.header.removeprefix("interface ")
        for b in c.l3_interfaces
        if not all(b.has(rf"^{r}$") for r in required)
    ]


def n33(c: IosConfig, _: ParsedLog) -> Judgement:
    if c.glob(r"^ip arp proxy disable"):
        return good("Proxy ARP 를 장비 전체에서 껐습니다", _ev(c.glob(r"^ip arp proxy disable")))
    missing = _l3_missing(c, "no ip proxy-arp")
    if missing:
        return vulnerable(f"Proxy ARP 가 켜진(기본값) L3 인터페이스: {', '.join(missing[:10])}")
    return good("모든 L3 인터페이스에서 Proxy ARP 를 껐습니다")


def n34(c: IosConfig, _: ParsedLog) -> Judgement:
    missing = _l3_missing(c, "no ip unreachables", "no ip redirects")
    if missing:
        return vulnerable(
            f"ICMP unreachable·redirect 를 차단하지 않은 L3 인터페이스: {', '.join(missing[:10])}"
        )
    return good("모든 L3 인터페이스에서 ICMP unreachable·redirect 를 차단했습니다")


def n35(c: IosConfig, _: ParsedLog) -> Judgement:
    return _enabled_global(c, r"ip identd", "identd 서비스")


def n36(c: IosConfig, _: ParsedLog) -> Judgement:
    return _disabled_required(c, r"no ip domain[- ]lookup", "Domain Lookup")


def n37(c: IosConfig, _: ParsedLog) -> Judgement:
    return _disabled_required(c, r"no service pad", "PAD 서비스")


def n38(c: IosConfig, _: ParsedLog) -> Judgement:
    on = _interfaces_with(c, r"^ip mask-reply")
    if on:
        return vulnerable("mask-reply 를 허용하는 인터페이스가 있습니다", _ev(on))
    return good("mask-reply 를 허용하는 인터페이스가 없습니다(기본값 차단)")


_JUDGES: dict[str, Judge] = {
    "N-01": n01, "N-02": n02, "N-03": n03, "N-04": n04, "N-05": n05, "N-06": n06,
    "N-07": n07, "N-08": n08, "N-09": n09, "N-10": n10, "N-11": n11, "N-12": n12,
    "N-13": n13, "N-14": n14, "N-15": n15, "N-16": n16, "N-17": n17, "N-18": n18,
    "N-19": n19, "N-20": n20, "N-21": n21, "N-22": n22, "N-23": n23, "N-24": n24,
    "N-25": n25, "N-26": n26, "N-27": n27, "N-28": n28, "N-29": n29, "N-30": n30,
    "N-31": n31, "N-32": n32, "N-33": n33, "N-34": n34, "N-35": n35, "N-36": n36,
    "N-37": n37, "N-38": n38,
}  # fmt: skip


def _rule(judge: Judge) -> Callable[[Section, ParsedLog], Judgement]:
    def wrapper(_section: Section, log: ParsedLog) -> Judgement:
        result = judge(_config(log), log)
        # 근거가 없으면 '관련 설정 없음'으로 보여 설정 전체가 판정 근거로 붙지 않게 한다
        return (
            result
            if result.evidence is not None
            else Judgement(result.status, result.reason, "(관련 설정 없음)")
        )

    return wrapper


CISCO_RULES: list[Rule] = [Rule(code, CONFIG, _rule(judge)) for code, judge in _JUDGES.items()]
