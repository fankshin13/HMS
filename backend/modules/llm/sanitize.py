"""상용 LLM 으로 보내기 전 가림: 호스트명·IP·메일·계정명을 자리 표시로 바꾼다.

규칙은 보수적으로 잡는다(조금 더 가리는 쪽).
조치 문구에 꼭 필요한 시스템 기본 계정(root 등)은 남긴다.
"""

import re
from collections.abc import Iterable

HOST = "[호스트]"
IP = "[IP]"
MAIL = "[메일]"
ACCOUNT = "[계정]"

# 조치 방법을 설명하는 데 필요한 운영체제·DB 기본 계정은 가리지 않는다
SYSTEM_ACCOUNTS = frozenset(
    {
        "root",
        "bin",
        "daemon",
        "adm",
        "lp",
        "sync",
        "shutdown",
        "halt",
        "mail",
        "operator",
        "games",
        "ftp",
        "nobody",
        "sshd",
        "guest",
        "administrator",
        "admin",
        "system",
        "sys",
        "sa",
        "public",
        "everyone",
        "users",
        "wheel",
        "apache",
        "nginx",
        "www-data",
        "mysql",
        "postgres",
        "oracle",
    }
)

_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PASSWD = re.compile(r"(?m)^([A-Za-z_][A-Za-z0-9._-]{0,31}):([^:\n]*):(\d+):(\d+):")
_KEY_VALUE = re.compile(
    r"(?i)\b(user(?:name)?|login|account|owner|uid|계정명?|사용자)(\s*[=:]\s*)([^\s,;'\"]+)"
)
_DOMAIN_USER = re.compile(r"\b([A-Za-z0-9-]{1,15})\\([A-Za-z0-9._$-]{1,64})")
_HOME = re.compile(r"(?i)(/home/|/export/home/|C:\\Users\\)([A-Za-z0-9._$-]+)")


def _is_ipv6(text: str) -> bool:
    return "::" in text or text.count(":") == 7


class Masker:
    """자산 고유 이름(호스트명·라벨·IP)과 일반 패턴을 함께 가린다."""

    def __init__(
        self, hostnames: Iterable[str | None] = (), ips: Iterable[str | None] = ()
    ) -> None:
        names = {h.strip() for h in hostnames if h and len(h.strip()) >= 3}
        self._hosts = sorted(names, key=len, reverse=True)
        self._ips = sorted({i.strip() for i in ips if i and i.strip()}, key=len, reverse=True)

    def _account(self, name: str) -> str:
        return name if name.lower() in SYSTEM_ACCOUNTS else ACCOUNT

    def mask(self, text: str) -> str:
        if not text:
            return text
        accounts: set[str] = set()

        def passwd(m: re.Match[str]) -> str:
            if m.group(1).lower() not in SYSTEM_ACCOUNTS:
                accounts.add(m.group(1))
            return f"{self._account(m.group(1))}:{m.group(2)}:{m.group(3)}:{m.group(4)}:"

        def key_value(m: re.Match[str]) -> str:
            value = m.group(3)
            if value.lower() not in SYSTEM_ACCOUNTS:
                accounts.add(value)
            return f"{m.group(1)}{m.group(2)}{self._account(value)}"

        out = text
        for ip in self._ips:
            out = out.replace(ip, IP)
        for host in self._hosts:
            out = re.sub(re.escape(host), HOST, out, flags=re.IGNORECASE)
        out = _MAIL.sub(MAIL, out)
        out = _IPV4.sub(IP, out)
        out = _IPV6.sub(lambda m: IP if _is_ipv6(m.group(0)) else m.group(0), out)
        out = _PASSWD.sub(passwd, out)
        out = _KEY_VALUE.sub(key_value, out)
        out = _DOMAIN_USER.sub(lambda m: f"{m.group(1)}\\{self._account(m.group(2))}", out)
        out = _HOME.sub(lambda m: f"{m.group(1)}{self._account(m.group(2))}", out)
        # 위에서 찾은 계정 이름이 다른 줄에 단독으로 나오면 함께 가린다
        for name in sorted(accounts, key=len, reverse=True):
            if len(name) >= 3:
                out = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", ACCOUNT, out)
        return out
