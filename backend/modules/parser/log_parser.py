"""표준 점검 스크립트 결과 텍스트를 구간(항목) 단위로 나누는 순수 파서.

입력 규격 (frontend/public/scripts/kisa_check_*.{sh,bat} 출력):
    [START] OS=<Linux|Windows> HOSTNAME=<호스트명> DATE=... SCRIPT=... VERSION=...
    [INFO] KEY=VALUE
    ==== <구간> BEGIN ====
    ...명령과 출력...
    ==== <구간> END ====
    [END]

어떤 입력에도 예외를 던지지 않는다. 구조를 해석할 수 없는 줄은 error_lines 에 줄 번호와 함께 담는다.
"""

import re
from dataclasses import dataclass, field
from typing import Literal

OsType = Literal[
    "linux",
    "windows",
    "oracle",
    "mssql",
    "apache",
    "tomcat",
    "iis",
    "jeus",
    "webtob",
    "cisco",
    "fortigate",
    "paloalto",
    "mysql",
    "mariadb",
    "postgresql",
    "tibero",
    "altibase",
    "db2",
    "cubrid",
    "aix",
    "hpux",
    "solaris",
    "aws",
    "azure",
    "ncp",
    "oci",
    "windows_pc",
]
OS_TYPES: dict[str, OsType] = {
    "Linux": "linux",
    "AIX": "aix",
    "HPUX": "hpux",
    "Solaris": "solaris",
    "AWS": "aws",
    "Azure": "azure",
    "NCP": "ncp",
    "OCI": "oci",
    "WindowsPC": "windows_pc",
    "Windows": "windows",
    "Oracle": "oracle",
    "MSSQL": "mssql",
    "Apache": "apache",
    "Tomcat": "tomcat",
    "IIS": "iis",
    "JEUS": "jeus",
    "WebtoB": "webtob",
    "Cisco": "cisco",
    "FortiGate": "fortigate",
    "PaloAlto": "paloalto",
    "MySQL": "mysql",
    "MariaDB": "mariadb",
    "PostgreSQL": "postgresql",
    "Tibero": "tibero",
    "Altibase": "altibase",
    "DB2": "db2",
    "CUBRID": "cubrid",
}

# Windows 컴퓨터 이름은 한글을 쓸 수 있다(예: 홍길동-PC). 다른 OS 는 영문·숫자만.
_HOST = r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}(?:@[A-Za-z0-9][A-Za-z0-9._-]{0,200})?"
_WINDOWS_HOST = r"[A-Za-z0-9가-힣][A-Za-z0-9가-힣._-]{0,254}"
START = re.compile(
    r"^\[START\] (?:"
    rf"OS=({'|'.join(map(re.escape, OS_TYPES))}) HOSTNAME=({_HOST})"
    rf"|OS=(Windows|WindowsPC) HOSTNAME=({_WINDOWS_HOST})"
    r")(?:\s|$)"
)
VERSION = re.compile(r"\sVERSION=(\d+(?:\.\d+){0,3})(?:\s|$)")
INFO = re.compile(r"^\[INFO\] ([A-Z_]+)=(.*)$")
SECTION = re.compile(r"^==== (\S+) (BEGIN|END) ====$")
COMMAND_PREFIX = "$ "
# 판정 근거로 저장하는 스크립트 원문 상한(원본 로그는 보관하지 않으므로 이것이 유일한 근거)
MAX_SNIPPET_CHARS = 8000
# 잘라도 항상 남기는 줄: 조회 실패·확인 불가 기록
KEEP_PREFIXES = ("ERROR=", "UNAVAILABLE=", "NOT_FOUND=")
KEY_VALUE = re.compile(r"[A-Z_]+=([^\s]+)")


def _mentioned(line: str, reason: str) -> bool:
    """줄의 값(KEY=값의 값) 중 하나라도 판정 근거 문장에 나오면 True."""
    return any(len(v) >= 3 and v in reason for v in KEY_VALUE.findall(line))


def _blocks(lines: list[str]) -> list[list[str]]:
    """'$ 명령' 줄을 기준으로 명령별 묶음으로 나눈다(첫 명령 앞 줄은 첫 묶음)."""
    blocks: list[list[str]] = [[]]
    for line in lines:
        if line.startswith(COMMAND_PREFIX) and blocks[-1]:
            blocks.append([])
        blocks[-1].append(line)
    return blocks


def _trim_block(block: list[str], budget: int, reason: str, by_lines: bool) -> list[str]:
    """명령 줄·조회 실패 줄·판정 근거에 나온 줄을 먼저, 나머지는 원래 순서대로 예산까지 남긴다.

    생략 안내 한 줄의 몫을 예산에서 미리 뺀다.
    """

    def cost(line: str) -> int:
        return 1 if by_lines else len(line) + 1

    note_cost = 1 if by_lines else 40
    budget = max(0, budget - note_cost)
    keep = [
        i
        for i, line in enumerate(block)
        if line.startswith(COMMAND_PREFIX) or line.startswith(KEEP_PREFIXES)
    ]
    used = sum(cost(block[i]) for i in keep)
    chosen = set(keep)
    ranked = [i for i, line in enumerate(block) if i not in chosen and _mentioned(line, reason)]
    ranked += [i for i in range(len(block)) if i not in chosen and i not in ranked]
    for i in ranked:
        if used + cost(block[i]) > budget:
            continue
        chosen.add(i)
        used += cost(block[i])
    out = [block[i] for i in sorted(chosen)]
    dropped = len(block) - len(chosen)
    if dropped:
        out.append(f"…(이 명령 출력 {dropped}줄 생략)")
    return out


def fit_evidence(
    lines: list[str], reason: str = "", max_chars: int = MAX_SNIPPET_CHARS, max_lines: int = 0
) -> str:
    """스크립트 원문을 상한에 맞춰 줄인다.

    한 명령의 긴 출력이 다른 명령의 출력을 밀어내지 않도록 명령별로 공간을 나누고,
    조회 실패 줄과 판정 근거에 나온 줄은 먼저 남긴다.
    max_lines 를 주면 글자 수 대신 줄 수(생략 안내 포함)로 나눈다.
    """
    by_lines = max_lines > 0
    text = "\n".join(lines)
    if (len(lines) <= max_lines) if by_lines else (len(text) <= max_chars):
        return text
    blocks = _blocks(lines)
    sizes = [len(b) if by_lines else sum(len(line) + 1 for line in b) for b in blocks]
    budgets = [0] * len(blocks)
    remaining = max_lines if by_lines else max_chars
    pending = list(range(len(blocks)))
    # 작은 묶음은 통째로 주고, 남은 공간을 큰 묶음끼리 똑같이 나눈다
    while pending:
        share = remaining // len(pending)
        small = [i for i in pending if sizes[i] <= share]
        if not small:
            for i in pending:
                budgets[i] = share
            break
        for i in small:
            budgets[i] = sizes[i]
            remaining -= sizes[i]
            pending.remove(i)
    out: list[str] = []
    for block, budget, size in zip(blocks, budgets, sizes, strict=True):
        out += block if size <= budget else _trim_block(block, budget, reason, by_lines)
    return "\n".join(out)


@dataclass(frozen=True)
class ErrorLine:
    line_number: int
    reason: str
    raw_snippet: str


@dataclass
class Section:
    name: str
    start_line: int
    end_line: int
    lines: list[str] = field(default_factory=list)

    def text(self) -> str:
        return "\n".join(self.lines)

    def snippet(self, reason: str = "") -> str:
        return fit_evidence(self.lines, reason)

    def command_output(self, command_fragment: str) -> list[str] | None:
        """'$ <명령>' 줄 중 command_fragment 를 포함하는 첫 명령의 출력 줄들. 명령이 없으면 None."""
        for index, line in enumerate(self.lines):
            if line.startswith(COMMAND_PREFIX) and command_fragment in line:
                output: list[str] = []
                for following in self.lines[index + 1 :]:
                    if following.startswith(COMMAND_PREFIX) or following.startswith("NOT_FOUND="):
                        break
                    output.append(following)
                return output
        return None

    def values(self, key: str) -> list[str]:
        """'KEY=값' 형태(줄 시작 또는 공백 뒤)의 값 목록. 값은 다음 공백 전까지."""
        pattern = re.compile(rf"(?:^|\s){re.escape(key)}=(\S*)")
        return [match.group(1) for line in self.lines for match in pattern.finditer(line)]


@dataclass
class ParsedLog:
    os_type: OsType | None
    hostname: str | None
    info: dict[str, list[str]]
    sections: dict[str, Section]
    error_lines: list[ErrorLine]
    has_end: bool
    script_version: tuple[int, ...] | None = None


def _error(number: int, reason: str, line: str) -> ErrorLine:
    return ErrorLine(number, reason, line[:200])


def parse_log(text: str) -> ParsedLog:
    # Windows 도구(sqlcmd -f 65001 등)가 붙이는 UTF-8 BOM 은 [START] 인식 전에 제거한다
    lines = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    parsed = ParsedLog(
        os_type=None, hostname=None, info={}, sections={}, error_lines=[], has_end=False
    )
    current: Section | None = None

    for number, raw in enumerate(lines, start=1):
        line = raw.rstrip()
        marker = SECTION.match(line.strip())

        if current is not None:
            if marker and marker.group(2) == "END" and marker.group(1) == current.name:
                current.end_line = number
                if current.name in parsed.sections:
                    parsed.error_lines.append(
                        _error(current.start_line, f"{current.name} 구간이 중복되었습니다", line)
                    )
                else:
                    parsed.sections[current.name] = current
                current = None
            elif marker:
                parsed.error_lines.append(
                    _error(
                        number, f"{current.name} 구간이 닫히기 전에 새 구분 표시가 나왔습니다", line
                    )
                )
                current = (
                    Section(marker.group(1), number, number) if marker.group(2) == "BEGIN" else None
                )
            elif "\x00" in line:
                parsed.error_lines.append(
                    _error(number, "텍스트가 아닌 데이터가 섞여 있습니다", line.replace("\x00", ""))
                )
            else:
                current.lines.append(line)
            continue

        if not line.strip():
            continue
        if marker and marker.group(2) == "BEGIN":
            current = Section(marker.group(1), number, number)
        elif marker:
            parsed.error_lines.append(_error(number, "짝이 없는 구간 종료 표시입니다", line))
        elif start := START.match(line):
            if parsed.hostname is not None:
                parsed.error_lines.append(
                    _error(number, "시작 표시([START])가 중복되었습니다", line)
                )
            else:
                parsed.os_type = OS_TYPES[start.group(1) or start.group(3)]
                parsed.hostname = start.group(2) or start.group(4)
                collected = re.search(r"\sDATE=(\d{4}-\d{2}-\d{2})", line)
                if collected:
                    parsed.info.setdefault("DATE", []).append(collected.group(1))
                version = VERSION.search(line)
                if version:
                    parsed.script_version = tuple(int(p) for p in version.group(1).split("."))
        elif info := INFO.match(line):
            parsed.info.setdefault(info.group(1), []).append(info.group(2).strip())
        elif line.strip() == "[END]":
            parsed.has_end = True
        else:
            parsed.error_lines.append(_error(number, "표준 형식이 아닌 줄입니다", line))

    if current is not None:
        parsed.error_lines.append(
            _error(current.start_line, f"{current.name} 구간이 닫히지 않았습니다", "")
        )
    if parsed.hostname is None:
        parsed.error_lines.insert(
            0,
            _error(
                1, "표준 스크립트의 시작 표시([START])를 찾지 못했습니다", lines[0] if lines else ""
            ),
        )
    if not parsed.has_end:
        parsed.error_lines.append(
            _error(len(lines), "결과 파일이 끝까지 저장되지 않았습니다([END] 없음)", "")
        )
    return parsed
