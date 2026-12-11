"""파싱한 로그를 KISA 항목별 판정 결과로 바꾼다.

결함이 있는 부분만 격리하고 나머지는 모두 판정한다.
"""

from dataclasses import dataclass, field

from modules.compliance.judgement import Rule, Status, TenantOptions, explicit_result
from modules.compliance.kisa_cloud_aws import AWS_RULES
from modules.compliance.kisa_cloud_azure import AZURE_RULES
from modules.compliance.kisa_cloud_ncp import NCP_RULES
from modules.compliance.kisa_cloud_oci import OCI_RULES
from modules.compliance.kisa_dbms_altibase import ALTIBASE_RULES
from modules.compliance.kisa_dbms_cubrid import CUBRID_RULES
from modules.compliance.kisa_dbms_db2 import DB2_RULES
from modules.compliance.kisa_dbms_mssql import MSSQL_RULES
from modules.compliance.kisa_dbms_open import MARIADB_RULES, MYSQL_RULES, POSTGRES_RULES
from modules.compliance.kisa_dbms_oracle import ORACLE_RULES
from modules.compliance.kisa_dbms_tibero import TIBERO_RULES
from modules.compliance.kisa_linux import LINUX_RULES
from modules.compliance.kisa_network_cisco import CISCO_RULES
from modules.compliance.kisa_pc import PC_RULES, pc_rules
from modules.compliance.kisa_security_firewall import FORTIGATE_RULES, PALOALTO_RULES
from modules.compliance.kisa_unix import UNIX_RULES
from modules.compliance.kisa_web_apache import APACHE_RULES
from modules.compliance.kisa_web_iis import IIS_RULES
from modules.compliance.kisa_web_tmax import JEUS_RULES, WEBTOB_RULES
from modules.compliance.kisa_web_tomcat import TOMCAT_RULES
from modules.compliance.kisa_windows import WINDOWS_RULES
from modules.parser.log_parser import ErrorLine, ParsedLog

RULES: dict[str, list[Rule]] = {
    "linux": LINUX_RULES,
    "windows": WINDOWS_RULES,
    "oracle": ORACLE_RULES,
    "mssql": MSSQL_RULES,
    "apache": APACHE_RULES,
    "tomcat": TOMCAT_RULES,
    "iis": IIS_RULES,
    "jeus": JEUS_RULES,
    "webtob": WEBTOB_RULES,
    "cisco": CISCO_RULES,
    "fortigate": FORTIGATE_RULES,
    "paloalto": PALOALTO_RULES,
    "mysql": MYSQL_RULES,
    "mariadb": MARIADB_RULES,
    "postgresql": POSTGRES_RULES,
    "aix": UNIX_RULES,
    "hpux": UNIX_RULES,
    "solaris": UNIX_RULES,
    "aws": AWS_RULES,
    "azure": AZURE_RULES,
    "ncp": NCP_RULES,
    "oci": OCI_RULES,
    "tibero": TIBERO_RULES,
    "altibase": ALTIBASE_RULES,
    "db2": DB2_RULES,
    "cubrid": CUBRID_RULES,
    "windows_pc": PC_RULES,
}


@dataclass(frozen=True)
class ItemResult:
    item_code: str
    status: Status
    reason: str
    stdout_snippet: str
    start_line: int
    end_line: int


@dataclass
class MappedLog:
    results: list[ItemResult] = field(default_factory=list)
    errors: list[ErrorLine] = field(default_factory=list)

    @property
    def quarantined(self) -> bool:
        return bool(self.errors)


def _rules(os_type: str, options: TenantOptions) -> list[Rule]:
    if os_type == "windows_pc" and options.authorized_messengers:
        return pc_rules(options.authorized_messengers)
    return RULES[os_type]


def map_log(log: ParsedLog, options: TenantOptions | None = None) -> MappedLog:
    mapped = MappedLog(errors=list(log.error_lines))
    if log.os_type is None or log.os_type not in RULES:
        return mapped

    for rule in _rules(log.os_type, options or TenantOptions()):
        if log.script_version is not None and log.script_version < rule.since:
            # 이전 버전 스크립트는 이 항목의 근거를 수집하지 않으므로 판정하지 않는다(오류 아님)
            continue
        section = log.sections.get(rule.section)
        if section is None:
            mapped.errors.append(
                ErrorLine(0, f"{rule.item_code} 판정에 필요한 {rule.section} 구간이 없습니다", "")
            )
            continue
        try:
            judgement = explicit_result(section) or rule.judge(section, log)
        except Exception as exc:
            # 규칙 하나의 결함이 다른 항목 판정을 막지 않도록, 숨기지 않고 격리 목록에 기록한다
            mapped.errors.append(
                ErrorLine(
                    section.start_line, f"{rule.item_code} 판정 중 오류: {type(exc).__name__}", ""
                )
            )
            continue
        mapped.results.append(
            ItemResult(
                item_code=rule.item_code,
                status=judgement.status,
                reason=judgement.reason,
                stdout_snippet=f"[판정 근거] {judgement.reason}\n"
                + (
                    judgement.evidence
                    if judgement.evidence is not None
                    else section.snippet(judgement.reason)
                ),
                start_line=section.start_line,
                end_line=section.end_line,
            )
        )
    return mapped
