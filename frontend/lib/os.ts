/** 진단 대상 종류(서버 OS·DBMS·웹서버). DB enum os_family 와 같다(점검 스크립트는 순차 제공). */
export type OsType =
  | "linux"
  | "windows"
  | "oracle"
  | "mssql"
  | "apache"
  | "tomcat"
  | "iis"
  | "jeus"
  | "webtob"
  | "cisco"
  | "fortigate"
  | "paloalto"
  | "mysql"
  | "mariadb"
  | "postgresql"
  | "aix"
  | "hpux"
  | "solaris"
  | "aws"
  | "azure"
  | "ncp"
  | "oci"
  | "tibero"
  | "altibase"
  | "db2"
  | "cubrid"
  | "windows_pc"
  | "webapp";

export const OS_TYPES: readonly OsType[] = [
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
  "aix",
  "hpux",
  "solaris",
  "aws",
  "azure",
  "ncp",
  "oci",
  "tibero",
  "altibase",
  "db2",
  "cubrid",
  "windows_pc",
  "webapp",
];

export const OS_LABELS: Record<OsType, string> = {
  linux: "Linux",
  windows: "Windows",
  oracle: "Oracle",
  mssql: "MSSQL",
  apache: "Apache",
  tomcat: "Tomcat",
  iis: "IIS",
  jeus: "JEUS",
  webtob: "WebtoB",
  cisco: "Cisco",
  fortigate: "FortiGate",
  paloalto: "Palo Alto",
  mysql: "MySQL",
  mariadb: "MariaDB",
  postgresql: "PostgreSQL",
  aix: "AIX",
  hpux: "HP-UX",
  solaris: "Solaris",
  aws: "AWS",
  azure: "Azure",
  ncp: "NCP",
  oci: "OCI",
  tibero: "Tibero",
  altibase: "Altibase",
  db2: "Db2",
  cubrid: "CUBRID",
  windows_pc: "Windows PC",
  webapp: "웹 애플리케이션",
};

export function isDbms(os: string | null | undefined): boolean {
  return [
    "oracle",
    "mssql",
    "mysql",
    "mariadb",
    "postgresql",
    "tibero",
    "altibase",
    "db2",
    "cubrid",
  ].includes(os ?? "");
}

/** 표시용: "Linux Ubuntu 22.04", "Oracle 19.0.0.0.0". 버전에 이미 이름이 있으면 반복하지 않는다. */
export function osLabel(os: string, version: string | null): string {
  const family = OS_LABELS[os as OsType] ?? os;
  if (!version) return family;
  return version.toLowerCase().includes(family.toLowerCase())
    ? version
    : `${family} ${version}`;
}
