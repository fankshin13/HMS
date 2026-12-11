/** 표준 점검 스크립트 결과의 머리말을 읽어 호스트를 식별하고, 형식이 깨진 파일을 격리 대상으로 표시한다. */

export type LogProblem =
  | "missing_header"
  | "invalid_hostname"
  | "truncated"
  | "unbalanced_sections"
  | "not_text";

export interface ParsedLog {
  parseStatus: "success" | "partial_error";
  hostname: string | null;
  osType: OsType | null;
  osVersion: string | null;
  detectedIp: string | null;
  /** 결과를 만든 점검 스크립트 버전(머리말의 VERSION=). 예전 형식이면 null */
  scriptVersion: string | null;
  quarantinedErrorLines: number;
  problem: LogProblem | null;
  /** 문제가 시작된 줄 번호(1부터) */
  problemLine: number | null;
}

export const LOG_PROBLEM_MESSAGES: Record<LogProblem, string> = {
  missing_header: "표준 스크립트의 시작 표시([START])를 찾지 못했습니다.",
  invalid_hostname: "호스트명을 읽을 수 없습니다.",
  truncated: "결과 파일이 끝까지 저장되지 않았습니다([END] 없음).",
  unbalanced_sections: "점검 항목 구분 표시가 짝이 맞지 않습니다.",
  not_text: "텍스트 파일이 아닙니다.",
};

const HEADER_SCAN_LINES = 100;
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
  | "windows_pc";
const OS_TYPES: Record<string, OsType> = {
  Linux: "linux",
  Windows: "windows",
  Oracle: "oracle",
  MSSQL: "mssql",
  Apache: "apache",
  Tomcat: "tomcat",
  IIS: "iis",
  JEUS: "jeus",
  WebtoB: "webtob",
  Cisco: "cisco",
  FortiGate: "fortigate",
  PaloAlto: "paloalto",
  MySQL: "mysql",
  MariaDB: "mariadb",
  PostgreSQL: "postgresql",
  AIX: "aix",
  HPUX: "hpux",
  Solaris: "solaris",
  AWS: "aws",
  Azure: "azure",
  NCP: "ncp",
  OCI: "oci",
  Tibero: "tibero",
  Altibase: "altibase",
  DB2: "db2",
  CUBRID: "cubrid",
  WindowsPC: "windows_pc",
};
const START =
  /^\[START\] OS=(Linux|Windows|Oracle|MSSQL|Apache|Tomcat|IIS|JEUS|WebtoB|Cisco|FortiGate|PaloAlto|MySQL|MariaDB|PostgreSQL|AIX|HPUX|Solaris|AWS|Azure|NCP|OCI|WindowsPC|Tibero|Altibase|DB2|CUBRID) HOSTNAME=(\S*)/;
// DBMS 는 "인스턴스@호스트"(예: ORCL@db-01) 형식으로 같은 서버의 OS 자산과 구분한다
const HOSTNAME =
  /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}(@[A-Za-z0-9][A-Za-z0-9._-]{0,200})?$/;
// Windows 컴퓨터 이름은 한글을 쓸 수 있다(예: 홍길동-PC). 다른 OS 는 영문·숫자만.
const WINDOWS_HOSTNAME = /^[A-Za-z0-9가-힣][A-Za-z0-9가-힣._-]{0,254}$/;
const WINDOWS_OS = new Set(["Windows", "WindowsPC"]);
const SECTION = /^==== (\S+) (BEGIN|END) ====$/;

export function parseLog(text: string): ParsedLog {
  const lines = text.split(/\r?\n/);
  const result: ParsedLog = {
    parseStatus: "success",
    hostname: null,
    osType: null,
    osVersion: null,
    detectedIp: null,
    scriptVersion: null,
    quarantinedErrorLines: 0,
    problem: null,
    problemLine: null,
  };
  const fail = (
    problem: LogProblem,
    line: number | null,
    errorLines = 1,
  ): ParsedLog => ({
    ...result,
    parseStatus: "partial_error",
    problem,
    problemLine: line,
    quarantinedErrorLines: errorLines,
  });

  if (text.includes("\u0000")) return fail("not_text", null);

  const headerIndex = lines
    .slice(0, HEADER_SCAN_LINES)
    .findIndex((line) => START.test(line));
  if (headerIndex === -1) return fail("missing_header", 1);
  const header = START.exec(lines[headerIndex] ?? "");
  const hostname = header?.[2] ?? "";
  const validHost =
    HOSTNAME.test(hostname) ||
    (WINDOWS_OS.has(header?.[1] ?? "") && WINDOWS_HOSTNAME.test(hostname));
  if (!validHost) return fail("invalid_hostname", headerIndex + 1);

  result.hostname = hostname;
  result.scriptVersion =
    /\sVERSION=(\d+(?:\.\d+){0,3})(?:\s|$)/.exec(
      lines[headerIndex] ?? "",
    )?.[1] ?? null;
  result.osType = OS_TYPES[header?.[1] ?? ""] ?? null;

  for (const line of lines.slice(
    headerIndex + 1,
    headerIndex + HEADER_SCAN_LINES,
  )) {
    if (!result.osVersion && line.startsWith("[INFO] DISTRO="))
      result.osVersion = line.slice(14).trim() || null;
    if (!result.osVersion && line.startsWith("[INFO] DB_VERSION="))
      result.osVersion = line.slice(18).trim() || null;
    if (!result.osVersion && line.startsWith("[INFO] PRODUCT_VERSION="))
      result.osVersion = line.slice(23).trim() || null;
    if (!result.detectedIp && line.startsWith("[INFO] IP="))
      result.detectedIp = line.slice(10).trim() || null;
  }

  const open: { name: string; line: number }[] = [];
  let firstBad: number | null = null;
  let badCount = 0;
  lines.forEach((line, index) => {
    const section = SECTION.exec(line.trim());
    if (!section) return;
    const [, name, kind] = section;
    if (kind === "BEGIN") {
      open.push({ name: name ?? "", line: index + 1 });
    } else if (open.at(-1)?.name === name) {
      open.pop();
    } else {
      badCount += 1;
      firstBad ??= index + 1;
    }
  });
  if (open.length > 0) {
    badCount += open.length;
    firstBad ??= open[0]?.line ?? null;
  }

  const hasEnd = lines.some((line) => line.trim() === "[END]");
  if (!hasEnd) return fail("truncated", lines.length, Math.max(badCount, 1));
  if (badCount > 0) return fail("unbalanced_sections", firstBad, badCount);
  return result;
}
