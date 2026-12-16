/**
 * 도구 이슈 → KISA 웹 점검 항목(WA-01~21) 대응. CWE 로 먼저 찾고, 없으면 이슈 이름의 낱말로 찾는다.
 * 대응 항목이 없는 이슈(클릭재킹·보안 헤더 누락·외부 도메인 스크립트 포함 등)는 가져오지 않고
 * 화면에 목록으로만 보여 준다. 'Cross-Domain JavaScript Source File Inclusion'(CWE-829)은 외부 스크립트를
 * 불러온다는 참고 정보일 뿐 코드 인젝션(WA-01)이 아니므로 '원격·로컬 파일 포함'만 WA-01 로 본다.
 * 이 대응은 초안일 뿐이며 담당자가 항목마다 확인해 판정한다.
 */
import type { ToolIssue } from "./parse";

export const WEB_ITEM_NAMES: Record<string, string> = {
  "WA-01": "코드 인젝션",
  "WA-02": "SQL 인젝션",
  "WA-03": "디렉터리 인덱싱",
  "WA-04": "에러 페이지 적용 미흡",
  "WA-05": "정보 누출",
  "WA-06": "크로스사이트 스크립트",
  "WA-07": "크로스사이트 요청 위조(CSRF)",
  "WA-08": "서버사이드 요청 위조(SSRF)",
  "WA-09": "약한 비밀번호 정책",
  "WA-10": "불충분한 인증 절차",
  "WA-11": "불충분한 권한 검증",
  "WA-12": "취약한 비밀번호 복구 절차",
  "WA-13": "프로세스 검증 누락",
  "WA-14": "악성 파일 업로드",
  "WA-15": "파일 다운로드",
  "WA-16": "불충분한 세션 관리",
  "WA-17": "데이터 평문 전송",
  "WA-18": "쿠키 변조",
  "WA-19": "관리자 페이지 노출",
  "WA-20": "자동화 공격",
  "WA-21": "불필요한 Method 악용",
};

const CWE_TO_ITEM: Record<string, readonly number[]> = {
  "WA-01": [74, 77, 78, 90, 91, 94, 95, 97, 98, 113, 611, 643, 917, 943, 1336],
  "WA-02": [89, 564],
  "WA-03": [548],
  "WA-04": [209, 210, 211, 550, 756, 1295],
  "WA-05": [200, 201, 204, 213, 359, 497, 530, 538, 540, 615],
  "WA-06": [79, 80, 83, 87],
  "WA-07": [352, 1275],
  "WA-08": [918],
  "WA-09": [521],
  "WA-10": [287, 288, 304, 306],
  "WA-11": [284, 285, 425, 639, 862, 863],
  "WA-12": [640],
  "WA-13": [840, 841],
  "WA-14": [434],
  "WA-15": [22, 23, 35, 73],
  "WA-16": [384, 598, 613, 1004],
  "WA-17": [311, 319, 326, 523, 614],
  "WA-18": [565, 784],
  "WA-20": [307, 799],
  "WA-21": [650, 749],
};

const CWE_INDEX = new Map<number, string>();
for (const [code, cwes] of Object.entries(CWE_TO_ITEM))
  for (const cwe of cwes) CWE_INDEX.set(cwe, code);

/** 이름 낱말 규칙(앞에서부터 먼저 맞는 것) */
const NAME_RULES: readonly (readonly [RegExp, string])[] = [
  [/sql injection/i, "WA-02"],
  [/cross[- ]site scripting|\bxss\b/i, "WA-06"],
  [/cross[- ]site request forgery|\bcsrf\b|anti-csrf|samesite/i, "WA-07"],
  [
    /server[- ]side request forgery|\bssrf\b|external service interaction|out-of-band resource load/i,
    "WA-08",
  ],
  [
    /command injection|code injection|ldap injection|xpath injection|xml injection|xml external entit|\bxxe\b|template injection|server[- ]side include|expression language|crlf|header injection|nosql|(remote|local) file inclusion/i,
    "WA-01",
  ],
  [/directory (listing|browsing)/i, "WA-03"],
  [/error (message|page|disclosure)|stack trace|debug error/i, "WA-04"],
  [/path traversal|file path manipulation|directory traversal/i, "WA-15"],
  [/file upload/i, "WA-14"],
  [/session (fixation|token in url|id in url)|httponly/i, "WA-16"],
  [
    /cleartext|unencrypted|strict[- ]transport|\bhsts\b|secure flag|mixed content|over http\b/i,
    "WA-17",
  ],
  [/\btrace\b.*method|http method|webdav|options method/i, "WA-21"],
  [/admin(istration)? (page|interface|panel|console)/i, "WA-19"],
  [/brute[- ]?force|rate limit|captcha/i, "WA-20"],
  [/cookie (poisoning|manipulation)|loosely scoped cookie/i, "WA-18"],
  [
    /disclos|private ip|email address|source code|backup file|hidden file|server leaks|x-powered-by|version information/i,
    "WA-05",
  ],
];

export function mapIssue(
  issue: Pick<ToolIssue, "cwes" | "name">,
): string | null {
  for (const cwe of issue.cwes) {
    const code = CWE_INDEX.get(cwe);
    if (code) return code;
  }
  for (const [re, code] of NAME_RULES) if (re.test(issue.name)) return code;
  return null;
}
