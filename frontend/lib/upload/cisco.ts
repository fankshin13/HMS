/**
 * Cisco IOS 'show running-config'(앞에 'show version' 이 있어도 됨) 원문을 표준 결과 형식으로 감싼다.
 *
 * - 장비에는 점검 스크립트를 설치할 수 없어 담당자가 설정 원문을 저장해 올린다.
 * - 비밀번호·키·SNMP Community 값은 비식별화 설정과 관계없이 **항상** 브라우저에서 가린다.
 *   Community 는 판정(N-18 복잡성)에 필요한 길이·문자 종류 수·기본값 여부만 남긴다.
 * - 'end' 줄이 없으면 잘린 파일로 보고 [END] 를 붙이지 않는다(업로드 전 검사에서 격리).
 */

export const CISCO_WRAPPER_VERSION = "1.0.0";

const DEFAULT_COMMUNITIES = new Set([
  "public",
  "private",
  "cisco",
  "community",
  "snmp",
  "admin",
  "read",
  "write",
  "secret",
  "monitor",
  "manager",
]);

function charClasses(value: string): number {
  return [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(value))
    .length;
}

const MASK = "(가림)";

// [패턴, 값 앞까지 남길 그룹 수] — 마지막 그룹이 가릴 값
const SECRET_PATTERNS: RegExp[] = [
  /^(\s*enable (?:secret|password)(?: level \d+)?(?: \d)?) (\S+)/,
  /^(\s*username \S+(?: privilege \d+)?(?: (?:algorithm-type|view) \S+)* (?:secret|password)(?: \d)?) (\S+)/,
  /^(\s*password(?: \d)?) (\S+)/,
  /^(\s*(?:tacacs-server|radius-server)\b.*?\bkey(?: \d)?) (\S+)/,
  /^(\s*key \d) (\S+)/,
  /^(\s*key-string(?: \d)?) (\S+)/,
  /^(\s*server-private \S+(?: timeout \d+)? key(?: \d)?) (\S+)/,
  /^(\s*crypto isakmp key(?: \d)?) (\S+)/,
  /^(\s*ntp authentication-key \d+ md5) (\S+)/,
  /(\bip ospf authentication-key(?: \d)?) (\S+)/,
  /(\bmessage-digest-key \d+ md5(?: \d)?) (\S+)/,
  /(\bneighbor \S+ password(?: \d)?) (\S+)/,
  /(\bpre-shared-key(?: (?:local|remote))?(?: \d)?) (\S+)/,
  /(\bwpa-psk ascii(?: \d)?) (\S+)/,
  /(\bppp (?:chap|pap) (?:password|sent-username \S+ password)(?: \d)?) (\S+)/,
  /(\bstandby \d+ authentication(?: md5 key-string| text)?(?: \d)?) (\S+)/,
  /(\bauthentication-key(?: \d)?) (\S+)/,
];

/** 설정 한 줄에서 비밀 값을 가린다(SNMPv3 auth·priv 는 두 값 모두). */
export function redactCiscoLine(line: string): string {
  const community = /^(\s*snmp-server community) (\S+)/.exec(line);
  if (community) {
    const value = community[2] ?? "";
    const features = `(가림:len=${value.length},classes=${charClasses(value)},default=${
      DEFAULT_COMMUNITIES.has(value.toLowerCase()) ? 1 : 0
    })`;
    return line.replace(community[0], `${community[1]} ${features}`);
  }
  if (/^\s*snmp-server user /.test(line)) {
    return line
      .replace(/(\bauth (?:md5|sha\S*)) (\S+)/, `$1 ${MASK}`)
      .replace(/(\bpriv (?:des|3des|aes)(?: \d+)?) (\S+)/, `$1 ${MASK}`);
  }
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.test(line)) return line.replace(pattern, `$1 ${MASK}`);
  }
  return line;
}

export function looksLikeCiscoConfig(text: string): boolean {
  const head = text.slice(0, 200_000);
  if (/^\[START\]/m.test(head)) return false;
  return (
    /^hostname \S+/m.test(head) &&
    /^(version \d+\.\d+|Current configuration|Building configuration)/m.test(
      head,
    )
  );
}

function productVersion(lines: string[]): string {
  for (const line of lines) {
    const ios =
      /Cisco IOS(?: XE)? Software.*?Version ([^,\s]+)/.exec(line) ??
      /IOS \(tm\).*?Version ([^,\s]+)/.exec(line);
    if (ios) {
      return `Cisco ${line.includes("IOS XE") ? "IOS XE" : "IOS"} ${ios[1]}`;
    }
  }
  const train = lines.find((line) => /^version \d+\.\d+/.test(line));
  return train ? `Cisco IOS ${train.slice(8).trim()}` : "unknown";
}

/** Cisco 설정 원문이면 표준 형식 문자열을, 아니면 null 을 돌려준다. */
export function wrapCiscoConfig(text: string, today: string): string | null {
  if (!looksLikeCiscoConfig(text)) return null;
  const lines = text.replace(/^﻿/, "").split(/\r?\n/);
  const hostname = /^hostname (\S+)/m.exec(text)?.[1] ?? "";

  let start = lines.findIndex((line) =>
    /^(Building configuration|Current configuration)/.test(line),
  );
  if (start === -1) start = lines.findIndex((line) => /^version \d/.test(line));
  let end = -1;
  for (let i = lines.length - 1; i > start; i -= 1) {
    if (lines[i]?.trim() === "end") {
      end = i;
      break;
    }
  }
  const body = lines
    .slice(Math.max(start, 0), end === -1 ? lines.length : end + 1)
    .map(redactCiscoLine);

  return [
    `[START] OS=Cisco HOSTNAME=${hostname} DATE=${today} SCRIPT=show_running_config VERSION=${CISCO_WRAPPER_VERSION}`,
    `[INFO] PRODUCT_VERSION=${productVersion(lines)}`,
    "==== CONFIG BEGIN ====",
    ...body,
    "==== CONFIG END ====",
    ...(end === -1 ? [] : ["[END]"]),
    "",
  ].join("\n");
}
