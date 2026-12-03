/**
 * 방화벽 설정 원문(FortiGate 설정 백업·show full-configuration, Palo Alto running-config.xml)을
 * 표준 결과 형식으로 감싼다.
 *
 * - 장비에는 점검 스크립트를 설치할 수 없어 담당자가 설정 원문을 저장해 올린다.
 * - 설정은 "경로 … 키 값" 한 줄에 값 하나인 평탄한 형식(CONFIG 구간)으로 바꿔, 판정 규칙이 블록 구조를
 *   다시 해석하지 않게 한다.
 *     FortiGate : system admin "admin" trusthost1 10.0.0.0 255.0.0.0
 *     Palo Alto : deviceconfig system hostname PA-01 (XML <entry name> 는 경로 한 칸, <member> 는 줄마다 값)
 * - 비밀번호·키·인증서 개인키 등 비밀 값은 비식별화 설정과 관계없이 **항상** 브라우저에서 가린다.
 *   SNMP Community 는 판정(S-22)에 필요한 길이·문자 종류 수·기본값 여부만 남긴다.
 * - 끝 표시(FortiGate 마지막 end, Palo Alto </config>)가 없으면 잘린 파일로 보고 [END] 를 붙이지 않는다.
 */

export const FIREWALL_WRAPPER_VERSION = "1.0.0";

const MASK = "(가림)";
const MAX_VALUE = 400;
const DEFAULT_COMMUNITIES = new Set([
  "public",
  "private",
  "community",
  "snmp",
  "admin",
  "fortinet",
  "paloalto",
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

export function communityFeatures(value: string): string {
  return `(가림:len=${value.length},classes=${charClasses(value)},default=${
    DEFAULT_COMMUNITIES.has(value.toLowerCase()) ? 1 : 0
  })`;
}

function quote(token: string): string {
  return /^[^\s"\\]+$/.test(token)
    ? token
    : `"${token.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function safeHostname(value: string): string {
  const cleaned = value
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/^[^A-Za-z0-9]+/, "");
  return cleaned.slice(0, 200);
}

function header(
  os: string,
  hostname: string,
  today: string,
  script: string,
  version: string,
): string[] {
  return [
    `[START] OS=${os} HOSTNAME=${safeHostname(hostname)} DATE=${today} SCRIPT=${script} VERSION=${FIREWALL_WRAPPER_VERSION}`,
    `[INFO] PRODUCT_VERSION=${version}`,
    "==== CONFIG BEGIN ====",
  ];
}

// --- FortiGate --------------------------------------------------------------------------------

const FORTI_SECRET_KEYS = new Set([
  "password",
  "passwd",
  "psksecret",
  "secret",
  "secondary-secret",
  "tertiary-secret",
  "key",
  "private-key",
  "ppk-secret",
  "auth-pwd",
  "priv-pwd",
  "passphrase",
  "sso-password",
  "server-secret",
  "token",
]);

export function looksLikeFortigateConfig(text: string): boolean {
  const head = text.slice(0, 200_000);
  if (/^\[START\]/m.test(head)) return false;
  return (
    /^#config-version=FG/m.test(head) ||
    (/^config system global\s*$/m.test(head) && /^\s*set hostname /m.test(head))
  );
}

/** 따옴표가 닫히지 않은 줄인지(여러 줄 값의 시작) */
function openQuote(text: string): boolean {
  let open = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\" && open) {
      i += 1;
      continue;
    }
    if (ch === '"') open = !open;
  }
  return open;
}

function unquote(value: string): string {
  const m = /^"((?:[^"\\]|\\.)*)"$/.exec(value.trim());
  return m ? (m[1] ?? "").replace(/\\(.)/g, "$1") : value.trim();
}

interface FortiResult {
  lines: string[];
  complete: boolean;
  hostname: string;
}

/** FortiGate CLI 설정을 평탄한 줄로. vdom·global 감싸기는 경로에서 뺀다. */
export function flattenFortigate(text: string): FortiResult {
  const raw = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  const out: string[] = [];
  const stack: { kind: "config" | "edit"; tokens: string[] }[] = [];
  let hostname = "";
  let sawEnd = false;
  let depthZeroEnd = false;

  // 'config vdom' / 'edit <이름>' 과 'config global' 감싸기는 경로에서 뺀다
  const path = () => {
    const all = stack.flatMap((frame) => frame.tokens);
    if (all[0] === "global") return all.slice(1);
    if (all[0] === "vdom") return all.slice(2);
    return all;
  };

  for (let i = 0; i < raw.length; i += 1) {
    let line = (raw[i] ?? "").trim();
    if (!line || line.startsWith("#")) continue;
    // 프롬프트 줄(FGT01 # show full-configuration) 무시
    if (/^\S+ (?:\(\S+\) )?# /.test(line)) continue;

    if (line.startsWith("config ")) {
      stack.push({ kind: "config", tokens: line.slice(7).trim().split(/\s+/) });
      depthZeroEnd = false;
      continue;
    }
    if (line.startsWith("edit ")) {
      stack.push({ kind: "edit", tokens: [quote(unquote(line.slice(5)))] });
      const here = path();
      if (here.length) out.push(here.join(" "));
      continue;
    }
    if (line === "next") {
      if (stack.at(-1)?.kind === "edit") stack.pop();
      continue;
    }
    if (line === "end") {
      if (stack.at(-1)?.kind === "edit") stack.pop();
      if (stack.at(-1)?.kind === "config") stack.pop();
      sawEnd = true;
      depthZeroEnd = stack.length === 0;
      continue;
    }
    const set = /^(set|append)\s+(\S+)\s*(.*)$/.exec(line);
    if (!set) continue;
    const key = set[2] ?? "";
    let value = set[3] ?? "";
    // 여러 줄 값(개인키·인증서·안내문 등)은 닫는 따옴표까지 모은다
    let multiline = false;
    while (openQuote(value) && i + 1 < raw.length) {
      i += 1;
      value += `\n${raw[i] ?? ""}`;
      multiline = true;
    }
    line = "";
    const here = path();
    if (FORTI_SECRET_KEYS.has(key) || /^ENC\s/.test(value)) {
      value = MASK;
    } else if (
      here.slice(-3, -1).join(" ") === "snmp community" &&
      key === "name"
    ) {
      value = communityFeatures(unquote(value));
    } else if (multiline || value.length > MAX_VALUE) {
      value = "(여러 줄·긴 값 생략)";
    }
    if (here.join(" ") === "system global" && key === "hostname") {
      hostname = unquote(value);
    }
    out.push([...here, key, value].filter(Boolean).join(" "));
  }
  return { lines: out, complete: sawEnd && depthZeroEnd, hostname };
}

function fortiVersion(text: string): string {
  const m = /^#config-version=(FG[^-:]*)-(\d+\.\d+\.\d+)-FW-build(\d+)/m.exec(
    text,
  );
  return m ? `FortiOS ${m[2]} build${m[3]} (${m[1]})` : "unknown";
}

export function wrapFortigateConfig(
  text: string,
  today: string,
): string | null {
  if (!looksLikeFortigateConfig(text)) return null;
  const { lines, complete, hostname } = flattenFortigate(text);
  return [
    ...header(
      "FortiGate",
      hostname,
      today,
      "fortigate_config",
      fortiVersion(text),
    ),
    ...lines,
    "==== CONFIG END ====",
    ...(complete ? ["[END]"] : []),
    "",
  ].join("\n");
}

// --- Palo Alto --------------------------------------------------------------------------------

const PAN_SECRET_TAGS = new Set([
  "phash",
  "password",
  "key",
  "private-key",
  "secret",
  "auth-password",
  "priv-password",
  "bind-password",
  "passphrase",
  "shared-secret",
  "pre-shared-key",
  "authkey",
  "auth-key",
  "api-key",
  "authpwd",
  "privpwd",
]);

export function looksLikePaloAltoConfig(text: string): boolean {
  const head = text.slice(0, 200_000);
  return (
    /<config\b[^>]*\bversion="/.test(head) &&
    /<(devices|mgt-config)>/.test(head)
  );
}

function decodeEntities(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n: string) => String.fromCodePoint(Number(n)))
    .replace(/&amp;/g, "&");
}

const XML_TOKEN =
  /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!\[CDATA\[([\s\S]*?)\]\]>|<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g;
const NAME_ATTR = /\bname\s*=\s*(?:"([^"]*)"|'([^']*)')/;

interface Frame {
  segment: string | null; // 경로에 넣을 칸(null 이면 넣지 않음)
  tag: string;
  hasContent: boolean;
  text: string;
}

/** Palo Alto XML 을 평탄한 줄로. config·devices 항목·vsys 항목 감싸기는 경로에서 뺀다. */
export function flattenPaloAlto(text: string): {
  lines: string[];
  complete: boolean;
  hostname: string;
  version: string;
} {
  const out: string[] = [];
  const stack: Frame[] = [];
  let complete = false;
  let version = "unknown";
  let hostname = "";

  const path = () =>
    stack.flatMap((f) => (f.segment === null ? [] : [f.segment]));
  const emit = (frame: Frame, value: string) => {
    const segments = path();
    const tag = frame.tag;
    let shown = value;
    if (PAN_SECRET_TAGS.has(tag)) shown = MASK;
    else if (tag.endsWith("community-string")) shown = communityFeatures(value);
    else if (value.length > MAX_VALUE || value.includes("\n"))
      shown = "(여러 줄·긴 값 생략)";
    // <member> 값은 부모 경로의 값으로
    const line = [...segments, quote(shown)].join(" ");
    out.push(line);
    if (segments.join(" ") === "deviceconfig system hostname") hostname = value;
  };

  for (const m of text.matchAll(XML_TOKEN)) {
    const [whole, cdata, closing, tag, attrs, selfClosing, chars] = m;
    if (whole.startsWith("<!--") || whole.startsWith("<?")) continue;
    if (chars !== undefined || cdata !== undefined) {
      const value = decodeEntities((cdata ?? chars ?? "").trim());
      const top = stack.at(-1);
      if (top && value) {
        top.text += value;
        top.hasContent = true;
      }
      continue;
    }
    if (!tag) continue;
    if (closing) {
      const frame = stack.at(-1);
      if (!frame || frame.tag !== tag) continue;
      if (frame.text) emit(frame, frame.text);
      else if (!frame.hasContent && frame.segment !== null)
        out.push(path().join(" "));
      stack.pop();
      const parent = stack.at(-1);
      if (parent) parent.hasContent = true;
      if (tag === "config" && stack.length === 0) complete = true;
      continue;
    }
    const nameMatch = NAME_ATTR.exec(attrs ?? "");
    const name = nameMatch
      ? decodeEntities(nameMatch[1] ?? nameMatch[2] ?? "")
      : null;
    const parent = stack.at(-1);
    let segment: string | null;
    if (tag === "config" && stack.length === 0) {
      const v =
        /\bdetail-version="([^"]+)"/.exec(attrs ?? "") ??
        /\bversion="([^"]+)"/.exec(attrs ?? "");
      if (v) version = `PAN-OS ${v[1]}`;
      segment = null;
    } else if (tag === "member") {
      segment = null;
    } else if (tag === "entry" && name !== null) {
      // devices·vsys 의 항목 이름(localhost.localdomain·vsys1)은 경로에서 뺀다
      segment =
        parent && (parent.tag === "devices" || parent.tag === "vsys")
          ? null
          : quote(name);
    } else if (tag === "devices" || tag === "vsys") {
      segment = parent?.tag === "config" ? null : tag;
      if (tag === "vsys" && parent?.tag === "entry") segment = null;
    } else {
      segment = tag;
    }
    const frame: Frame = { segment, tag, hasContent: false, text: "" };
    if (parent) parent.hasContent = true;
    if (selfClosing) {
      stack.push(frame);
      if (segment !== null) out.push(path().join(" "));
      stack.pop();
      continue;
    }
    stack.push(frame);
  }
  return { lines: out.filter(Boolean), complete, hostname, version };
}

export function wrapPaloAltoConfig(text: string, today: string): string | null {
  if (!looksLikePaloAltoConfig(text)) return null;
  const { lines, complete, hostname, version } = flattenPaloAlto(text);
  return [
    ...header("PaloAlto", hostname, today, "paloalto_config", version),
    ...lines,
    "==== CONFIG END ====",
    ...(complete ? ["[END]"] : []),
    "",
  ].join("\n");
}
