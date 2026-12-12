import { z } from "zod";

/** 대장 열 → 저장 필드. 머리글은 공백·줄바꿈을 지우고 소문자로 비교한다. */
export const REGISTER_FIELDS = [
  { key: "asset_no", label: "자산번호", headers: ["자산번호", "자산no"] },
  {
    key: "purpose",
    label: "용도",
    headers: ["용도", "자산명", "서비스명"],
  },
  {
    key: "hostname",
    label: "호스트명",
    headers: ["hostname", "호스트명", "호스트", "컴퓨터이름"],
  },
  {
    key: "ip",
    label: "IP",
    headers: [
      "ip",
      "ip주소",
      "ipaddress",
      "사설ip",
      "사설ip/저장경로",
      "사설ip/엔드포인트",
      "공인ip",
    ],
  },
  {
    key: "os_version",
    label: "운영체제",
    headers: ["운영체제", "os", "운영체제/버전/모델"],
  },
  { key: "location", label: "설치위치", headers: ["설치위치", "위치"] },
  { key: "user_name", label: "사용자", headers: ["사용자", "사용자명"] },
  {
    key: "department",
    label: "사용부서",
    headers: ["사용부서", "부서", "소유부서"],
  },
  { key: "user_title", label: "직책", headers: ["직책", "직급"] },
  {
    key: "managing_department",
    label: "관리부서",
    headers: ["관리부서"],
  },
  { key: "manager_name", label: "관리자", headers: ["관리자"] },
  { key: "staff_name", label: "담당자", headers: ["담당자"] },
  { key: "c", label: "기밀성", headers: ["기밀성", "c"] },
  { key: "i", label: "무결성", headers: ["무결성", "i"] },
  { key: "a", label: "가용성", headers: ["가용성", "a"] },
  { key: "security_grade", label: "보안등급", headers: ["보안등급", "등급"] },
] as const;

/** 대장 종류: PC(Windows PC), 서버(행마다 운영체제로 판단), DBMS(기존 DBMS 자산 갱신) */
export const REGISTER_KINDS = [
  { value: "pc", label: "PC", hint: "Windows PC로 등록합니다." },
  {
    value: "server",
    label: "서버",
    hint: "운영체제 칸으로 Windows·AIX·HP-UX·Solaris를 구분하고, 그 밖은 Linux로 등록합니다.",
  },
  {
    value: "dbms",
    label: "DBMS",
    hint: "점검 결과로 이미 등록된 DBMS 자산을 서버 이름으로 찾아 부서·중요도만 갱신합니다(새로 만들지 않음).",
  },
  {
    value: "webapp",
    label: "웹·앱",
    hint: "URL 열을 웹 진단 대상(웹 애플리케이션)으로 등록합니다. 같은 URL 이 있으면 공인 IP 등만 갱신합니다.",
  },
] as const;

export type RegisterKind = (typeof REGISTER_KINDS)[number]["value"];

/** 시트 이름으로 대장 종류를 짐작한다(모르면 PC). */
export function guessKind(sheetName: string): RegisterKind {
  const name = sheetName.toUpperCase();
  if (name.includes("DBMS")) return "dbms";
  if (name.includes("웹") || name.includes("WEB")) return "webapp";
  if (name.includes("서버") || name.includes("SERVER")) return "server";
  return "pc";
}

export type RegisterField = (typeof REGISTER_FIELDS)[number]["key"];
export type RegisterRow = { row: number } & Partial<
  Record<RegisterField, string>
>;

export type ParsedRegister = {
  headerRow: number;
  columns: Partial<Record<RegisterField, number>>;
  rows: RegisterRow[];
  /** 대장에서 찾지 못한 열(호스트명 제외) */
  missing: string[];
};

const MAX_ROWS = 3000;

function normalizeHeader(value: string): string {
  return value.replace(/\s+/g, "").toLowerCase();
}

function findField(normalized: string): RegisterField | null {
  if (!normalized) return null;
  const field = REGISTER_FIELDS.find((f) =>
    f.headers.some((h) => h === normalized),
  );
  return field?.key ?? null;
}

/**
 * 웹·앱 대장은 호스트명 대신 URL 열을 자산 이름으로 쓴다.
 * 'URL'·'서비스 URL' 외에 '공인 IP / URL' 처럼 한 열에 URL(또는 IP)을 적는 대장도 받는다.
 * 'Sub URL' 같은 보조 열은 자산 이름으로 쓰지 않는다.
 */
function isUrlHeader(normalized: string): boolean {
  return normalized.includes("url") && !normalized.includes("sub");
}

/** 웹·앱 대장의 IP 는 공인 IP 만 쓴다(사설 IP·저장경로 열은 보고서의 '공인 IP'가 아니다). */
const WEB_IP_HEADERS = ["ip", "ip주소", "ipaddress", "공인ip"];
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/** "운영체제(OS)"처럼 괄호 보충 설명이 붙은 머리글은 괄호를 뺀 이름으로도 찾는다. */
function matchField(header: string, kind: RegisterKind): RegisterField | null {
  const normalized = normalizeHeader(header);
  const bare = normalized.replace(/[(（][^)）]*[)）]/g, "");
  if (kind === "webapp") {
    if (isUrlHeader(normalized) || isUrlHeader(bare)) return "hostname";
    const field = findField(normalized) ?? findField(bare);
    if (field === "ip")
      return WEB_IP_HEADERS.includes(normalized) ||
        WEB_IP_HEADERS.includes(bare)
        ? "ip"
        : null;
    return field === "hostname" ? null : field;
  }
  return findField(normalized) ?? findField(bare);
}

/**
 * 시트 행 목록에서 머리글 행(호스트명 열이 있는 행)을 찾아 대장 행으로 바꾼다.
 * 두 줄 머리글(위 줄 병합 칸)도 처리하도록 머리글 칸이 비어 있으면 바로 위 행 값을 쓴다.
 */
export function parseRegisterSheet(
  sheet: string[][],
  kind: RegisterKind = "pc",
): ParsedRegister {
  const headerIndex = sheet
    .slice(0, 20)
    .findIndex((row) =>
      row.some((cell) => matchField(cell, kind) === "hostname"),
    );
  if (headerIndex < 0)
    throw new Error(
      kind === "webapp"
        ? "머리글에서 URL 열을 찾지 못했습니다. 위쪽 20행 안에 'URL' 또는 '공인 IP / URL' 같은 머리글이 있어야 합니다."
        : "머리글에서 호스트명(hostname) 열을 찾지 못했습니다. 위쪽 20행 안에 'hostname' 또는 '호스트명' 머리글이 있어야 합니다.",
    );
  const header = sheet[headerIndex] ?? [];
  const above = headerIndex > 0 ? (sheet[headerIndex - 1] ?? []) : [];
  const width = Math.max(header.length, above.length);
  const columns: Partial<Record<RegisterField, number>> = {};
  for (let col = 0; col < width; col += 1) {
    const own = header[col] ?? "";
    const field =
      own.trim() === ""
        ? matchField(above[col] ?? "", kind)
        : matchField(own, kind);
    if (field && columns[field] === undefined) columns[field] = col;
  }

  const rows: RegisterRow[] = [];
  for (let index = headerIndex + 1; index < sheet.length; index += 1) {
    const cells = sheet[index] ?? [];
    const row: RegisterRow = { row: index + 1 };
    let hasValue = false;
    for (const field of REGISTER_FIELDS) {
      const col = columns[field.key];
      if (col === undefined) continue;
      const value = (cells[col] ?? "").replace(/\s+/g, " ").trim();
      if (value) {
        row[field.key] = value;
        hasValue = true;
      }
    }
    if (!hasValue) continue;
    // '공인 IP / URL' 열에 IP 만 적힌 웹 서비스는 그 IP 를 공인 IP 로도 쓴다
    if (kind === "webapp" && !row.ip && row.hostname && IPV4.test(row.hostname))
      row.ip = row.hostname;
    rows.push(row);
    if (rows.length > MAX_ROWS)
      throw new Error(
        `대장 행은 ${MAX_ROWS}개까지 한 번에 등록할 수 있습니다.`,
      );
  }
  const missing = REGISTER_FIELDS.filter(
    (f) =>
      f.key !== "hostname" &&
      (kind !== "webapp" || f.key === "ip") &&
      columns[f.key] === undefined,
  ).map((f) => f.label);
  return { headerRow: headerIndex + 1, columns, rows, missing };
}

/** 시트 이름 중 PC 대장으로 보이는 것(없으면 첫 시트) */
export function defaultSheet(names: string[], keyword = "PC"): string {
  return (
    names.find((n) => n.toUpperCase().includes(keyword.toUpperCase())) ??
    names[0] ??
    ""
  );
}

const cell = (max: number) => z.string().trim().max(max).optional();

/** 서버로 보내는 행 검증(DB 함수가 한 번 더 검증한다) */
export const registerRowSchema = z.object({
  row: z.number().int().min(1).max(100000),
  asset_no: cell(200),
  purpose: cell(300),
  hostname: cell(300),
  ip: cell(100),
  os_version: cell(300),
  location: cell(300),
  user_name: cell(100),
  department: cell(300),
  user_title: cell(100),
  managing_department: cell(300),
  manager_name: cell(100),
  staff_name: cell(100),
  c: cell(10),
  i: cell(10),
  a: cell(10),
  security_grade: cell(50),
});

export const registerRequestSchema = z.object({
  kind: z.enum(["pc", "server", "dbms", "webapp"]),
  fileName: z.string().trim().min(1).max(255),
  sheetName: z.string().trim().min(1).max(100),
  rows: z.array(registerRowSchema).min(1).max(MAX_ROWS),
});

export type RegisterRequest = z.infer<typeof registerRequestSchema>;

export const importResultSchema = z.object({
  applied: z.boolean(),
  inserted: z.number(),
  updated: z.number(),
  unchanged: z.number(),
  skipped: z.array(
    z.object({
      row: z.number(),
      hostname: z.string().nullable(),
      reason: z.string(),
    }),
  ),
  warnings: z.array(
    z.object({ row: z.number(), hostname: z.string(), message: z.string() }),
  ),
});

export type ImportResult = z.infer<typeof importResultSchema>;
