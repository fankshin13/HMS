/** ISMS-P 통제항목 연계: 상태 표기, RPC 결과 검증, 집계. 화면·서버 공용 순수 함수. */

import { z } from "zod";

export const ISMS_STATUSES = [
  "noncompliant",
  "partial",
  "compliant",
  "not_applicable",
] as const;
export type IsmsStatus = (typeof ISMS_STATUSES)[number];

export const ISMS_STATUS_LABELS: Record<IsmsStatus, string> = {
  compliant: "이행",
  partial: "부분이행",
  noncompliant: "미이행",
  not_applicable: "해당없음",
};

export const ISMS_STATUS_TONES: Record<IsmsStatus, string> = {
  compliant: "text-status-safe",
  partial: "text-status-warning",
  noncompliant: "text-status-danger",
  not_applicable: "text-muted-foreground",
};

export const ISMS_STATUS_HELP: Record<IsmsStatus, string> = {
  compliant: "연결된 진단 항목에 남은 취약이 없음(승인된 위험 수용 포함)",
  partial: "양호·수용과 취약이 섞여 있음",
  noncompliant: "판정된 연결 항목이 모두 취약",
  not_applicable: "연결된 판정 항목이 없거나 모두 해당없음",
};

export const controlStatusSchema = z.object({
  control_code: z.string(),
  domain: z.string(),
  name: z.string(),
  description: z.string(),
  sort_order: z.number(),
  item_count: z.number(),
  good_count: z.number(),
  vulnerable_count: z.number(),
  accepted_count: z.number(),
  na_count: z.number(),
  overdue_count: z.number(),
  status: z.enum(ISMS_STATUSES),
});
export type ControlStatus = z.infer<typeof controlStatusSchema>;

export const mappingSchema = z.object({
  item_code: z.string(),
  control_code: z.string(),
  is_default: z.boolean(),
});
export type Mapping = z.infer<typeof mappingSchema>;

export const CONTROL_CODE = /^2\.\d{1,2}\.\d{1,2}$/;
export const MAX_CONTROLS_PER_ITEM = 5;

/** 저장 요청 검증: reset 이면 기본 대응으로, 아니면 선택한 통제항목(0~5개, 0개는 연계 안 함) */
export const saveMappingSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("reset"),
    itemCode: z.string().regex(/^[A-Z]{1,3}-\d{2}$/),
  }),
  z.object({
    mode: z.literal("save"),
    itemCode: z.string().regex(/^[A-Z]{1,3}-\d{2}$/),
    controls: z
      .array(z.string().regex(CONTROL_CODE))
      .max(
        MAX_CONTROLS_PER_ITEM,
        `한 항목에 통제항목은 ${MAX_CONTROLS_PER_ITEM}개까지 연결할 수 있습니다.`,
      ),
  }),
]);

export function summarizeStatuses(
  rows: Pick<ControlStatus, "status">[],
): Record<IsmsStatus, number> {
  const counts: Record<IsmsStatus, number> = {
    compliant: 0,
    partial: 0,
    noncompliant: 0,
    not_applicable: 0,
  };
  for (const row of rows) counts[row.status] += 1;
  return counts;
}

export function groupByDomain<T extends { domain: string }>(
  rows: T[],
): { domain: string; rows: T[] }[] {
  const groups: { domain: string; rows: T[] }[] = [];
  for (const row of rows) {
    const last = groups.at(-1);
    if (last && last.domain === row.domain) last.rows.push(row);
    else groups.push({ domain: row.domain, rows: [row] });
  }
  return groups;
}

/** 진단 항목 코드 → 연결된 통제항목, 통제항목 → 진단 항목 */
export function indexMappings(mappings: Mapping[]) {
  const byItem = new Map<string, string[]>();
  const byControl = new Map<string, string[]>();
  for (const { item_code, control_code } of mappings) {
    byItem.set(item_code, [...(byItem.get(item_code) ?? []), control_code]);
    byControl.set(control_code, [
      ...(byControl.get(control_code) ?? []),
      item_code,
    ]);
  }
  return { byItem, byControl };
}

export const ITEM_GROUPS = [
  { prefix: "U", label: "Unix·Linux 서버" },
  { prefix: "W", label: "Windows 서버" },
  { prefix: "D", label: "DBMS" },
  { prefix: "WEB", label: "웹 서비스" },
  { prefix: "WA", label: "웹 애플리케이션(URL)" },
  { prefix: "N", label: "네트워크 장비" },
  { prefix: "S", label: "보안 장비" },
  { prefix: "CA", label: "클라우드(AWS·Azure·NCP·OCI)" },
  { prefix: "PC", label: "사용자 PC" },
] as const;

export function itemPrefix(code: string): string {
  return code.split("-")[0] ?? "";
}

/** 'U-02' < 'U-10' < 'W-01' 순서(접두어 그룹 순, 번호 순) */
export function compareItemCodes(a: string, b: string): number {
  const order = ITEM_GROUPS.map((g) => g.prefix as string);
  const pa = order.indexOf(itemPrefix(a));
  const pb = order.indexOf(itemPrefix(b));
  if (pa !== pb) return pa - pb;
  return Number(a.split("-")[1]) - Number(b.split("-")[1]);
}
