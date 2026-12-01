import { z } from "zod";
import { csvCell } from "../audit/model";

export const CHANGES = [
  "regressed",
  "new_vulnerable",
  "still_vulnerable",
  "improved",
  "not_assessed",
] as const;
export type Change = (typeof CHANGES)[number];

export const CHANGE_LABELS: Record<Change, string> = {
  regressed: "악화",
  new_vulnerable: "신규 취약",
  still_vulnerable: "계속 취약",
  improved: "개선",
  not_assessed: "이번에 미확인",
};

export const CHANGE_HELP: Record<Change, string> = {
  regressed: "이전 양호·해당없음 → 이번 취약",
  new_vulnerable: "이전 진단에 없던 서버·항목에서 취약",
  still_vulnerable: "이전과 이번 모두 취약",
  improved: "이전 취약 → 이번 양호",
  not_assessed: "이전 취약, 이번엔 점검되지 않았거나 해당없음",
};

export const CHANGE_TONES: Record<Change, string> = {
  regressed: "text-status-danger",
  new_vulnerable: "text-status-danger",
  still_vulnerable: "text-status-warning",
  improved: "text-status-safe",
  not_assessed: "text-muted-foreground",
};

const STATUS_LABELS: Record<string, string> = {
  good: "양호",
  vulnerable: "취약",
  na: "해당없음",
};
const RISK_LABELS: Record<string, string> = {
  high: "상",
  medium: "중",
  low: "하",
};

export type CompareRow = {
  change: string;
  asset_id: string;
  hostname: string;
  ip_address: string | null;
  item_code: string;
  item_name: string;
  risk_level: string;
  base_status: string | null;
  target_status: string | null;
  base_score: number | null;
  target_score: number | null;
};

export function statusLabel(status: string | null): string {
  return status ? (STATUS_LABELS[status] ?? status) : "없음";
}

export function riskLabel(level: string): string {
  return RISK_LABELS[level] ?? level;
}

export type AssetChange = { assetId: string; hostname: string } & Record<
  Change,
  number
>;

/** 분류별 건수와 자산별 변화(악화·신규 많은 순) */
export function summarizeComparison(rows: CompareRow[]) {
  const counts = Object.fromEntries(CHANGES.map((c) => [c, 0])) as Record<
    Change,
    number
  >;
  const byAsset = new Map<string, AssetChange>();
  for (const row of rows) {
    const change = row.change as Change;
    if (!(change in counts)) continue;
    counts[change] += 1;
    const entry =
      byAsset.get(row.asset_id) ??
      ({
        assetId: row.asset_id,
        hostname: row.hostname,
        ...Object.fromEntries(CHANGES.map((c) => [c, 0])),
      } as AssetChange);
    entry[change] += 1;
    byAsset.set(row.asset_id, entry);
  }
  const assets = [...byAsset.values()].sort(
    (a, b) =>
      b.regressed + b.new_vulnerable - (a.regressed + a.new_vulnerable) ||
      b.still_vulnerable - a.still_vulnerable ||
      a.hostname.localeCompare(b.hostname),
  );
  return { counts, assets };
}

const one = (value: unknown) => (Array.isArray(value) ? value[0] : value);
const filterSchema = z.object({
  base: z.preprocess(one, z.string().uuid().optional().catch(undefined)),
  change: z.preprocess(one, z.enum(CHANGES).optional().catch(undefined)),
  page: z.preprocess(one, z.coerce.number().int().min(1).catch(1)),
});
export type CompareFilters = z.infer<typeof filterSchema>;

export function parseCompareFilters(
  params: Record<string, string | string[] | undefined>,
): CompareFilters {
  return filterSchema.parse(params);
}

export function compareQuery(
  filters: CompareFilters,
  page = filters.page,
): string {
  const params = new URLSearchParams();
  if (filters.base) params.set("base", filters.base);
  if (filters.change) params.set("change", filters.change);
  if (page > 1) params.set("page", String(page));
  return params.toString();
}

/** 비교 결과 CSV(엑셀 한글 BOM, 수식 주입 방지) */
export function compareCsv(rows: CompareRow[]): string {
  const header = [
    "구분",
    "호스트명",
    "IP",
    "항목",
    "항목명",
    "중요도",
    "이전 판정",
    "이번 판정",
    "이번 위험 점수",
  ];
  const lines = [header.map(csvCell).join(",")];
  for (const r of rows) {
    lines.push(
      [
        CHANGE_LABELS[r.change as Change] ?? r.change,
        r.hostname,
        r.ip_address,
        r.item_code,
        r.item_name,
        riskLabel(r.risk_level),
        statusLabel(r.base_status),
        statusLabel(r.target_status),
        r.target_score === null ? "" : Number(r.target_score).toFixed(2),
      ]
        .map((v) => csvCell(v))
        .join(","),
    );
  }
  return `﻿${lines.join("\r\n")}\r\n`;
}
