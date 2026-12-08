import { z } from "zod";

export const PERIODS = [30, 90, 180, 365] as const;
export const DEFAULT_PERIOD = 90;

/** 부서 미지정은 "" 로 주고받고 주소에는 "-" 로 쓴다 */
export const NO_DEPARTMENT = "-";

const one = (v: unknown) => (Array.isArray(v) ? v[0] : v);

export const pcFilterSchema = z.object({
  days: z.preprocess(
    (v) => String(one(v) ?? ""),
    z
      .enum(["30", "90", "180", "365"])
      .catch("90")
      .transform((v) => Number(v)),
  ),
  dept: z.preprocess(
    one,
    z.string().trim().min(1).max(100).optional().catch(undefined),
  ),
  item: z.preprocess(
    one,
    z
      .string()
      .regex(/^PC-\d{2}$/)
      .optional()
      .catch(undefined),
  ),
});

export type PcFilters = z.infer<typeof pcFilterSchema>;

export function parsePcFilters(raw: Record<string, unknown>): PcFilters {
  return pcFilterSchema.parse(raw);
}

/** RPC 에 넘길 부서 값: 없음 → null(전체), "-" → ""(미지정) */
export function departmentParam(dept: string | undefined): string | null {
  if (dept === undefined) return null;
  return dept === NO_DEPARTMENT ? "" : dept;
}

export function departmentLabel(dept: string | null | undefined): string {
  return dept ? dept : "부서 미지정";
}

export function pcHref(filters: PcFilters, change: Partial<PcFilters>): string {
  const next = { ...filters, ...change };
  const params = new URLSearchParams();
  if (next.days !== DEFAULT_PERIOD) params.set("days", String(next.days));
  if (next.dept !== undefined) params.set("dept", next.dept);
  if (next.item) params.set("item", next.item);
  const query = params.toString();
  return query ? `/dashboard/pc?${query}` : "/dashboard/pc";
}

/** 양호율(%) = 양호 / (양호 + 취약). 판정한 항목이 없으면 null */
export function goodRate(good: number, vulnerable: number): number | null {
  const total = good + vulnerable;
  return total === 0 ? null : Math.round((good / total) * 1000) / 10;
}

const count = z.number().int().nonnegative();

export const pcOverviewSchema = z.object({
  summary: z.object({
    pcs: count,
    registered: count,
    assessed: count,
    missing: count,
    vulnerable_pcs: count,
    good_items: count,
    vulnerable_items: count,
  }),
  departments: z.array(
    z.object({
      department: z.string(),
      pcs: count,
      assessed: count,
      missing: count,
      vulnerable_pcs: count,
      good_items: count,
      vulnerable_items: count,
    }),
  ),
  items: z.array(
    z.object({
      item_code: z.string(),
      name: z.string(),
      risk_level: z.string(),
      vulnerable: count,
      good: count,
      na: count,
    }),
  ),
  top: z.array(
    z.object({
      asset_id: z.string(),
      hostname: z.string(),
      label: z.string().nullable(),
      department: z.string().nullable(),
      run_id: z.string().nullable(),
      vulnerable: count,
      critical: count,
      max_score: z.coerce.number(),
    }),
  ),
  missing: z.array(
    z.object({
      asset_id: z.string(),
      hostname: z.string(),
      department: z.string().nullable(),
      asset_no: z.string().nullable(),
      user_name: z.string().nullable(),
    }),
  ),
  item_assets: z.array(
    z.object({
      asset_id: z.string(),
      hostname: z.string(),
      label: z.string().nullable(),
      department: z.string().nullable(),
      run_id: z.string(),
      risk_score: z.coerce.number(),
    }),
  ),
  department_names: z.array(z.string()),
});

export type PcOverview = z.infer<typeof pcOverviewSchema>;

/** 부서별 행을 양호율 낮은 순(판정 없는 부서는 맨 뒤)으로 정렬 */
export function rankDepartments(rows: PcOverview["departments"]) {
  return rows
    .map((d) => ({ ...d, rate: goodRate(d.good_items, d.vulnerable_items) }))
    .sort((a, b) => {
      if (a.rate === null) return b.rate === null ? 0 : 1;
      if (b.rate === null) return -1;
      return a.rate - b.rate || a.department.localeCompare(b.department, "ko");
    });
}

/** 기간 시작 시각(ISO). now 를 주지 않으면 현재 시각 기준 */
export function sinceIso(days: number, now: Date = new Date()): string {
  return new Date(now.getTime() - days * 24 * 60 * 60 * 1000).toISOString();
}
