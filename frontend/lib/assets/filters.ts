import { z } from "zod";
import { type RiskCategory, riskCategory } from "../assessments/risk";
import {
  SCHEDULE_FILTERS,
  type ScheduleFilter,
  matchesSchedule,
} from "../schedule/model";

export const ASSET_PAGE_SIZE = 20;

export const RISK_FILTERS = [
  "critical",
  "warning",
  "caution",
  "clean",
] as const;
export type RiskFilter = (typeof RISK_FILTERS)[number];

export const RISK_FILTER_LABELS: Record<RiskFilter, string> = {
  critical: "긴급",
  warning: "경고",
  caution: "주의",
  clean: "취약 없음",
};

const one = (value: unknown) => (Array.isArray(value) ? value[0] : value);

const schema = z.object({
  q: z.preprocess(one, z.string().trim().max(100).optional().catch(undefined)),
  os: z.preprocess(
    one,
    z
      .enum([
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
      ])
      .optional()
      .catch(undefined),
  ),
  risk: z.preprocess(one, z.enum(RISK_FILTERS).optional().catch(undefined)),
  ip: z.preprocess(one, z.enum(["missing"]).optional().catch(undefined)),
  schedule: z.preprocess(
    one,
    z.enum(SCHEDULE_FILTERS).optional().catch(undefined),
  ),
  page: z.preprocess(one, z.coerce.number().int().min(1).catch(1)),
});

export type AssetFilters = z.infer<typeof schema>;

/** 주소창 값 → 필터. 잘못된 값은 조용히 무시한다. */
export function parseAssetFilters(
  params: Record<string, string | string[] | undefined>,
): AssetFilters {
  return schema.parse(params);
}

export type FilterableAsset = {
  hostname: string;
  ip_address: string | null;
  os_type: string;
  vulnerable: number;
  max_risk_score: number | string;
  schedule_status?: string;
};

/** 자산의 최고 위험 등급(취약 항목이 없으면 null) */
export function assetRisk(
  asset: Pick<FilterableAsset, "vulnerable" | "max_risk_score">,
  thresholds: { critical: number; warning: number },
): RiskCategory | null {
  if (asset.vulnerable === 0) return null;
  return riskCategory("vulnerable", Number(asset.max_risk_score), thresholds);
}

/** 검색(호스트명·IP 부분 일치, 대소문자 무시)·운영체제·위험 등급·IP 미입력 필터 */
export function filterAssets<T extends FilterableAsset>(
  assets: T[],
  filters: AssetFilters,
  thresholds: { critical: number; warning: number },
): T[] {
  const q = filters.q?.toLowerCase();
  return assets.filter((asset) => {
    if (
      q &&
      !asset.hostname.toLowerCase().includes(q) &&
      !(asset.ip_address ?? "").toLowerCase().includes(q)
    )
      return false;
    if (filters.os && asset.os_type !== filters.os) return false;
    if (filters.ip === "missing" && asset.ip_address) return false;
    if (
      filters.schedule &&
      !matchesSchedule(
        asset.schedule_status,
        filters.schedule as ScheduleFilter,
      )
    )
      return false;
    if (filters.risk) {
      const risk = assetRisk(asset, thresholds);
      if (filters.risk === "clean" ? risk !== null : risk !== filters.risk)
        return false;
    }
    return true;
  });
}

/** 페이지 범위를 넘으면 마지막 페이지로 맞춘다. */
export function paginate<T>(items: T[], page: number, size = ASSET_PAGE_SIZE) {
  const pages = Math.max(1, Math.ceil(items.length / size));
  const current = Math.min(page, pages);
  return {
    items: items.slice((current - 1) * size, current * size),
    page: current,
    pages,
  };
}

/** 현재 필터를 유지한 채 쪽 번호만 바꾼 주소 */
export function assetsHref(filters: AssetFilters, page: number): string {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  if (filters.os) params.set("os", filters.os);
  if (filters.risk) params.set("risk", filters.risk);
  if (filters.ip) params.set("ip", filters.ip);
  if (filters.schedule) params.set("schedule", filters.schedule);
  if (page > 1) params.set("page", String(page));
  const query = params.toString();
  return query ? `/assets?${query}` : "/assets";
}
