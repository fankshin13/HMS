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
        "oci",
        "tibero",
        "altibase",
        "db2",
        "cubrid",
        "windows_pc",
        "webapp",
      ])
      .optional()
      .catch(undefined),
  ),
  risk: z.preprocess(one, z.enum(RISK_FILTERS).optional().catch(undefined)),
  ip: z.preprocess(one, z.enum(["missing"]).optional().catch(undefined)),
  tag: z.preprocess(
    one,
    z.string().trim().min(1).max(50).optional().catch(undefined),
  ),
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
  label?: string | null;
  tags?: string[];
  department?: string | null;
  asset_no?: string | null;
  /** 실제 컴퓨터 이름(표시 이름과 다를 때, 소유자·작업자 화면에서만 채움) */
  computer_name?: string | null;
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

/** 화면·보고서에 쓰는 자산 이름: 라벨이 있으면 "라벨 (호스트명)" */
export function assetDisplayName(asset: {
  hostname: string;
  label?: string | null;
}): string {
  return asset.label ? `${asset.label} (${asset.hostname})` : asset.hostname;
}

/** 입력란의 쉼표 구분 태그 → 목록(공백 정리, 빈 값 제외, 대소문자 무시 중복 제거) */
export function parseTags(text: string): string[] {
  const seen = new Set<string>();
  const tags: string[] = [];
  for (const raw of text.split(",")) {
    const tag = raw.trim().replace(/\s+/g, " ");
    if (!tag || seen.has(tag.toLowerCase())) continue;
    seen.add(tag.toLowerCase());
    tags.push(tag);
  }
  return tags;
}

/** 자산들에 붙은 태그 목록(필터 선택지, 가나다·알파벳 순) */
export function collectTags(assets: { tags?: string[] }[]): string[] {
  const byKey = new Map<string, string>();
  for (const asset of assets)
    for (const tag of asset.tags ?? [])
      if (!byKey.has(tag.toLowerCase())) byKey.set(tag.toLowerCase(), tag);
  return [...byKey.values()].sort((a, b) => a.localeCompare(b, "ko"));
}

/** 검색(호스트명·IP·라벨·태그·사용부서·자산번호 부분 일치, 대소문자 무시)·운영체제·위험 등급·IP 미입력·태그 필터 */
export function filterAssets<T extends FilterableAsset>(
  assets: T[],
  filters: AssetFilters,
  thresholds: { critical: number; warning: number },
): T[] {
  const q = filters.q?.toLowerCase();
  return assets.filter((asset) => {
    if (
      q &&
      ![
        asset.hostname,
        asset.ip_address ?? "",
        asset.label ?? "",
        asset.department ?? "",
        asset.asset_no ?? "",
        asset.computer_name ?? "",
        ...(asset.tags ?? []),
      ].some((value) => value.toLowerCase().includes(q))
    )
      return false;
    if (
      filters.tag &&
      !(asset.tags ?? []).some(
        (tag) => tag.toLowerCase() === filters.tag?.toLowerCase(),
      )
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
  if (filters.tag) params.set("tag", filters.tag);
  if (filters.schedule) params.set("schedule", filters.schedule);
  if (page > 1) params.set("page", String(page));
  const query = params.toString();
  return query ? `/assets?${query}` : "/assets";
}
