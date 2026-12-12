/**
 * 읽은 도구 결과를 이 차수의 대상 URL·점검 항목별로 묶어 DB 함수(import_web_tool_findings)에 보낼 형태로 만든다.
 * 대상 URL 은 '가장 길게 겹치는 앞부분'으로 고른다(www.example.com/admin 이 www.example.com 보다 우선).
 */
import { normalizeWebUrl } from "../web";
import { mapIssue } from "./map";
import { TOOL_LABELS, type Severity, type ToolReport } from "./parse";

export type ImportTarget = { assetId: string; url: string };

export type ImportItem = {
  asset_id: string;
  item_code: string;
  uris: string[];
  parameters: string[];
  issues: string[];
};

export type ImportStats = {
  total: number;
  mapped: number;
  unmapped: number;
  out_of_scope: number;
  filtered: number;
};

export type ImportPlan = {
  items: ImportItem[];
  stats: ImportStats;
  /** 대응 항목이 없는 이슈 이름과 건수(많은 순) */
  unmappedNames: { name: string; count: number }[];
  /** 대상 URL 에 없는 호스트와 건수(많은 순) */
  outOfScopeHosts: { host: string; count: number }[];
};

const SEVERITY_LABELS: Record<Severity, string> = {
  high: "높음",
  medium: "보통",
  low: "낮음",
  info: "참고",
  false_positive: "오탐",
};

export const IMPORT_LIMITS = {
  urisPerItem: 20,
  uriLength: 500,
  parametersPerItem: 50,
  parameterLength: 100,
  issuesPerItem: 30,
  issueLength: 300,
  /** 서버로 보내는 크기(서버 액션 한도 3MB 보다 작게) */
  maxPayloadBytes: 2_500_000,
} as const;

function clip(text: string, max: number): string {
  const one = text.replace(/[\r\n\t]+/g, " ").trim();
  return one.length > max ? `${one.slice(0, max - 1)}…` : one;
}

function pushUnique(list: string[], value: string, max: number) {
  if (value && !list.includes(value) && list.length < max) list.push(value);
}

function countSorted(map: Map<string, number>) {
  return [...map.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

export function matchTarget(
  url: string,
  targets: readonly ImportTarget[],
): ImportTarget | null {
  const normalized = normalizeWebUrl(url);
  if (!normalized) return null;
  let best: ImportTarget | null = null;
  for (const t of targets) {
    const hit = normalized === t.url || normalized.startsWith(`${t.url}/`);
    if (hit && (!best || t.url.length > best.url.length)) best = t;
  }
  return best;
}

function hostOf(url: string): string {
  const normalized = normalizeWebUrl(url);
  return (normalized ?? url).split("/")[0] ?? url;
}

export function buildImportPlan(
  report: ToolReport,
  targets: readonly ImportTarget[],
  options: { includeInfo: boolean },
): ImportPlan {
  const label = TOOL_LABELS[report.tool];
  const byKey = new Map<string, ImportItem & { more: Set<string> }>();
  const unmapped = new Map<string, number>();
  const outside = new Map<string, number>();
  const stats: ImportStats = {
    total: report.issues.length,
    mapped: 0,
    unmapped: 0,
    out_of_scope: 0,
    filtered: 0,
  };

  for (const issue of report.issues) {
    if (
      issue.severity === "false_positive" ||
      (issue.severity === "info" && !options.includeInfo)
    ) {
      stats.filtered += 1;
      continue;
    }
    const target = matchTarget(issue.url, targets);
    if (!target) {
      stats.out_of_scope += 1;
      const host = hostOf(issue.url) || "(주소 없음)";
      outside.set(host, (outside.get(host) ?? 0) + 1);
      continue;
    }
    const code = mapIssue(issue);
    const name = issue.name || `이슈 ${issue.typeId}`;
    if (!code) {
      stats.unmapped += 1;
      unmapped.set(name, (unmapped.get(name) ?? 0) + 1);
      continue;
    }
    stats.mapped += 1;
    const key = `${target.assetId}|${code}`;
    let item = byKey.get(key);
    if (!item) {
      item = {
        asset_id: target.assetId,
        item_code: code,
        uris: [],
        parameters: [],
        issues: [],
        more: new Set<string>(),
      };
      byKey.set(key, item);
    }
    const uri = clip(issue.url, IMPORT_LIMITS.uriLength);
    if (
      !item.uris.includes(uri) &&
      item.uris.length >= IMPORT_LIMITS.urisPerItem
    )
      item.more.add(uri);
    pushUnique(item.uris, uri, IMPORT_LIMITS.urisPerItem);
    pushUnique(
      item.parameters,
      clip(issue.parameter, IMPORT_LIMITS.parameterLength),
      IMPORT_LIMITS.parametersPerItem,
    );
    pushUnique(
      item.issues,
      clip(
        `${label}: ${name} (위험도 ${SEVERITY_LABELS[issue.severity]}·신뢰도 ${issue.confidence})`,
        IMPORT_LIMITS.issueLength,
      ),
      IMPORT_LIMITS.issuesPerItem,
    );
  }

  const items = [...byKey.values()]
    .sort(
      (a, b) =>
        a.asset_id.localeCompare(b.asset_id) ||
        a.item_code.localeCompare(b.item_code),
    )
    .map(({ more, ...item }) => ({
      ...item,
      uris:
        more.size > 0 ? [...item.uris, `(외 ${more.size}개 URL)`] : item.uris,
    }));

  return {
    items,
    stats,
    unmappedNames: countSorted(unmapped).map(({ key, count }) => ({
      name: key,
      count,
    })),
    outOfScopeHosts: countSorted(outside).map(({ key, count }) => ({
      host: key,
      count,
    })),
  };
}
