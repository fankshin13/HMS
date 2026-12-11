import { ArrowLeft, ExternalLink, ListChecks } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { ItemEvidence } from "@/components/assessment/item-evidence";
import { ItemFilterForm } from "@/components/assessment/item-filter-form";
import { ItemStatusBadge } from "@/components/assessment/item-status-badge";
import { RiskBadge } from "@/components/assessment/risk-badge";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import {
  ITEM_PAGE_SIZE,
  type SearchParams,
  itemsHref,
  parseItemFilters,
} from "@/lib/assessments/item-filters";
import {
  CATEGORY_LABELS,
  ITEM_STATUS_LABELS,
  RISK_LABELS,
} from "@/lib/assessments/labels";
import { formatScore, riskCategory } from "@/lib/assessments/risk";
import { overviewSchema } from "@/lib/bundles/bundles";
import { loadBundle } from "@/lib/bundles/server";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음 점검 항목" };

// 타입 추론을 위해 하나의 문자열 리터럴로 둔다
const ITEM_SELECT =
  "id, assessment_run_id, asset_id, item_code, auto_status, final_status, calculated_risk_score, stdout_snippet, raw_log_start_line, raw_log_end_line, assets(hostname:asset_display_name, confidentiality_score, integrity_score, availability_score), compliance_guidelines!inner(name, category, risk_level, good_condition, vulnerable_condition, remediation_guide)";

export default async function BundleItemsPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: SearchParams;
}) {
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 점검 항목을 볼 수 있습니다." />
    );
  const filters = parseItemFilters(await searchParams);
  const supabase = await createClient();
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();

  const [overviewRes, assetsRes] = await Promise.all([
    supabase.rpc("get_bundle_overview", { p_bundle_id: bundle.id }),
    supabase.rpc("bundle_assets", { p_bundle_id: bundle.id }),
  ]);
  if (overviewRes.error || assetsRes.error) {
    console.error(
      "묶음 점검 항목 조회 실패",
      overviewRes.error?.code ?? assetsRes.error?.code,
    );
    throw new Error("점검 항목을 불러오지 못했습니다");
  }
  const overview = overviewSchema.parse(overviewRes.data[0]);
  const thresholds = {
    critical: overview.critical_threshold,
    warning: overview.warning_threshold,
  };
  const assetOptions = assetsRes.data
    .map((a) => ({ id: a.asset_id, hostname: a.hostname }))
    .sort((a, b) => a.hostname.localeCompare(b.hostname));
  const runTitles = new Map(bundle.runs.map((r) => [r.id, r.title]));

  let query = supabase
    .rpc("bundle_results", { p_bundle_id: bundle.id }, { count: "exact" })
    .select(ITEM_SELECT);
  if (filters.asset) query = query.eq("asset_id", filters.asset);
  if (filters.status) query = query.eq("final_status", filters.status);
  if (filters.item) query = query.eq("item_code", filters.item);
  if (filters.category)
    query = query.eq("compliance_guidelines.category", filters.category);
  const from = (filters.page - 1) * ITEM_PAGE_SIZE;
  const {
    data: items,
    count,
    error,
  } = await query
    .order("calculated_risk_score", { ascending: false })
    .order("item_code")
    .order("asset_id")
    .range(from, from + ITEM_PAGE_SIZE - 1);
  if (error) {
    console.error("묶음 점검 항목 조회 실패", error.code);
    throw new Error("점검 항목을 불러오지 못했습니다");
  }

  const bundleHref = `/assessments/bundles/${bundle.id}`;
  const base = `${bundleHref}/items`;
  const total = count ?? 0;
  const pages = Math.max(1, Math.ceil(total / ITEM_PAGE_SIZE));
  const pageHref = (page: number) =>
    itemsHref(base, filters, { page: String(page) });
  const cards = [
    { label: "취약 항목", value: overview.vulnerable_count },
    {
      label: `긴급 (${thresholds.critical}점 이상)`,
      value: overview.critical_count,
    },
    {
      label: `경고 (${thresholds.warning}~${thresholds.critical}점 미만)`,
      value: overview.warning_count,
    },
    {
      label: `주의 (${thresholds.warning}점 미만)`,
      value: overview.caution_count,
    },
  ];

  return (
    <>
      <PageHeader
        title={`점검 항목 · ${bundle.title}`}
        description="묶은 진단 차수의 결과(서버마다 최신)를 위험 점수 순으로 보여 줍니다. 판정 변경은 결과를 가져온 진단 차수 화면에서 합니다."
        actions={
          <Link href={bundleHref} className={buttonStyles.secondary}>
            <ArrowLeft aria-hidden="true" className="size-4" />
            묶음으로
          </Link>
        }
      />
      <section
        aria-label="위험 요약"
        className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4"
      >
        {cards.map((card) => (
          <div
            key={card.label}
            className="flex flex-col gap-1 rounded-md border border-border bg-card p-3"
          >
            <span className="text-caption text-muted-foreground">
              {card.label}
            </span>
            <span className="text-h2">
              {card.value.toLocaleString("ko-KR")}
            </span>
          </div>
        ))}
        <p className="col-span-2 text-caption text-muted-foreground lg:col-span-4">
          최고 위험 점수 {formatScore(overview.max_risk_score)}점
        </p>
      </section>

      <section aria-labelledby="items-title" className="flex flex-col gap-4">
        <h2 id="items-title" className="sr-only">
          점검 항목 위험 점수
        </h2>
        <ItemFilterForm
          resetHref={base}
          filters={filters}
          assetOptions={assetOptions}
        />
        <p role="status" className="text-body text-muted-foreground">
          {total.toLocaleString("ko-KR")}건 중 {total === 0 ? 0 : from + 1}–
          {Math.min(from + ITEM_PAGE_SIZE, total)} · 위험 점수 높은 순
        </p>

        {items.length === 0 ? (
          <EmptyState
            icon={ListChecks}
            title="조건에 맞는 점검 항목이 없습니다"
            description="필터를 바꾸거나 초기화해 보세요."
            action={
              <Link href={base} className={buttonStyles.secondary}>
                필터 초기화
              </Link>
            }
          />
        ) : (
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
            {items.map((item) => {
              const guide = item.compliance_guidelines;
              const score = Number(item.calculated_risk_score);
              const asset = item.assets;
              const category = riskCategory(
                item.final_status,
                score,
                thresholds,
              );
              const runHref = `/assessments/${item.assessment_run_id}/items?asset=${item.asset_id}&item=${encodeURIComponent(item.item_code)}`;
              return (
                <li key={item.id}>
                  <details>
                    <summary className="grid min-h-11 cursor-pointer grid-cols-[4.5rem_1fr_auto] items-center gap-x-3 gap-y-1 px-3 py-2 sm:grid-cols-[4.5rem_1fr_9rem_8rem_6rem]">
                      <span className="font-mono text-caption">
                        {item.item_code}
                      </span>
                      <span className="min-w-0">
                        <span className="block font-medium">{guide.name}</span>
                        <span className="block text-caption text-muted-foreground">
                          {CATEGORY_LABELS[guide.category]} · 위험도{" "}
                          {RISK_LABELS[guide.risk_level]}
                          <span className="sm:hidden">
                            {" "}
                            · {asset?.hostname}
                          </span>
                        </span>
                        <span className="mt-1 block text-caption sm:hidden">
                          <RiskBadge category={category} score={score} />
                        </span>
                      </span>
                      <span className="hidden truncate text-body sm:block">
                        {asset?.hostname}
                      </span>
                      <span className="hidden text-body sm:block">
                        <RiskBadge category={category} score={score} />
                      </span>
                      <ItemStatusBadge status={item.final_status} />
                    </summary>
                    <div className="flex flex-col gap-3 border-t border-border bg-card px-3 py-3">
                      <p className="text-body">
                        자동 판정 {ITEM_STATUS_LABELS[item.auto_status]} → 최종
                        판정 {ITEM_STATUS_LABELS[item.final_status]}
                        <span className="block text-caption text-muted-foreground">
                          결과 출처:{" "}
                          {runTitles.get(item.assessment_run_id) ?? "진단 차수"}
                          {asset &&
                            ` · 자산 중요도 ${asset.confidentiality_score + asset.integrity_score + asset.availability_score} · 위험 점수 ${formatScore(score)}`}
                        </span>
                      </p>
                      <Link
                        href={runHref}
                        className={`${buttonStyles.secondary} self-start`}
                      >
                        <ExternalLink aria-hidden="true" className="size-4" />
                        진단 차수에서 보기·판정 변경
                      </Link>
                      <ItemEvidence
                        id={item.id}
                        snippet={item.stdout_snippet}
                        startLine={item.raw_log_start_line}
                        endLine={item.raw_log_end_line}
                        guide={guide}
                      />
                    </div>
                  </details>
                </li>
              );
            })}
          </ul>
        )}

        {pages > 1 && (
          <nav
            aria-label="페이지"
            className="flex items-center justify-between gap-2"
          >
            {filters.page > 1 ? (
              <Link
                href={pageHref(filters.page - 1)}
                className={buttonStyles.secondary}
              >
                이전
              </Link>
            ) : (
              <span />
            )}
            <span className="text-body text-muted-foreground">
              {filters.page} / {pages}
            </span>
            {filters.page < pages ? (
              <Link
                href={pageHref(filters.page + 1)}
                className={buttonStyles.secondary}
              >
                다음
              </Link>
            ) : (
              <span />
            )}
          </nav>
        )}
      </section>
    </>
  );
}
