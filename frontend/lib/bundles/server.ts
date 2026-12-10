import "server-only";

import { formatSeoulDateTime } from "@/lib/format";
import type { createClient } from "@/lib/supabase/server";
import { type BundleRunOption, MAX_BUNDLE_RUNS, seoulRange } from "./bundles";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/** 기간(서울 날짜) 안에 등록되고 분석이 끝난 진단 차수. 등록 순서대로. */
export async function loadPeriodRuns(
  supabase: Supabase,
  tenantId: string,
  start: string,
  end: string,
): Promise<BundleRunOption[]> {
  const [from, to] = seoulRange(start, end);
  const { data, error } = await supabase
    .from("assessment_runs")
    .select("id, title, created_at, total_assets, vulnerable_items_count")
    .eq("tenant_id", tenantId)
    .eq("status", "completed")
    .gte("created_at", from)
    .lt("created_at", to)
    .order("created_at", { ascending: true })
    .limit(MAX_BUNDLE_RUNS);
  if (error) {
    console.error("기간 내 진단 차수 조회 실패", error.code);
    throw new Error("진단 차수를 불러오지 못했습니다");
  }
  return data.map((r) => ({
    id: r.id,
    title: r.title,
    createdLabel: formatSeoulDateTime(r.created_at),
    totalAssets: r.total_assets,
    vulnerable: r.vulnerable_items_count,
  }));
}

/** 진단 묶음 한 개와 구성 차수(등록 순). 보이지 않으면 null. */
export async function loadBundle(supabase: Supabase, id: string) {
  const [bundle, runs] = await Promise.all([
    supabase
      .from("assessment_bundles")
      .select("id, tenant_id, title, period_start, period_end, updated_at")
      .eq("id", id)
      .maybeSingle(),
    supabase
      .from("assessment_bundle_runs")
      .select(
        "run_id, assessment_runs(id, title, status, created_at, total_assets, vulnerable_items_count)",
      )
      .eq("bundle_id", id),
  ]);
  if (bundle.error || runs.error) {
    console.error(
      "진단 묶음 조회 실패",
      bundle.error?.code ?? runs.error?.code,
    );
    throw new Error("진단 묶음을 불러오지 못했습니다");
  }
  if (!bundle.data) return null;
  const members = runs.data
    .flatMap((r) => (r.assessment_runs ? [r.assessment_runs] : []))
    .sort((a, b) => a.created_at.localeCompare(b.created_at));
  return {
    ...bundle.data,
    runIds: runs.data.map((r) => r.run_id),
    runs: members,
  };
}
