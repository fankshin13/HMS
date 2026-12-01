import "server-only";
import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/**
 * 비교 기준 후보: 같은 워크스페이스의 다른 완료 차수(최신순 50개)와 기본 기준.
 * 기본 기준은 보고서와 같은 규칙(DB default_compare_base): 이 차수보다 먼저 등록된 완료 차수 중
 * 같은 서버를 하나 이상 진단한 가장 최근 차수. 없으면 바로 앞 완료 차수.
 */
export async function loadCompareContext(
  supabase: Supabase,
  runId: string,
  baseParam?: string,
) {
  const { data: target, error } = await supabase
    .from("assessment_runs")
    .select("id, tenant_id, title, status, created_at")
    .eq("id", runId)
    .maybeSingle();
  if (error) throw new Error(`진단 차수 조회 실패 ${error.code}`);
  if (!target) return null;
  const { data: candidates, error: listError } = await supabase
    .from("assessment_runs")
    .select("id, title, created_at, total_assets")
    .eq("tenant_id", target.tenant_id)
    .eq("status", "completed")
    .neq("id", runId)
    .order("created_at", { ascending: false })
    .limit(50);
  if (listError) throw new Error(`비교 후보 조회 실패 ${listError.code}`);
  const { data: defaultId, error: baseError } = await supabase.rpc(
    "default_compare_base",
    { p_run_id: runId },
  );
  if (baseError) throw new Error(`비교 기준 조회 실패 ${baseError.code}`);
  const fallback =
    candidates.find((c) => c.id === defaultId) ??
    candidates.find((c) => c.created_at < target.created_at) ??
    null;
  const base =
    (baseParam && candidates.find((c) => c.id === baseParam)) || fallback;
  return { target, candidates, base };
}
