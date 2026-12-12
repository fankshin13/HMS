import "server-only";

import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/** 웹 차수의 점검 대상 URL(항목 WA-01 기준으로 한 줄씩). 결과 파일이 없으니 판정 결과에서 고른다. */
export async function webRunAssets(
  supabase: Supabase,
  runId: string,
): Promise<{ id: string; hostname: string }[]> {
  const { data, error } = await supabase
    .from("inspection_item_results")
    .select("asset_id, assets(hostname:asset_display_name)")
    .eq("assessment_run_id", runId)
    .eq("item_code", "WA-01")
    .limit(500);
  if (error) {
    console.error("웹 점검 대상 조회 실패", error.code);
    throw new Error("점검 대상을 불러오지 못했습니다");
  }
  return data
    .map((r) => ({ id: r.asset_id, hostname: r.assets?.hostname ?? "" }))
    .sort((a, b) => a.hostname.localeCompare(b.hostname));
}
