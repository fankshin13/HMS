import { type NextRequest } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/assessments/api";
import { loadCompareContext } from "@/lib/compare/load";
import { compareCsv } from "@/lib/compare/model";
import { seoulCompactDate } from "@/lib/reports/download";
import { contentDisposition } from "@/lib/reports/reports";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { guardApi } from "@/lib/security/guard";

/** 진단 비교 결과 CSV(구성원). ?base=<기준 차수> 없으면 직전 완료 차수와 비교 */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success)
    return apiError(404, "not_found", "진단 차수를 찾을 수 없습니다.");
  const supabase = await createClient();
  if (!(await getAuthUserId(supabase)))
    return apiError(401, "unauthorized", "로그인이 필요합니다.");
  const base = z
    .string()
    .uuid()
    .safeParse(request.nextUrl.searchParams.get("base"));
  const context = await loadCompareContext(
    supabase,
    id.data,
    base.success ? base.data : undefined,
  );
  if (!context)
    return apiError(404, "not_found", "진단 차수를 찾을 수 없습니다.");
  if (!context.base || context.target.status !== "completed")
    return apiError(409, "not_comparable", "비교할 완료된 진단이 없습니다.");

  const { data, error } = await supabase.rpc("compare_assessment_runs", {
    p_base_run_id: context.base.id,
    p_target_run_id: context.target.id,
  });
  if (error) {
    console.error("진단 비교 내보내기 실패", error.code);
    return apiError(500, "export_failed", "비교 결과를 내려받지 못했습니다.");
  }
  return new Response(compareCsv(data), {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": contentDisposition(
        `진단비교_${seoulCompactDate()}.csv`,
      ),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
