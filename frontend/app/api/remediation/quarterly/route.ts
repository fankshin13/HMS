import { type NextRequest, NextResponse } from "next/server";
import { apiError } from "@/lib/assessments/api";
import { requestSchema } from "@/lib/remediation/quarterly";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

/** 분기 조치 결과 보고서 생성 요청(소유자·작업자). 조판은 워커가 한다. */
export async function POST(request: NextRequest) {
  const blocked = guardApi(request, "quarterly", 20);
  if (blocked) return blocked;
  const body: unknown = await request.json().catch(() => null);
  const parsed = requestSchema.safeParse(body);
  if (!parsed.success)
    return apiError(400, "invalid_input", "분기를 골라 주세요.");
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return apiError(401, "unauthorized", "로그인이 필요합니다.");
  const membership = await getMembership(supabase, userId);
  if (!membership || membership.role === "viewer")
    return apiError(
      403,
      "forbidden",
      "조치 결과 보고서는 소유자 또는 작업자만 만들 수 있습니다.",
    );
  const { data, error } = await supabase.rpc("request_remediation_report", {
    p_tenant_id: membership.tenantId,
    p_period_start: parsed.data.periodStart,
  });
  if (error) {
    if (error.code === "22023")
      return apiError(
        400,
        "invalid_input",
        error.message || "분기를 확인해 주세요.",
      );
    if (error.code === "42501")
      return apiError(403, "forbidden", "권한이 없습니다.");
    console.error("조치 결과 보고서 요청 실패", error.code);
    return apiError(
      500,
      "request_failed",
      "요청하지 못했습니다. 다시 시도해 주세요.",
    );
  }
  return NextResponse.json({ result: data }, { status: 202 });
}
