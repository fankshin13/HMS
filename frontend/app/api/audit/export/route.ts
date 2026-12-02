import { type NextRequest } from "next/server";
import { apiError } from "@/lib/assessments/api";
import { auditRange, parseAuditFilters, toCsv } from "@/lib/audit/model";
import { recordAccess } from "@/lib/audit/record";
import { formatSeoulDateTime } from "@/lib/format";
import { contentDisposition } from "@/lib/reports/reports";
import { seoulCompactDate } from "@/lib/reports/download";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

const MAX_ROWS = 50_000;

/** 접속·작업 기록 CSV 내려받기(소유자). 내려받은 사실도 기록한다. ?period=7|30|90|365&category= */
export async function GET(request: NextRequest) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return apiError(401, "unauthorized", "로그인이 필요합니다.");
  const membership = await getMembership(supabase, userId);
  if (membership?.role !== "owner")
    return apiError(
      403,
      "forbidden",
      "접속·작업 기록은 워크스페이스 소유자만 내려받을 수 있습니다.",
    );

  const filters = parseAuditFilters(
    Object.fromEntries(request.nextUrl.searchParams),
  );
  const { from, to } = auditRange(filters);
  const { data, error } = await supabase.rpc("get_audit_trail", {
    p_tenant_id: membership.tenantId,
    p_from: from.toISOString(),
    p_to: to.toISOString(),
    p_category: filters.category,
    p_limit: MAX_ROWS,
    p_offset: 0,
  });
  if (error) {
    console.error("접속·작업 기록 내보내기 실패", error.code);
    return apiError(500, "export_failed", "기록을 내려받지 못했습니다.");
  }
  await recordAccess(supabase, request.headers, "audit_export", {
    tenantId: membership.tenantId,
    detail: `CSV ${data.length}건 (최근 ${filters.period}일${filters.category ? `, ${filters.category}` : ""})`,
  });
  const csv = toCsv(data, (iso) => formatSeoulDateTime(iso));
  return new Response(csv, {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": contentDisposition(
        `접속작업기록_${seoulCompactDate()}.csv`,
      ),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
