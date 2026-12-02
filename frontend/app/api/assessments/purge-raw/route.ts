import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/assessments/api";
import { PURGE_FAILURE_MESSAGES, purgeRawLogs } from "@/lib/assessments/purge";
import { MAX_BULK_PURGE } from "@/lib/assessments/purge-limits";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

const bodySchema = z.object({
  confirm_purge: z.literal(true),
  run_ids: z.array(z.string().uuid()).min(1).max(MAX_BULK_PURGE),
});

/**
 * 여러 진단 차수의 원본 로그 일괄 파기 (owner·operator). 차수별로 처리하고 결과를 각각 돌려준다.
 * 판정 결과와 보고서는 남는다.
 */
export async function POST(request: NextRequest) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return apiError(401, "unauthorized", "로그인이 필요합니다.");
  const membership = await getMembership(supabase, userId);
  if (!membership || membership.role === "viewer")
    return apiError(
      403,
      "forbidden",
      "원본 파기는 워크스페이스 소유자 또는 작업자만 할 수 있습니다.",
    );

  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return apiError(400, "bad_request", "요청 본문을 읽을 수 없습니다.");
  }
  const body = bodySchema.safeParse(raw);
  if (!body.success)
    return apiError(
      422,
      "invalid_request",
      `파기 확인과 진단 차수(1~${MAX_BULK_PURGE}건) 선택이 필요합니다.`,
    );

  const results = [];
  for (const runId of new Set(body.data.run_ids)) {
    const outcome = await purgeRawLogs(supabase, runId);
    results.push(
      outcome.ok
        ? { run_id: runId, ok: true, purged_log_count: outcome.purgedLogCount }
        : {
            run_id: runId,
            ok: false,
            code: outcome.code,
            message: PURGE_FAILURE_MESSAGES[outcome.code],
          },
    );
  }
  return NextResponse.json({
    purged: results.filter((r) => r.ok).length,
    failed: results.filter((r) => !r.ok).length,
    results,
  });
}
