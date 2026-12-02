import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/assessments/api";
import { PURGE_FAILURE_MESSAGES, purgeRawLogs } from "@/lib/assessments/purge";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

const bodySchema = z.object({ confirm_purge: z.literal(true) });
const STATUS = {
  not_found: 404,
  in_progress: 409,
  storage_failed: 502,
  failed: 500,
} as const;

/**
 * 원본 진단 로그 영구 파기 (owner·operator). 반복 호출해도 안전하다.
 * 보고서(24시간 보존)는 남겨 재다운로드할 수 있다.
 */
export async function POST(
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
    return apiError(404, "not_found", PURGE_FAILURE_MESSAGES.not_found);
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
  if (!bodySchema.safeParse(raw).success)
    return apiError(
      422,
      "confirmation_required",
      "confirm_purge 가 true 여야 합니다.",
    );

  const outcome = await purgeRawLogs(supabase, id.data);
  if (!outcome.ok)
    return apiError(
      STATUS[outcome.code],
      outcome.code,
      PURGE_FAILURE_MESSAGES[outcome.code],
    );
  return NextResponse.json({
    message: "Raw diagnostic logs successfully purged",
    purged_log_count: outcome.purgedLogCount,
    purged_at: outcome.purgedAt,
  });
}
