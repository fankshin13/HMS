import "server-only";
import { z } from "zod";
import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

export type PurgeOutcome =
  | { ok: true; purgedLogCount: number; purgedAt: string }
  | {
      ok: false;
      code: "not_found" | "in_progress" | "storage_failed" | "failed";
    };

const resultSchema = z.object({
  purged_log_count: z.number(),
  purged_at: z.string(),
});

/**
 * 진단 차수 하나의 원본 로그 영구 파기. 저장소 객체를 먼저 지운 뒤 DB 참조를 정리하고 감사 기록을 남긴다.
 * 판정 결과와 보고서는 남는다. 권한(owner·operator)과 진행 중 여부는 DB 함수가 다시 확인한다.
 */
export async function purgeRawLogs(
  supabase: Supabase,
  runId: string,
): Promise<PurgeOutcome> {
  const { data: run, error: runError } = await supabase
    .from("assessment_runs")
    .select("status")
    .eq("id", runId)
    .maybeSingle();
  if (runError) {
    console.error("진단 차수 조회 실패", runError.code);
    return { ok: false, code: "failed" };
  }
  if (!run) return { ok: false, code: "not_found" };
  if (
    run.status === "queued" ||
    run.status === "parsing" ||
    run.status === "scoring"
  )
    return { ok: false, code: "in_progress" };

  const { data: logs, error: logsError } = await supabase
    .from("diagnostic_logs")
    .select("storage_path")
    .eq("assessment_run_id", runId)
    .not("storage_path", "is", null);
  if (logsError) {
    console.error("원본 로그 조회 실패", logsError.code);
    return { ok: false, code: "failed" };
  }
  const paths = logs.flatMap((l) => (l.storage_path ? [l.storage_path] : []));
  for (let start = 0; start < paths.length; start += 100) {
    const { error } = await supabase.storage
      .from("diagnostic-raw")
      .remove(paths.slice(start, start + 100));
    if (error) {
      console.error("원본 로그 저장소 삭제 실패");
      return { ok: false, code: "storage_failed" };
    }
  }

  const { data, error } = await supabase.rpc("purge_raw_diagnostic_data", {
    p_run_id: runId,
    p_purge_reports: false,
  });
  if (error) {
    if (error.code === "42501") return { ok: false, code: "not_found" };
    if (error.code === "55000") return { ok: false, code: "in_progress" };
    console.error("원본 파기 기록 실패", error.code);
    return { ok: false, code: "failed" };
  }
  const result = resultSchema.safeParse(data);
  if (!result.success) return { ok: false, code: "failed" };
  return {
    ok: true,
    purgedLogCount: result.data.purged_log_count,
    purgedAt: result.data.purged_at,
  };
}

export const PURGE_FAILURE_MESSAGES: Record<
  Exclude<PurgeOutcome, { ok: true }>["code"],
  string
> = {
  not_found: "진단 차수를 찾을 수 없거나 권한이 없습니다.",
  in_progress:
    "분석이 진행 중이라 파기할 수 없습니다. 분석이 끝난 뒤 다시 시도해 주세요.",
  storage_failed:
    "저장소에서 원본 로그를 삭제하지 못했습니다. 다시 시도해 주세요.",
  failed: "원본 로그를 파기하지 못했습니다.",
};
