"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import {
  type DeleteCheck,
  deleteCheckSchema,
  deleteErrorMessage,
  deleteRunInputSchema,
} from "@/lib/assessments/run-delete";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

async function operator() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer") return null;
  return supabase;
}

type Supabase = NonNullable<Awaited<ReturnType<typeof operator>>>;

async function loadCheck(
  supabase: Supabase,
  runId: string,
): Promise<{ ok: true; check: DeleteCheck } | { ok: false; message: string }> {
  const { data, error } = await supabase.rpc("get_run_delete_check", {
    p_run_id: runId,
  });
  if (error) return { ok: false, message: deleteErrorMessage(error.code) };
  const check = deleteCheckSchema.safeParse(data);
  if (!check.success)
    return { ok: false, message: deleteErrorMessage(undefined) };
  return { ok: true, check: check.data };
}

/** 삭제 전 확인: 지워질 판정 수와 삭제를 막는 이유. 소유자·작업자. */
export async function checkRunDelete(
  id: unknown,
): Promise<{ ok: true; check: DeleteCheck } | { ok: false; message: string }> {
  const runId = z.string().uuid().safeParse(id);
  if (!runId.success)
    return { ok: false, message: deleteErrorMessage("42501") };
  const supabase = await operator();
  if (!supabase) return { ok: false, message: deleteErrorMessage("42501") };
  return loadCheck(supabase, runId.data);
}

async function removeFiles(
  supabase: Supabase,
  bucket: string,
  paths: string[],
): Promise<boolean> {
  for (let start = 0; start < paths.length; start += 100) {
    const { error } = await supabase.storage
      .from(bucket)
      .remove(paths.slice(start, start + 100));
    if (error) return false;
  }
  return true;
}

/**
 * 진단 차수 삭제(삭제 표시). 원본 로그·보고서 파일을 먼저 지운 뒤 DB 함수가 차수를 숨기고
 * 조치 과제·묶음·일정을 다시 맞추며 삭제 이력을 남긴다.
 */
export async function deleteRun(
  input: unknown,
): Promise<{ ok: true } | { ok: false; message: string }> {
  const parsed = deleteRunInputSchema.safeParse(input);
  if (!parsed.success)
    return { ok: false, message: deleteErrorMessage("22023") };
  const supabase = await operator();
  if (!supabase) return { ok: false, message: deleteErrorMessage("42501") };
  const { runId, reason } = parsed.data;

  const checked = await loadCheck(supabase, runId);
  if (!checked.ok) return checked;
  if (checked.check.blocker)
    return {
      ok: false,
      message: deleteErrorMessage(undefined, checked.check.blocker),
    };

  const [logs, reports] = await Promise.all([
    supabase
      .from("diagnostic_logs")
      .select("storage_path")
      .eq("assessment_run_id", runId)
      .not("storage_path", "is", null),
    supabase
      .from("generated_reports")
      .select("storage_path")
      .eq("assessment_run_id", runId),
  ]);
  if (logs.error || reports.error) {
    console.error(
      "삭제할 파일 조회 실패",
      logs.error?.code ?? reports.error?.code,
    );
    return { ok: false, message: deleteErrorMessage(undefined) };
  }
  const logPaths = logs.data.flatMap((l) =>
    l.storage_path ? [l.storage_path] : [],
  );
  const reportPaths = reports.data.map((r) => r.storage_path);
  if (
    !(await removeFiles(supabase, "diagnostic-raw", logPaths)) ||
    !(await removeFiles(supabase, "reports", reportPaths))
  ) {
    console.error("진단 차수 파일 삭제 실패");
    return { ok: false, message: deleteErrorMessage(undefined) };
  }

  const { error } = await supabase.rpc("delete_assessment_run", {
    p_run_id: runId,
    p_reason: reason,
  });
  if (error) {
    console.error("진단 차수 삭제 실패", error.code);
    return {
      ok: false,
      message: deleteErrorMessage(error.code, error.details),
    };
  }
  revalidatePath("/assessments");
  revalidatePath("/dashboard");
  return { ok: true };
}
