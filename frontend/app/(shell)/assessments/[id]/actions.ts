"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import {
  type DeleteCheck,
  deleteCheckSchema,
  deleteErrorMessage,
  deleteRunInputSchema,
} from "@/lib/assessments/run-delete";
import { WEB_BUCKET } from "@/lib/assessments/web";
import {
  type ConsultantReview,
  parseConsultantReview,
  REVIEW_NOT_REQUIRED_ERROR_CODE,
  reviewNoteSchema,
} from "@/lib/billing/model";
import { bulkResultSchema, summaryErrorMessage } from "@/lib/llm/model";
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

/** 저장소 폴더 안의 파일 경로(최대 10,000개). 실패하면 null. */
async function listFolder(
  supabase: Supabase,
  bucket: string,
  folder: string,
): Promise<string[] | null> {
  const paths: string[] = [];
  for (let offset = 0; offset < 10_000; offset += 1000) {
    const { data, error } = await supabase.storage
      .from(bucket)
      .list(folder, { limit: 1000, offset });
    if (error) return null;
    paths.push(...data.filter((f) => f.id).map((f) => `${folder}/${f.name}`));
    if (data.length < 1000) break;
  }
  return paths;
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

  // 입력 중인 웹 차수: 화면 캡처를 먼저 지운다(완료한 웹 차수의 캡처는 저장소 정책상 남는다)
  const { data: run, error: runError } = await supabase
    .from("assessment_runs")
    .select("tenant_id, status, kind")
    .eq("id", runId)
    .maybeSingle();
  if (runError || !run) {
    console.error("삭제할 차수 조회 실패", runError?.code);
    return { ok: false, message: deleteErrorMessage(undefined) };
  }
  if (run.kind === "web" && run.status === "parsing") {
    const shots = await listFolder(
      supabase,
      WEB_BUCKET,
      `${run.tenant_id}/${runId}`,
    );
    if (shots === null || !(await removeFiles(supabase, WEB_BUCKET, shots))) {
      console.error("웹 화면 캡처 삭제 실패");
      return { ok: false, message: deleteErrorMessage(undefined) };
    }
  }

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

export type SummaryRequestResult =
  { ok: true; message: string } | { ok: false; message: string };

/** 취약 항목 1건의 LLM 맞춤 조치 요약 생성·재생성 요청(소유자·작업자). 실제 생성은 워커가 한다. */
export async function requestRemediationSummary(
  runId: unknown,
  itemId: unknown,
): Promise<SummaryRequestResult> {
  const run = z.string().uuid().safeParse(runId);
  const item = z.string().uuid().safeParse(itemId);
  if (!run.success || !item.success)
    return { ok: false, message: summaryErrorMessage("42501") };
  const supabase = await operator();
  if (!supabase) return { ok: false, message: summaryErrorMessage("42501") };
  const { error } = await supabase.rpc("request_remediation_summary", {
    p_result_id: item.data,
  });
  if (error) {
    console.error("조치 요약 요청 실패", error.code);
    return { ok: false, message: summaryErrorMessage(error.code) };
  }
  revalidatePath(`/assessments/${run.data}/items`);
  return {
    ok: true,
    message: "조치 요약을 요청했습니다. 보통 1분 안에 만들어집니다.",
  };
}

/** 차수의 취약 항목 일괄 요청(소유자·작업자). regenerate=true 면 완료된 요약도 다시 만든다. */
export async function requestRunRemediationSummaries(
  runId: unknown,
  regenerate: unknown,
): Promise<SummaryRequestResult> {
  const run = z.string().uuid().safeParse(runId);
  if (!run.success) return { ok: false, message: summaryErrorMessage("42501") };
  const supabase = await operator();
  if (!supabase) return { ok: false, message: summaryErrorMessage("42501") };
  const { data, error } = await supabase.rpc(
    "request_run_remediation_summaries",
    { p_run_id: run.data, p_regenerate: regenerate === true },
  );
  if (error) {
    console.error("조치 요약 일괄 요청 실패", error.code);
    return { ok: false, message: summaryErrorMessage(error.code) };
  }
  const result = bulkResultSchema.safeParse(data);
  if (!result.success)
    return { ok: false, message: summaryErrorMessage(undefined) };
  revalidatePath(`/assessments/${run.data}/items`);
  const { queued, over_limit: over } = result.data;
  return {
    ok: true,
    message:
      queued === 0 && over === 0
        ? "새로 요청할 취약 항목이 없습니다(이미 만들었거나 대기 중)."
        : `${queued.toLocaleString("ko-KR")}건을 요청했습니다.` +
          (over > 0
            ? ` 하루 한도를 넘어 ${over.toLocaleString("ko-KR")}건은 요청하지 않았습니다.`
            : ""),
  };
}

export type ReviewActionState = {
  status: "idle" | "saved" | "error";
  message: string;
  review: ConsultantReview | null;
};

const REVIEW_FAILED =
  "리뷰 상태를 업데이트하지 못했습니다. 잠시 후 다시 시도해 주세요.";

/** 하이브리드 컨설턴트 최종 리뷰 완료(소유자·작업자). 이미 완료면 처음 기록을 그대로 돌려준다. */
export async function completeConsultantReview(
  _prev: ReviewActionState,
  formData: FormData,
): Promise<ReviewActionState> {
  const runId = z.string().uuid().safeParse(formData.get("runId"));
  const note = reviewNoteSchema.safeParse(formData.get("reviewNote") ?? "");
  if (!runId.success)
    return { status: "error", message: REVIEW_FAILED, review: null };
  if (!note.success)
    return {
      status: "error",
      message: note.error.issues[0]?.message ?? REVIEW_FAILED,
      review: null,
    };
  const supabase = await operator();
  if (!supabase)
    return {
      status: "error",
      message:
        "컨설턴트 리뷰 완료는 워크스페이스 소유자 또는 작업자만 할 수 있습니다.",
      review: null,
    };
  const { data, error } = await supabase.rpc("complete_consultant_review", {
    p_run_id: runId.data,
    p_review_note: note.data,
  });
  if (error) {
    console.error("컨설턴트 리뷰 완료 실패", error.code);
    return {
      status: "error",
      message:
        error.code === REVIEW_NOT_REQUIRED_ERROR_CODE
          ? "이 진단 차수는 컨설턴트 리뷰 대상이 아닙니다."
          : error.code === "42501"
            ? "컨설턴트 리뷰 완료는 워크스페이스 소유자 또는 작업자만 할 수 있습니다."
            : REVIEW_FAILED,
      review: null,
    };
  }
  revalidatePath(`/assessments/${runId.data}`);
  revalidatePath(`/assessments/${runId.data}/reports`);
  return {
    status: "saved",
    message:
      "컨설턴트 최종 리뷰를 완료했습니다. 이제 보고서를 생성할 수 있습니다.",
    review: parseConsultantReview(data),
  };
}
