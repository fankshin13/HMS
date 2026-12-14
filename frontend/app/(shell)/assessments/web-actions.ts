"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import {
  WEB_BUCKET,
  createWebInputSchema,
  findingInputSchema,
  isImagePathFor,
  newUrlSchema,
  webErrorMessage,
} from "@/lib/assessments/web";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

type Failure = { ok: false; message: string };
type Done = { ok: true } | Failure;
type Valued<T> = { ok: true; value: T } | Failure;

const DENIED = webErrorMessage("42501");

/** 소유자·작업자만. 화면 표시와 별개로 DB 함수도 권한을 다시 확인한다. */
async function operator() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer") return null;
  return { supabase, tenantId: membership.tenantId };
}

type Ctx = NonNullable<Awaited<ReturnType<typeof operator>>>;

function fail(code: string | undefined, message?: string) {
  return { ok: false as const, message: webErrorMessage(code, message) };
}

async function upsertUrl(
  ctx: Ctx,
  input: z.infer<typeof newUrlSchema>,
): Promise<{ ok: true; id: string } | { ok: false; message: string }> {
  const { data, error } = await ctx.supabase.rpc("upsert_webapp_asset", {
    p_tenant_id: ctx.tenantId,
    p_url: input.url,
    p_ip: input.ip || undefined,
    p_service_name: input.serviceName || undefined,
  });
  if (error || !data) return fail(error?.code, error?.message);
  return { ok: true, id: data };
}

/** 웹 진단 차수 만들기: 새 URL 은 웹 자산으로 먼저 등록한 뒤 고른 URL 과 함께 차수를 만든다. */
export async function createWebAssessment(
  input: unknown,
): Promise<Valued<string>> {
  const parsed = createWebInputSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };

  const ids = new Set(parsed.data.assetIds);
  for (const url of parsed.data.newUrls) {
    const added = await upsertUrl(ctx, url);
    if (!added.ok)
      return {
        ok: false,
        message: `${url.url.slice(0, 80)}: ${added.message}`,
      };
    ids.add(added.id);
  }
  const { data, error } = await ctx.supabase.rpc("create_web_assessment", {
    p_tenant_id: ctx.tenantId,
    p_title: parsed.data.title,
    p_asset_ids: [...ids],
  });
  if (error || !data) {
    console.error("웹 진단 차수 생성 실패", error?.code);
    return fail(error?.code, error?.message);
  }
  revalidatePath("/assessments");
  revalidatePath("/assets");
  return { ok: true, value: data };
}

const targetSchema = z.object({
  runId: z.string().uuid(),
  assetId: z.string().uuid(),
  include: z.boolean(),
});

/** 입력 중인 차수의 대상 URL 추가·빼기 */
export async function setWebTarget(input: unknown): Promise<Done> {
  const parsed = targetSchema.safeParse(input);
  if (!parsed.success) return { ok: false, message: DENIED };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const { error } = await ctx.supabase.rpc("set_web_assessment_target", {
    p_run_id: parsed.data.runId,
    p_asset_id: parsed.data.assetId,
    p_include: parsed.data.include,
  });
  if (error) return fail(error.code, error.message);
  revalidatePath(`/assessments/${parsed.data.runId}/web`);
  return { ok: true };
}

const addUrlSchema = newUrlSchema.extend({ runId: z.string().uuid() });

/** 입력 중인 차수에 새 URL 추가(웹 자산 등록 + 대상 추가) */
export async function addWebUrl(input: unknown): Promise<Valued<string>> {
  const parsed = addUrlSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const added = await upsertUrl(ctx, parsed.data);
  if (!added.ok) return added;
  const { error } = await ctx.supabase.rpc("set_web_assessment_target", {
    p_run_id: parsed.data.runId,
    p_asset_id: added.id,
    p_include: true,
  });
  if (error) return fail(error.code, error.message);
  revalidatePath(`/assessments/${parsed.data.runId}/web`);
  return { ok: true, value: added.id };
}

/**
 * 판정·발견 내용 저장. 입력 중인 차수에서 빠진 화면 캡처는 저장소에서도 지운다(실패해도 저장은 유지).
 */
export async function saveWebFinding(input: unknown): Promise<Done> {
  const parsed = findingInputSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const f = parsed.data;

  const { data: result, error: lookupError } = await ctx.supabase
    .from("inspection_item_results")
    .select("assessment_run_id, assessment_runs!inner(tenant_id, status, kind)")
    .eq("id", f.resultId)
    .maybeSingle();
  if (lookupError) {
    console.error("웹 점검 항목 조회 실패", lookupError.code);
    return fail(undefined);
  }
  if (!result || result.assessment_runs.kind !== "web")
    return { ok: false, message: DENIED };
  const runId = result.assessment_run_id;
  const tenantId = result.assessment_runs.tenant_id;
  if (
    f.steps.some(
      (s) => s.image_path && !isImagePathFor(s.image_path, tenantId, runId),
    )
  )
    return fail("22023", "화면 캡처");

  const { data: before } = await ctx.supabase
    .from("web_finding_steps")
    .select("image_path")
    .eq("result_id", f.resultId);

  const { error } = await ctx.supabase.rpc("save_web_finding", {
    p_result_id: f.resultId,
    p_status: f.status,
    p_page_menu: f.pageMenu,
    p_uris: f.uris,
    p_parameters: f.parameters,
    p_summary: f.summary,
    p_remediation: f.remediation,
    p_note: f.note,
    p_steps: f.status === "vulnerable" ? f.steps : [],
  });
  if (error) {
    console.error("웹 점검 결과 저장 실패", error.code);
    return fail(error.code, error.message);
  }

  if (result.assessment_runs.status === "parsing") {
    const kept = new Set(
      f.status === "vulnerable" ? f.steps.map((s) => s.image_path) : [],
    );
    const removed = (before ?? []).flatMap((s) =>
      s.image_path && !kept.has(s.image_path) ? [s.image_path] : [],
    );
    if (removed.length > 0) {
      const { error: removeError } = await ctx.supabase.storage
        .from(WEB_BUCKET)
        .remove(removed);
      if (removeError) console.error("화면 캡처 정리 실패");
    }
  }
  revalidatePath(`/assessments/${runId}/web`);
  return { ok: true };
}

const recheckSchema = z.object({
  runId: z.string().uuid(),
  resultId: z.string().uuid(),
  status: z.enum(["good", "vulnerable"]).nullable(),
});

/** 이행점검(조치 후 재점검) 결과 */
export async function setWebRecheck(input: unknown): Promise<Done> {
  const parsed = recheckSchema.safeParse(input);
  if (!parsed.success) return { ok: false, message: DENIED };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const { error } = await ctx.supabase.rpc("set_web_recheck", {
    p_result_id: parsed.data.resultId,
    p_status: parsed.data.status,
  });
  if (error) return fail(error.code, error.message);
  revalidatePath(`/assessments/${parsed.data.runId}/web`);
  return { ok: true };
}

/** 점검 완료: 위험 점수 계산·조치 과제 생성 */
export async function completeWebAssessment(
  id: unknown,
): Promise<Valued<number>> {
  const runId = z.string().uuid().safeParse(id);
  if (!runId.success) return { ok: false, message: DENIED };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const { data, error } = await ctx.supabase.rpc("complete_web_assessment", {
    p_run_id: runId.data,
  });
  if (error) {
    console.error("웹 점검 완료 실패", error.code);
    return fail(error.code, error.message);
  }
  const vulnerable = z.object({ vulnerable_items: z.number() }).safeParse(data);
  revalidatePath("/assessments");
  revalidatePath(`/assessments/${runId.data}`);
  revalidatePath("/dashboard");
  revalidatePath("/remediation");
  return {
    ok: true,
    value: vulnerable.success ? vulnerable.data.vulnerable_items : 0,
  };
}

const importSchema = z.object({
  runId: z.string().uuid(),
  tool: z.enum(["burp", "zap"]),
  toolVersion: z.string().max(100),
  fileName: z.string().trim().min(1).max(255),
  fileSha256: z.string().regex(/^[0-9a-f]{64}$/),
  stats: z.object({
    total: z.number().int().min(0),
    mapped: z.number().int().min(0),
    unmapped: z.number().int().min(0),
    out_of_scope: z.number().int().min(0),
    filtered: z.number().int().min(0),
  }),
  items: z
    .array(
      z.object({
        asset_id: z.string().uuid(),
        item_code: z.string().regex(/^WA-\d{2}$/),
        uris: z.array(z.string().max(500)).max(21),
        parameters: z.array(z.string().max(100)).max(50),
        issues: z.array(z.string().min(1).max(300)).min(1).max(30),
      }),
    )
    .min(1)
    .max(4200),
});

/**
 * Burp Suite·ZAP 결과로 판정 초안 채우기. 파일은 브라우저에서 읽고 묶은 결과만 받는다.
 * 사람이 이미 판정한 항목은 DB 함수가 건드리지 않는다.
 */
export async function importWebToolFindings(
  input: unknown,
): Promise<Valued<{ drafted: number; skippedJudged: number }>> {
  const parsed = importSchema.safeParse(input);
  if (!parsed.success)
    return { ok: false, message: "가져올 결과 형식이 올바르지 않습니다." };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const f = parsed.data;
  const { data, error } = await ctx.supabase.rpc("import_web_tool_findings", {
    p_run_id: f.runId,
    p_tool: f.tool,
    p_tool_version: f.toolVersion,
    p_file_name: f.fileName,
    p_file_sha256: f.fileSha256,
    p_stats: f.stats,
    p_items: f.items,
  });
  if (error) {
    console.error("도구 결과 가져오기 실패", error.code);
    return fail(error.code, error.message);
  }
  const out = z
    .object({ drafted: z.number(), skipped_judged: z.number() })
    .safeParse(data);
  revalidatePath(`/assessments/${f.runId}/web`);
  return {
    ok: true,
    value: out.success
      ? { drafted: out.data.drafted, skippedJudged: out.data.skipped_judged }
      : { drafted: 0, skippedJudged: 0 },
  };
}

const scanRequestSchema = z
  .object({
    runId: z.string().uuid(),
    approvalDocNo: z
      .string()
      .trim()
      .min(1, "승인 문서 번호를 입력해 주세요.")
      .max(100, "승인 문서 번호는 100자 이하입니다.")
      .regex(/^[^\u0000-\u001f\u007f]*$/, "한 줄로 입력해 주세요."),
    approverName: z
      .string()
      .trim()
      .min(1, "승인자를 입력해 주세요.")
      .max(100, "승인자는 100자 이하입니다.")
      .regex(/^[^\u0000-\u001f\u007f]*$/, "한 줄로 입력해 주세요."),
    windowStart: z.string().datetime({ offset: true }),
    windowEnd: z.string().datetime({ offset: true }),
    mode: z.enum(["passive", "active"]).default("passive"),
    testEnvConfirmed: z.boolean().default(false),
  })
  .refine((v) => Date.parse(v.windowEnd) > Date.parse(v.windowStart), {
    message: "끝 시각은 시작 시각 뒤여야 합니다.",
  })
  .refine((v) => v.mode === "passive" || v.testEnvConfirmed, {
    message:
      "능동 스캔은 테스트 서버 대상이며 승인 문서에 능동 점검이 포함됨을 확인해 주세요.",
  });

const SCAN_STATE_MESSAGES: Record<string, string> = {
  "이미 대기": "이 차수에는 이미 대기 중이거나 실행 중인 스캔이 있습니다.",
  "대상 URL": "점검 대상 URL 이 없습니다.",
  완료: "점검을 완료한 차수는 스캔할 수 없습니다.",
  "운영 자산":
    "운영 자산이 포함되어 능동 스캔을 요청할 수 없습니다. 테스트 서버라면 소유자가 자산 목록에서 '테스트'로 지정해 주세요.",
};

/** 자동 관찰 스캔 요청: 서면 승인 문서 번호·승인자·허용 시간대를 남긴다. */
export async function requestWebScan(input: unknown): Promise<Done> {
  const parsed = scanRequestSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const f = parsed.data;
  const { error } = await ctx.supabase.rpc("request_web_scan", {
    p_run_id: f.runId,
    p_approval_doc_no: f.approvalDocNo,
    p_approver_name: f.approverName,
    p_window_start: f.windowStart,
    p_window_end: f.windowEnd,
    p_mode: f.mode,
    p_test_env_confirmed: f.testEnvConfirmed,
  });
  if (error) {
    console.error("스캔 요청 실패", error.code);
    if (error.code === "55000") {
      const hit = Object.entries(SCAN_STATE_MESSAGES).find(([key]) =>
        error.message.includes(key),
      );
      return { ok: false, message: hit?.[1] ?? webErrorMessage("55000") };
    }
    if (error.code === "22023")
      return {
        ok: false,
        message:
          f.mode === "active"
            ? "승인 문서 번호·승인자·허용 시간대와 테스트 서버 확인을 다시 봐 주세요(끝 시각은 지금 이후, 최대 31일)."
            : "승인 문서 번호·승인자·허용 시간대를 확인해 주세요(끝 시각은 지금 이후, 최대 31일).",
      };
    return fail(error.code, error.message);
  }
  revalidatePath(`/assessments/${f.runId}/web`);
  return { ok: true };
}

const cancelSchema = z.object({
  runId: z.string().uuid(),
  jobId: z.string().uuid(),
});

/** 대기·실행 중인 스캔 취소. 실행 중이면 실행기가 보낸 결과를 버린다. */
export async function cancelWebScan(input: unknown): Promise<Done> {
  const parsed = cancelSchema.safeParse(input);
  if (!parsed.success) return { ok: false, message: DENIED };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: DENIED };
  const { error } = await ctx.supabase.rpc("cancel_web_scan", {
    p_job_id: parsed.data.jobId,
  });
  if (error) {
    console.error("스캔 취소 실패", error.code);
    return error.code === "55000"
      ? { ok: false, message: "이미 끝난 스캔입니다. 화면을 새로 고쳐 주세요." }
      : fail(error.code, error.message);
  }
  revalidatePath(`/assessments/${parsed.data.runId}/web`);
  return { ok: true };
}
