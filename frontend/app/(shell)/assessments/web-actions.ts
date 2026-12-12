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
