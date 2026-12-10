"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { bundleErrorMessage, saveBundleSchema } from "@/lib/bundles/bundles";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type BundleActionResult =
  { ok: true; id: string } | { ok: false; message: string };

async function operator() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer") return null;
  return { supabase, tenantId: membership.tenantId };
}

/** 진단 묶음 만들기(bundleId=null)·고치기. 소유자·작업자. */
export async function saveBundle(input: unknown): Promise<BundleActionResult> {
  const parsed = saveBundleSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      message: "묶음 이름, 기간, 진단 차수(1~500개)를 확인해 주세요.",
    };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: bundleErrorMessage("42501") };
  const { data, error } = await ctx.supabase.rpc("save_assessment_bundle", {
    p_tenant_id: ctx.tenantId,
    p_bundle_id: parsed.data.bundleId,
    p_title: parsed.data.title,
    p_period_start: parsed.data.periodStart,
    p_period_end: parsed.data.periodEnd,
    p_run_ids: parsed.data.runIds,
  });
  if (error || !data) {
    console.error("진단 묶음 저장 실패", error?.code);
    return {
      ok: false,
      message: bundleErrorMessage(error?.code, error?.message),
    };
  }
  revalidatePath("/assessments/bundles");
  return { ok: true, id: data };
}

/**
 * 진단 묶음 삭제. 저장소의 묶음 보고서 파일을 먼저 지운 뒤 묶음을 지운다
 * (묶음이 먼저 사라지면 파일 경로를 다시 찾을 수 없다). 진단 차수와 결과는 그대로 남는다.
 */
export async function deleteBundle(id: unknown): Promise<BundleActionResult> {
  const bundleId = z.string().uuid().safeParse(id);
  if (!bundleId.success)
    return { ok: false, message: bundleErrorMessage("P0002") };
  const ctx = await operator();
  if (!ctx) return { ok: false, message: bundleErrorMessage("42501") };

  const { data: job, error: jobError } = await ctx.supabase
    .from("bundle_report_jobs")
    .select("status")
    .eq("bundle_id", bundleId.data)
    .maybeSingle();
  if (jobError) {
    console.error("묶음 보고서 상태 조회 실패", jobError.code);
    return { ok: false, message: bundleErrorMessage(undefined) };
  }
  if (job?.status === "queued" || job?.status === "rendering")
    return { ok: false, message: bundleErrorMessage("55000") };

  const folder = `${ctx.tenantId}/bundles/${bundleId.data}`;
  const { data: files, error: listError } = await ctx.supabase.storage
    .from("reports")
    .list(folder, { limit: 100 });
  if (listError) {
    console.error("묶음 보고서 파일 조회 실패");
    return { ok: false, message: bundleErrorMessage(undefined) };
  }
  if (files.length > 0) {
    const { error: removeError } = await ctx.supabase.storage
      .from("reports")
      .remove(files.map((f) => `${folder}/${f.name}`));
    if (removeError) {
      console.error("묶음 보고서 파일 삭제 실패");
      return { ok: false, message: bundleErrorMessage(undefined) };
    }
  }

  const { error } = await ctx.supabase.rpc("delete_assessment_bundle", {
    p_bundle_id: bundleId.data,
  });
  if (error) {
    console.error("진단 묶음 삭제 실패", error.code);
    return {
      ok: false,
      message: bundleErrorMessage(error.code, error.message),
    };
  }
  revalidatePath("/assessments/bundles");
  return { ok: true, id: bundleId.data };
}
