"use server";

import { revalidatePath } from "next/cache";
import {
  type MergeResult,
  mergeErrorMessage,
  mergeRequestSchema,
  mergeResultSchema,
} from "@/lib/assets/merge";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type MergeActionResult =
  { ok: true; result: MergeResult } | { ok: false; message: string };

/** 두 자산을 미리보기(apply=false)하거나 합친다(apply=true). 소유자만. */
export async function mergeAssets(
  input: unknown,
  apply: boolean,
): Promise<MergeActionResult> {
  const parsed = mergeRequestSchema.safeParse(input);
  if (!parsed.success)
    return { ok: false, message: "서로 다른 두 자산을 골라 주세요." };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner")
    return { ok: false, message: mergeErrorMessage("42501") };
  const { data, error } = await supabase.rpc("merge_assets", {
    p_tenant_id: membership.tenantId,
    p_source_id: parsed.data.sourceId,
    p_target_id: parsed.data.targetId,
    p_apply: apply,
  });
  if (error) {
    console.error("자산 합치기 실패", error.code);
    return { ok: false, message: mergeErrorMessage(error.code) };
  }
  const result = mergeResultSchema.safeParse(data);
  if (!result.success) {
    console.error("자산 합치기 결과 형식 오류");
    return { ok: false, message: "처리 결과를 읽지 못했습니다." };
  }
  if (apply) {
    revalidatePath("/assets");
    revalidatePath("/remediation");
    revalidatePath("/dashboard");
  }
  return { ok: true, result: result.data };
}
