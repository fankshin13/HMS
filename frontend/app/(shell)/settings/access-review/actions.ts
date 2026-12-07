"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { decideSchema } from "@/lib/access-review/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type ReviewState = {
  status: "idle" | "saved" | "error";
  message: string;
};

function failure(code: string | undefined, message: string): ReviewState {
  if (code === "22023" || code === "55000" || code === "42501")
    return { status: "error", message: message || "처리할 수 없습니다." };
  console.error("권한 검토 처리 실패", code);
  return {
    status: "error",
    message: "처리하지 못했습니다. 다시 시도해 주세요.",
  };
}

async function ownerContext() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  return membership?.role === "owner" ? { supabase, membership } : null;
}

const DENIED: ReviewState = {
  status: "error",
  message: "권한 검토는 워크스페이스 소유자만 할 수 있습니다.",
};

/** 현재 분기 검토 시작(이미 있으면 새 계정만 반영) */
export async function startReview(): Promise<ReviewState> {
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const { error } = await ctx.supabase.rpc("start_access_review", {
    p_tenant_id: ctx.membership.tenantId,
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/settings/access-review");
  return { status: "saved", message: "검토 대상 계정을 반영했습니다." };
}

/** 계정 판정 */
export async function decideItem(
  _prev: ReviewState,
  formData: FormData,
): Promise<ReviewState> {
  const parsed = decideSchema.safeParse({
    itemId: formData.get("itemId"),
    decision: formData.get("decision"),
    newRole: formData.get("newRole") ?? "",
    reason: formData.get("reason") ?? "",
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const v = parsed.data;
  const { error } = await ctx.supabase.rpc("decide_access_review_item", {
    p_item_id: v.itemId,
    p_decision: v.decision,
    ...(v.decision === "change_role" && v.newRole
      ? { p_new_role: v.newRole }
      : {}),
    ...(v.reason ? { p_reason: v.reason } : {}),
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/settings/access-review");
  revalidatePath("/settings/accounts");
  return { status: "saved", message: "판정했습니다." };
}

const completeSchema = z.object({
  reviewId: z.string().uuid(),
  note: z.string().trim().max(1000, "의견은 1000자 이하로 입력해 주세요."),
});

/** 검토 완료 */
export async function completeReview(
  _prev: ReviewState,
  formData: FormData,
): Promise<ReviewState> {
  const parsed = completeSchema.safeParse({
    reviewId: formData.get("reviewId"),
    note: formData.get("note") ?? "",
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const { error } = await ctx.supabase.rpc("complete_access_review", {
    p_review_id: parsed.data.reviewId,
    ...(parsed.data.note ? { p_note: parsed.data.note } : {}),
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/settings/access-review");
  return { status: "saved", message: "검토를 완료했습니다." };
}
