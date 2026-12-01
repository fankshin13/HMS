"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { EVIDENCE_LIMITS } from "@/lib/remediation/evidence";
import { createClient, getAuthUserId } from "@/lib/supabase/server";

export type VoidState = { status: "idle" | "saved" | "error"; message: string };

const schema = z.object({
  evidenceId: z.string().uuid(),
  reason: z
    .string()
    .trim()
    .min(EVIDENCE_LIMITS.minVoidReason, "무효 사유를 5자 이상 입력해 주세요.")
    .max(
      EVIDENCE_LIMITS.maxVoidReason,
      "무효 사유는 500자 이하로 입력해 주세요.",
    ),
});

/** 증빙 무효 표시(올린 사람 또는 소유자). 파일과 기록은 지우지 않는다. */
export async function voidEvidence(
  _prev: VoidState,
  formData: FormData,
): Promise<VoidState> {
  const parsed = schema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await createClient();
  if (!(await getAuthUserId(supabase)))
    return { status: "error", message: "로그인이 필요합니다." };
  const { error } = await supabase.rpc("void_remediation_evidence", {
    p_evidence_id: parsed.data.evidenceId,
    p_reason: parsed.data.reason,
  });
  if (error) {
    if (error.code === "42501")
      return {
        status: "error",
        message: "올린 사람 또는 소유자만 무효 처리할 수 있습니다.",
      };
    if (error.code === "55000")
      return { status: "error", message: "이미 무효 처리된 증빙입니다." };
    if (error.code === "22023")
      return {
        status: "error",
        message: error.message || "입력값을 확인해 주세요.",
      };
    console.error("증빙 무효 처리 실패", error.code);
    return {
      status: "error",
      message: "처리하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/remediation");
  return { status: "saved", message: "무효 처리했습니다." };
}
