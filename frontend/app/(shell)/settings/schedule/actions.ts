"use server";

import { revalidatePath } from "next/cache";
import { schedulePolicySchema } from "@/lib/schedule/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type SchedulePolicyState = {
  status: "idle" | "saved" | "error";
  message: string;
};

/** 진단 주기 정책 저장(소유자) */
export async function saveSchedulePolicy(
  _prev: SchedulePolicyState,
  formData: FormData,
): Promise<SchedulePolicyState> {
  const parsed = schedulePolicySchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner")
    return {
      status: "error",
      message: "진단 주기는 워크스페이스 소유자만 바꿀 수 있습니다.",
    };
  const v = parsed.data;
  const { error } = await supabase.rpc("save_schedule_policy", {
    p_tenant_id: membership.tenantId,
    p_high_min_importance: v.highMinImportance,
    p_low_max_importance: v.lowMaxImportance,
    p_high_months: v.highMonths,
    p_medium_months: v.mediumMonths,
    p_low_months: v.lowMonths,
  });
  if (error) {
    if (error.code === "22023")
      return {
        status: "error",
        message: error.message || "입력값을 확인해 주세요.",
      };
    console.error("진단 주기 저장 실패", error.code);
    return {
      status: "error",
      message: "저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/", "layout");
  return {
    status: "saved",
    message:
      "저장했습니다. 서버별 다음 진단 예정일이 새 주기로 바로 계산됩니다.",
  };
}
