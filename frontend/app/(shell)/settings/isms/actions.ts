"use server";

import { revalidatePath } from "next/cache";
import { saveMappingSchema } from "@/lib/isms/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type IsmsMappingState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const DENIED: IsmsMappingState = {
  status: "error",
  message: "ISMS-P 대응표는 워크스페이스 소유자만 바꿀 수 있습니다.",
};

/** 진단 항목 하나의 통제항목 대응 저장 또는 기본으로 되돌리기(소유자) */
export async function saveIsmsMapping(
  _prev: IsmsMappingState,
  formData: FormData,
): Promise<IsmsMappingState> {
  const mode = formData.get("mode") === "reset" ? "reset" : "save";
  const parsed = saveMappingSchema.safeParse(
    mode === "reset"
      ? { mode, itemCode: formData.get("itemCode") }
      : {
          mode,
          itemCode: formData.get("itemCode"),
          controls: formData.getAll("controls").map(String),
        },
  );
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner") return DENIED;

  const { error } = await supabase.rpc("set_isms_mapping", {
    p_tenant_id: membership.tenantId,
    p_item_code: parsed.data.itemCode,
    p_control_codes: parsed.data.mode === "reset" ? [] : parsed.data.controls,
    p_reset: parsed.data.mode === "reset",
  });
  if (error) {
    console.error("ISMS-P 대응표 저장 실패", error.code);
    return error.code === "42501"
      ? DENIED
      : {
          status: "error",
          message:
            error.code === "22023"
              ? "통제항목 선택을 확인해 주세요(최대 5개)."
              : "저장하지 못했습니다. 잠시 후 다시 시도해 주세요.",
        };
  }
  revalidatePath("/settings/isms");
  return {
    status: "saved",
    message:
      parsed.data.mode === "reset"
        ? `${parsed.data.itemCode} 을(를) 기본 대응으로 되돌렸습니다.`
        : `${parsed.data.itemCode} 대응을 저장했습니다.`,
  };
}
