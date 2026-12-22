"use server";

import { revalidatePath } from "next/cache";
import { llmSettingsSchema } from "@/lib/llm/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type LlmSettingsState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const DENIED: LlmSettingsState = {
  status: "error",
  message: "LLM 연동 설정은 워크스페이스 소유자만 바꿀 수 있습니다.",
};

/** 연동 방식·모델·증적 전송·하루 한도 저장(소유자). 키는 여기서 다루지 않는다(워커 환경 변수). */
export async function saveLlmSettings(
  _prev: LlmSettingsState,
  formData: FormData,
): Promise<LlmSettingsState> {
  const parsed = llmSettingsSchema.safeParse({
    mode: formData.get("mode"),
    commercialModel: formData.get("commercialModel"),
    isolatedEndpoint: formData.get("isolatedEndpoint") ?? "",
    isolatedModel: formData.get("isolatedModel") ?? "",
    sendEvidence: formData.get("sendEvidence") === "on",
    dailyLimit: formData.get("dailyLimit"),
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner") return DENIED;
  const v = parsed.data;
  const { error } = await supabase.rpc("save_llm_settings", {
    p_tenant_id: membership.tenantId,
    p_mode: v.mode,
    p_commercial_model: v.commercialModel,
    p_isolated_endpoint: v.isolatedEndpoint,
    p_isolated_model: v.isolatedModel,
    p_send_evidence: v.sendEvidence,
    p_daily_limit: v.dailyLimit,
  });
  if (error) {
    console.error("LLM 연동 설정 저장 실패", error.code);
    return error.code === "42501"
      ? DENIED
      : {
          status: "error",
          message:
            error.code === "22023"
              ? "입력값이 허용 범위를 벗어났습니다."
              : "저장하지 못했습니다. 다시 시도해 주세요.",
        };
  }
  revalidatePath("/settings/llm");
  return {
    status: "saved",
    message:
      v.mode === "disabled"
        ? "저장했습니다. LLM 연동을 껐고, 대기 중인 요청은 취소했습니다."
        : "저장했습니다. 점검 항목 화면에서 조치 요약을 요청할 수 있습니다.",
  };
}
