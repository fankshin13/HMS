"use server";

import { revalidatePath } from "next/cache";
import {
  reportSettingsSchema,
  validateLogo,
} from "@/lib/report-settings/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type ReportSettingsState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const DENIED: ReportSettingsState = {
  status: "error",
  message: "보고서 표기 설정은 워크스페이스 소유자만 바꿀 수 있습니다.",
};

async function ownerContext() {
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  return membership?.role === "owner" ? { supabase, membership } : null;
}

function rpcError(code: string, fallback: string): ReportSettingsState {
  return {
    status: "error",
    message:
      code === "22023"
        ? "입력값이 허용 범위를 벗어났습니다."
        : code === "42501"
          ? DENIED.message
          : fallback,
  };
}

/** 회사명·보안등급 저장(소유자) */
export async function saveReportSettings(
  _prev: ReportSettingsState,
  formData: FormData,
): Promise<ReportSettingsState> {
  const parsed = reportSettingsSchema.safeParse({
    companyName: formData.get("companyName") ?? "",
    classification: formData.get("classification") ?? "",
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  const { error } = await ctx.supabase.rpc("save_report_settings", {
    p_tenant_id: ctx.membership.tenantId,
    p_company_name: parsed.data.companyName,
    p_classification: parsed.data.classification,
  });
  if (error) {
    console.error("보고서 표기 설정 저장 실패", error.code);
    return rpcError(error.code, "저장하지 못했습니다. 다시 시도해 주세요.");
  }
  revalidatePath("/settings/report");
  return {
    status: "saved",
    message: "저장했습니다. 다음에 만드는 보고서부터 반영됩니다.",
  };
}

/** 로고 올리기·지우기(소유자). intent=remove 면 삭제 */
export async function updateReportLogo(
  _prev: ReportSettingsState,
  formData: FormData,
): Promise<ReportSettingsState> {
  const remove = formData.get("intent") === "remove";
  let encoded: string | null = null;
  if (!remove) {
    const file = formData.get("logo");
    if (!(file instanceof File) || file.size === 0)
      return { status: "error", message: "로고 파일을 선택해 주세요." };
    const bytes = new Uint8Array(await file.arrayBuffer());
    const checked = validateLogo(bytes);
    if (!checked.ok) return { status: "error", message: checked.message };
    encoded = Buffer.from(bytes).toString("base64");
  }
  const ctx = await ownerContext();
  if (!ctx) return DENIED;
  // 로고 값을 빼면 삭제(DB 함수 규칙)
  const { error } = await ctx.supabase.rpc("set_report_logo", {
    p_tenant_id: ctx.membership.tenantId,
    ...(encoded ? { p_logo_base64: encoded } : {}),
  });
  if (error) {
    console.error("보고서 로고 저장 실패", error.code);
    return rpcError(
      error.code,
      "로고를 저장하지 못했습니다. 다시 시도해 주세요.",
    );
  }
  revalidatePath("/settings/report");
  return {
    status: "saved",
    message: remove
      ? "로고를 지웠습니다."
      : "로고를 저장했습니다. 다음에 만드는 보고서부터 반영됩니다.",
  };
}
