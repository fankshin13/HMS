"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { parseTags } from "@/lib/assets/filters";
import { assetScheduleSchema } from "@/lib/schedule/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type ImportanceState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const score = z.coerce.number().int().min(1).max(3);
const schema = z.object({
  assetId: z.string().uuid(),
  confidentiality: score,
  integrity: score,
  availability: score,
});

/** 자산 중요도(C·I·A) 변경. DB 함수가 권한을 확인하고 위험 점수를 다시 계산한다. */
export async function updateImportance(
  _prev: ImportanceState,
  formData: FormData,
): Promise<ImportanceState> {
  const parsed = schema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: "기밀성·무결성·가용성은 1~3점이어야 합니다.",
    };

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer")
    return {
      status: "error",
      message: "자산 중요도는 소유자 또는 작업자만 바꿀 수 있습니다.",
    };

  const { data, error } = await supabase.rpc("update_asset_importance", {
    p_asset_id: parsed.data.assetId,
    p_confidentiality: parsed.data.confidentiality,
    p_integrity: parsed.data.integrity,
    p_availability: parsed.data.availability,
  });
  if (error) {
    if (error.code === "42501")
      return {
        status: "error",
        message: "자산을 찾을 수 없거나 권한이 없습니다.",
      };
    console.error("자산 중요도 변경 실패", error.code);
    return {
      status: "error",
      message: "중요도를 저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  const count = z.object({ recalculated_items: z.number() }).safeParse(data);
  revalidatePath("/assets");
  revalidatePath("/dashboard");
  return {
    status: "saved",
    message: `저장했습니다. 판정 결과 ${count.success ? count.data.recalculated_items : 0}건의 위험 점수를 다시 계산했습니다.`,
  };
}

export type IpState = { status: "idle" | "saved" | "error"; message: string };

const ipSchema = z.object({
  assetId: z.string().uuid(),
  ipAddress: z.string().trim().max(45, "IP 주소가 너무 깁니다."),
});

/** 자산 IP 직접 입력(업로드 시 IP 는 가명 처리되므로). 빈 값이면 지운다. 형식 검증은 DB 함수가 한다. */
export async function updateAssetIp(
  _prev: IpState,
  formData: FormData,
): Promise<IpState> {
  const parsed = ipSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer")
    return {
      status: "error",
      message: "자산 IP 는 소유자 또는 작업자만 바꿀 수 있습니다.",
    };

  const { error } = await supabase.rpc("update_asset_ip", {
    p_asset_id: parsed.data.assetId,
    p_ip_address: parsed.data.ipAddress,
  });
  if (error) {
    if (error.code === "22023")
      return {
        status: "error",
        message: "IPv4 또는 IPv6 단일 주소로 입력해 주세요. (예: 10.0.0.5)",
      };
    if (error.code === "42501")
      return {
        status: "error",
        message: "자산을 찾을 수 없거나 권한이 없습니다.",
      };
    console.error("자산 IP 변경 실패", error.code);
    return {
      status: "error",
      message: "IP 를 저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/assets");
  return {
    status: "saved",
    message: parsed.data.ipAddress
      ? "IP 를 저장했습니다."
      : "IP 를 지웠습니다.",
  };
}

export type LabelState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const labelSchema = z.object({
  assetId: z.string().uuid(),
  label: z.string().trim().max(100, "라벨은 100자 이하로 입력해 주세요."),
  tags: z
    .string()
    .max(1200, "태그가 너무 깁니다.")
    .transform(parseTags)
    .pipe(
      z
        .array(z.string().max(50, "태그는 각 50자 이하로 입력해 주세요."))
        .max(20, "태그는 20개까지 붙일 수 있습니다."),
    ),
});

/** 자산 라벨(사람이 읽는 이름 1개)·태그(쉼표 구분 여러 개). 빈 값이면 지운다. */
export async function updateAssetLabel(
  _prev: LabelState,
  formData: FormData,
): Promise<LabelState> {
  const parsed = labelSchema.safeParse({
    assetId: formData.get("assetId"),
    label: formData.get("label") ?? "",
    tags: formData.get("tags") ?? "",
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer")
    return {
      status: "error",
      message: "라벨·태그는 소유자 또는 작업자만 바꿀 수 있습니다.",
    };

  const { error } = await supabase.rpc("update_asset_label", {
    p_asset_id: parsed.data.assetId,
    p_label: parsed.data.label,
    p_tags: parsed.data.tags,
  });
  if (error) {
    if (error.code === "22023")
      return {
        status: "error",
        message: "라벨은 100자, 태그는 20개·각 50자 이하로 입력해 주세요.",
      };
    if (error.code === "42501")
      return {
        status: "error",
        message: "자산을 찾을 수 없거나 권한이 없습니다.",
      };
    console.error("자산 라벨 변경 실패", error.code);
    return {
      status: "error",
      message: "라벨·태그를 저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/assets");
  revalidatePath("/dashboard");
  return { status: "saved", message: "라벨·태그를 저장했습니다." };
}

export type ScheduleState = {
  status: "idle" | "saved" | "error";
  message: string;
};

/** 서버별 진단 주기 예외·일정 관리 제외(소유자). 빈 주기 = 중요도별 기본 주기 */
export async function updateAssetSchedule(
  _prev: ScheduleState,
  formData: FormData,
): Promise<ScheduleState> {
  const parsed = assetScheduleSchema.safeParse({
    assetId: formData.get("assetId"),
    interval: formData.get("interval") ?? "",
    excluded: formData.get("excluded") ?? undefined,
  });
  if (!parsed.success)
    return { status: "error", message: "주기는 1~24개월이어야 합니다." };
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (membership?.role !== "owner")
    return {
      status: "error",
      message: "진단 주기는 워크스페이스 소유자만 바꿀 수 있습니다.",
    };
  const v = parsed.data;
  const { error } = await supabase.rpc("set_asset_schedule", {
    p_asset_id: v.assetId,
    ...(v.interval === "" ? {} : { p_interval_months: v.interval }),
    p_excluded: v.excluded === "on",
  });
  if (error) {
    if (error.code === "42501")
      return { status: "error", message: "권한이 없습니다." };
    if (error.code === "22023")
      return {
        status: "error",
        message: error.message || "입력값을 확인해 주세요.",
      };
    console.error("진단 주기 예외 저장 실패", error.code);
    return {
      status: "error",
      message: "저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/assets");
  revalidatePath("/dashboard");
  return { status: "saved", message: "저장했습니다." };
}

export type EnvironmentState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const environmentSchema = z.object({
  assetId: z.string().uuid(),
  environment: z.enum(["production", "test"]),
});

/** 자산 운영/테스트 구분(소유자만). '테스트' 자산만 능동 스캔 대상이 된다. 변경 전·후는 DB 가 기록한다. */
export async function updateAssetEnvironment(
  _prev: EnvironmentState,
  formData: FormData,
): Promise<EnvironmentState> {
  const parsed = environmentSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return { status: "error", message: "운영 또는 테스트를 골라 주세요." };

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role !== "owner")
    return {
      status: "error",
      message: "운영/테스트 구분은 소유자만 바꿀 수 있습니다.",
    };

  const { error } = await supabase.rpc("set_asset_environment", {
    p_asset_id: parsed.data.assetId,
    p_environment: parsed.data.environment,
  });
  if (error) {
    if (error.code === "42501")
      return {
        status: "error",
        message: "자산을 찾을 수 없거나 권한이 없습니다.",
      };
    console.error("자산 환경 변경 실패", error.code);
    return {
      status: "error",
      message: "저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/assets");
  revalidatePath("/assessments", "layout");
  return {
    status: "saved",
    message:
      parsed.data.environment === "test"
        ? "테스트로 저장했습니다. 능동 스캔 대상이 될 수 있습니다."
        : "운영으로 저장했습니다. 능동 스캔에서 제외됩니다.",
  };
}
