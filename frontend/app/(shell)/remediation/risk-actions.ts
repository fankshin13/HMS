"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { createClient, getAuthUserId } from "@/lib/supabase/server";

export type RiskState = { status: "idle" | "saved" | "error"; message: string };

const requestSchema = z.object({
  taskId: z.string().uuid(),
  reason: z
    .string()
    .trim()
    .min(10, "수용 사유를 10자 이상 입력해 주세요.")
    .max(1000, "수용 사유는 1000자 이하로 입력해 주세요."),
  control: z
    .string()
    .trim()
    .min(10, "보완 통제를 10자 이상 입력해 주세요.")
    .max(1000, "보완 통제는 1000자 이하로 입력해 주세요."),
  expiresOn: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "만료일을 날짜로 입력해 주세요."),
});

const decideSchema = z.object({
  requestId: z.string().uuid(),
  decision: z.enum(["approve", "reject"]),
  note: z.string().trim().max(500, "의견은 500자 이하로 입력해 주세요."),
});

const cancelSchema = z.object({ requestId: z.string().uuid() });

function failure(code: string | undefined, message: string): RiskState {
  if (code === "22023" || code === "55000")
    return { status: "error", message: message || "입력값을 확인해 주세요." };
  if (code === "42501")
    return { status: "error", message: message || "권한이 없습니다." };
  console.error("위험 수용 처리 실패", code);
  return {
    status: "error",
    message: "처리하지 못했습니다. 다시 시도해 주세요.",
  };
}

async function client() {
  const supabase = await createClient();
  return (await getAuthUserId(supabase)) ? supabase : null;
}

/** 위험 수용 요청(소유자·작업자). 규칙 검사는 DB 함수가 한다. */
export async function requestRisk(
  _prev: RiskState,
  formData: FormData,
): Promise<RiskState> {
  const parsed = requestSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await client();
  if (!supabase) return { status: "error", message: "로그인이 필요합니다." };
  const v = parsed.data;
  const { error } = await supabase.rpc("request_risk_acceptance", {
    p_task_id: v.taskId,
    p_reason: v.reason,
    p_compensating_control: v.control,
    p_expires_on: v.expiresOn,
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/remediation");
  return {
    status: "saved",
    message: "승인을 요청했습니다. 소유자에게 메일로 알립니다.",
  };
}

/** 승인·반려(소유자) */
export async function decideRisk(
  _prev: RiskState,
  formData: FormData,
): Promise<RiskState> {
  const parsed = decideSchema.safeParse({
    requestId: formData.get("requestId"),
    decision: formData.get("decision"),
    note: formData.get("note") ?? "",
  });
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const supabase = await client();
  if (!supabase) return { status: "error", message: "로그인이 필요합니다." };
  const v = parsed.data;
  const { error } = await supabase.rpc("decide_risk_acceptance", {
    p_request_id: v.requestId,
    p_approve: v.decision === "approve",
    ...(v.note ? { p_note: v.note } : {}),
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/remediation");
  return {
    status: "saved",
    message: v.decision === "approve" ? "승인했습니다." : "반려했습니다.",
  };
}

/** 요청 취소(요청자 또는 소유자) */
export async function cancelRisk(
  _prev: RiskState,
  formData: FormData,
): Promise<RiskState> {
  const parsed = cancelSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return { status: "error", message: "요청을 찾을 수 없습니다." };
  const supabase = await client();
  if (!supabase) return { status: "error", message: "로그인이 필요합니다." };
  const { error } = await supabase.rpc("cancel_risk_request", {
    p_request_id: parsed.data.requestId,
  });
  if (error) return failure(error.code, error.message);
  revalidatePath("/remediation");
  return { status: "saved", message: "요청을 취소했습니다." };
}
