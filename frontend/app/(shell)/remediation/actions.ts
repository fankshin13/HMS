"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { MAX_BULK_TASKS, SELECTABLE_STATUSES } from "@/lib/remediation/model";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export type TaskFormState = {
  status: "idle" | "saved" | "error";
  message: string;
};

const schema = z.object({
  taskId: z.string().uuid(),
  status: z.enum(SELECTABLE_STATUSES),
  assignee: z.union([z.literal(""), z.string().uuid()]),
  dueDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "기한을 날짜로 입력해 주세요."),
  note: z.string().max(1000, "메모는 1000자 이하로 입력해 주세요."),
  reason: z
    .string()
    .max(1000, "사유는 1000자 이하로 입력해 주세요.")
    .optional(),
});

const MESSAGES: Record<string, string> = {
  "42501": "권한이 없습니다. 위험 수용은 소유자만 승인할 수 있습니다.",
  "55000": "완료(양호 확인)된 과제는 수정할 수 없습니다.",
};

/** 조치 과제 수정(상태·담당자·기한·메모, 위험 수용 사유). 규칙 검사는 DB 함수가 한다. */
export async function updateTask(
  _prev: TaskFormState,
  formData: FormData,
): Promise<TaskFormState> {
  const parsed = schema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const v = parsed.data;

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer")
    return {
      status: "error",
      message: "조치 과제는 소유자 또는 작업자만 수정할 수 있습니다.",
    };

  const { error } = await supabase.rpc("update_remediation_task", {
    p_task_id: v.taskId,
    p_status: v.status,
    p_assignee_user_id: v.assignee || undefined,
    p_clear_assignee: v.assignee === "",
    p_due_date: v.dueDate,
    p_note: v.note,
    p_reason: v.reason ?? undefined,
  });
  if (error) {
    if (error.code === "22023")
      return {
        status: "error",
        message: error.message || "입력값이 허용 범위를 벗어났습니다.",
      };
    const known = MESSAGES[error.code ?? ""];
    if (known) return { status: "error", message: known };
    console.error("조치 과제 수정 실패", error.code);
    return {
      status: "error",
      message: "저장하지 못했습니다. 다시 시도해 주세요.",
    };
  }
  revalidatePath("/remediation");
  return { status: "saved", message: "저장했습니다." };
}

export type BulkResult = {
  ok: boolean;
  updated: number;
  failed: number;
  message: string;
};

const bulkSchema = z
  .object({
    taskIds: z
      .array(z.string().uuid())
      .min(1, "과제를 선택해 주세요.")
      .max(MAX_BULK_TASKS),
    // keep: 바꾸지 않음, none: 담당자 해제, 그 밖: 담당자 사용자 ID
    assignee: z.union([z.enum(["keep", "none"]), z.string().uuid()]),
    dueDate: z.union([z.literal(""), z.string().regex(/^\d{4}-\d{2}-\d{2}$/)]),
  })
  .refine((v) => v.assignee !== "keep" || v.dueDate !== "", {
    message: "바꿀 담당자 또는 기한을 하나 이상 골라 주세요.",
  });

/** 여러 조치 과제의 담당자·기한 일괄 지정. 과제마다 DB 함수를 불러 규칙 검사와 이력이 각각 남는다. */
export async function bulkUpdateTasks(input: {
  taskIds: string[];
  assignee: string;
  dueDate: string;
}): Promise<BulkResult> {
  const parsed = bulkSchema.safeParse(input);
  if (!parsed.success)
    return {
      ok: false,
      updated: 0,
      failed: 0,
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const v = parsed.data;

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  const membership = userId ? await getMembership(supabase, userId) : null;
  if (!membership || membership.role === "viewer")
    return {
      ok: false,
      updated: 0,
      failed: 0,
      message: "조치 과제는 소유자 또는 작업자만 수정할 수 있습니다.",
    };

  let updated = 0;
  let firstError: string | null = null;
  const ids = [...new Set(v.taskIds)];
  for (const taskId of ids) {
    const { error } = await supabase.rpc("update_remediation_task", {
      p_task_id: taskId,
      p_assignee_user_id:
        v.assignee === "keep" || v.assignee === "none" ? undefined : v.assignee,
      p_clear_assignee: v.assignee === "none",
      p_due_date: v.dueDate || undefined,
    });
    if (error) {
      if (!firstError)
        firstError =
          error.code === "22023" && error.message
            ? error.message
            : (MESSAGES[error.code ?? ""] ??
              "일부 과제를 저장하지 못했습니다.");
      if (!["22023", "42501", "55000"].includes(error.code ?? ""))
        console.error("조치 과제 일괄 수정 실패", error.code);
    } else {
      updated += 1;
    }
  }
  revalidatePath("/remediation");
  const failed = ids.length - updated;
  return {
    ok: failed === 0,
    updated,
    failed,
    message:
      failed === 0
        ? `${updated}건의 조치 과제를 수정했습니다.`
        : `${updated}건 수정, ${failed}건 실패했습니다. (${firstError})`,
  };
}
