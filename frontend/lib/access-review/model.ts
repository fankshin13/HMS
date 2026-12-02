import { z } from "zod";

export const ROLE_LABELS: Record<string, string> = {
  owner: "소유자",
  operator: "작업자",
  viewer: "열람자",
};
export const STATUS_LABELS: Record<string, string> = {
  active: "활성",
  invited: "초대 중",
  suspended: "비활성",
};
export const DECISION_LABELS: Record<string, string> = {
  keep: "유지",
  change_role: "역할 변경",
  deactivate: "비활성화",
};
export const INACTIVE_DAYS = 90;

export const decideSchema = z
  .object({
    itemId: z.string().uuid(),
    decision: z.enum(["keep", "change_role", "deactivate"]),
    newRole: z.union([z.literal(""), z.enum(["owner", "operator", "viewer"])]),
    reason: z.string().trim().max(500, "사유는 500자 이하로 입력해 주세요."),
  })
  .refine((v) => v.decision === "keep" || v.reason.length >= 5, {
    message: "역할 변경·비활성화 사유를 5자 이상 입력해 주세요.",
  })
  .refine((v) => v.decision !== "change_role" || v.newRole !== "", {
    message: "바꿀 역할을 골라 주세요.",
  });

/** 분기 표시: 2026-10-01 → 2026년 4분기 */
export function quarterLabel(periodStart: string): string {
  const [y, m] = periodStart.split("-").map(Number);
  return `${y}년 ${Math.floor(((m ?? 1) - 1) / 3) + 1}분기`;
}

/** 오늘(YYYY-MM-DD)이 속한 분기 시작일 */
export function currentQuarterStart(today: string): string {
  const [y, m = 1] = today.split("-").map(Number);
  const month = Math.floor((m - 1) / 3) * 3 + 1;
  return `${y}-${String(month).padStart(2, "0")}-01`;
}

export function quarterEnd(periodStart: string): string {
  const [y = 1970, m = 1] = periodStart.split("-").map(Number);
  const endMonth = m + 2;
  const last = new Date(Date.UTC(y, endMonth, 0)).getUTCDate();
  return `${y}-${String(endMonth).padStart(2, "0")}-${String(last).padStart(2, "0")}`;
}
