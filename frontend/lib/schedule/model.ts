import { z } from "zod";

export const SCHEDULE_STATUSES = [
  "never",
  "overdue",
  "this_month",
  "upcoming",
  "excluded",
] as const;
export type ScheduleStatus = (typeof SCHEDULE_STATUSES)[number];

export const SCHEDULE_STATUS_LABELS: Record<ScheduleStatus, string> = {
  never: "진단 이력 없음",
  overdue: "진단 기한 초과",
  this_month: "이번 달 진단",
  upcoming: "예정",
  excluded: "일정 관리 제외",
};

export const SCHEDULE_STATUS_TONES: Record<ScheduleStatus, string> = {
  never: "text-status-danger",
  overdue: "text-status-danger",
  this_month: "text-status-warning",
  upcoming: "text-muted-foreground",
  excluded: "text-muted-foreground",
};

export const SOURCE_LABELS: Record<string, string> = {
  high: "중요도 높음",
  medium: "중요도 보통",
  low: "중요도 낮음",
  override: "서버별 지정",
};

/** 자산 목록 필터: attention = 초과·이력 없음·이번 달 */
export const SCHEDULE_FILTERS = [
  "attention",
  "overdue",
  "this_month",
  "excluded",
] as const;
export type ScheduleFilter = (typeof SCHEDULE_FILTERS)[number];
export const SCHEDULE_FILTER_LABELS: Record<ScheduleFilter, string> = {
  attention: "확인 필요(초과·이번 달)",
  overdue: "기한 초과·이력 없음",
  this_month: "이번 달 진단",
  excluded: "일정 관리 제외",
};

export function matchesSchedule(
  status: string | undefined,
  filter: ScheduleFilter,
): boolean {
  switch (filter) {
    case "attention":
      return (
        status === "overdue" || status === "never" || status === "this_month"
      );
    case "overdue":
      return status === "overdue" || status === "never";
    default:
      return status === filter;
  }
}

export function isScheduleStatus(value: string): value is ScheduleStatus {
  return (SCHEDULE_STATUSES as readonly string[]).includes(value);
}

/** "다음 진단 2026-12-20 (D-13)" 같은 표시 */
export function scheduleLabel(row: {
  schedule_status: string;
  next_due_on: string | null;
  days_left: number | null;
}): string {
  if (row.schedule_status === "excluded") return "일정 관리 제외";
  if (row.schedule_status === "never" || !row.next_due_on)
    return "진단 이력 없음";
  const days = row.days_left ?? 0;
  if (days < 0) return `다음 진단 ${row.next_due_on} (${-days}일 초과)`;
  if (days === 0) return `다음 진단 ${row.next_due_on} (오늘)`;
  return `다음 진단 ${row.next_due_on} (D-${days})`;
}

export const DEFAULT_SCHEDULE_POLICY = {
  highMinImportance: 7,
  lowMaxImportance: 4,
  highMonths: 3,
  mediumMonths: 6,
  lowMonths: 12,
} as const;

const months = z.coerce
  .number()
  .int()
  .min(1, "주기는 1~24개월이어야 합니다.")
  .max(24, "주기는 1~24개월이어야 합니다.");

export const schedulePolicySchema = z
  .object({
    highMinImportance: z.coerce.number().int().min(4).max(9),
    lowMaxImportance: z.coerce.number().int().min(3).max(8),
    highMonths: months,
    mediumMonths: months,
    lowMonths: months,
  })
  .refine((v) => v.lowMaxImportance < v.highMinImportance, {
    message: "낮음 상한은 높음 하한보다 작아야 합니다.",
  });
export type SchedulePolicy = z.infer<typeof schedulePolicySchema>;

/** 정책 설명: 높음 7~9 · 보통 5~6 · 낮음 3~4 */
export function bandsLabel(p: {
  highMinImportance: number;
  lowMaxImportance: number;
}): { high: string; medium: string; low: string } {
  const mediumFrom = p.lowMaxImportance + 1;
  const mediumTo = p.highMinImportance - 1;
  return {
    high: `${p.highMinImportance}~9`,
    medium: mediumFrom <= mediumTo ? `${mediumFrom}~${mediumTo}` : "없음",
    low: `3~${p.lowMaxImportance}`,
  };
}

export const assetScheduleSchema = z.object({
  assetId: z.string().uuid(),
  interval: z.union([z.literal(""), z.coerce.number().int().min(1).max(24)]),
  excluded: z.enum(["on"]).optional(),
});
