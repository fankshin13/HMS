import { z } from "zod";

export const REMEDIATION_STATUSES = [
  "open",
  "in_progress",
  "fixed_pending",
  "verified",
  "risk_accepted",
  "merged",
] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

export const REMEDIATION_STATUS_LABELS: Record<RemediationStatus, string> = {
  open: "미조치",
  in_progress: "조치 중",
  fixed_pending: "조치 완료(확인 대기)",
  verified: "완료",
  risk_accepted: "위험 수용",
  merged: "통합됨",
};

/** 한 번에 일괄 수정할 수 있는 과제 수 */
export const MAX_BULK_TASKS = 50;

/**
 * 사람이 고를 수 있는 상태. 완료는 다음 진단에서 양호로 확인될 때만,
 * 위험 수용은 요청 후 소유자 승인으로만 지정된다(수용 중인 과제는 현재 상태로 유지 가능).
 */
export const SELECTABLE_STATUSES = [
  "open",
  "in_progress",
  "fixed_pending",
] as const;
export const SAVABLE_STATUSES = [
  ...SELECTABLE_STATUSES,
  "risk_accepted",
] as const;

/** 위험 등급별 위험 수용 최대 기간(개월) */
export const RISK_ACCEPTANCE_MAX_MONTHS = {
  critical: 3,
  warning: 6,
  caution: 12,
} as const;
export type RiskCategory = keyof typeof RISK_ACCEPTANCE_MAX_MONTHS;

/** 날짜(YYYY-MM-DD)에 개월 수를 더한다. 말일은 그 달 마지막 날로 맞춘다(PostgreSQL 과 같음). */
export function addMonths(date: string, months: number): string {
  const [y = 1970, m = 1, d = 1] = date.split("-").map(Number);
  const total = y * 12 + (m - 1) + months;
  const year = Math.floor(total / 12);
  const month = (total % 12) + 1;
  const last = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const day = Math.min(d, last);
  return `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

export function addDays(date: string, days: number): string {
  const ms = Date.parse(`${date}T00:00:00Z`) + days * 86_400_000;
  return new Date(ms).toISOString().slice(0, 10);
}

export function riskAcceptanceMaxDate(today: string, category: string): string {
  const months =
    RISK_ACCEPTANCE_MAX_MONTHS[category as RiskCategory] ??
    RISK_ACCEPTANCE_MAX_MONTHS.critical;
  return addMonths(today, months);
}

export const RISK_REQUEST_STATUS_LABELS: Record<string, string> = {
  pending: "승인 대기",
  approved: "승인",
  rejected: "반려",
  cancelled: "취소",
  expired: "종료",
};

/** 아직 조치가 끝나지 않은 상태(기한 초과 판단 대상) */
export const ACTIVE_STATUSES: readonly RemediationStatus[] = [
  "open",
  "in_progress",
  "fixed_pending",
];

export const EVENT_LABELS: Record<string, string> = {
  created: "과제 생성",
  reopened: "다시 열림",
  verified: "양호 확인(완료)",
  updated: "수정",
  risk_accepted: "위험 수용 승인",
  evidence_added: "증빙 첨부",
  evidence_voided: "증빙 무효",
  risk_requested: "위험 수용 요청",
  risk_rejected: "위험 수용 반려",
  risk_cancelled: "위험 수용 요청 취소",
  risk_expired: "위험 수용 만료(재개)",
  merged: "자산 합치기",
};

/** 기한까지 남은 날(오늘 기준, 한국 시간). 음수면 초과. */
export function daysUntil(due: string, today: string): number {
  const ms = Date.parse(`${due}T00:00:00Z`) - Date.parse(`${today}T00:00:00Z`);
  return Math.round(ms / 86_400_000);
}

export function dueLabel(
  due: string,
  today: string,
  status: RemediationStatus,
): string {
  if (!ACTIVE_STATUSES.includes(status)) return due;
  const days = daysUntil(due, today);
  if (days < 0) return `${due} (기한 ${-days}일 초과)`;
  if (days === 0) return `${due} (오늘까지)`;
  return `${due} (D-${days})`;
}

export function isOverdue(
  due: string,
  today: string,
  status: RemediationStatus,
): boolean {
  return ACTIVE_STATUSES.includes(status) && daysUntil(due, today) < 0;
}

/** 한국 시간 기준 오늘(YYYY-MM-DD) */
export function seoulToday(now: Date = new Date()): string {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Seoul" }).format(
    now,
  );
}

const one = (value: unknown) => (Array.isArray(value) ? value[0] : value);

const filterSchema = z.object({
  status: z.preprocess(
    one,
    z
      .enum([
        ...REMEDIATION_STATUSES,
        "active",
        "all",
        "overdue",
        "risk_pending",
      ])
      .catch("active"),
  ),
  assignee: z.preprocess(
    one,
    z
      .union([z.enum(["me", "none"]), z.string().uuid()])
      .optional()
      .catch(undefined),
  ),
  risk: z.preprocess(
    one,
    z.enum(["critical", "warning", "caution"]).optional().catch(undefined),
  ),
  q: z.preprocess(one, z.string().trim().max(100).optional().catch(undefined)),
  // 사용부서("-" 는 부서 미지정)·점검 항목 코드
  dept: z.preprocess(
    one,
    z.string().trim().min(1).max(100).optional().catch(undefined),
  ),
  item: z.preprocess(
    one,
    z
      .string()
      .trim()
      .toUpperCase()
      .regex(/^[A-Z]{1,3}-[0-9]{2,3}$/)
      .optional()
      .catch(undefined),
  ),
  page: z.preprocess(one, z.coerce.number().int().min(1).catch(1)),
});
export type RemediationFilters = z.infer<typeof filterSchema>;

export function parseRemediationFilters(
  params: Record<string, string | string[] | undefined>,
): RemediationFilters {
  return filterSchema.parse({ status: "active", ...params });
}

export function remediationHref(
  filters: RemediationFilters,
  page: number,
): string {
  const params = new URLSearchParams();
  if (filters.status !== "active") params.set("status", filters.status);
  if (filters.assignee) params.set("assignee", filters.assignee);
  if (filters.risk) params.set("risk", filters.risk);
  if (filters.q) params.set("q", filters.q);
  if (filters.dept) params.set("dept", filters.dept);
  if (filters.item) params.set("item", filters.item);
  if (page > 1) params.set("page", String(page));
  const query = params.toString();
  return query ? `/remediation?${query}` : "/remediation";
}
