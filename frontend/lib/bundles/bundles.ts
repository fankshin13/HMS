import { z } from "zod";

/** 진단 묶음 기간의 최대 길이(일). DB 함수와 같은 값. */
export const MAX_PERIOD_DAYS = 366;
/** 묶음 하나에 넣을 수 있는 진단 차수 수. DB 함수와 같은 값. */
export const MAX_BUNDLE_RUNS = 500;

export type BundleRunOption = {
  id: string;
  title: string;
  createdLabel: string;
  totalAssets: number;
  vulnerable: number;
};

const dateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

/** YYYY-MM-DD 두 날짜의 일수 차이(end - start). 잘못된 날짜면 NaN. */
export function daysBetween(start: string, end: string): number {
  const a = Date.parse(`${start}T00:00:00Z`);
  const b = Date.parse(`${end}T00:00:00Z`);
  return Math.round((b - a) / 86_400_000);
}

export const periodSchema = z
  .object({ start: dateSchema, end: dateSchema })
  .refine(({ start, end }) => {
    const days = daysBetween(start, end);
    return Number.isFinite(days) && days >= 0 && days <= MAX_PERIOD_DAYS;
  });

export const saveBundleSchema = z.object({
  bundleId: z.string().uuid().nullable(),
  title: z.string().trim().min(1).max(200),
  periodStart: dateSchema,
  periodEnd: dateSchema,
  runIds: z.array(z.string().uuid()).min(1).max(MAX_BUNDLE_RUNS),
});
export type SaveBundleInput = z.infer<typeof saveBundleSchema>;

/** 서울 날짜 기간을 created_at 비교용 [시작, 끝) 시각으로 바꾼다. */
export function seoulRange(start: string, end: string): [string, string] {
  const next = new Date(Date.parse(`${end}T00:00:00Z`) + 86_400_000)
    .toISOString()
    .slice(0, 10);
  return [`${start}T00:00:00+09:00`, `${next}T00:00:00+09:00`];
}

/** 오늘(서울)과 그 30일 전 */
export function defaultPeriod(now = new Date()): {
  start: string;
  end: string;
} {
  const fmt = new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Seoul" });
  const end = fmt.format(now);
  const start = new Date(Date.parse(`${end}T00:00:00Z`) - 30 * 86_400_000)
    .toISOString()
    .slice(0, 10);
  return { start, end };
}

/** 묶음 저장·삭제 RPC 오류를 사용자 문구로 */
export function bundleErrorMessage(code: string | undefined, message = "") {
  switch (code) {
    case "42501":
      return "진단 묶음을 고칠 권한이 없습니다.";
    case "P0002":
      return "진단 묶음을 찾을 수 없습니다.";
    case "55000":
      return "보고서를 만드는 중에는 묶음을 고치거나 지울 수 없습니다. 조판이 끝난 뒤 다시 시도해 주세요.";
    case "22023":
      return message ? `${message.slice(0, 200)}.` : "입력값을 확인해 주세요.";
    default:
      return "진단 묶음을 저장하지 못했습니다. 잠시 후 다시 시도해 주세요.";
  }
}

export const overviewSchema = z.object({
  run_count: z.number(),
  total_assets: z.number(),
  superseded_assets: z.number(),
  quarantined_logs: z.number(),
  total_checks: z.number(),
  good_count: z.number(),
  vulnerable_count: z.number(),
  na_count: z.number(),
  critical_count: z.number(),
  warning_count: z.number(),
  caution_count: z.number(),
  max_risk_score: z.coerce.number(),
  critical_threshold: z.number(),
  warning_threshold: z.number(),
});
export type BundleOverview = z.infer<typeof overviewSchema>;
