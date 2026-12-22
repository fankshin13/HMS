import { z } from "zod";

/** 요금제·자산 티어와 하이브리드 컨설턴트 리뷰: 표시 이름과 입력 검증(DB 함수와 같은 값). */

export const PLAN_TYPES = [
  "per_case",
  "annual_subscription",
  "hybrid",
] as const;
export type PlanType = (typeof PLAN_TYPES)[number];

export const PLAN_LABELS: Record<PlanType, string> = {
  per_case: "건당 과금",
  annual_subscription: "연간 구독",
  hybrid: "하이브리드",
};

/** 가격은 화면에 표시하지 않는다(제안서·계약서에서 안내). */
export const PLAN_HELP: Record<PlanType, string> = {
  per_case: "진단 차수를 실시할 때마다 과금합니다. 비정기 진단에 맞습니다.",
  annual_subscription:
    "1년 동안 진단 횟수 제한 없이 씁니다. 정기·상시 진단에 맞습니다.",
  hybrid:
    "자동 진단 후 컨설턴트가 최종 검토합니다. 리뷰를 완료해야 보고서를 만들 수 있습니다.",
};

export const ASSET_TIERS = [
  "tier_50",
  "tier_100",
  "tier_150",
  "tier_200",
  "tier_300",
  "enterprise",
] as const;
export type AssetTier = (typeof ASSET_TIERS)[number];

export const ASSET_TIER_LABELS: Record<AssetTier, string> = {
  tier_50: "50대",
  tier_100: "100대",
  tier_150: "150대",
  tier_200: "200대",
  tier_300: "300대",
  enterprise: "Enterprise",
};

/** 진단 차수 1건의 누적 자산 수 한도(null = 무제한). DB 가 같은 값을 정한다. */
export const ASSET_TIER_LIMITS: Record<AssetTier, number | null> = {
  tier_50: 50,
  tier_100: 100,
  tier_150: 150,
  tier_200: 200,
  tier_300: 300,
  enterprise: null,
};

export function isPlanType(value: unknown): value is PlanType {
  return PLAN_TYPES.some((p) => p === value);
}

export function isAssetTier(value: unknown): value is AssetTier {
  return ASSET_TIERS.some((t) => t === value);
}

export const billingPlanSchema = z.object({
  planType: z.enum(PLAN_TYPES, { message: "요금제를 선택해 주세요." }),
  assetTier: z.enum(ASSET_TIERS, { message: "자산 티어를 선택해 주세요." }),
});

/** 차수 화면에 보여 줄 한도 문구 */
export function tierLimitText(tier: AssetTier): string {
  const limit = ASSET_TIER_LIMITS[tier];
  return limit === null
    ? "Enterprise 무제한"
    : `${ASSET_TIER_LABELS[tier]} 한도`;
}

export const REVIEW_STATUSES = [
  "not_required",
  "pending",
  "completed",
] as const;
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];

export const REVIEW_STATUS_LABELS: Record<ReviewStatus, string> = {
  not_required: "리뷰 대상 아님",
  pending: "컨설턴트 리뷰 대기",
  completed: "컨설턴트 리뷰 완료",
};

export type ConsultantReview = {
  planType: PlanType | null;
  status: ReviewStatus;
  reviewerName: string | null;
  reviewNote: string | null;
  reviewedAt: string | null;
};

function field(value: unknown, key: string): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  return Object.entries(value).find(([k]) => k === key)?.[1];
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** get_consultant_review·complete_consultant_review 의 JSON 결과를 화면용으로 바꾼다. */
export function parseConsultantReview(value: unknown): ConsultantReview | null {
  const status = REVIEW_STATUSES.find(
    (s) => s === field(value, "review_status"),
  );
  if (!status) return null;
  const planType = field(value, "plan_type");
  return {
    planType: isPlanType(planType) ? planType : null,
    status,
    reviewerName: text(field(value, "reviewer_name")),
    reviewNote: text(field(value, "review_note")),
    reviewedAt: text(field(value, "reviewed_at")),
  };
}

export const reviewNoteSchema = z
  .string()
  .trim()
  .max(2000, "리뷰 의견은 2000자 이하여야 합니다.");

export const TIER_LIMIT_ERROR_CODE = "HMT01";
export const REVIEW_REQUIRED_ERROR_CODE = "HMT02";
export const REVIEW_NOT_REQUIRED_ERROR_CODE = "HMT03";

export const REVIEW_REQUIRED_MESSAGE =
  "하이브리드 요금제에서는 컨설턴트 최종 리뷰 완료 후 보고서를 생성할 수 있습니다.";

export type TierLimitDetail = {
  assetTier: AssetTier;
  maxAssetsLimit: number;
  requestedAssets: number;
};

/** 한도 초과 오류의 detail(JSON 문자열)을 읽는다. 형식이 다르면 null. */
export function parseTierLimitDetail(
  detail: string | null | undefined,
): TierLimitDetail | null {
  if (!detail) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(detail);
  } catch {
    return null;
  }
  const assetTier = field(raw, "asset_tier");
  const maxAssetsLimit = field(raw, "max_assets_limit");
  const requestedAssets = field(raw, "requested_assets");
  if (
    !isAssetTier(assetTier) ||
    typeof maxAssetsLimit !== "number" ||
    typeof requestedAssets !== "number"
  )
    return null;
  return { assetTier, maxAssetsLimit, requestedAssets };
}

export function tierLimitMessage(detail: TierLimitDetail): string {
  return `설정된 자산 티어 한도(${detail.maxAssetsLimit}대)를 초과하여 진단을 생성할 수 없습니다. 요청 자산: ${detail.requestedAssets}대. 소유자에게 티어 상향을 요청하세요.`;
}
