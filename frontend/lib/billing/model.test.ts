import { describe, expect, it } from "vitest";
import {
  ASSET_TIER_LIMITS,
  billingPlanSchema,
  parseConsultantReview,
  parseTierLimitDetail,
  reviewNoteSchema,
  tierLimitMessage,
} from "./model";

describe("billingPlanSchema", () => {
  it("요금제·티어 값만 받는다", () => {
    expect(
      billingPlanSchema.safeParse({ planType: "hybrid", assetTier: "tier_50" })
        .success,
    ).toBe(true);
    expect(
      billingPlanSchema.safeParse({ planType: "free", assetTier: "tier_50" })
        .success,
    ).toBe(false);
    expect(
      billingPlanSchema.safeParse({
        planType: "per_case",
        assetTier: "tier_1000",
      }).success,
    ).toBe(false);
  });

  it("티어 한도는 DB 와 같다(Enterprise 는 무제한)", () => {
    expect(ASSET_TIER_LIMITS).toEqual({
      tier_50: 50,
      tier_100: 100,
      tier_150: 150,
      tier_200: 200,
      tier_300: 300,
      enterprise: null,
    });
  });
});

describe("한도 초과 오류", () => {
  it("detail JSON 을 읽어 한도·요청 수가 든 안내 문구를 만든다", () => {
    const detail = parseTierLimitDetail(
      '{"asset_tier": "tier_50", "max_assets_limit": 50, "requested_assets": 51}',
    );
    expect(detail).toEqual({
      assetTier: "tier_50",
      maxAssetsLimit: 50,
      requestedAssets: 51,
    });
    expect(detail && tierLimitMessage(detail)).toBe(
      "설정된 자산 티어 한도(50대)를 초과하여 진단을 생성할 수 없습니다. 요청 자산: 51대. 소유자에게 티어 상향을 요청하세요.",
    );
  });

  it("형식이 다르면 null", () => {
    expect(parseTierLimitDetail(undefined)).toBeNull();
    expect(parseTierLimitDetail("not json")).toBeNull();
    expect(parseTierLimitDetail('{"asset_tier": "tier_50"}')).toBeNull();
  });
});

describe("parseConsultantReview", () => {
  it("완료된 리뷰를 화면용으로 바꾼다", () => {
    expect(
      parseConsultantReview({
        assessment_run_id: "r",
        plan_type: "hybrid",
        review_status: "completed",
        reviewer_name: "홍길동",
        review_note: "확인",
        reviewed_at: "2027-01-24T01:00:00Z",
      }),
    ).toEqual({
      planType: "hybrid",
      status: "completed",
      reviewerName: "홍길동",
      reviewNote: "확인",
      reviewedAt: "2027-01-24T01:00:00Z",
    });
  });

  it("상태가 없거나 알 수 없으면 null", () => {
    expect(parseConsultantReview(null)).toBeNull();
    expect(parseConsultantReview({ review_status: "unknown" })).toBeNull();
  });
});

describe("reviewNoteSchema", () => {
  it("2000자까지 허용", () => {
    expect(reviewNoteSchema.safeParse("가".repeat(2000)).success).toBe(true);
    expect(reviewNoteSchema.safeParse("가".repeat(2001)).success).toBe(false);
  });
});
