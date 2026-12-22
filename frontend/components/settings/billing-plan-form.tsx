"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState } from "react";
import {
  type BillingPlanState,
  saveBillingPlan,
} from "@/app/(shell)/settings/risk-policy/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { labelStyles } from "@/components/common/form-styles";
import {
  ASSET_TIER_LABELS,
  ASSET_TIER_LIMITS,
  ASSET_TIERS,
  type AssetTier,
  PLAN_HELP,
  PLAN_LABELS,
  PLAN_TYPES,
  type PlanType,
} from "@/lib/billing/model";

const initial: BillingPlanState = { status: "idle", message: "" };

function tierHelp(tier: AssetTier): string {
  const limit = ASSET_TIER_LIMITS[tier];
  return limit === null
    ? "자산 수 제한 없음"
    : `진단 차수 1건당 자산 ${limit}대까지(추가 업로드 포함)`;
}

const optionStyles =
  "flex min-h-11 cursor-pointer items-start gap-3 rounded-md border border-border p-3 has-[:checked]:border-primary has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring";

/** 요금제·자산 티어 선택(소유자). 가격은 표시하지 않는다. */
export function BillingPlanForm({
  values,
}: {
  values: { planType: PlanType; assetTier: AssetTier };
}) {
  const [state, action, pending] = useActionState(saveBillingPlan, initial);
  return (
    <form action={action} className="flex flex-col gap-6">
      <fieldset className="flex flex-col gap-2">
        <legend className={`${labelStyles} mb-1`}>요금제</legend>
        {PLAN_TYPES.map((p) => (
          <label key={p} className={optionStyles}>
            <input
              type="radio"
              name="planType"
              value={p}
              defaultChecked={values.planType === p}
              className="mt-1"
            />
            <span className="flex flex-col gap-0.5">
              <span className="font-medium">{PLAN_LABELS[p]}</span>
              <span className="text-caption text-muted-foreground">
                {PLAN_HELP[p]}
              </span>
            </span>
          </label>
        ))}
      </fieldset>

      <fieldset className="flex flex-col gap-2">
        <legend className={`${labelStyles} mb-1`}>자산 규모 티어</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {ASSET_TIERS.map((t) => (
            <label key={t} className={optionStyles}>
              <input
                type="radio"
                name="assetTier"
                value={t}
                defaultChecked={values.assetTier === t}
                className="mt-1"
              />
              <span className="flex flex-col gap-0.5">
                <span className="font-medium">{ASSET_TIER_LABELS[t]}</span>
                <span className="text-caption text-muted-foreground">
                  {tierHelp(t)}
                </span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <div className="flex flex-col items-start gap-2">
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          {pending ? "저장 중..." : "저장"}
        </button>
        <p
          role="status"
          aria-live="polite"
          className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
        >
          {state.message}
        </p>
      </div>
    </form>
  );
}
