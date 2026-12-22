import { Layers } from "lucide-react";
import {
  ASSET_TIER_LIMITS,
  isAssetTier,
  isPlanType,
  PLAN_LABELS,
  tierLimitText,
} from "@/lib/billing/model";
import { createClient } from "@/lib/supabase/server";

/** 진단 업로드 화면 위쪽: 현재 자산 티어 한도와 요금제(가격은 표시하지 않음). */
export async function TierLimitBadge({ tenantId }: { tenantId: string }) {
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("workspace_billing_plans")
    .select("plan_type, asset_tier")
    .eq("tenant_id", tenantId)
    .maybeSingle();
  if (error) {
    console.error("요금제 조회 실패", error.code);
    return null;
  }
  if (!data || !isAssetTier(data.asset_tier)) return null;
  const limit = ASSET_TIER_LIMITS[data.asset_tier];
  return (
    <p className="mb-4 flex flex-wrap items-center gap-2 text-body text-muted-foreground">
      <span className="inline-flex items-center gap-1 rounded-full border border-border px-2.5 py-0.5 text-caption font-medium text-foreground">
        <Layers aria-hidden="true" className="size-3.5" />
        자산 티어: {tierLimitText(data.asset_tier)}
      </span>
      {isPlanType(data.plan_type) && (
        <span className="text-caption">
          요금제: {PLAN_LABELS[data.plan_type]}
        </span>
      )}
      <span className="text-caption">
        {limit === null
          ? "진단 차수 1건의 자산 수에 제한이 없습니다."
          : `진단 차수 1건에 자산 ${limit}대까지 올릴 수 있습니다(추가 업로드 포함).`}
      </span>
    </p>
  );
}
