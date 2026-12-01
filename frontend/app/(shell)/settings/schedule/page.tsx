import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { SchedulePolicyForm } from "@/components/settings/schedule-policy-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { DEFAULT_SCHEDULE_POLICY } from "@/lib/schedule/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 주기" };

const DESCRIPTION =
  "자산 중요도(기밀성+무결성+가용성, 3~9점)에 따라 정기 진단 주기를 정합니다. 서버별 예외 주기·일정 관리 제외는 자산 목록에서 지정합니다. 매월 1일 오전 9시에 이번 달 진단 대상과 기한이 지난 서버를, 기한 초과 서버가 있으면 매주 월요일에 소유자·작업자에게 메일로 알립니다.";

export default async function SchedulePolicyPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="진단 주기" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="진단 주기는 워크스페이스 소유자만 설정할 수 있습니다."
        />
      </>
    );
  }
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("assessment_schedule_policies")
    .select(
      "high_min_importance, low_max_importance, high_months, medium_months, low_months",
    )
    .eq("tenant_id", owner.tenantId)
    .maybeSingle();
  if (error) {
    console.error("진단 주기 조회 실패", error.code);
    throw new Error("진단 주기를 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader title="진단 주기" description={DESCRIPTION} />
      {!data && (
        <p className="mb-4 text-body text-muted-foreground">
          아직 저장한 기준이 없어 기본값(높음 7점 이상 3개월, 보통 6개월, 낮음
          4점 이하 12개월)을 사용 중입니다.
        </p>
      )}
      <SchedulePolicyForm
        values={
          data
            ? {
                highMinImportance: data.high_min_importance,
                lowMaxImportance: data.low_max_importance,
                highMonths: data.high_months,
                mediumMonths: data.medium_months,
                lowMonths: data.low_months,
              }
            : { ...DEFAULT_SCHEDULE_POLICY }
        }
      />
    </>
  );
}
