import { ArrowLeft } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { BundleForm } from "@/components/bundles/bundle-form";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { defaultPeriod, periodSchema } from "@/lib/bundles/bundles";
import { loadPeriodRuns } from "@/lib/bundles/server";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음 만들기" };

function first(value: string | string[] | undefined) {
  return Array.isArray(value) ? value[0] : value;
}

export default async function NewBundlePage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const membership = await getMembershipWithRole(["owner", "operator"]);
  if (!membership)
    return (
      <Forbidden description="진단 묶음은 워크스페이스 소유자 또는 작업자만 만들 수 있습니다." />
    );
  const query = await searchParams;
  const parsed = periodSchema.safeParse({
    start: first(query.start),
    end: first(query.end),
  });
  const period = parsed.success ? parsed.data : defaultPeriod();
  const supabase = await createClient();
  const runs = await loadPeriodRuns(
    supabase,
    membership.tenantId,
    period.start,
    period.end,
  );

  return (
    <>
      <PageHeader
        title="진단 묶음 만들기"
        description="기간을 정하고 그 기간에 분석이 끝난 진단 차수를 골라 하나로 묶습니다. 묶음에서 비교·ISMS-P 현황·항목 상세·4종 보고서를 볼 수 있습니다."
        actions={
          <Link href="/assessments/bundles" className={buttonStyles.secondary}>
            <ArrowLeft aria-hidden="true" className="size-4" />
            묶음 목록
          </Link>
        }
      />
      <BundleForm
        key={`${period.start}-${period.end}`}
        bundleId={null}
        initialTitle=""
        period={period}
        runs={runs}
        initialSelected={null}
        basePath="/assessments/bundles/new"
      />
    </>
  );
}
