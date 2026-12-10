import { ArrowLeft } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { ReportCenter } from "@/components/reports/report-center";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { loadBundle } from "@/lib/bundles/server";
import { loadBundleReportStatus } from "@/lib/reports/status";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음 보고서" };

export default async function BundleReportsPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 보고서를 볼 수 있습니다." />
    );
  const supabase = await createClient();
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();
  const status = await loadBundleReportStatus(supabase, bundle.id);
  if (!status) notFound();

  return (
    <>
      <PageHeader
        title={`4종 보고서 · ${bundle.title}`}
        description={`진단 차수 ${bundle.runs.length.toLocaleString("ko-KR")}개를 묶은 결과(서버마다 최신)로 상세 결과 보고서, 결과 보고서, 위험평가 결과 및 조치계획서, ISMS-P 이행 현황을 DOCX·PDF로 한 번에 만듭니다.`}
        actions={
          <Link
            href={`/assessments/bundles/${bundle.id}`}
            className={buttonStyles.secondary}
          >
            <ArrowLeft aria-hidden="true" className="size-4" />
            묶음으로
          </Link>
        }
      />
      <ReportCenter
        apiBase={`/api/assessments/bundles/${bundle.id}/reports`}
        purgeUrl={null}
        retentionNote="묶음 보고서는 원본 진단 로그를 지우지 않습니다(원본은 각 진단 차수에서 관리). 보고서 파일은 생성 24시간 뒤 자동 삭제되며, 묶음을 고치면 바로 만료됩니다."
        initial={status}
        canGenerate={membership.role !== "viewer"}
      />
    </>
  );
}
