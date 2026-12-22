import { ArrowLeft, FilePlus2 } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { TierLimitBadge } from "@/components/billing/tier-limit-badge";
import { UploadForm } from "@/components/upload/upload-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { latestScriptVersions } from "@/lib/scripts/catalog";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "결과 파일 추가" };

const DESCRIPTION =
  "담당자별로 진단 차수를 새로 만들지 않고, 이 차수에 다른 서버의 결과 파일을 더 올립니다. 새로 올린 파일만 판정하고 기존 결과는 그대로 둡니다.";

export default async function AppendAssessmentPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  if (!z.string().uuid().safeParse(id).success) notFound();
  const membership = await getMembershipWithRole(["owner", "operator"]);
  if (!membership)
    return (
      <Forbidden description="결과 파일 추가는 워크스페이스 소유자 또는 작업자만 할 수 있습니다." />
    );

  const supabase = await createClient();
  const { data: run, error } = await supabase
    .from("assessment_runs")
    .select("id, title, status, kind")
    .eq("id", id)
    .maybeSingle();
  if (error) {
    console.error("진단 차수 조회 실패", error.code);
    throw new Error("진단 차수를 불러오지 못했습니다");
  }
  if (!run || run.kind === "web") notFound();

  const back = `/assessments/${id}`;
  const header = (
    <PageHeader
      title="결과 파일 추가"
      description={DESCRIPTION}
      actions={
        <Link href={back} className={buttonStyles.secondary}>
          <ArrowLeft aria-hidden="true" className="size-4" />
          진단 결과로
        </Link>
      }
    />
  );

  if (run.status !== "completed") {
    return (
      <>
        {header}
        <EmptyState
          icon={FilePlus2}
          title="분석이 끝난 진단 차수에만 결과 파일을 추가할 수 있습니다."
          description="분석이 끝나면 다시 시도해 주세요."
          action={
            <Link href={back} className={buttonStyles.primary}>
              진단 결과로 이동
            </Link>
          }
        />
      </>
    );
  }

  const latestVersions = await latestScriptVersions();
  return (
    <>
      {header}
      <ul className="mb-4 list-disc pl-5 text-body text-muted-foreground">
        <li>
          이미 이 차수에 있는 서버는 추가할 수 없습니다(재진단은 새 차수로).
        </li>
        <li>
          이 차수보다 나중에 만든 차수에 결과가 있는 서버도 추가할 수 없습니다.
        </li>
        <li>만들어 둔 보고서는 내용이 바뀌므로 다시 만들어야 합니다.</li>
      </ul>
      <TierLimitBadge tenantId={membership.tenantId} />
      <UploadForm
        defaultTitle={run.title}
        latestVersions={latestVersions}
        isOwner={membership.role === "owner"}
        appendTo={{ runId: run.id, title: run.title }}
      />
    </>
  );
}
