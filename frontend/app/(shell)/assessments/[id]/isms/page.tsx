import { FileText, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { IsmsStatusView } from "@/components/isms/isms-status-view";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import {
  controlStatusSchema,
  indexMappings,
  mappingSchema,
} from "@/lib/isms/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "ISMS-P 통제항목 현황" };

const MAX_VULNERABLE_ROWS = 5000;

export default async function IsmsStatusPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 ISMS-P 현황을 볼 수 있습니다." />
    );
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const supabase = await createClient();
  const { data: run, error: runError } = await supabase
    .from("assessment_runs")
    .select("id, title, status, created_at")
    .eq("id", id.data)
    .maybeSingle();
  if (runError) {
    console.error("진단 차수 조회 실패", runError.code);
    throw new Error("진단 차수를 불러오지 못했습니다");
  }
  if (!run) notFound();

  const base = `/assessments/${run.id}`;
  const header = (
    <PageHeader
      title="ISMS-P 통제항목 현황"
      description={`${run.title} (${formatSeoulDateTime(run.created_at)}) — 기술적 취약점 진단 결과를 ISMS-P 인증기준 통제항목별로 묶어 보여 줍니다.`}
      actions={
        <Link href={`${base}/reports`} className={buttonStyles.secondary}>
          <FileText aria-hidden="true" className="size-4" />
          ISMS-P 보고서(DOCX·PDF)
        </Link>
      }
    />
  );
  if (run.status !== "completed") {
    return (
      <>
        {header}
        <EmptyState
          icon={ShieldAlert}
          title="분석이 끝난 뒤 볼 수 있습니다"
          description="진단 차수의 자동 판정이 완료되면 통제항목별 현황이 만들어집니다."
        />
      </>
    );
  }

  const [statusRes, mappingRes, vulnRes] = await Promise.all([
    supabase.rpc("isms_control_status", { p_run_id: run.id }),
    supabase.rpc("isms_effective_mappings", {
      p_tenant_id: membership.tenantId,
    }),
    supabase
      .from("inspection_item_results")
      .select("item_code, assets(hostname:asset_display_name)")
      .eq("assessment_run_id", run.id)
      .eq("final_status", "vulnerable")
      .order("item_code")
      .limit(MAX_VULNERABLE_ROWS),
  ]);
  if (statusRes.error || mappingRes.error || vulnRes.error) {
    console.error(
      "ISMS-P 현황 조회 실패",
      statusRes.error?.code ?? mappingRes.error?.code ?? vulnRes.error?.code,
    );
    throw new Error("ISMS-P 현황을 불러오지 못했습니다");
  }
  const rows = z.array(controlStatusSchema).parse(statusRes.data);
  const { byControl } = indexMappings(
    z.array(mappingSchema).parse(mappingRes.data),
  );
  const hostsByItem = new Map<string, string[]>();
  for (const r of vulnRes.data) {
    const host = r.assets?.hostname ?? "(알 수 없음)";
    hostsByItem.set(r.item_code, [
      ...(hostsByItem.get(r.item_code) ?? []),
      host,
    ]);
  }

  return (
    <>
      {header}
      <IsmsStatusView
        rows={rows}
        byControl={byControl}
        hostsByItem={hostsByItem}
        itemsHref={`${base}/items`}
        isOwner={membership.role === "owner"}
        scopeLabel="진단 차수"
      />
    </>
  );
}
