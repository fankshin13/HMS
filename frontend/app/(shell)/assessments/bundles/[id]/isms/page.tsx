import { ArrowLeft, FileText } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { IsmsStatusView } from "@/components/isms/isms-status-view";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { loadBundle } from "@/lib/bundles/server";
import {
  controlStatusSchema,
  indexMappings,
  mappingSchema,
} from "@/lib/isms/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "ISMS-P 통제항목 현황" };

const MAX_VULNERABLE_ROWS = 5000;

export default async function BundleIsmsPage({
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
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();

  const [statusRes, mappingRes, vulnRes] = await Promise.all([
    supabase.rpc("isms_bundle_status", { p_bundle_id: bundle.id }),
    supabase.rpc("isms_effective_mappings", {
      p_tenant_id: membership.tenantId,
    }),
    supabase
      .rpc("bundle_results", { p_bundle_id: bundle.id })
      .select("item_code, assets(hostname:asset_display_name)")
      .eq("final_status", "vulnerable")
      .order("item_code")
      .limit(MAX_VULNERABLE_ROWS),
  ]);
  if (statusRes.error || mappingRes.error || vulnRes.error) {
    console.error(
      "묶음 ISMS-P 현황 조회 실패",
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
  const base = `/assessments/bundles/${bundle.id}`;

  return (
    <>
      <PageHeader
        title="ISMS-P 통제항목 현황"
        description={`${bundle.title} (${bundle.period_start} ~ ${bundle.period_end}) — 묶은 진단 차수의 결과(서버마다 최신)를 ISMS-P 인증기준 통제항목별로 묶어 보여 줍니다.`}
        actions={
          <div className="flex flex-wrap gap-2">
            <Link href={base} className={buttonStyles.secondary}>
              <ArrowLeft aria-hidden="true" className="size-4" />
              묶음으로
            </Link>
            <Link href={`${base}/reports`} className={buttonStyles.secondary}>
              <FileText aria-hidden="true" className="size-4" />
              ISMS-P 보고서(DOCX·PDF)
            </Link>
          </div>
        }
      />
      <IsmsStatusView
        rows={rows}
        byControl={byControl}
        hostsByItem={hostsByItem}
        itemsHref={`${base}/items`}
        isOwner={membership.role === "owner"}
        scopeLabel="진단 묶음"
      />
    </>
  );
}
