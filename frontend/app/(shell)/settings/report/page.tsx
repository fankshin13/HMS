import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import {
  ReportLogoForm,
  ReportSettingsForm,
} from "@/components/settings/report-settings-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import {
  DEFAULT_CLASSIFICATION,
  byteaToDataUrl,
} from "@/lib/report-settings/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "보고서 표기" };

const DESCRIPTION =
  "보고서 표지·머리글·바닥글에 넣을 회사명, 보안등급 문구, 표지 로고를 설정합니다. 다음에 만드는 보고서부터 반영됩니다(이미 만든 보고서는 그대로).";

export default async function ReportSettingsPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="보고서 표기" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="보고서 표기 설정은 워크스페이스 소유자만 바꿀 수 있습니다."
        />
      </>
    );
  }
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("report_settings")
    .select("company_name, classification, logo, logo_content_type")
    .eq("tenant_id", owner.tenantId)
    .maybeSingle();
  if (error) {
    console.error("보고서 표기 설정 조회 실패", error.code);
    throw new Error("보고서 표기 설정을 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader title="보고서 표기" description={DESCRIPTION} />
      <div className="flex max-w-2xl flex-col gap-8">
        <ReportSettingsForm
          workspaceName={owner.tenantName}
          values={{
            companyName: data?.company_name ?? "",
            classification: data?.classification ?? DEFAULT_CLASSIFICATION,
          }}
        />
        <ReportLogoForm
          logoUrl={byteaToDataUrl(
            data?.logo ?? null,
            data?.logo_content_type ?? null,
          )}
        />
      </div>
    </>
  );
}
