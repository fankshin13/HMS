import type { Metadata } from "next";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { NewAssessmentTabs } from "@/components/assessments/new-assessment-tabs";
import { WebCreateForm } from "@/components/assessments/web-create-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { seoulToday } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "웹 취약점 점검" };

const DESCRIPTION =
  "운영 중인 웹 서비스(URL)를 KISA 2026 웹 애플리케이션 21개 항목으로 점검하고, 결과를 화면에서 직접 입력합니다.";

export default async function NewWebAssessmentPage() {
  const membership = await getMembershipWithRole(["owner", "operator"]);
  if (!membership)
    return (
      <>
        <PageHeader title="신규 진단 차수 시작" description={DESCRIPTION} />
        <Forbidden description="웹 취약점 점검은 워크스페이스 소유자 또는 작업자만 시작할 수 있습니다." />
      </>
    );

  const supabase = await createClient();
  const { data: assets, error } = await supabase
    .from("assets")
    .select("id, hostname, ip_address, purpose, last_assessed_at")
    .eq("tenant_id", membership.tenantId)
    .eq("os_type", "webapp")
    .order("hostname")
    .limit(2000);
  if (error) {
    console.error("웹 자산 조회 실패", error.code);
    throw new Error("웹 자산을 불러오지 못했습니다");
  }

  return (
    <>
      <PageHeader title="신규 진단 차수 시작" description={DESCRIPTION} />
      <NewAssessmentTabs active="web" />
      <WebCreateForm
        defaultTitle={`${seoulToday()} 웹 취약점 점검`}
        assets={assets.map((a) => ({
          id: a.id,
          url: a.hostname,
          ip: a.ip_address,
          serviceName: a.purpose,
          assessed: a.last_assessed_at !== null,
        }))}
      />
    </>
  );
}
