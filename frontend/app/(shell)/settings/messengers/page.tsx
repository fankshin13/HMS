import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { AuthorizedMessengersForm } from "@/components/settings/authorized-messengers-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "인가 메신저" };

const DESCRIPTION =
  "사용자 PC 진단(PC-06 메신저 사용 금지)에서 회사가 업무용으로 허용한 메신저를 등록합니다. 등록한 메신저는 양호로 보고 판정 근거에 '인가 메신저'로 표시합니다. 다음 판정부터 반영됩니다(이미 판정한 결과는 그대로).";

const DATE = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "medium",
  timeZone: "Asia/Seoul",
});

export default async function AuthorizedMessengersPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="인가 메신저" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="인가 메신저 설정은 워크스페이스 소유자만 바꿀 수 있습니다."
        />
      </>
    );
  }
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("authorized_messengers")
    .select("id, name, created_at")
    .eq("tenant_id", owner.tenantId)
    .order("name");
  if (error) {
    console.error("인가 메신저 조회 실패", error.code);
    throw new Error("인가 메신저 목록을 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader title="인가 메신저" description={DESCRIPTION} />
      <div className="max-w-2xl">
        <AuthorizedMessengersForm
          items={data.map((row) => ({
            id: row.id,
            name: row.name,
            createdAt: DATE.format(new Date(row.created_at)),
          }))}
        />
      </div>
    </>
  );
}
