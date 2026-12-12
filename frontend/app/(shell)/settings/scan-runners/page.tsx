import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { ScanRunnersForm } from "@/components/settings/scan-runners-form";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "스캔 실행기" };

const DESCRIPTION =
  "웹 취약점 점검의 자동 관찰 스캔(OWASP ZAP, 공격 값을 넣지 않는 방식)을 돌릴 점검용 PC 를 등록합니다. 등록하면 토큰을 한 번만 보여 주며, 점검용 PC 의 실행기에 넣어 씁니다. 토큰이 새었거나 PC 를 바꾸면 폐기하세요.";

export default async function ScanRunnersPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="스캔 실행기" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="스캔 실행기는 워크스페이스 소유자만 관리할 수 있습니다."
        />
      </>
    );
  }
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("web_scan_runners")
    .select("id, name, created_at, revoked_at, last_seen_at")
    .eq("tenant_id", owner.tenantId)
    .order("created_at", { ascending: false })
    .limit(100);
  if (error) {
    console.error("스캔 실행기 조회 실패", error.code);
    throw new Error("스캔 실행기 목록을 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader title="스캔 실행기" description={DESCRIPTION} />
      <div className="max-w-3xl">
        <ScanRunnersForm
          runners={data.map((r) => ({
            id: r.id,
            name: r.name,
            createdLabel: formatSeoulDateTime(r.created_at),
            lastSeenLabel: r.last_seen_at
              ? formatSeoulDateTime(r.last_seen_at)
              : null,
            revokedLabel: r.revoked_at
              ? formatSeoulDateTime(r.revoked_at)
              : null,
          }))}
        />
      </div>
    </>
  );
}
