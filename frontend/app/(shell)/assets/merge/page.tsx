import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { AssetMergeForm } from "@/components/assets/merge-form";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { type MergeAsset, sameIpGroups } from "@/lib/assets/merge";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "자산 합치기" };

const DESCRIPTION =
  "이름 변경·별칭 등으로 같은 자산이 두 건이 된 경우 한 건으로 합칩니다. 없어질 자산의 진단 결과·원본 로그·조치 과제를 남길 자산으로 옮기고, 두 자산에 같은 항목 과제가 있으면 남길 자산 과제만 살리고 나머지는 '통합됨'으로 보관합니다. 되돌릴 수 없으니 미리보기로 확인한 뒤 실행하세요.";

export default async function AssetMergePage() {
  const owner = await getMembershipWithRole(["owner"]);
  const back = (
    <Link href="/assets" className={buttonStyles.secondary}>
      자산 목록
    </Link>
  );
  if (!owner)
    return (
      <>
        <PageHeader
          title="자산 합치기"
          description={DESCRIPTION}
          actions={back}
        />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="자산 합치기는 워크스페이스 소유자만 할 수 있습니다."
        />
      </>
    );
  const supabase = await createClient();
  const [assetsRes, logRes] = await Promise.all([
    supabase
      .from("assets")
      .select(
        "id, hostname, os_type, ip_address, label, registered_at, last_assessed_at",
      )
      .eq("tenant_id", owner.tenantId)
      .order("hostname")
      .limit(5000),
    supabase
      .from("asset_merges")
      .select(
        "id, source_hostname, target_hostname, results_moved, logs_moved, tasks_moved, tasks_merged, created_at",
      )
      .eq("tenant_id", owner.tenantId)
      .order("created_at", { ascending: false })
      .limit(20),
  ]);
  if (assetsRes.error || logRes.error) {
    console.error(
      "자산 합치기 화면 조회 실패",
      assetsRes.error?.code ?? logRes.error?.code,
    );
    throw new Error("자산 목록을 불러오지 못했습니다");
  }
  const assets: MergeAsset[] = assetsRes.data.map((a) => ({
    id: a.id,
    hostname: a.hostname,
    osType: a.os_type,
    ip: a.ip_address,
    label: a.label,
    registered: a.registered_at !== null,
    lastAssessedAt: a.last_assessed_at,
  }));

  return (
    <>
      <PageHeader
        title="자산 합치기"
        description={DESCRIPTION}
        actions={back}
      />
      <div className="flex max-w-3xl flex-col gap-10">
        <AssetMergeForm assets={assets} candidates={sameIpGroups(assets)} />
        <section className="flex flex-col gap-2">
          <h2 className="text-h3">합치기 이력</h2>
          {logRes.data.length === 0 ? (
            <p className="text-body text-muted-foreground">
              합치기 이력이 없습니다.
            </p>
          ) : (
            <ul className="divide-y divide-border rounded-md border border-border">
              {logRes.data.map((log) => (
                <li key={log.id} className="flex flex-col gap-0.5 p-3">
                  <span className="font-medium">
                    <span className="font-mono">{log.source_hostname}</span> →{" "}
                    <span className="font-mono">{log.target_hostname}</span>
                  </span>
                  <span className="text-caption text-muted-foreground">
                    {formatSeoulDateTime(log.created_at)} · 결과{" "}
                    {log.results_moved} · 로그 {log.logs_moved} · 과제 이동{" "}
                    {log.tasks_moved} · 통합 {log.tasks_merged}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
