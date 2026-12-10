import { ArrowLeft, Layers, Plus } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음" };

const LIMIT = 200;

export default async function BundlesPage() {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 진단 묶음을 볼 수 있습니다." />
    );
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("assessment_bundles")
    .select(
      "id, title, period_start, period_end, updated_at, assessment_bundle_runs(count)",
    )
    .eq("tenant_id", membership.tenantId)
    .order("updated_at", { ascending: false })
    .limit(LIMIT);
  if (error) {
    console.error("진단 묶음 목록 조회 실패", error.code);
    throw new Error("진단 묶음 목록을 불러오지 못했습니다");
  }

  const canEdit = membership.role !== "viewer";
  const create = canEdit ? (
    <Link href="/assessments/bundles/new" className={buttonStyles.primary}>
      <Plus aria-hidden="true" className="size-4" />새 묶음 만들기
    </Link>
  ) : undefined;

  return (
    <>
      <PageHeader
        title="진단 묶음"
        description="여러 진단 차수를 기간으로 묶어 한 번에 비교·ISMS-P 현황·항목 상세·4종 보고서를 봅니다. 같은 서버가 여러 차수에 있으면 가장 나중 결과만 씁니다."
        actions={
          <div className="flex flex-wrap gap-2">
            <Link href="/assessments" className={buttonStyles.secondary}>
              <ArrowLeft aria-hidden="true" className="size-4" />
              진단 차수
            </Link>
            {create}
          </div>
        }
      />
      {data.length === 0 ? (
        <EmptyState
          icon={Layers}
          title="만든 진단 묶음이 없습니다"
          description="서버마다 따로 등록한 진단 차수를 기간으로 묶으면 보고서를 한 번에 만들 수 있습니다."
          action={create}
        />
      ) : (
        <ul className="flex flex-col gap-2" aria-label="진단 묶음 목록">
          {data.map((bundle) => (
            <li key={bundle.id}>
              <Link
                href={`/assessments/bundles/${bundle.id}`}
                className="flex flex-col gap-1 rounded-md border border-border bg-card p-4 hover:border-primary focus-visible:outline-2 focus-visible:outline-primary"
              >
                <span className="text-h3">{bundle.title}</span>
                <span className="text-caption text-muted-foreground">
                  기간 {bundle.period_start} ~ {bundle.period_end} · 진단 차수{" "}
                  {(
                    bundle.assessment_bundle_runs[0]?.count ?? 0
                  ).toLocaleString("ko-KR")}
                  개 · 수정 {formatSeoulDateTime(bundle.updated_at)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
