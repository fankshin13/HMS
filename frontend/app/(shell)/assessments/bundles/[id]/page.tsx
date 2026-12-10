import {
  ArrowLeft,
  FileText,
  GitCompareArrows,
  ListChecks,
  Pencil,
  ShieldCheck,
} from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { DeleteBundleButton } from "@/components/bundles/delete-bundle-button";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { RUN_STATUS_LABELS } from "@/lib/assessments/labels";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { overviewSchema } from "@/lib/bundles/bundles";
import { loadBundle } from "@/lib/bundles/server";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음" };

export default async function BundlePage({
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
      <Forbidden description="워크스페이스 구성원만 진단 묶음을 볼 수 있습니다." />
    );
  const supabase = await createClient();
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();

  const overviewRes = await supabase.rpc("get_bundle_overview", {
    p_bundle_id: bundle.id,
  });
  if (overviewRes.error) {
    console.error("진단 묶음 요약 조회 실패", overviewRes.error.code);
    throw new Error("진단 묶음을 불러오지 못했습니다");
  }
  const overview = overviewSchema.parse(overviewRes.data[0]);
  const runs = bundle.runs;
  const notReady = runs.filter((r) => r.status !== "completed").length;
  const canEdit = membership.role !== "viewer";
  const base = `/assessments/bundles/${bundle.id}`;

  return (
    <>
      <PageHeader
        title={bundle.title}
        description={`기간 ${bundle.period_start} ~ ${bundle.period_end} · 진단 차수 ${overview.run_count.toLocaleString("ko-KR")}개를 묶은 결과입니다. 같은 서버가 여러 차수에 있으면 가장 나중에 등록된 차수의 결과만 씁니다.`}
        actions={
          <div className="flex flex-wrap gap-2">
            <Link
              href="/assessments/bundles"
              className={buttonStyles.secondary}
            >
              <ArrowLeft aria-hidden="true" className="size-4" />
              묶음 목록
            </Link>
            <Link href={`${base}/compare`} className={buttonStyles.secondary}>
              <GitCompareArrows aria-hidden="true" className="size-4" />
              이전 진단과 비교
            </Link>
            <Link href={`${base}/isms`} className={buttonStyles.secondary}>
              <ShieldCheck aria-hidden="true" className="size-4" />
              ISMS-P 현황
            </Link>
            <Link href={`${base}/items`} className={buttonStyles.secondary}>
              <ListChecks aria-hidden="true" className="size-4" />
              항목 상세
            </Link>
            <Link href={`${base}/reports`} className={buttonStyles.primary}>
              <FileText aria-hidden="true" className="size-4" />
              4종 보고서
            </Link>
          </div>
        }
      />

      <section
        aria-label="묶음 요약"
        className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4"
      >
        {[
          { label: "서버(최신 결과 기준)", value: overview.total_assets },
          { label: "여러 차수에 있는 서버", value: overview.superseded_assets },
          { label: "수동 검토 필요 로그", value: overview.quarantined_logs },
          { label: "취약 항목", value: overview.vulnerable_count },
        ].map((card) => (
          <div
            key={card.label}
            className="flex flex-col gap-1 rounded-md border border-border bg-card p-3"
          >
            <span className="text-caption text-muted-foreground">
              {card.label}
            </span>
            <span className="text-h2">
              {card.value.toLocaleString("ko-KR")}
            </span>
          </div>
        ))}
        <p className="col-span-2 text-caption text-muted-foreground lg:col-span-4">
          점검 {overview.total_checks.toLocaleString("ko-KR")}건 · 양호{" "}
          {overview.good_count.toLocaleString("ko-KR")} · 취약{" "}
          {overview.vulnerable_count.toLocaleString("ko-KR")} (긴급{" "}
          {overview.critical_count.toLocaleString("ko-KR")} · 경고{" "}
          {overview.warning_count.toLocaleString("ko-KR")} · 주의{" "}
          {overview.caution_count.toLocaleString("ko-KR")}) · 해당없음{" "}
          {overview.na_count.toLocaleString("ko-KR")}
        </p>
      </section>

      {notReady > 0 && (
        <p className="mb-6 rounded-md border border-status-warning px-3 py-2 text-body">
          분석 중인 진단 차수가 {notReady}개 있습니다(결과 파일 추가 등). 분석이
          끝나야 묶음 보고서를 만들 수 있습니다.
        </p>
      )}

      <section aria-labelledby="runs-title" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="runs-title" className="text-h3">
            묶은 진단 차수 ({runs.length.toLocaleString("ko-KR")}개)
          </h2>
          {canEdit && (
            <div className="flex flex-wrap gap-2">
              <Link href={`${base}/edit`} className={buttonStyles.secondary}>
                <Pencil aria-hidden="true" className="size-4" />
                묶음 고치기
              </Link>
              <DeleteBundleButton bundleId={bundle.id} title={bundle.title} />
            </div>
          )}
        </div>
        <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
          {runs.map((run) => (
            <li
              key={run.id}
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
            >
              <Link
                href={`/assessments/${run.id}`}
                className="min-w-0 font-medium underline-offset-4 hover:underline"
              >
                {run.title}
              </Link>
              <span className="text-caption text-muted-foreground">
                {formatSeoulDateTime(run.created_at)} · 서버{" "}
                {run.total_assets.toLocaleString("ko-KR")} · 취약{" "}
                {run.vulnerable_items_count.toLocaleString("ko-KR")}
                {run.status !== "completed" &&
                  ` · ${RUN_STATUS_LABELS[run.status]}`}
              </span>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
