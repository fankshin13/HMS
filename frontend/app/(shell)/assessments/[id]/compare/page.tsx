import { Download, GitCompareArrows } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { loadCompareContext } from "@/lib/compare/load";
import { CompareView } from "@/components/compare/compare-view";
import {
  type Change,
  compareQuery,
  parseCompareFilters,
} from "@/lib/compare/model";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 비교" };

export default async function ComparePage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 진단 비교를 볼 수 있습니다." />
    );
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const filters = parseCompareFilters(await searchParams);
  const supabase = await createClient();
  const context = await loadCompareContext(supabase, id.data, filters.base);
  if (!context) notFound();
  const { target, candidates, base } = context;

  const header = (
    <PageHeader
      title="진단 비교"
      description={`이번: ${target.title} (${formatSeoulDateTime(target.created_at)}) — 같은 서버·같은 항목의 판정 변화를 보여 줍니다.`}
      actions={
        base ? (
          <a
            href={`/api/assessments/${target.id}/compare/export?base=${base.id}`}
            className={`${buttonStyles.secondary} whitespace-nowrap`}
          >
            <Download aria-hidden="true" className="size-4" />
            CSV 내려받기
          </a>
        ) : undefined
      }
    />
  );
  if (target.status !== "completed" || !base) {
    return (
      <>
        {header}
        <EmptyState
          icon={GitCompareArrows}
          title={
            target.status !== "completed"
              ? "분석이 끝난 뒤 비교할 수 있습니다"
              : "비교할 이전 진단이 없습니다"
          }
          description="완료된 진단 차수가 두 개 이상 있어야 비교할 수 있습니다."
          action={
            <Link
              href={`/assessments/${target.id}`}
              className={buttonStyles.secondary}
            >
              진단 결과로 돌아가기
            </Link>
          }
        />
      </>
    );
  }

  const { data, error } = await supabase.rpc("compare_assessment_runs", {
    p_base_run_id: base.id,
    p_target_run_id: target.id,
  });
  if (error) {
    console.error("진단 비교 실패", error.code);
    throw new Error("진단 비교 결과를 불러오지 못했습니다");
  }
  const href = (change?: Change, p = 1) =>
    `/assessments/${target.id}/compare?${compareQuery({ base: base.id, change, page: p })}`;

  return (
    <>
      {header}
      <form method="get" className="mb-4 flex flex-wrap items-end gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <label htmlFor="compare-base" className={labelStyles}>
            비교 기준(이전 진단)
          </label>
          <select
            id="compare-base"
            name="base"
            defaultValue={base.id}
            className={inputStyles}
          >
            {candidates.map((c) => (
              <option key={c.id} value={c.id}>
                {c.title} · {formatSeoulDateTime(c.created_at)} · 자산{" "}
                {c.total_assets}대
              </option>
            ))}
          </select>
        </div>
        <button type="submit" className={buttonStyles.primary}>
          비교
        </button>
      </form>

      <CompareView
        data={data}
        change={filters.change}
        page={filters.page}
        href={href}
      />
    </>
  );
}
