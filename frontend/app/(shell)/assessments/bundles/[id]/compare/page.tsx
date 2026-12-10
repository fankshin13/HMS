import { ArrowLeft } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { CompareView } from "@/components/compare/compare-view";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { loadBundle } from "@/lib/bundles/server";
import {
  type Change,
  compareQuery,
  parseCompareFilters,
} from "@/lib/compare/model";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음 비교" };

export default async function BundleComparePage({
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
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();

  const { data, error } = await supabase.rpc("compare_bundle", {
    p_bundle_id: bundle.id,
  });
  if (error) {
    console.error("진단 묶음 비교 실패", error.code);
    throw new Error("진단 비교 결과를 불러오지 못했습니다");
  }
  // 서버마다 비교 기준(직전 진단)이 다르므로 줄마다 기준 차수를 적는다.
  const baseByAsset = new Map<string, string>();
  for (const row of data) {
    if (baseByAsset.has(row.asset_id)) continue;
    baseByAsset.set(
      row.asset_id,
      row.base_run_title && row.base_run_created_at
        ? `기준: ${row.base_run_title} (${formatSeoulDateTime(row.base_run_created_at)})`
        : "기준: 직전 진단 없음",
    );
  }
  const href = (change?: Change, p = 1) =>
    `/assessments/bundles/${bundle.id}/compare?${compareQuery({ base: undefined, change, page: p })}`;

  return (
    <>
      <PageHeader
        title={`진단 비교 · ${bundle.title}`}
        description="서버마다 이 묶음의 결과와 그 서버의 직전 완료 진단을 비교합니다. 기준 진단은 서버마다 다를 수 있어 항목마다 표시합니다."
        actions={
          <Link
            href={`/assessments/bundles/${bundle.id}`}
            className={buttonStyles.secondary}
          >
            <ArrowLeft aria-hidden="true" className="size-4" />
            묶음으로
          </Link>
        }
      />
      <CompareView
        data={data}
        change={filters.change}
        page={filters.page}
        href={href}
        rowNote={(r) => baseByAsset.get(r.asset_id) ?? null}
      />
    </>
  );
}
