import { ArrowLeft } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { BundleForm } from "@/components/bundles/bundle-form";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { periodSchema } from "@/lib/bundles/bundles";
import { loadBundle, loadPeriodRuns } from "@/lib/bundles/server";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "진단 묶음 고치기" };

function first(value: string | string[] | undefined) {
  return Array.isArray(value) ? value[0] : value;
}

export default async function EditBundlePage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const membership = await getMembershipWithRole(["owner", "operator"]);
  if (!membership)
    return (
      <Forbidden description="진단 묶음은 워크스페이스 소유자 또는 작업자만 고칠 수 있습니다." />
    );
  const supabase = await createClient();
  const bundle = await loadBundle(supabase, id.data);
  if (!bundle) notFound();

  const query = await searchParams;
  const parsed = periodSchema.safeParse({
    start: first(query.start),
    end: first(query.end),
  });
  const period = parsed.success
    ? parsed.data
    : { start: bundle.period_start, end: bundle.period_end };
  const runs = await loadPeriodRuns(
    supabase,
    membership.tenantId,
    period.start,
    period.end,
  );
  const back = `/assessments/bundles/${bundle.id}`;

  return (
    <>
      <PageHeader
        title={`진단 묶음 고치기 · ${bundle.title}`}
        description="이름·기간·진단 차수를 바꿀 수 있습니다. 저장하면 만들어 둔 묶음 보고서는 만료되어 다시 생성해야 합니다."
        actions={
          <Link href={back} className={buttonStyles.secondary}>
            <ArrowLeft aria-hidden="true" className="size-4" />
            묶음으로
          </Link>
        }
      />
      <BundleForm
        key={`${period.start}-${period.end}`}
        bundleId={bundle.id}
        initialTitle={bundle.title}
        period={period}
        runs={runs}
        initialSelected={bundle.runIds}
        basePath={`${back}/edit`}
      />
    </>
  );
}
