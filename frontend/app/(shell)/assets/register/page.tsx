import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { AssetRegisterForm } from "@/components/assets/register-form";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { REGISTER_KINDS } from "@/lib/asset-register/model";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "자산 대장 등록" };

const DESCRIPTION =
  "회사 정보자산 목록(엑셀)의 PC·서버·DBMS 시트를 올려 자산을 미리 등록하고 사용부서·중요도·담당자를 한꺼번에 지정합니다. 진단 결과와는 호스트명으로 연결되며, 호스트명이 없는 행은 건너뜁니다. 등록 전에 미리보기로 바뀔 내용을 확인합니다.";

export default async function AssetRegisterPage() {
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
          title="자산 대장 등록"
          description={DESCRIPTION}
          actions={back}
        />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="자산 대장은 워크스페이스 소유자만 등록할 수 있습니다."
        />
      </>
    );
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("asset_register_imports")
    .select(
      "id, kind, file_name, sheet_name, inserted, updated, unchanged, skipped, created_at",
    )
    .eq("tenant_id", owner.tenantId)
    .order("created_at", { ascending: false })
    .limit(10);
  if (error) {
    console.error("자산 대장 등록 이력 조회 실패", error.code);
    throw new Error("자산 대장 등록 이력을 불러오지 못했습니다");
  }
  return (
    <>
      <PageHeader
        title="자산 대장 등록"
        description={DESCRIPTION}
        actions={back}
      />
      <div className="flex max-w-3xl flex-col gap-10">
        <AssetRegisterForm />
        <section className="flex flex-col gap-2">
          <h2 className="text-h3">최근 등록 이력</h2>
          {data.length === 0 ? (
            <p className="text-body text-muted-foreground">
              등록 이력이 없습니다.
            </p>
          ) : (
            <ul className="divide-y divide-border rounded-md border border-border">
              {data.map((log) => (
                <li key={log.id} className="flex flex-col gap-0.5 p-3">
                  <span className="font-medium">
                    [
                    {REGISTER_KINDS.find((k) => k.value === log.kind)?.label ??
                      log.kind}
                    ] {log.file_name} · {log.sheet_name}
                  </span>
                  <span className="text-caption text-muted-foreground">
                    {formatSeoulDateTime(log.created_at)} · 등록 {log.inserted}{" "}
                    · 변경 {log.updated} · 변경 없음 {log.unchanged} · 건너뜀{" "}
                    {log.skipped}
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
