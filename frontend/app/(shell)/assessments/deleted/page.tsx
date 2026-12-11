import { ArrowLeft, Trash2 } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "삭제된 진단 차수" };

const PAGE_SIZE = 20;
const pageSchema = z.coerce.number().int().min(1).catch(1);

export default async function DeletedRunsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 삭제된 진단 차수를 볼 수 있습니다." />
    );
  const raw = (await searchParams).page;
  const page = pageSchema.parse(Array.isArray(raw) ? raw[0] : raw);

  const supabase = await createClient();
  const { data, error } = await supabase.rpc("list_deleted_runs", {
    p_tenant_id: membership.tenantId,
    p_limit: PAGE_SIZE,
    p_offset: (page - 1) * PAGE_SIZE,
  });
  if (error) {
    console.error("삭제된 진단 차수 조회 실패", error.code);
    throw new Error("삭제된 진단 차수를 불러오지 못했습니다");
  }
  const total = Number(data[0]?.total ?? 0);
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const back = (
    <Link href="/assessments" className={buttonStyles.secondary}>
      <ArrowLeft aria-hidden="true" className="size-4" />
      진단 차수 목록
    </Link>
  );

  return (
    <>
      <PageHeader
        title="삭제된 진단 차수"
        description="삭제한 진단 차수와 삭제한 사람·사유를 최신순으로 보여 줍니다. 삭제된 차수는 목록·대시보드·보고서·비교에서 빠지며 되살릴 수 없습니다. 이 기록은 수정·삭제할 수 없습니다."
        actions={back}
      />
      {data.length === 0 ? (
        <EmptyState
          icon={Trash2}
          title="삭제된 진단 차수가 없습니다"
          description="진단 차수 상세 화면에서 차수를 삭제하면 이곳에 기록이 남습니다."
        />
      ) : (
        <section
          aria-labelledby="deleted-title"
          className="flex flex-col gap-3"
        >
          <h2 id="deleted-title" className="sr-only">
            삭제된 진단 차수 목록
          </h2>
          <p role="status" className="text-body text-muted-foreground">
            전체 {total.toLocaleString("ko-KR")}건
          </p>
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
            {data.map((row) => (
              <li
                key={row.run_id}
                className="grid gap-1 px-3 py-2 sm:grid-cols-[11rem_1fr]"
              >
                <span className="text-caption text-muted-foreground">
                  {formatSeoulDateTime(row.deleted_at)} 삭제
                </span>
                <span className="min-w-0 text-body">
                  <span className="break-words font-medium">{row.title}</span>
                  <span className="block text-caption text-muted-foreground">
                    등록 {formatSeoulDateTime(row.run_created_at)} · 삭제한 사람{" "}
                    {row.deleted_by_name}
                  </span>
                  <span className="block text-caption text-muted-foreground">
                    판정 {row.result_count.toLocaleString("ko-KR")}건 · 결과
                    파일 {row.log_count.toLocaleString("ko-KR")}개 제외 · 조치
                    과제 {row.repointed_task_count.toLocaleString("ko-KR")}건
                    재반영 · 묶음 {row.removed_bundle_count}개에서 빠짐
                  </span>
                  <span className="block break-words text-caption">
                    사유: {row.reason}
                  </span>
                </span>
              </li>
            ))}
          </ul>
          {pages > 1 && (
            <nav
              aria-label="페이지"
              className="flex items-center justify-between gap-2"
            >
              {page > 1 ? (
                <Link
                  href={`/assessments/deleted?page=${page - 1}`}
                  className={buttonStyles.secondary}
                >
                  이전
                </Link>
              ) : (
                <span />
              )}
              <span className="text-body text-muted-foreground">
                {page} / {pages}
              </span>
              {page < pages ? (
                <Link
                  href={`/assessments/deleted?page=${page + 1}`}
                  className={buttonStyles.secondary}
                >
                  다음
                </Link>
              ) : (
                <span />
              )}
            </nav>
          )}
        </section>
      )}
    </>
  );
}
