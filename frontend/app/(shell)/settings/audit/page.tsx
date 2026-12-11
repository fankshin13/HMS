import { Download, ShieldX } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { PageHeader } from "@/components/common/page-header";
import {
  AUDIT_CATEGORIES,
  AUDIT_CATEGORY_LABELS,
  AUDIT_PAGE_SIZE,
  type AuditCategory,
  auditQuery,
  auditRange,
  parseAuditFilters,
} from "@/lib/audit/model";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "접속·작업 기록" };

const DESCRIPTION =
  "로그인, 보고서 다운로드, 원본 파기, 판정 변경, 조치 과제 변경, 진단 차수 삭제, 자산 합치기, 추가 업로드, 자산 대장 가져오기 기록을 최신순으로 보여 줍니다. 기록은 수정·삭제할 수 없으며 자동으로 지우지 않습니다. 감사 대응용으로 CSV(엑셀) 파일로 내려받을 수 있고, 내려받은 기록도 남습니다.";

const PERIOD_LABELS: Record<string, string> = {
  "7": "최근 7일",
  "30": "최근 30일",
  "90": "최근 90일",
  "365": "최근 1년",
};

export default async function AuditPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner) {
    return (
      <>
        <PageHeader title="접속·작업 기록" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="접속·작업 기록은 워크스페이스 소유자만 볼 수 있습니다."
        />
      </>
    );
  }
  const filters = parseAuditFilters(await searchParams);
  const { from, to } = auditRange(filters);
  const supabase = await createClient();
  const { data, error } = await supabase.rpc("get_audit_trail", {
    p_tenant_id: owner.tenantId,
    p_from: from.toISOString(),
    p_to: to.toISOString(),
    p_category: filters.category,
    p_limit: AUDIT_PAGE_SIZE,
    p_offset: (filters.page - 1) * AUDIT_PAGE_SIZE,
  });
  if (error) {
    console.error("접속·작업 기록 조회 실패", error.code);
    throw new Error("접속·작업 기록을 불러오지 못했습니다");
  }
  const total = Number(data[0]?.total ?? 0);
  const pages = Math.max(1, Math.ceil(total / AUDIT_PAGE_SIZE));

  return (
    <>
      <PageHeader
        title="접속·작업 기록"
        description={DESCRIPTION}
        actions={
          <a
            href={`/api/audit/export?${auditQuery(filters, 1)}`}
            className={`${buttonStyles.secondary} whitespace-nowrap`}
          >
            <Download aria-hidden="true" className="size-4" />
            CSV 내려받기
          </a>
        }
      />
      <form
        method="get"
        role="search"
        aria-label="기록 검색"
        className="mb-4 grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end"
      >
        <div className="flex flex-col gap-1">
          <label htmlFor="audit-period" className={labelStyles}>
            기간
          </label>
          <select
            id="audit-period"
            name="period"
            defaultValue={filters.period}
            className={inputStyles}
          >
            {Object.entries(PERIOD_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="audit-category" className={labelStyles}>
            구분
          </label>
          <select
            id="audit-category"
            name="category"
            defaultValue={filters.category ?? ""}
            className={inputStyles}
          >
            <option value="">전체</option>
            {AUDIT_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {AUDIT_CATEGORY_LABELS[c]}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" className={buttonStyles.primary}>
          조회
        </button>
      </form>
      <p role="status" className="mb-3 text-body text-muted-foreground">
        {PERIOD_LABELS[filters.period]} · {total.toLocaleString("ko-KR")}건
        {pages > 1 ? ` · ${Math.min(filters.page, pages)}/${pages}쪽` : ""}
      </p>
      {data.length === 0 ? (
        <p className="rounded-md border border-border px-3 py-6 text-center text-body text-muted-foreground">
          조건에 맞는 기록이 없습니다.
        </p>
      ) : (
        <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
          {data.map((row, index) => (
            <li
              key={`${row.occurred_at}-${index}`}
              className="grid gap-1 px-3 py-2 sm:grid-cols-[11rem_8rem_1fr]"
            >
              <span className="text-caption text-muted-foreground">
                {formatSeoulDateTime(row.occurred_at)}
              </span>
              <span className="text-body font-medium">
                {AUDIT_CATEGORY_LABELS[row.category as AuditCategory] ??
                  row.category}
              </span>
              <span className="min-w-0 text-body">
                <span className="font-medium">{row.actor_name}</span>
                {row.actor_email && (
                  <span className="text-caption text-muted-foreground">
                    {" "}
                    {row.actor_email}
                  </span>
                )}
                {row.ip_address && (
                  <span className="font-mono text-caption text-muted-foreground">
                    {" "}
                    · {row.ip_address}
                  </span>
                )}
                <span className="block break-words text-caption text-muted-foreground">
                  {[row.target, row.detail].filter(Boolean).join(" · ")}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      {pages > 1 && (
        <nav
          aria-label="페이지"
          className="mt-3 flex items-center justify-between gap-2"
        >
          {filters.page > 1 ? (
            <Link
              href={`/settings/audit?${auditQuery(filters, filters.page - 1)}`}
              className={buttonStyles.secondary}
            >
              이전
            </Link>
          ) : (
            <span />
          )}
          <span className="text-body text-muted-foreground">
            {Math.min(filters.page, pages)} / {pages}
          </span>
          {filters.page < pages ? (
            <Link
              href={`/settings/audit?${auditQuery(filters, filters.page + 1)}`}
              className={buttonStyles.secondary}
            >
              다음
            </Link>
          ) : (
            <span />
          )}
        </nav>
      )}
    </>
  );
}
