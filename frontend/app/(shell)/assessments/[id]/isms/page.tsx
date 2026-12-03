import {
  CircleCheck,
  CircleMinus,
  CircleX,
  FileText,
  type LucideIcon,
  ShieldAlert,
  TriangleAlert,
} from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import {
  type ControlStatus,
  ISMS_STATUSES,
  ISMS_STATUS_HELP,
  ISMS_STATUS_LABELS,
  ISMS_STATUS_TONES,
  type IsmsStatus,
  compareItemCodes,
  controlStatusSchema,
  groupByDomain,
  indexMappings,
  mappingSchema,
  summarizeStatuses,
} from "@/lib/isms/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "ISMS-P 통제항목 현황" };

const ICONS: Record<IsmsStatus, LucideIcon> = {
  compliant: CircleCheck,
  partial: TriangleAlert,
  noncompliant: CircleX,
  not_applicable: CircleMinus,
};
const MAX_VULNERABLE_ROWS = 5000;
const SHOWN_PER_CONTROL = 20;

function StatusLabel({ status }: { status: IsmsStatus }) {
  const Icon = ICONS[status];
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap font-medium ${ISMS_STATUS_TONES[status]}`}
    >
      <Icon aria-hidden="true" className="size-4" />
      {ISMS_STATUS_LABELS[status]}
    </span>
  );
}

function Counts({ row }: { row: ControlStatus }) {
  const parts = [
    `판정 ${row.item_count}`,
    `양호 ${row.good_count}`,
    `취약 ${row.vulnerable_count}`,
    row.accepted_count > 0 ? `위험 수용 ${row.accepted_count}` : null,
    row.na_count > 0 ? `해당없음 ${row.na_count}` : null,
    row.overdue_count > 0 ? `기한 초과 ${row.overdue_count}` : null,
  ].filter(Boolean);
  return (
    <span className="text-caption text-muted-foreground">
      {parts.join(" · ")}
    </span>
  );
}

export default async function IsmsStatusPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 ISMS-P 현황을 볼 수 있습니다." />
    );
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) notFound();
  const supabase = await createClient();
  const { data: run, error: runError } = await supabase
    .from("assessment_runs")
    .select("id, title, status, created_at")
    .eq("id", id.data)
    .maybeSingle();
  if (runError) {
    console.error("진단 차수 조회 실패", runError.code);
    throw new Error("진단 차수를 불러오지 못했습니다");
  }
  if (!run) notFound();

  const base = `/assessments/${run.id}`;
  const header = (
    <PageHeader
      title="ISMS-P 통제항목 현황"
      description={`${run.title} (${formatSeoulDateTime(run.created_at)}) — 기술적 취약점 진단 결과를 ISMS-P 인증기준 통제항목별로 묶어 보여 줍니다.`}
      actions={
        <Link href={`${base}/reports`} className={buttonStyles.secondary}>
          <FileText aria-hidden="true" className="size-4" />
          ISMS-P 보고서(DOCX·PDF)
        </Link>
      }
    />
  );
  if (run.status !== "completed") {
    return (
      <>
        {header}
        <EmptyState
          icon={ShieldAlert}
          title="분석이 끝난 뒤 볼 수 있습니다"
          description="진단 차수의 자동 판정이 완료되면 통제항목별 현황이 만들어집니다."
        />
      </>
    );
  }

  const [statusRes, mappingRes, vulnRes] = await Promise.all([
    supabase.rpc("isms_control_status", { p_run_id: run.id }),
    supabase.rpc("isms_effective_mappings", {
      p_tenant_id: membership.tenantId,
    }),
    supabase
      .from("inspection_item_results")
      .select("item_code, assets(hostname)")
      .eq("assessment_run_id", run.id)
      .eq("final_status", "vulnerable")
      .order("item_code")
      .limit(MAX_VULNERABLE_ROWS),
  ]);
  if (statusRes.error || mappingRes.error || vulnRes.error) {
    console.error(
      "ISMS-P 현황 조회 실패",
      statusRes.error?.code ?? mappingRes.error?.code ?? vulnRes.error?.code,
    );
    throw new Error("ISMS-P 현황을 불러오지 못했습니다");
  }
  const rows = z.array(controlStatusSchema).parse(statusRes.data);
  const { byControl } = indexMappings(
    z.array(mappingSchema).parse(mappingRes.data),
  );
  const hostsByItem = new Map<string, string[]>();
  for (const r of vulnRes.data) {
    const host = r.assets?.hostname ?? "(알 수 없음)";
    hostsByItem.set(r.item_code, [
      ...(hostsByItem.get(r.item_code) ?? []),
      host,
    ]);
  }
  const summary = summarizeStatuses(rows);
  const vulnerableFor = (code: string) =>
    (byControl.get(code) ?? [])
      .filter((item) => hostsByItem.has(item))
      .sort(compareItemCodes);

  return (
    <>
      {header}
      <section
        aria-label="통제항목 현황 요약"
        className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4"
      >
        {ISMS_STATUSES.map((status) => (
          <div
            key={status}
            className="flex flex-col gap-1 rounded-md border border-border p-3"
          >
            <StatusLabel status={status} />
            <span className="text-h2">{summary[status]}</span>
            <span className="text-caption text-muted-foreground">
              {ISMS_STATUS_HELP[status]}
            </span>
          </div>
        ))}
      </section>
      <p className="mb-4 text-body text-muted-foreground">
        진단 항목과 통제항목의 대응은{" "}
        {membership.role === "owner" ? (
          <Link
            href="/settings/isms"
            className="text-primary underline underline-offset-4"
          >
            설정 &gt; ISMS-P 대응표
          </Link>
        ) : (
          "설정 > ISMS-P 대응표(소유자)"
        )}
        에서 바꿀 수 있습니다. 2.11.2 는 진단 차수 전체 판정과 조치 기한 준수로
        판단합니다.
      </p>
      <div className="flex flex-col gap-6">
        {groupByDomain(rows).map((group) => (
          <section
            key={group.domain}
            aria-labelledby={`domain-${group.rows[0]?.control_code}`}
          >
            <h2
              id={`domain-${group.rows[0]?.control_code}`}
              className="mb-2 text-h3"
            >
              {group.domain}
            </h2>
            <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
              {group.rows.map((row) => {
                const items =
                  row.control_code === "2.11.2"
                    ? []
                    : vulnerableFor(row.control_code);
                return (
                  <li key={row.control_code} className="px-3 py-2">
                    <details>
                      <summary className="grid min-h-11 cursor-pointer grid-cols-[4rem_1fr_auto] items-center gap-x-3 gap-y-1">
                        <span className="font-mono text-caption">
                          {row.control_code}
                        </span>
                        <span className="flex flex-col">
                          <span className="font-medium">{row.name}</span>
                          <Counts row={row} />
                        </span>
                        <StatusLabel status={row.status} />
                      </summary>
                      <div className="mt-2 flex flex-col gap-2 pl-[4.75rem] text-body">
                        <p className="text-muted-foreground">
                          {row.description}
                        </p>
                        {items.length > 0 ? (
                          <ul className="flex flex-col gap-1">
                            {items.slice(0, SHOWN_PER_CONTROL).map((item) => {
                              const hosts = hostsByItem.get(item) ?? [];
                              return (
                                <li key={item}>
                                  <Link
                                    href={`${base}/items?status=vulnerable&item=${encodeURIComponent(item)}`}
                                    className="font-mono text-primary underline underline-offset-4"
                                  >
                                    {item}
                                  </Link>{" "}
                                  취약 {hosts.length}대:{" "}
                                  {hosts.slice(0, 5).join(", ")}
                                  {hosts.length > 5
                                    ? ` 외 ${hosts.length - 5}대`
                                    : ""}
                                </li>
                              );
                            })}
                            {items.length > SHOWN_PER_CONTROL && (
                              <li className="text-muted-foreground">
                                외 {items.length - SHOWN_PER_CONTROL}개 항목
                              </li>
                            )}
                          </ul>
                        ) : row.control_code === "2.11.2" ? (
                          <p>
                            이번 진단 차수에서 {row.item_count}건을 판정했고,
                            조치 기한을 넘긴 미조치 취약은 {row.overdue_count}
                            건입니다.{" "}
                            <Link
                              href="/remediation"
                              className="text-primary underline underline-offset-4"
                            >
                              조치 이행 보기
                            </Link>
                          </p>
                        ) : (
                          <p>남은 취약 항목이 없습니다.</p>
                        )}
                      </div>
                    </details>
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
      </div>
    </>
  );
}
