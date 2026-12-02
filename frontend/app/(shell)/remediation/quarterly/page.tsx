import { Download, LoaderCircle } from "lucide-react";
import type { Metadata } from "next";
import { buttonStyles } from "@/components/common/button-styles";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import {
  GenerateQuarterly,
  QuarterlyPoller,
} from "@/components/remediation/quarterly-actions";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatBytes, formatSeoulDateTime } from "@/lib/format";
import { recentQuarters } from "@/lib/remediation/quarterly";
import { seoulToday } from "@/lib/remediation/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "조치 결과 보고서" };

const DESCRIPTION =
  "분기별 조치 실적(신규 발견·완료·기한 준수율)과 작성일 기준 현황(진행 중·기한 초과), 위험 수용, 조치 증빙(SHA-256), 정기 진단 이행을 한 문서(DOCX·PDF)로 만듭니다. 만든 파일은 24시간 보관되며, 내려받기는 접속·작업 기록에 남습니다.";

export default async function QuarterlyReportPage() {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 조치 결과 보고서를 볼 수 있습니다." />
    );
  const supabase = await createClient();
  const { data: jobs, error } = await supabase
    .from("remediation_report_jobs")
    .select(
      "id, period_start, status, error_message, completed_at, docx_path, pdf_path, docx_bytes, pdf_bytes, expires_at",
    )
    .eq("tenant_id", membership.tenantId);
  if (error) {
    console.error("조치 결과 보고서 조회 실패", error.code);
    throw new Error("조치 결과 보고서를 불러오지 못했습니다");
  }
  const byStart = new Map(jobs.map((j) => [j.period_start, j]));
  const quarters = recentQuarters(seoulToday(), 8);
  const canGenerate = membership.role !== "viewer";
  const busy = jobs.some(
    (j) => j.status === "queued" || j.status === "rendering",
  );

  return (
    <>
      <PageHeader title="조치 결과 보고서" description={DESCRIPTION} />
      <QuarterlyPoller active={busy} />
      <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
        {quarters.map((q, index) => {
          const job = byStart.get(q.start);
          const working =
            job?.status === "queued" || job?.status === "rendering";
          const ready =
            job?.status === "completed" && job.pdf_path && job.docx_path;
          return (
            <li
              key={q.key}
              className="flex flex-wrap items-center justify-between gap-3 px-3 py-3"
            >
              <div className="min-w-0">
                <p className="font-medium">
                  {q.label}
                  {index === 0 && (
                    <span className="ml-2 text-caption font-normal text-muted-foreground">
                      진행 중인 분기(오늘까지)
                    </span>
                  )}
                </p>
                <p className="text-caption text-muted-foreground">
                  {q.start} ~ {q.end}
                </p>
                <p className="text-caption" role="status">
                  {working && (
                    <span className="inline-flex items-center gap-1 text-primary">
                      <LoaderCircle
                        aria-hidden="true"
                        className="size-3 motion-safe:animate-spin"
                      />
                      만드는 중…
                    </span>
                  )}
                  {job?.status === "failed" && (
                    <span className="text-status-danger">
                      만들지 못했습니다. 다시 시도해 주세요.
                    </span>
                  )}
                  {ready && job.completed_at && (
                    <span className="text-muted-foreground">
                      {formatSeoulDateTime(job.completed_at)} 작성
                      {job.expires_at &&
                        ` · ${formatSeoulDateTime(job.expires_at)}까지 보관`}
                    </span>
                  )}
                  {job?.status === "completed" && !ready && (
                    <span className="text-muted-foreground">
                      보관 기간이 지났습니다. 다시 만들어 주세요.
                    </span>
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-start gap-2">
                {ready && (
                  <>
                    <a
                      href={`/api/remediation/quarterly/${job.id}/download?format=pdf`}
                      className={buttonStyles.secondary}
                      aria-label={`${q.label} PDF 내려받기`}
                    >
                      <Download aria-hidden="true" className="size-4" />
                      PDF {job.pdf_bytes ? formatBytes(job.pdf_bytes) : ""}
                    </a>
                    <a
                      href={`/api/remediation/quarterly/${job.id}/download?format=docx`}
                      className={buttonStyles.secondary}
                      aria-label={`${q.label} DOCX 내려받기`}
                    >
                      <Download aria-hidden="true" className="size-4" />
                      DOCX {job.docx_bytes ? formatBytes(job.docx_bytes) : ""}
                    </a>
                  </>
                )}
                {canGenerate && !working && (
                  <GenerateQuarterly
                    periodStart={q.start}
                    label={q.label}
                    regenerate={Boolean(job)}
                  />
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </>
  );
}
