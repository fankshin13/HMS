import "server-only";

import type { createClient } from "@/lib/supabase/server";
import {
  REPORT_TITLES,
  REPORT_TYPES,
  reportTypesFor,
  type ReportFormat,
  type ReportStatus,
  type ReportType,
} from "./reports";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/**
 * 보고서 조판 상태와 내려받을 수 있는 산출물. RLS 로 같은 테넌트만 조회된다.
 * 진단 차수가 보이지 않으면 null(다른 테넌트·없음).
 */
export async function loadReportStatus(
  supabase: Supabase,
  runId: string,
): Promise<ReportStatus | null> {
  const nowIso = new Date().toISOString();
  const [run, job, files] = await Promise.all([
    supabase
      .from("assessment_runs")
      .select("id, kind, raw_logs_purged_at, tenants(zero_retention_enabled)")
      .eq("id", runId)
      .maybeSingle(),
    supabase
      .from("report_jobs")
      .select("status, progress_percentage, current_step, error_message")
      .eq("assessment_run_id", runId)
      .maybeSingle(),
    supabase
      .from("generated_reports")
      .select("id, report_type, format, file_size_bytes, expires_at")
      .eq("assessment_run_id", runId)
      .gt("expires_at", nowIso),
  ]);
  const failure = run.error ?? job.error ?? files.error;
  if (failure) {
    console.error("보고서 상태 조회 실패", failure.code);
    throw new Error("보고서 상태를 불러오지 못했습니다");
  }
  if (!run.data) return null;

  return buildStatus({
    base: `/api/assessments/${runId}/reports`,
    job: job.data,
    files: files.data ?? [],
    zeroRetention: run.data.tenants?.zero_retention_enabled ?? true,
    purgedAt: run.data.raw_logs_purged_at,
    runId,
    types: reportTypesFor(run.data.kind),
  });
}

/**
 * 진단 묶음 보고서 상태. 묶음 보고서는 원본 로그를 지우지 않는다(원본은 각 진단 차수에서 관리).
 * 묶음이 보이지 않으면 null.
 */
export async function loadBundleReportStatus(
  supabase: Supabase,
  bundleId: string,
): Promise<ReportStatus | null> {
  const nowIso = new Date().toISOString();
  const [bundle, job, files] = await Promise.all([
    supabase
      .from("assessment_bundles")
      .select("id")
      .eq("id", bundleId)
      .maybeSingle(),
    supabase
      .from("bundle_report_jobs")
      .select("status, progress_percentage, current_step, error_message")
      .eq("bundle_id", bundleId)
      .maybeSingle(),
    supabase
      .from("bundle_generated_reports")
      .select("id, report_type, format, file_size_bytes, expires_at")
      .eq("bundle_id", bundleId)
      .gt("expires_at", nowIso),
  ]);
  const failure = bundle.error ?? job.error ?? files.error;
  if (failure) {
    console.error("묶음 보고서 상태 조회 실패", failure.code);
    throw new Error("보고서 상태를 불러오지 못했습니다");
  }
  if (!bundle.data) return null;
  return buildStatus({
    base: `/api/assessments/bundles/${bundleId}/reports`,
    job: job.data,
    files: files.data ?? [],
    zeroRetention: false,
    purgedAt: null,
  });
}

type JobRow = {
  status: "queued" | "rendering" | "completed" | "failed";
  progress_percentage: number;
  current_step: string;
  error_message: string | null;
};
type FileRow = {
  id: string;
  report_type: ReportType;
  format: ReportFormat;
  file_size_bytes: number;
  expires_at: string;
};

/**
 * 조판 기록과 유효한 파일로 화면 상태를 만든다. 조판이 끝났어도 보존 기한이 지난 파일은 빠지고,
 * 유형 수 × 2형식이 모두 있어야 '완료'로 본다(웹 진단 차수 5종, 그 밖의 차수·묶음 4종).
 */
function buildStatus({
  base,
  job,
  files: valid,
  zeroRetention,
  purgedAt,
  runId,
  types = REPORT_TYPES,
}: {
  base: string;
  job: JobRow | null;
  files: FileRow[];
  zeroRetention: boolean;
  purgedAt: string | null;
  runId?: string;
  types?: readonly ReportType[];
}): ReportStatus {
  const complete =
    job?.status === "completed" &&
    types.every((type) =>
      ["docx", "pdf"].every((format) =>
        valid.some((f) => f.report_type === type && f.format === format),
      ),
    );
  const status: ReportStatus["status"] = !job
    ? "none"
    : job.status === "completed" && !complete
      ? "none" // 보존 기한이 지나 파일이 정리됨
      : job.status;

  return {
    assessment_run_id: runId,
    status,
    progress_percentage:
      status === "none" ? 0 : (job?.progress_percentage ?? 0),
    current_step: status === "none" ? "none" : (job?.current_step ?? "none"),
    error_message: status === "failed" ? (job?.error_message ?? null) : null,
    zero_retention_active: zeroRetention,
    raw_logs_purged: purgedAt !== null,
    raw_logs_purged_at: purgedAt,
    expires_at: complete
      ? (valid.map((f) => f.expires_at).sort()[0] ?? null)
      : null,
    reports: types.map((type) => {
      const pick = (format: ReportFormat) => {
        const file = complete
          ? valid.find((f) => f.report_type === type && f.format === format)
          : undefined;
        return file
          ? {
              report_id: file.id,
              file_size_bytes: file.file_size_bytes,
              download_url: `${base}/${type}/download?format=${format}`,
            }
          : null;
      };
      return {
        report_type: type,
        title: REPORT_TITLES[type],
        docx: pick("docx"),
        pdf: pick("pdf"),
        hwpx: pick("hwpx"),
      };
    }),
    bundle_download_url: complete ? `${base}/bundle/download` : null,
  };
}
