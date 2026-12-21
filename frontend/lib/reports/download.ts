import "server-only";

import { apiError } from "@/lib/assessments/api";
import type { createClient } from "@/lib/supabase/server";
import type { ReportFormat, ReportType } from "./reports";

type Supabase = Awaited<ReturnType<typeof createClient>>;

export type ReportFile = {
  type: ReportType;
  format: ReportFormat;
  bytes: Uint8Array;
};

type ReportRow = {
  report_type: ReportType;
  format: ReportFormat;
  storage_path: string;
  expires_at: string;
};

/**
 * 보고서 파일을 사용자 세션으로 내려받는다. 저장소 정책(테넌트 구성원만 읽기)과 generated_reports RLS 가
 * 함께 적용되므로 다른 테넌트의 파일은 찾을 수 없다. 보존 기한이 지난 파일은 410.
 */
type Wanted = { type: ReportType; format: ReportFormat; optional?: boolean }[];

export async function fetchReportFiles(
  supabase: Supabase,
  runId: string,
  /** 내려받을 파일. 함수면 진단 차수 종류(kind)로 정한다(웹 진단 차수는 5종). */
  wanted: Wanted | ((runKind: string) => Wanted),
): Promise<{ files: ReportFile[]; runTitle: string } | Response> {
  const [run, rows] = await Promise.all([
    supabase
      .from("assessment_runs")
      .select("title, kind")
      .eq("id", runId)
      .maybeSingle(),
    supabase
      .from("generated_reports")
      .select("report_type, format, storage_path, expires_at")
      .eq("assessment_run_id", runId),
  ]);
  if (run.error || rows.error) {
    console.error("보고서 조회 실패", run.error?.code ?? rows.error?.code);
    return apiError(500, "download_failed", "보고서를 불러오지 못했습니다.");
  }
  if (!run.data)
    return apiError(404, "not_found", "보고서를 찾을 수 없습니다.");
  const files = await downloadRows(
    supabase,
    rows.data,
    typeof wanted === "function" ? wanted(run.data.kind) : wanted,
  );
  return files instanceof Response
    ? files
    : { files, runTitle: run.data.title };
}

/** 진단 묶음 보고서 파일. 규칙은 fetchReportFiles 와 같다(bundle_generated_reports RLS). */
export async function fetchBundleReportFiles(
  supabase: Supabase,
  bundleId: string,
  wanted: Wanted,
): Promise<
  { files: ReportFile[]; bundleTitle: string; tenantId: string } | Response
> {
  const [bundle, rows] = await Promise.all([
    supabase
      .from("assessment_bundles")
      .select("title, tenant_id")
      .eq("id", bundleId)
      .maybeSingle(),
    supabase
      .from("bundle_generated_reports")
      .select("report_type, format, storage_path, expires_at")
      .eq("bundle_id", bundleId),
  ]);
  if (bundle.error || rows.error) {
    console.error(
      "묶음 보고서 조회 실패",
      bundle.error?.code ?? rows.error?.code,
    );
    return apiError(500, "download_failed", "보고서를 불러오지 못했습니다.");
  }
  if (!bundle.data)
    return apiError(404, "not_found", "보고서를 찾을 수 없습니다.");
  const files = await downloadRows(supabase, rows.data, wanted);
  return files instanceof Response
    ? files
    : {
        files,
        bundleTitle: bundle.data.title,
        tenantId: bundle.data.tenant_id,
      };
}

async function downloadRows(
  supabase: Supabase,
  rows: ReportRow[],
  wanted: Wanted,
): Promise<ReportFile[] | Response> {
  const now = Date.now();
  const files: ReportFile[] = [];
  for (const { type, format, optional } of wanted) {
    const row = rows.find((r) => r.report_type === type && r.format === format);
    if (!row && optional) continue; // 이전에 만든 보고서에는 HWPX 가 없다
    if (!row)
      return apiError(
        404,
        "not_found",
        "보고서를 찾을 수 없습니다. 먼저 보고서를 생성해 주세요.",
      );
    if (new Date(row.expires_at).getTime() <= now)
      return apiError(
        410,
        "expired",
        "보존 기한(24시간)이 지나 삭제된 보고서입니다. 다시 생성해 주세요.",
      );
    const { data, error } = await supabase.storage
      .from("reports")
      .download(row.storage_path);
    if (error || !data) {
      console.error("보고서 파일 다운로드 실패");
      return apiError(
        404,
        "not_found",
        "보고서 파일을 찾을 수 없습니다. 다시 생성해 주세요.",
      );
    }
    files.push({
      type,
      format,
      bytes: new Uint8Array(await data.arrayBuffer()),
    });
  }
  return files;
}

/** Asia/Seoul 기준 YYYYMMDD */
export function seoulCompactDate(now = new Date()): string {
  return new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Seoul" })
    .format(now)
    .replaceAll("-", "");
}
