import { zipSync } from "fflate";
import { type NextRequest } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/assessments/api";
import { recordAccess } from "@/lib/audit/record";
import {
  fetchBundleReportFiles,
  seoulCompactDate,
} from "@/lib/reports/download";
import {
  REPORT_TYPES,
  bundleFiles,
  contentDisposition,
  reportFileName,
  safeFileName,
} from "@/lib/reports/reports";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { guardApi } from "@/lib/security/guard";

/**
 * 진단 묶음 4종의 DOCX·PDF 8개 + 3종 HWPX 를 ZIP 하나로 (owner·operator·viewer).
 * 원본 로그는 지우지 않는다.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success)
    return apiError(404, "not_found", "보고서를 찾을 수 없습니다.");
  const supabase = await createClient();
  if (!(await getAuthUserId(supabase)))
    return apiError(401, "unauthorized", "로그인이 필요합니다.");

  const result = await fetchBundleReportFiles(
    supabase,
    id.data,
    bundleFiles(REPORT_TYPES),
  );
  if (result instanceof Response) return result;

  const date = seoulCompactDate();
  const entries: Record<string, Uint8Array> = {};
  for (const file of result.files) {
    entries[reportFileName(file.type, result.bundleTitle, date, file.format)] =
      file.bytes;
  }
  const zip = zipSync(entries, { level: 0 });
  await recordAccess(supabase, request.headers, "report_download", {
    tenantId: result.tenantId,
    detail: `진단 묶음 4종 일괄 ZIP (${result.files.length}개 파일)`,
  });
  return new Response(Buffer.from(zip), {
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": contentDisposition(
        `진단보고서_묶음_${safeFileName(result.bundleTitle)}_${date}.zip`,
      ),
      "Content-Length": String(zip.byteLength),
      "Cache-Control": "no-store",
    },
  });
}
