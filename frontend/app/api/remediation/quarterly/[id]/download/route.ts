import { type NextRequest } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/assessments/api";
import { recordAccess } from "@/lib/audit/record";
import {
  quarterFromStart,
  quarterlyFileName,
  quarterlyFormatSchema,
} from "@/lib/remediation/quarterly";
import { contentDisposition } from "@/lib/reports/reports";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { guardApi } from "@/lib/security/guard";

const CONTENT_TYPES = {
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  pdf: "application/pdf",
} as const;

/** 분기 조치 결과 보고서 다운로드(구성원). ?format=docx|pdf. 접속·작업 기록에 남긴다. */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const { id } = await params;
  if (!z.string().uuid().safeParse(id).success)
    return apiError(404, "not_found", "보고서를 찾을 수 없습니다.");
  const format = quarterlyFormatSchema.safeParse(
    request.nextUrl.searchParams.get("format"),
  );
  if (!format.success)
    return apiError(
      422,
      "invalid_format",
      "format 은 docx 또는 pdf 여야 합니다.",
    );
  const supabase = await createClient();
  if (!(await getAuthUserId(supabase)))
    return apiError(401, "unauthorized", "로그인이 필요합니다.");

  // RLS: 같은 워크스페이스 구성원만 조회된다
  const { data: job, error } = await supabase
    .from("remediation_report_jobs")
    .select("tenant_id, period_start, status, docx_path, pdf_path, expires_at")
    .eq("id", id)
    .maybeSingle();
  if (error) {
    console.error("조치 결과 보고서 조회 실패", error.code);
    return apiError(500, "lookup_failed", "잠시 후 다시 시도해 주세요.");
  }
  const path = format.data === "pdf" ? job?.pdf_path : job?.docx_path;
  if (!job || job.status !== "completed" || !path)
    return apiError(
      404,
      "not_found",
      "보고서가 없거나 보관 기간이 지났습니다. 다시 생성해 주세요.",
    );

  const { data: blob, error: downloadError } = await supabase.storage
    .from("reports")
    .download(path);
  if (downloadError || !blob) {
    console.error("조치 결과 보고서 읽기 실패", downloadError?.message);
    return apiError(502, "storage_failed", "보고서를 읽지 못했습니다.");
  }
  const quarter = quarterFromStart(job.period_start);
  const name = quarterlyFileName(quarter?.key ?? job.period_start, format.data);
  await recordAccess(supabase, request.headers, "remediation_report", {
    tenantId: job.tenant_id,
    detail: name,
  });
  const bytes = new Uint8Array(await blob.arrayBuffer());
  return new Response(Buffer.from(bytes), {
    headers: {
      "Content-Type": CONTENT_TYPES[format.data],
      "Content-Disposition": contentDisposition(name),
      "Content-Length": String(bytes.byteLength),
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
