import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { recordAccess } from "@/lib/audit/record";
import {
  EVIDENCE_BUCKET,
  attachmentDisposition,
} from "@/lib/remediation/evidence";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { guardApi } from "@/lib/security/guard";

export const runtime = "nodejs";

/** 증빙 파일 내려받기(구성원). 항상 첨부 파일로 내려보내고 접속·작업 기록에 남긴다. */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "api", 120);
  if (blocked) return blocked;
  const { id } = await params;
  if (!z.string().uuid().safeParse(id).success)
    return new NextResponse("찾을 수 없습니다", { status: 404 });
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return new NextResponse("로그인이 필요합니다", { status: 401 });

  // RLS: 같은 워크스페이스 구성원만 조회된다
  const { data: evidence, error } = await supabase
    .from("remediation_evidence")
    .select("tenant_id, task_id, storage_path, file_name, content_type")
    .eq("id", id)
    .maybeSingle();
  if (error) {
    console.error("증빙 조회 실패", error.code);
    return new NextResponse("잠시 후 다시 시도해 주세요", { status: 500 });
  }
  if (!evidence?.storage_path || !evidence.file_name || !evidence.content_type)
    return new NextResponse("찾을 수 없습니다", { status: 404 });

  const { data: blob, error: downloadError } = await supabase.storage
    .from(EVIDENCE_BUCKET)
    .download(evidence.storage_path);
  if (downloadError || !blob) {
    console.error("증빙 파일 읽기 실패", downloadError?.message);
    return new NextResponse("파일을 읽지 못했습니다", { status: 502 });
  }

  // 기록 문구용: 서버·항목 (조회 실패해도 다운로드는 막지 않는다)
  const { data: task } = await supabase
    .from("remediation_tasks")
    .select("item_code, asset_id")
    .eq("id", evidence.task_id)
    .maybeSingle();
  let host = "";
  if (task) {
    const { data: asset } = await supabase
      .from("assets")
      .select("hostname:asset_display_name")
      .eq("id", task.asset_id)
      .maybeSingle();
    host = asset?.hostname ?? "";
  }
  await recordAccess(supabase, request.headers, "evidence_download", {
    tenantId: evidence.tenant_id,
    detail: `${host} ${task?.item_code ?? ""} / ${evidence.file_name}`.trim(),
  });

  return new NextResponse(blob.stream(), {
    headers: {
      "Content-Type": evidence.content_type,
      "Content-Disposition": attachmentDisposition(evidence.file_name),
      "Content-Length": String(blob.size),
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "sandbox; default-src 'none'",
      "Cache-Control": "private, no-store",
    },
  });
}
