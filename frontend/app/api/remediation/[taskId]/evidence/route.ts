import { randomUUID } from "node:crypto";
import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { sha256Hex } from "@/lib/upload/archive";
import {
  EVIDENCE_BUCKET,
  EVIDENCE_EXT,
  EVIDENCE_LIMITS,
  safeFileName,
  validateEvidenceFile,
} from "@/lib/remediation/evidence";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

export const runtime = "nodejs";

const MULTIPART_OVERHEAD = 64 * 1024;
const noteSchema = z
  .string()
  .trim()
  .max(EVIDENCE_LIMITS.maxNoteLength, "설명은 1000자 이하로 입력해 주세요.");

function fail(status: number, code: string, message: string) {
  return NextResponse.json({ error: { code, message } }, { status });
}

/** 조치 증빙 등록: 파일(선택)을 검사해 비공개 저장소에 올린 뒤 DB 함수로 기록한다. */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ taskId: string }> },
) {
  const blocked = guardApi(request, "evidence-upload", 20);
  if (blocked) return blocked;
  const { taskId } = await params;
  if (!z.string().uuid().safeParse(taskId).success)
    return fail(404, "not_found", "조치 과제를 찾을 수 없습니다.");
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > EVIDENCE_LIMITS.maxBytes + MULTIPART_OVERHEAD)
    return fail(413, "too_large", "증빙 파일은 10MB 이하여야 합니다.");

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return fail(401, "unauthorized", "로그인이 필요합니다.");
  const membership = await getMembership(supabase, userId);
  if (!membership || membership.role === "viewer")
    return fail(
      403,
      "forbidden",
      "증빙은 워크스페이스 소유자 또는 작업자만 올릴 수 있습니다.",
    );

  let form: FormData;
  try {
    form = await request.formData();
  } catch {
    return fail(
      400,
      "bad_request",
      "요청을 읽을 수 없습니다. 다시 시도해 주세요.",
    );
  }
  const note = noteSchema.safeParse(form.get("note") ?? "");
  if (!note.success)
    return fail(
      400,
      "invalid_input",
      note.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    );
  const file = form.get("file");
  const hasFile = file instanceof File && file.size > 0;
  if (!hasFile && note.data.length < EVIDENCE_LIMITS.minNoteLength)
    return fail(
      400,
      "invalid_input",
      "파일을 첨부하거나 조치 내용을 5자 이상 입력해 주세요.",
    );

  // 과제가 이 워크스페이스 것인지 먼저 확인(저장소에 쓰기 전에)
  const { data: task, error: taskError } = await supabase
    .from("remediation_tasks")
    .select("id, tenant_id")
    .eq("id", taskId)
    .eq("tenant_id", membership.tenantId)
    .maybeSingle();
  if (taskError) {
    console.error("조치 과제 확인 실패", taskError.code);
    return fail(500, "lookup_failed", "잠시 후 다시 시도해 주세요.");
  }
  if (!task) return fail(404, "not_found", "조치 과제를 찾을 수 없습니다.");

  let fileArgs: {
    p_storage_path?: string;
    p_file_name?: string;
    p_content_type?: string;
    p_sha256?: string;
  } = {};
  if (hasFile) {
    if (file.size > EVIDENCE_LIMITS.maxBytes)
      return fail(413, "too_large", "증빙 파일은 10MB 이하여야 합니다.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const checked = validateEvidenceFile(bytes);
    if (!checked.ok) return fail(415, "unsupported_type", checked.message);
    const path = `${task.tenant_id}/${task.id}/${randomUUID()}.${EVIDENCE_EXT[checked.type]}`;
    const { error: uploadError } = await supabase.storage
      .from(EVIDENCE_BUCKET)
      .upload(path, new Blob([bytes], { type: checked.type }), {
        contentType: checked.type,
        upsert: false,
      });
    if (uploadError) {
      console.error("증빙 파일 저장 실패", uploadError.message);
      return fail(
        502,
        "storage_failed",
        "증빙 파일을 저장하지 못했습니다. 다시 시도해 주세요.",
      );
    }
    fileArgs = {
      p_storage_path: path,
      p_file_name: safeFileName(file.name),
      p_content_type: checked.type,
      p_sha256: await sha256Hex(bytes),
    };
  }

  const { data, error } = await supabase.rpc("register_remediation_evidence", {
    p_task_id: task.id,
    ...(note.data ? { p_note: note.data } : {}),
    ...fileArgs,
  });
  if (error) {
    // 저장소 파일은 지울 수 없다(삭제 정책 없음). 기록되지 않은 파일로 남고 화면에는 보이지 않는다.
    if (fileArgs.p_storage_path)
      console.error("증빙 등록 실패(미등록 파일 남음)", error.code);
    if (error.code === "22023")
      return fail(
        400,
        "invalid_input",
        error.message || "입력값을 확인해 주세요.",
      );
    if (error.code === "42501")
      return fail(403, "forbidden", "증빙을 올릴 권한이 없습니다.");
    console.error("증빙 등록 실패", error.code);
    return fail(
      500,
      "register_failed",
      "증빙을 등록하지 못했습니다. 다시 시도해 주세요.",
    );
  }
  return NextResponse.json({ id: data }, { status: 201 });
}
