import { randomUUID } from "node:crypto";
import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  WEB_BUCKET,
  WEB_LIMITS,
  detectImageType,
  isImagePathFor,
} from "@/lib/assessments/web";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";
import { guardApi } from "@/lib/security/guard";

export const runtime = "nodejs";

const MULTIPART_OVERHEAD = 64 * 1024;

function fail(status: number, code: string, message: string) {
  return NextResponse.json({ error: { code, message } }, { status });
}

type Supabase = Awaited<ReturnType<typeof createClient>>;

/** 이 워크스페이스의 웹 차수인지 확인(RLS: 구성원만 조회된다) */
async function webRun(supabase: Supabase, runId: string) {
  const { data, error } = await supabase
    .from("assessment_runs")
    .select("id, tenant_id, status, kind")
    .eq("id", runId)
    .eq("kind", "web")
    .is("deleted_at", null)
    .maybeSingle();
  if (error) {
    console.error("웹 진단 차수 확인 실패", error.code);
    return { error: true as const };
  }
  return { error: false as const, run: data };
}

/**
 * 화면 캡처 올리기(소유자·작업자): 형식은 파일 내용으로 판별(PNG·JPEG, 10MB)하고
 * web-findings/<tenant>/<run>/<uuid>.png|jpg 에 저장한 뒤 경로를 돌려준다.
 */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "web-screenshot", 60);
  if (blocked) return blocked;
  const { id } = await params;
  if (!z.string().uuid().safeParse(id).success)
    return fail(404, "not_found", "진단 차수를 찾을 수 없습니다.");
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > WEB_LIMITS.maxImageBytes + MULTIPART_OVERHEAD)
    return fail(413, "too_large", "화면 캡처는 10MB 이하여야 합니다.");

  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return fail(401, "unauthorized", "로그인이 필요합니다.");
  const membership = await getMembership(supabase, userId);
  if (!membership || membership.role === "viewer")
    return fail(
      403,
      "forbidden",
      "화면 캡처는 워크스페이스 소유자 또는 작업자만 올릴 수 있습니다.",
    );

  const found = await webRun(supabase, id);
  if (found.error)
    return fail(500, "lookup_failed", "잠시 후 다시 시도해 주세요.");
  if (!found.run || found.run.tenant_id !== membership.tenantId)
    return fail(404, "not_found", "진단 차수를 찾을 수 없습니다.");

  let form: FormData;
  try {
    form = await request.formData();
  } catch {
    return fail(400, "bad_request", "요청을 읽을 수 없습니다.");
  }
  const file = form.get("file");
  if (!(file instanceof File) || file.size === 0)
    return fail(400, "invalid_input", "화면 캡처 파일을 골라 주세요.");
  if (file.size > WEB_LIMITS.maxImageBytes)
    return fail(413, "too_large", "화면 캡처는 10MB 이하여야 합니다.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const type = detectImageType(bytes);
  if (!type)
    return fail(415, "unsupported_type", "PNG·JPEG 이미지만 올릴 수 있습니다.");

  const path = `${found.run.tenant_id}/${found.run.id}/${randomUUID()}.${type === "image/png" ? "png" : "jpg"}`;
  const { error } = await supabase.storage
    .from(WEB_BUCKET)
    .upload(path, new Blob([bytes], { type }), {
      contentType: type,
      upsert: false,
    });
  if (error) {
    console.error("화면 캡처 저장 실패", error.message);
    return fail(502, "storage_failed", "화면 캡처를 저장하지 못했습니다.");
  }
  return NextResponse.json({ path }, { status: 201 });
}

/** 화면 캡처 보기(구성원). 이미지로만 내려보낸다. */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const blocked = guardApi(request, "api", 300);
  if (blocked) return blocked;
  const { id } = await params;
  const path = request.nextUrl.searchParams.get("path") ?? "";
  if (!z.string().uuid().safeParse(id).success)
    return new NextResponse("찾을 수 없습니다", { status: 404 });
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) return new NextResponse("로그인이 필요합니다", { status: 401 });

  const found = await webRun(supabase, id);
  if (found.error)
    return new NextResponse("잠시 후 다시 시도해 주세요", { status: 500 });
  if (!found.run || !isImagePathFor(path, found.run.tenant_id, found.run.id))
    return new NextResponse("찾을 수 없습니다", { status: 404 });

  const { data: blob, error } = await supabase.storage
    .from(WEB_BUCKET)
    .download(path);
  if (error || !blob)
    return new NextResponse("찾을 수 없습니다", { status: 404 });
  return new NextResponse(blob.stream(), {
    headers: {
      "Content-Type": path.endsWith(".png") ? "image/png" : "image/jpeg",
      "Content-Length": String(blob.size),
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "sandbox; default-src 'none'",
      "Cache-Control": "private, max-age=300",
    },
  });
}
