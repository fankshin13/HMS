import { NextResponse } from "next/server";
import { z } from "zod";
import {
  runnerAuth,
  runnerDb,
  runnerDbError,
  runnerError,
} from "@/lib/scan-runner/server";

export const runtime = "nodejs";

const bodySchema = z.object({ error: z.string().trim().min(1).max(500) });

/** 실행기가 스캔 실패를 알린다(ZAP 없음·시간대 초과 등) */
export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const auth = runnerAuth(request);
  if (!auth.ok) return auth.response;
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) return runnerError(404, "not_found", "작업이 없습니다.");
  const body = bodySchema.safeParse(await request.json().catch(() => null));
  if (!body.success)
    return runnerError(400, "invalid", "error(1~500자)를 보내 주세요.");
  const { data, error } = await runnerDb().rpc("runner_finish_web_scan", {
    p_token_hash: auth.tokenHash,
    p_job_id: id.data,
    p_error: body.data.error,
    p_tool_version: "",
    p_file_name: "-",
    p_file_sha256: "",
    p_stats: {},
    p_items: [],
  });
  if (error) {
    console.error("스캔 실패 보고 실패", error.code);
    return runnerDbError(error.code);
  }
  return NextResponse.json(data);
}
