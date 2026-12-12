import { NextResponse } from "next/server";
import { z } from "zod";
import {
  runnerAuth,
  runnerDb,
  runnerDbError,
  runnerError,
} from "@/lib/scan-runner/server";

export const runtime = "nodejs";

const jobSchema = z.object({ status: z.string() });

/** 실행기가 URL 사이마다 작업 상태를 확인한다(취소·만료 시 스캔을 멈춘다) */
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
  const { data, error } = await runnerDb().rpc("runner_web_scan_targets", {
    p_token_hash: auth.tokenHash,
    p_job_id: id.data,
  });
  if (error) {
    console.error("스캔 작업 상태 확인 실패", error.code);
    return runnerDbError(error.code);
  }
  const job = jobSchema.safeParse(data);
  if (!job.success)
    return runnerError(500, "failed", "작업 정보를 읽지 못했습니다.");
  return NextResponse.json({ status: job.data.status });
}
