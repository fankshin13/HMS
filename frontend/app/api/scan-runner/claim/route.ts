import { NextResponse } from "next/server";
import { runnerAuth, runnerDb, runnerDbError } from "@/lib/scan-runner/server";

export const runtime = "nodejs";

/** 실행기가 다음 스캔 작업을 받는다. 없으면 {"job": null} */
export async function POST(request: Request) {
  const auth = runnerAuth(request);
  if (!auth.ok) return auth.response;
  const { data, error } = await runnerDb().rpc("runner_claim_web_scan", {
    p_token_hash: auth.tokenHash,
  });
  if (error) {
    console.error("스캔 작업 받기 실패", error.code);
    return runnerDbError(error.code);
  }
  return NextResponse.json(data);
}
