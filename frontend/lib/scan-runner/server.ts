import "server-only";

import { NextResponse } from "next/server";
import { guardApi } from "@/lib/security/guard";
import { createAdminClient } from "@/lib/supabase/admin";
import { bearerToken, hashRunnerToken } from "./token";

/**
 * 스캔 실행기 API 공통: IP 허용 목록·요청 횟수 제한 뒤 Bearer 토큰을 SHA-256 으로 바꿔 돌려준다.
 * 토큰 확인·작업 소유 확인은 DB 함수(runner_*)가 한다. service_role 은 이 함수들만 부른다.
 */
export function runnerAuth(
  request: Request,
): { ok: true; tokenHash: string } | { ok: false; response: NextResponse } {
  const blocked = guardApi(request, "scan-runner", 120);
  if (blocked) return { ok: false, response: blocked };
  const token = bearerToken(request.headers.get("authorization"));
  if (!token)
    return {
      ok: false,
      response: runnerError(401, "unauthorized", "실행기 토큰이 필요합니다."),
    };
  return { ok: true, tokenHash: hashRunnerToken(token) };
}

export function runnerError(status: number, code: string, message: string) {
  return NextResponse.json({ error: { code, message } }, { status });
}

/** DB 오류 → 응답. 토큰·작업 소유 오류(42501)는 401 */
export function runnerDbError(code: string | undefined) {
  if (code === "42501")
    return runnerError(
      401,
      "unauthorized",
      "실행기 토큰이 올바르지 않거나 폐기되었거나, 이 실행기의 작업이 아닙니다.",
    );
  if (code === "22023")
    return runnerError(400, "invalid", "결과 형식이 올바르지 않습니다.");
  return runnerError(
    500,
    "failed",
    "처리하지 못했습니다. 잠시 뒤 다시 시도해 주세요.",
  );
}

export function runnerDb() {
  return createAdminClient();
}
