import { NextResponse } from "next/server";
import { publicEnv } from "@/lib/env";
import { checkHealth } from "@/lib/health/check";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** 공개 상태 확인: 모두 정상이면 200, 하나라도 이상이면 503. 서비스별 up/down 만 돌려준다. */
export async function GET() {
  const report = await checkHealth(
    publicEnv.supabaseUrl(),
    publicEnv.supabasePublishableKey(),
  );
  return NextResponse.json(report, {
    status: report.status === "ok" ? 200 : 503,
    headers: { "Cache-Control": "no-store" },
  });
}
