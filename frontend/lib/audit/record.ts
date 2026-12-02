import "server-only";
import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

/** 요청의 접속 IP: Fly 앞단이 넣는 Fly-Client-IP → X-Forwarded-For 첫 값 → X-Real-IP */
export function clientIp(headers: Headers): string | null {
  return (
    headers.get("fly-client-ip") ??
    headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    headers.get("x-real-ip") ??
    null
  );
}

/**
 * 접속·작업 기록 남기기(본인 명의). 기록 실패가 사용자 작업을 막지 않도록 오류는 로그만 남긴다.
 * IP 형식 검증·권한 확인은 DB 함수가 한다.
 */
export async function recordAccess(
  supabase: Supabase,
  headers: Headers,
  event:
    | "login"
    | "report_download"
    | "audit_export"
    | "evidence_download"
    | "remediation_report",
  options: { tenantId?: string; runId?: string; detail?: string } = {},
): Promise<void> {
  const { error } = await supabase.rpc("record_access_event", {
    p_event: event,
    p_tenant_id: options.tenantId,
    p_run_id: options.runId,
    p_detail: options.detail,
    p_ip: clientIp(headers) ?? undefined,
    p_user_agent: headers.get("user-agent")?.slice(0, 300) ?? undefined,
  });
  if (error) console.error("접속 기록 저장 실패", event, error.code);
}
