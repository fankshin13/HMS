import { type NextRequest, NextResponse } from "next/server";
import { RESET_COOKIE, issueResetTicket } from "@/lib/auth/password-secrets";
import { serverEnv } from "@/lib/server-env";
import { createClient } from "@/lib/supabase/server";

/**
 * 비밀번호 재설정 메일 복귀 지점: 코드를 세션으로 교환하고, 2차 인증을 거쳐 새 비밀번호 화면으로 보낸다.
 * 재설정 표식(15분)이 있는 동안만 현재 비밀번호 없이 바꿀 수 있다.
 */
export async function GET(request: NextRequest) {
  // 컨테이너 안에서는 request 주소가 내부 주소(0.0.0.0:3000)라서, 이동 주소는 공개 주소(APP_URL) 기준으로 만든다
  const base = serverEnv.appUrl();
  const failed = NextResponse.redirect(
    new URL("/auth/login?error=link_failed", base),
  );

  const code = request.nextUrl.searchParams.get("code");
  if (!code) return failed;

  const supabase = await createClient();
  const { data, error } = await supabase.auth.exchangeCodeForSession(code);
  if (error || !data.user) {
    console.error("재설정 링크 세션 교환 실패", error?.code ?? error?.status);
    return failed;
  }

  const response = NextResponse.redirect(
    new URL(`/auth/mfa?next=${encodeURIComponent("/auth/password")}`, base),
  );
  response.cookies.set(
    RESET_COOKIE.name,
    issueResetTicket(data.user.id, serverEnv.passwordHistoryKey()),
    RESET_COOKIE.options,
  );
  return response;
}
