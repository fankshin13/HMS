import { type NextRequest, NextResponse } from "next/server";
import { serverEnv } from "@/lib/server-env";
import { createClient } from "@/lib/supabase/server";

/**
 * 소유자가 정지·잠금·초기화해 세션이 지워진 사용자를 로그아웃 처리한다(쿠키 정리 후 로그인 화면).
 * 남의 세션을 끊을 수 없고 본인 브라우저 쿠키만 지우므로 GET 으로 둔다.
 */
export async function GET(request: NextRequest) {
  const supabase = await createClient();
  const { error } = await supabase.auth.signOut({ scope: "local" });
  if (error) console.error("세션 정리 실패", error.code ?? error.status);
  const reason =
    request.nextUrl.searchParams.get("reason") === "revoked" ? "revoked" : "";
  return NextResponse.redirect(
    new URL(
      reason ? `/auth/login?expired=${reason}` : "/auth/login",
      serverEnv.appUrl(),
    ),
  );
}
