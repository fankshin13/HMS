import { type NextRequest, NextResponse } from "next/server";
import { safeNextPath } from "@/lib/auth/redirect";
import { recordAccess } from "@/lib/audit/record";
import { INVITE_COOKIE } from "@/lib/invitations/cookie";
import { serverEnv } from "@/lib/server-env";
import { createClient } from "@/lib/supabase/server";

/** 매직 링크 복귀 지점: 코드를 세션으로 교환하고, 초대 진행 중이면 초대를 수락한다. */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  // 컨테이너 안에서는 request 주소가 내부 주소(0.0.0.0:3000)라서, 이동 주소는 공개 주소(APP_URL) 기준으로 만든다
  const base = serverEnv.appUrl();
  const toVerify = (error: string) =>
    NextResponse.redirect(new URL(`/auth/verify?error=${error}`, base));

  const code = url.searchParams.get("code");
  if (!code) return toVerify("link_failed");

  const supabase = await createClient();
  const { error } = await supabase.auth.exchangeCodeForSession(code);
  if (error) {
    console.error("매직 링크 세션 교환 실패", error.code ?? error.status);
    return toVerify("link_failed");
  }

  const tokenHash = request.cookies.get(INVITE_COOKIE.name)?.value;
  if (!tokenHash) {
    await recordAccess(supabase, request.headers, "login");
    return NextResponse.redirect(
      new URL(safeNextPath(url.searchParams.get("next")), base),
    );
  }

  const { data, error: acceptError } = await supabase
    .rpc("accept_invitation", { p_token_hash: tokenHash })
    .single();
  if (!acceptError && data?.status === "accepted")
    await recordAccess(supabase, request.headers, "login"); // 초대 수락으로 계정이 연결된 첫 로그인
  const response =
    acceptError || !data
      ? toVerify("accept_failed")
      : data.status === "accepted"
        ? NextResponse.redirect(new URL("/dashboard", base))
        : toVerify(data.status);
  if (acceptError) console.error("초대 수락 실패", acceptError.code);

  response.cookies.delete({
    name: INVITE_COOKIE.name,
    path: INVITE_COOKIE.options.path,
  });
  return response;
}
