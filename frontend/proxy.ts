import { createServerClient } from "@supabase/ssr";
import { type NextRequest, NextResponse } from "next/server";
import { publicEnv } from "@/lib/env";
import { ipAllowed, parseCidrs, requestIp } from "@/lib/security/ip";
import { hit } from "@/lib/security/rate-limit";
import {
  SESSION_CHECK_COOKIE,
  SESSION_SEEN_COOKIE,
  SESSION_START_COOKIE,
  sessionCheckDue,
  sessionExpired,
  sessionLimits,
} from "@/lib/security/session";

const PROTECTED_PREFIXES = [
  "/dashboard",
  "/assets",
  "/scripts",
  "/assessments",
  "/remediation",
  "/settings",
  "/account",
];
const ALLOWED_CIDRS = parseCidrs(process.env.ALLOWED_CLIENT_CIDRS);
const AUTH_LIMIT = 30; // 로그인·2차 인증·비밀번호 화면: IP 당 1분 30회
const LIMITS = sessionLimits();
const COOKIE = {
  httpOnly: true,
  sameSite: "lax" as const,
  secure: process.env.NODE_ENV === "production",
  path: "/",
};

function isProtected(pathname: string): boolean {
  return PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

function plain(
  status: number,
  message: string,
  headers: Record<string, string> = {},
) {
  return new NextResponse(message, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", ...headers },
  });
}

/**
 * 모든 화면 요청의 관문:
 * 1) 접속 IP 허용 목록(ALLOWED_CLIENT_CIDRS 가 있을 때) 2) 로그인 화면 요청 횟수 제한
 * 3) Supabase 세션 갱신 4) 세션 유휴(기본 30분)·최대(기본 12시간) 시간 초과 시 로그아웃
 * 5) 보호된 화면: 로그인하지 않았으면 로그인 화면, 2차 인증 전이면 2차 인증 화면으로 보낸다.
 */
export async function proxy(request: NextRequest) {
  const ip = requestIp(request.headers);
  if (!ipAllowed(ip, ALLOWED_CIDRS))
    return plain(403, "허용된 네트워크에서만 접속할 수 있습니다.");
  if (request.nextUrl.pathname.startsWith("/auth/")) {
    const limited = hit(`auth:${ip ?? "unknown"}`, AUTH_LIMIT, 60_000);
    if (!limited.allowed)
      return plain(429, "요청이 너무 많습니다. 잠시 뒤 다시 시도해 주세요.", {
        "Retry-After": String(limited.retryAfterSeconds),
      });
  }

  let response = NextResponse.next({ request });

  const supabase = createServerClient(
    publicEnv.supabaseUrl(),
    publicEnv.supabasePublishableKey(),
    {
      cookies: {
        getAll: () => request.cookies.getAll(),
        setAll: (cookiesToSet, headers) => {
          for (const { name, value } of cookiesToSet)
            request.cookies.set(name, value);
          response = NextResponse.next({ request });
          for (const { name, value, options } of cookiesToSet)
            response.cookies.set(name, value, options);
          for (const [key, value] of Object.entries(headers))
            response.headers.set(key, value);
        },
      },
    },
  );

  const { data } = await supabase.auth.getClaims();
  const now = Date.now();

  if (data?.claims) {
    const expired = sessionExpired(
      request.cookies.get(SESSION_SEEN_COOKIE)?.value,
      request.cookies.get(SESSION_START_COOKIE)?.value,
      now,
      LIMITS,
    );
    if (expired) {
      await supabase.auth.signOut();
      const login = request.nextUrl.clone();
      login.pathname = "/auth/login";
      login.search = `?expired=${expired}`;
      const redirect = NextResponse.redirect(login);
      for (const cookie of response.cookies.getAll())
        redirect.cookies.set(cookie);
      redirect.cookies.delete(SESSION_SEEN_COOKIE);
      redirect.cookies.delete(SESSION_START_COOKIE);
      redirect.cookies.delete(SESSION_CHECK_COOKIE);
      return redirect;
    }
    response.cookies.set(SESSION_SEEN_COOKIE, String(now), COOKIE);
    if (!request.cookies.get(SESSION_START_COOKIE))
      response.cookies.set(SESSION_START_COOKIE, String(now), COOKIE);
    // 소유자가 정지·잠금·초기화하면 세션이 지워진다. 1분마다 Auth 서버에 세션이 살아 있는지 확인한다.
    if (
      isProtected(request.nextUrl.pathname) &&
      sessionCheckDue(request.cookies.get(SESSION_CHECK_COOKIE)?.value, now)
    ) {
      const { error } = await supabase.auth.getUser();
      // 세션 없음·정지(401/403)만 강제 로그아웃. 네트워크 오류 등은 다음 요청에서 다시 확인한다.
      if (error && (error.status === 401 || error.status === 403)) {
        const logout = request.nextUrl.clone();
        logout.pathname = "/auth/logout";
        logout.search = "?reason=revoked";
        const redirect = NextResponse.redirect(logout);
        redirect.cookies.delete(SESSION_CHECK_COOKIE);
        return redirect;
      }
      if (!error)
        response.cookies.set(SESSION_CHECK_COOKIE, String(now), COOKIE);
    }
    if (data.claims.aal !== "aal2" && isProtected(request.nextUrl.pathname)) {
      const mfa = request.nextUrl.clone();
      mfa.pathname = "/auth/mfa";
      mfa.search = `?next=${encodeURIComponent(request.nextUrl.pathname)}`;
      const redirect = NextResponse.redirect(mfa);
      for (const cookie of response.cookies.getAll())
        redirect.cookies.set(cookie);
      return redirect;
    }
    return response;
  }

  if (request.cookies.get(SESSION_START_COOKIE)) {
    response.cookies.delete(SESSION_SEEN_COOKIE);
    response.cookies.delete(SESSION_START_COOKIE);
    response.cookies.delete(SESSION_CHECK_COOKIE);
  }
  if (isProtected(request.nextUrl.pathname)) {
    const login = request.nextUrl.clone();
    login.pathname = "/auth/login";
    login.search = "";
    return NextResponse.redirect(login);
  }
  return response;
}

export const config = {
  // /api 는 라우트에서 직접 인증한다(lib/security/guard). 프록시를 거치면 요청 본문이 10MB 까지만 버퍼링되어 업로드가 잘린다.
  matcher: [
    "/((?!api/|_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|woff2)$).*)",
  ],
};
