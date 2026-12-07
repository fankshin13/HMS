import "server-only";

import { redirect } from "next/navigation";
import { clientIp } from "@/lib/audit/record";
import type { createClient } from "@/lib/supabase/server";

type Supabase = Awaited<ReturnType<typeof createClient>>;

export type SessionInfo = {
  authUserId: string;
  email: string | null;
  /** 2차 인증까지 마쳤는지 (Supabase AAL2) */
  mfaVerified: boolean;
};

/** 검증된 세션 정보. 세션이 없거나 유효하지 않으면 null */
export async function getSession(
  supabase: Supabase,
): Promise<SessionInfo | null> {
  const { data, error } = await supabase.auth.getClaims();
  if (error || !data) return null;
  const { claims } = data;
  return {
    authUserId: claims.sub,
    email: typeof claims.email === "string" ? claims.email : null,
    mfaVerified: claims.aal === "aal2",
  };
}

/** 2차 인증까지 마친 세션만 통과시킨다. 아니면 로그인·2차 인증 화면으로 보낸다. */
export async function requireMfaSession(
  supabase: Supabase,
  next?: string,
): Promise<SessionInfo> {
  const session = await getSession(supabase);
  if (!session) redirect("/auth/login");
  if (!session.mfaVerified)
    redirect(next ? `/auth/mfa?next=${encodeURIComponent(next)}` : "/auth/mfa");
  return session;
}

export type PasswordState = {
  userId: string;
  username: string | null;
  mustChangePassword: boolean;
  passwordChangedAt: string | null;
};

/** 본인 계정의 비밀번호 상태. 2차 인증을 마친 세션에서만 조회된다. */
export async function getPasswordState(
  supabase: Supabase,
  authUserId: string,
): Promise<PasswordState | null> {
  const { data, error } = await supabase
    .from("users")
    .select("id, username, must_change_password, password_changed_at")
    .eq("auth_user_id", authUserId)
    .eq("status", "active")
    .order("created_at")
    .limit(1)
    .maybeSingle();
  if (error) {
    console.error("비밀번호 상태 조회 실패", error.code);
    throw new Error("계정 정보를 불러오지 못했습니다");
  }
  if (!data) return null;
  return {
    userId: data.id,
    username: data.username,
    mustChangePassword: data.must_change_password,
    passwordChangedAt: data.password_changed_at,
  };
}

/** DB 함수에 넘길 접속 정보 */
export function requestOrigin(headers: Headers) {
  return {
    p_ip: clientIp(headers) ?? undefined,
    p_user_agent: headers.get("user-agent")?.slice(0, 300) ?? undefined,
  };
}
