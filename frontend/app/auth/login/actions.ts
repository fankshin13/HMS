"use server";

import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { z } from "zod";
import { safeNextPath } from "@/lib/auth/redirect";
import {
  PASSWORD_MAX_LENGTH,
  USERNAME_PATTERN,
} from "@/lib/auth/password-policy";
import { requestOrigin } from "@/lib/auth/session";
import { createAdminClient } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export type LoginFormState = { error: string | null; username: string };

const WRONG = "아이디 또는 비밀번호가 올바르지 않습니다.";
const LOCKED =
  "비밀번호를 5회 연속 틀려 계정이 잠겼습니다. 워크스페이스 소유자에게 잠금 해제를 요청하세요.";
const LOCKED_INACTIVE =
  "90일 넘게 로그인하지 않아 계정이 잠겼습니다. 워크스페이스 소유자에게 잠금 해제를 요청하세요.";
const FAILED = "로그인하지 못했습니다. 잠시 후 다시 시도해 주세요.";

const schema = z.object({
  username: z.string().trim().toLowerCase().regex(USERNAME_PATTERN),
  password: z
    .string()
    .min(1)
    .max(PASSWORD_MAX_LENGTH * 4),
});

/** 1단계: 아이디·비밀번호 확인. 통과하면 2차 인증 화면으로 보낸다. */
export async function login(
  _prev: LoginFormState,
  formData: FormData,
): Promise<LoginFormState> {
  const typed = String(formData.get("username") ?? "").slice(0, 30);
  const parsed = schema.safeParse({
    username: formData.get("username"),
    password: formData.get("password"),
  });
  if (!parsed.success) return { error: WRONG, username: typed };
  const { username, password } = parsed.data;
  const origin = requestOrigin(await headers());

  const admin = createAdminClient();
  const { data: account, error: lookupError } = await admin
    .rpc("login_lookup", { p_username: username })
    .maybeSingle();
  if (lookupError) {
    console.error("로그인 계정 조회 실패", lookupError.code);
    return { error: FAILED, username };
  }
  // 없는 아이디·정지된 계정은 틀린 비밀번호와 같은 문구로 답한다(계정 존재 여부 노출 방지)
  if (!account || account.status !== "active")
    return { error: WRONG, username };
  if (account.locked)
    return {
      error: account.lock_reason === "inactive" ? LOCKED_INACTIVE : LOCKED,
      username,
    };

  const supabase = await createClient();
  const { data, error } = await supabase.auth.signInWithPassword({
    email: account.email,
    password,
  });
  if (error || data.user?.id !== account.auth_user_id) {
    if (data.user) await supabase.auth.signOut({ scope: "local" });
    if (error && error.code !== "invalid_credentials")
      console.error("비밀번호 로그인 실패", error.code ?? error.status);
    const { data: attempt, error: recordError } = await admin
      .rpc("record_login_attempt", {
        p_user_id: account.user_id,
        p_success: false,
        ...origin,
      })
      .single();
    if (recordError) console.error("로그인 실패 기록 실패", recordError.code);
    return { error: attempt?.locked ? LOCKED : WRONG, username };
  }

  const { error: recordError } = await admin.rpc("record_login_attempt", {
    p_user_id: account.user_id,
    p_success: true,
    ...origin,
  });
  if (recordError) console.error("로그인 성공 기록 실패", recordError.code);

  const next = safeNextPath(String(formData.get("next") ?? ""), "");
  redirect(next ? `/auth/mfa?next=${encodeURIComponent(next)}` : "/auth/mfa");
}
