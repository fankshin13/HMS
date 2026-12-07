"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { z } from "zod";
import { passwordProblem } from "@/lib/auth/password-policy";
import {
  RESET_COOKIE,
  passwordHmac,
  resetTicketValid,
} from "@/lib/auth/password-secrets";
import {
  getPasswordState,
  requestOrigin,
  requireMfaSession,
} from "@/lib/auth/session";
import { serverEnv } from "@/lib/server-env";
import { createAdminClient, createThrowawayClient } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export type PasswordFormState = { error: string | null };

const schema = z.object({
  current: z.string().max(400),
  password: z.string().min(1).max(400),
  confirm: z.string().max(400),
});

/** 본인 비밀번호 변경. 재설정 메일로 들어온 경우가 아니면 현재 비밀번호를 다시 확인한다. */
export async function changePassword(
  _prev: PasswordFormState,
  formData: FormData,
): Promise<PasswordFormState> {
  const parsed = schema.safeParse({
    current: formData.get("current") ?? "",
    password: formData.get("password"),
    confirm: formData.get("confirm"),
  });
  if (!parsed.success) return { error: "입력값을 확인해 주세요." };
  const { current, password, confirm } = parsed.data;

  const supabase = await createClient();
  const session = await requireMfaSession(supabase, "/auth/password");
  const state = await getPasswordState(supabase, session.authUserId);
  if (!state || !session.email)
    return { error: "활성 계정을 찾지 못했습니다. 소유자에게 문의해 주세요." };

  const key = serverEnv.passwordHistoryKey();
  const cookieStore = await cookies();
  const viaReset = resetTicketValid(
    cookieStore.get(RESET_COOKIE.name)?.value,
    session.authUserId,
    key,
  );
  const admin = createAdminClient();

  if (!viaReset) {
    if (!current) return { error: "현재 비밀번호를 입력해 주세요." };
    const checker = createThrowawayClient();
    const { data, error } = await checker.auth.signInWithPassword({
      email: session.email,
      password: current,
    });
    if (data.session) await checker.auth.signOut({ scope: "local" });
    if (error || data.user?.id !== session.authUserId) {
      const { data: attempt } = await admin
        .rpc("record_login_attempt", {
          p_user_id: state.userId,
          p_success: false,
          ...requestOrigin(await headers()),
        })
        .single();
      if (attempt?.locked) {
        await supabase.auth.signOut({ scope: "local" });
        redirect("/auth/login?error=locked");
      }
      return { error: "현재 비밀번호가 올바르지 않습니다." };
    }
    if (current === password)
      return { error: "현재 비밀번호와 다른 비밀번호를 입력해 주세요." };
  }

  if (password !== confirm)
    return { error: "새 비밀번호와 확인 입력이 서로 다릅니다." };
  const problem = passwordProblem(password, state.username);
  if (problem) return { error: problem };

  const hmac = passwordHmac(session.authUserId, password, key);
  const { data: reused, error: reuseError } = await admin.rpc(
    "password_reused",
    { p_auth_user_id: session.authUserId, p_hmac: hmac },
  );
  if (reuseError) {
    console.error("비밀번호 이력 확인 실패", reuseError.code);
    return {
      error: "비밀번호를 바꾸지 못했습니다. 잠시 후 다시 시도해 주세요.",
    };
  }
  if (reused)
    return { error: "최근 4개 비밀번호와 다른 비밀번호를 입력해 주세요." };

  const { error: updateError } = await supabase.auth.updateUser({ password });
  if (updateError) {
    if (updateError.code === "same_password")
      return { error: "현재 비밀번호와 다른 비밀번호를 입력해 주세요." };
    console.error("비밀번호 변경 실패", updateError.code ?? updateError.status);
    return {
      error: "비밀번호를 바꾸지 못했습니다. 잠시 후 다시 시도해 주세요.",
    };
  }

  const { error: recordError } = await admin.rpc("record_password_change", {
    p_auth_user_id: session.authUserId,
    p_hmac: hmac,
  });
  if (recordError) {
    // Auth 비밀번호는 이미 바뀌었다. 이력이 남지 않으면 다음 로그인 때 다시 변경을 요구받는다.
    console.error("비밀번호 변경 기록 실패", recordError.code);
    return {
      error:
        "비밀번호는 바뀌었지만 변경 기록을 남기지 못했습니다. 잠시 후 다시 한 번 바꿔 주세요.",
    };
  }
  cookieStore.delete({
    name: RESET_COOKIE.name,
    path: RESET_COOKIE.options.path,
  });
  redirect("/account?changed=1");
}
