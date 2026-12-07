"use server";

import { redirect } from "next/navigation";
import { z } from "zod";
import { otpErrorMessage } from "@/lib/auth/otp-errors";
import { USERNAME_PATTERN } from "@/lib/auth/password-policy";
import { serverEnv } from "@/lib/server-env";
import { createAdminClient } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export type ForgotFormState = { error: string | null };

const schema = z.object({
  username: z.string().trim().toLowerCase().regex(USERNAME_PATTERN),
  email: z.string().trim().toLowerCase().email().max(255),
});

/**
 * 비밀번호 찾기: 아이디와 등록 이메일이 일치하는 활성·미잠금 계정에만 재설정 메일을 보낸다.
 * 일치 여부는 알려주지 않는다(계정 존재 여부 노출 방지). 잠긴 계정은 소유자가 풀어야 한다.
 */
export async function requestPasswordReset(
  _prev: ForgotFormState,
  formData: FormData,
): Promise<ForgotFormState> {
  const parsed = schema.safeParse({
    username: formData.get("username"),
    email: formData.get("email"),
  });
  if (!parsed.success)
    return { error: "아이디와 이메일 형식을 확인해 주세요." };

  const { data: account, error: lookupError } = await createAdminClient()
    .rpc("login_lookup", { p_username: parsed.data.username })
    .maybeSingle();
  if (lookupError) {
    console.error("비밀번호 찾기 계정 조회 실패", lookupError.code);
    return { error: "요청을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요." };
  }
  if (
    account &&
    account.status === "active" &&
    !account.locked &&
    account.email.toLowerCase() === parsed.data.email
  ) {
    const supabase = await createClient();
    const { error } = await supabase.auth.resetPasswordForEmail(account.email, {
      redirectTo: `${serverEnv.appUrl()}/auth/callback`,
    });
    if (error) {
      console.error("재설정 메일 발송 실패", error.code ?? error.status);
      return { error: otpErrorMessage(error) };
    }
  }
  redirect("/auth/forgot?sent=1");
}
