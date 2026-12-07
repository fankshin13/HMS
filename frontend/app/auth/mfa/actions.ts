"use server";

import { cookies, headers } from "next/headers";
import { LAST_LOGIN_COOKIE, encodeLastLogin } from "@/lib/auth/last-login";
import { redirect } from "next/navigation";
import { z } from "zod";
import { passwordChangeReason } from "@/lib/auth/password-policy";
import { safeNextPath } from "@/lib/auth/redirect";
import {
  getPasswordState,
  getSession,
  requestOrigin,
} from "@/lib/auth/session";
import { createAdminClient } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export type EnrollmentState =
  | { status: "idle" | "error"; error: string | null }
  | { status: "ready"; factorId: string; qrCode: string; secret: string };

export type MfaFormState = { error: string | null };

const codeSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/);
const WRONG_CODE =
  "인증 코드가 올바르지 않습니다. OTP 앱에 표시된 최신 6자리 숫자를 입력해 주세요.";

/** OTP 앱 등록 시작: 완료되지 않은 이전 등록을 지우고 새 비밀값·QR 코드를 만든다. */
export async function startEnrollment(): Promise<EnrollmentState> {
  const supabase = await createClient();
  const session = await getSession(supabase);
  if (!session) redirect("/auth/login");

  const { data: factors, error: listError } =
    await supabase.auth.mfa.listFactors();
  if (listError) {
    console.error(
      "2차 인증 수단 조회 실패",
      listError.code ?? listError.status,
    );
    return { status: "error", error: "2차 인증 정보를 불러오지 못했습니다." };
  }
  if (factors.totp.length > 0) redirect("/auth/mfa"); // 이미 등록됨 → 인증 화면
  for (const factor of factors.all) {
    if (factor.status === "verified") continue;
    const { error } = await supabase.auth.mfa.unenroll({ factorId: factor.id });
    if (error) console.error("미완료 2차 인증 정리 실패", error.code);
  }

  const { data, error } = await supabase.auth.mfa.enroll({
    factorType: "totp",
    issuer: "HMS",
    friendlyName: `HMS ${new Date().toISOString().slice(0, 10)}`,
  });
  if (error) {
    console.error("2차 인증 등록 시작 실패", error.code ?? error.status);
    return {
      status: "error",
      error: "OTP 앱 등록을 시작하지 못했습니다. 잠시 후 다시 시도해 주세요.",
    };
  }
  return {
    status: "ready",
    factorId: data.id,
    qrCode: data.totp.qr_code,
    secret: data.totp.secret,
  };
}

/** 2차 인증 확인(등록 마무리 또는 로그인 인증). 성공하면 로그인을 기록하고 다음 화면으로 보낸다. */
export async function verifyMfa(
  _prev: MfaFormState,
  formData: FormData,
): Promise<MfaFormState> {
  const code = codeSchema.safeParse(formData.get("code"));
  if (!code.success) return { error: WRONG_CODE };

  const supabase = await createClient();
  const session = await getSession(supabase);
  if (!session) redirect("/auth/login");

  const { data: factors, error: listError } =
    await supabase.auth.mfa.listFactors();
  if (listError) {
    console.error(
      "2차 인증 수단 조회 실패",
      listError.code ?? listError.status,
    );
    return { error: "2차 인증 정보를 불러오지 못했습니다." };
  }
  // 등록된 수단이 있으면 그것으로만 인증한다. 없을 때만 방금 시작한 등록을 마무리한다.
  const requested = String(formData.get("factorId") ?? "");
  const factor =
    factors.totp[0] ??
    factors.all.find(
      (item) =>
        item.id === requested &&
        item.factor_type === "totp" &&
        item.status === "unverified",
    );
  if (!factor) redirect("/auth/mfa");

  const origin = requestOrigin(await headers());
  const admin = createAdminClient();
  const { error } = await supabase.auth.mfa.challengeAndVerify({
    factorId: factor.id,
    code: code.data,
  });
  if (error) {
    if (error.code !== "mfa_verification_failed")
      console.error("2차 인증 실패", error.code ?? error.status);
    const { data: user } = await admin
      .from("users")
      .select("id")
      .eq("auth_user_id", session.authUserId)
      .eq("status", "active")
      .limit(1)
      .maybeSingle();
    if (user) {
      const { data: attempt, error: recordError } = await admin
        .rpc("record_login_attempt", {
          p_user_id: user.id,
          p_success: false,
          ...origin,
        })
        .single();
      if (recordError)
        console.error("2차 인증 실패 기록 실패", recordError.code);
      if (attempt?.locked) {
        await supabase.auth.signOut({ scope: "local" });
        redirect("/auth/login?error=locked");
      }
    }
    return { error: WRONG_CODE };
  }

  const { data: previous, error: recordError } = await admin
    .rpc("record_login_success", {
      p_auth_user_id: session.authUserId,
      ...origin,
    })
    .maybeSingle();
  if (recordError) console.error("로그인 기록 실패", recordError.code);
  if (previous)
    (await cookies()).set(
      LAST_LOGIN_COOKIE.name,
      encodeLastLogin({
        at: previous.previous_at || null,
        ip: previous.previous_ip || null,
        failedSince: previous.failed_since,
      }),
      LAST_LOGIN_COOKIE.options,
    );

  const state = await getPasswordState(supabase, session.authUserId);
  const next = safeNextPath(String(formData.get("next") ?? ""));
  if (state && passwordChangeReason(state)) redirect("/auth/password");
  redirect(next);
}
