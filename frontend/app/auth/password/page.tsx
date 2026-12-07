import { KeyRound } from "lucide-react";
import type { Metadata } from "next";
import { cookies } from "next/headers";
import Link from "next/link";
import { signOut } from "@/app/auth/actions";
import { AuthCard } from "@/components/auth/auth-card";
import { PasswordForm } from "@/components/auth/password-form";
import { passwordChangeReason } from "@/lib/auth/password-policy";
import { RESET_COOKIE, resetTicketValid } from "@/lib/auth/password-secrets";
import { getPasswordState, requireMfaSession } from "@/lib/auth/session";
import { serverEnv } from "@/lib/server-env";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = {
  title: "비밀번호 변경",
  referrer: "no-referrer",
};

const REASONS = {
  reset: "메일 링크로 본인 확인을 마쳤습니다. 새 비밀번호를 정해 주세요.",
  must_change:
    "관리자가 발급한 임시 비밀번호입니다. 계속하려면 새 비밀번호로 바꿔 주세요.",
  expired:
    "비밀번호를 바꾼 지 90일이 지났습니다. 계속하려면 새 비밀번호로 바꿔 주세요.",
} as const;

export default async function PasswordPage() {
  const supabase = await createClient();
  const session = await requireMfaSession(supabase, "/auth/password");
  const state = await getPasswordState(supabase, session.authUserId);
  const viaReset = resetTicketValid(
    (await cookies()).get(RESET_COOKIE.name)?.value,
    session.authUserId,
    serverEnv.passwordHistoryKey(),
  );
  const reason = viaReset
    ? "reset"
    : state
      ? passwordChangeReason(state)
      : null;

  return (
    <AuthCard
      icon={<KeyRound aria-hidden="true" className="size-8 text-primary" />}
      title="비밀번호 변경"
    >
      {reason && (
        <p role="status" className="text-body text-status-warning">
          {REASONS[reason]}
        </p>
      )}
      {state ? (
        <PasswordForm askCurrent={!viaReset} />
      ) : (
        <p className="text-body text-muted-foreground">
          활성 계정을 찾지 못했습니다. 워크스페이스 소유자에게 문의해 주세요.
        </p>
      )}
      {reason ? (
        <form action={signOut} className="w-full">
          <button
            type="submit"
            className="inline-flex min-h-11 w-full items-center justify-center text-body text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
          >
            로그아웃
          </button>
        </form>
      ) : (
        <Link
          href="/account"
          className="inline-flex min-h-11 items-center justify-center text-body text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
        >
          내 계정으로 돌아가기
        </Link>
      )}
    </AuthCard>
  );
}
