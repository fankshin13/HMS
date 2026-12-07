import { Smartphone } from "lucide-react";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { signOut } from "@/app/auth/actions";
import { AuthCard } from "@/components/auth/auth-card";
import { MfaChallenge, MfaEnrollment } from "@/components/auth/mfa-forms";
import { safeNextPath } from "@/lib/auth/redirect";
import { getSession } from "@/lib/auth/session";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = {
  title: "2차 인증",
  referrer: "no-referrer",
};

export default async function MfaPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string }>;
}) {
  const params = await searchParams;
  const supabase = await createClient();
  const session = await getSession(supabase);
  if (!session) redirect("/auth/login");
  const next = safeNextPath(params.next, "") || undefined;
  if (session.mfaVerified) redirect(next ?? "/dashboard");

  const { data, error } = await supabase.auth.mfa.listFactors();
  if (error) {
    console.error("2차 인증 수단 조회 실패", error.code ?? error.status);
    throw new Error("2차 인증 정보를 불러오지 못했습니다");
  }
  const enrolled = data.totp.length > 0;

  return (
    <AuthCard
      icon={<Smartphone aria-hidden="true" className="size-8 text-primary" />}
      title={enrolled ? "2차 인증" : "OTP 앱 등록"}
    >
      <p className="text-body text-muted-foreground">
        {enrolled
          ? "OTP 앱에 표시된 6자리 인증 코드를 입력하세요."
          : "이 계정은 아직 OTP 앱이 등록되지 않았습니다. 처음 한 번 등록하면 이후 로그인마다 인증 코드를 입력합니다."}
      </p>
      {enrolled ? <MfaChallenge next={next} /> : <MfaEnrollment next={next} />}
      <form action={signOut} className="w-full">
        <button
          type="submit"
          className="inline-flex min-h-11 w-full items-center justify-center text-body text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
        >
          다른 계정으로 로그인
        </button>
      </form>
    </AuthCard>
  );
}
