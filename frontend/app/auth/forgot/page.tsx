import { KeyRound, MailCheck } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { AuthCard } from "@/components/auth/auth-card";
import { ForgotForm } from "@/components/auth/forgot-form";

export const metadata: Metadata = {
  title: "비밀번호 찾기",
  referrer: "no-referrer",
};

const back = (
  <Link
    href="/auth/login"
    className="inline-flex min-h-11 items-center justify-center text-body text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
  >
    로그인으로 돌아가기
  </Link>
);

export default async function ForgotPage({
  searchParams,
}: {
  searchParams: Promise<{ sent?: string }>;
}) {
  const { sent } = await searchParams;
  if (sent) {
    return (
      <AuthCard
        icon={<MailCheck aria-hidden="true" className="size-8 text-primary" />}
        title="메일함을 확인하세요"
      >
        <p role="status" className="text-body text-muted-foreground">
          아이디와 이메일이 등록 정보와 일치하면 몇 분 안에 재설정 메일이
          도착합니다. 이 브라우저에서 메일의 링크를 열고, OTP 앱 인증 후 새
          비밀번호를 정하세요. 계정이 잠겼다면 메일이 가지 않으니 소유자에게
          잠금 해제를 요청하세요.
        </p>
        {back}
      </AuthCard>
    );
  }
  return (
    <AuthCard
      icon={<KeyRound aria-hidden="true" className="size-8 text-primary" />}
      title="비밀번호 찾기"
    >
      <p className="text-body text-muted-foreground">
        아이디와 등록된 이메일을 입력하면 비밀번호 재설정 링크를 보냅니다.
      </p>
      <ForgotForm />
      {back}
    </AuthCard>
  );
}
