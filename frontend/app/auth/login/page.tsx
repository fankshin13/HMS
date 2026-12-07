import { LockKeyhole } from "lucide-react";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AuthCard } from "@/components/auth/auth-card";
import { LoginForm } from "@/components/auth/login-form";
import { safeNextPath } from "@/lib/auth/redirect";
import { getSession } from "@/lib/auth/session";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "로그인", referrer: "no-referrer" };

const NOTICES: Record<string, { text: string; tone: "warning" | "info" }> = {
  idle: {
    text: "오랫동안 사용하지 않아 안전을 위해 로그아웃되었습니다. 다시 로그인해 주세요.",
    tone: "warning",
  },
  max: {
    text: "로그인 후 정해진 시간이 지나 안전을 위해 로그아웃되었습니다. 다시 로그인해 주세요.",
    tone: "warning",
  },
  revoked: {
    text: "계정 상태가 바뀌어(정지·잠금·비밀번호 또는 2차 인증 초기화) 로그아웃되었습니다. 문의는 워크스페이스 소유자에게 해 주세요.",
    tone: "warning",
  },
  link_failed: {
    text: "메일 링크가 만료되었거나 이미 사용되었습니다. 비밀번호 찾기를 다시 요청해 주세요.",
    tone: "warning",
  },
  locked: {
    text: "비밀번호를 5회 연속 틀려 계정이 잠겼습니다. 워크스페이스 소유자에게 잠금 해제를 요청하세요.",
    tone: "warning",
  },
  changed: {
    text: "비밀번호를 바꿨습니다. 새 비밀번호로 로그인해 주세요.",
    tone: "info",
  },
};

type SearchParams = Promise<{
  expired?: string;
  error?: string;
  next?: string;
}>;

export default async function LoginPage({
  searchParams,
}: {
  searchParams: SearchParams;
}) {
  const params = await searchParams;
  const session = await getSession(await createClient());
  if (session?.mfaVerified) redirect(safeNextPath(params.next));
  const notice = NOTICES[params.expired ?? params.error ?? ""];
  const next = safeNextPath(params.next, "");

  return (
    <AuthCard
      icon={<LockKeyhole aria-hidden="true" className="size-8 text-primary" />}
      title="로그인"
    >
      {notice && (
        <p
          role="status"
          className={`text-body ${notice.tone === "warning" ? "text-status-warning" : "text-muted-foreground"}`}
        >
          {notice.text}
        </p>
      )}
      <p className="text-body text-muted-foreground">
        워크스페이스 소유자에게 받은 아이디와 비밀번호로 로그인한 뒤, OTP 앱으로
        2차 인증을 합니다.
      </p>
      <LoginForm next={next || undefined} />
    </AuthCard>
  );
}
