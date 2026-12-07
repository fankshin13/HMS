import { KeyRound } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { redirect } from "next/navigation";
import { buttonStyles } from "@/components/common/button-styles";
import { PageHeader } from "@/components/common/page-header";
import {
  PASSWORD_MAX_AGE_DAYS,
  PASSWORD_RULE_TEXT,
  passwordDaysLeft,
} from "@/lib/auth/password-policy";
import { ROLE_LABELS, formatSeoulDateTime } from "@/lib/format";
import { createClient, getAuthUserId } from "@/lib/supabase/server";
import { getMembership } from "@/lib/workspace";

export const metadata: Metadata = { title: "내 계정" };

export default async function AccountPage({
  searchParams,
}: {
  searchParams: Promise<{ changed?: string }>;
}) {
  const { changed } = await searchParams;
  const supabase = await createClient();
  const userId = await getAuthUserId(supabase);
  if (!userId) redirect("/auth/login");
  const membership = await getMembership(supabase, userId);
  const { data: factors } = await supabase.auth.mfa.listFactors();
  const otp = factors?.totp[0];

  const changedAt = membership?.passwordChangedAt ?? null;
  const daysLeft = passwordDaysLeft(changedAt);

  return (
    <>
      <PageHeader
        title="내 계정"
        description="로그인 정보와 2차 인증 상태를 확인하고 비밀번호를 바꿉니다."
        actions={
          <Link href="/auth/password" className={buttonStyles.primary}>
            <KeyRound aria-hidden="true" className="size-4" />
            비밀번호 변경
          </Link>
        }
      />
      {changed && (
        <p
          role="status"
          className="mb-4 rounded-md border border-border bg-card px-3 py-2 text-body"
        >
          비밀번호를 바꿨습니다.
        </p>
      )}
      {membership ? (
        <dl className="grid max-w-xl grid-cols-[auto_1fr] gap-x-6 gap-y-3 rounded-md border border-border bg-card p-4 text-body">
          <dt className="text-muted-foreground">아이디</dt>
          <dd className="font-mono">{membership.username ?? "—"}</dd>
          <dt className="text-muted-foreground">이름</dt>
          <dd>{membership.name}</dd>
          <dt className="text-muted-foreground">이메일</dt>
          <dd className="break-all">{membership.email}</dd>
          <dt className="text-muted-foreground">워크스페이스</dt>
          <dd>
            {membership.tenantName} · {ROLE_LABELS[membership.role]}
          </dd>
          <dt className="text-muted-foreground">2차 인증</dt>
          <dd>
            {otp
              ? `OTP 앱 등록됨 (${formatSeoulDateTime(otp.created_at)})`
              : "미등록"}
            <span className="block text-caption text-muted-foreground">
              휴대폰을 바꾸거나 잃어버리면 소유자에게 2차 인증 초기화를
              요청하세요.
            </span>
          </dd>
          <dt className="text-muted-foreground">비밀번호 변경</dt>
          <dd>
            {changedAt ? formatSeoulDateTime(changedAt) : "기록 없음"}
            {daysLeft !== null && (
              <span className="block text-caption text-muted-foreground">
                {daysLeft > 0
                  ? `${daysLeft}일 뒤 변경 필요 (${PASSWORD_MAX_AGE_DAYS}일 주기)`
                  : "변경 기한이 지났습니다"}
              </span>
            )}
          </dd>
        </dl>
      ) : (
        <p className="text-body text-muted-foreground">
          소속된 워크스페이스가 없습니다.
        </p>
      )}
      <p className="mt-4 max-w-xl text-caption text-muted-foreground">
        비밀번호 규칙: {PASSWORD_RULE_TEXT}
      </p>
    </>
  );
}
