import { redirect } from "next/navigation";

/** 예전 로그인 주소(매직 링크·초대). 새 로그인 화면으로 보낸다. */
export default async function VerifyPage({
  searchParams,
}: {
  searchParams: Promise<{ expired?: string }>;
}) {
  const { expired } = await searchParams;
  redirect(
    expired
      ? `/auth/login?expired=${encodeURIComponent(expired)}`
      : "/auth/login",
  );
}
