import { History, TriangleAlert, X } from "lucide-react";
import { cookies } from "next/headers";
import { dismissLastLogin } from "@/app/auth/last-login-actions";
import { LAST_LOGIN_COOKIE, decodeLastLogin } from "@/lib/auth/last-login";
import { formatSeoulDateTime } from "@/lib/format";

/** 로그인 직후 한 번: 이전 접속 일시·IP 와 그 뒤 로그인 실패 횟수 */
export async function LastLoginNotice() {
  const info = decodeLastLogin(
    (await cookies()).get(LAST_LOGIN_COOKIE.name)?.value,
  );
  if (!info) return null;
  const warn = info.failedSince > 0;
  const Icon = warn ? TriangleAlert : History;

  return (
    <div
      role="status"
      className={`mb-4 flex items-start gap-2 rounded-md border bg-card px-3 py-2 text-body ${
        warn ? "border-status-warning" : "border-border"
      }`}
    >
      <Icon
        aria-hidden="true"
        className={`mt-0.5 size-4 shrink-0 ${warn ? "text-status-warning" : "text-muted-foreground"}`}
      />
      <p className="min-w-0 flex-1">
        {info.at
          ? `이전 접속: ${formatSeoulDateTime(info.at)}${info.ip ? ` · IP ${info.ip}` : ""}`
          : "이 계정의 첫 로그인입니다."}
        {warn && (
          <>
            {" "}
            · 그 뒤 로그인 실패 <strong>{info.failedSince}회</strong>. 본인이
            아니라면 비밀번호를 바꾸고 소유자에게 알려 주세요.
          </>
        )}
      </p>
      <form action={dismissLastLogin}>
        <button
          type="submit"
          aria-label="이전 접속 안내 닫기"
          className="-my-2 inline-flex size-11 items-center justify-center rounded-md text-muted-foreground hover:bg-border hover:text-foreground"
        >
          <X aria-hidden="true" className="size-4" />
        </button>
      </form>
    </div>
  );
}
