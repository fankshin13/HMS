import type { Metadata } from "next";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import { CreateAccountDialog } from "@/components/accounts/create-account-dialog";
import { ManageAccountDialog } from "@/components/accounts/manage-account-dialog";
import type { AccountRow } from "@/components/accounts/types";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { passwordExpired } from "@/lib/auth/password-policy";
import { ROLE_LABELS, STATUS_LABELS, formatSeoulDateTime } from "@/lib/format";
import { createAdminClient } from "@/lib/supabase/admin";
import { createClient, getAuthUserId } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "계정 관리" };

const DESCRIPTION =
  "아이디를 만들고 임시 비밀번호를 발급합니다. 잠금 해제, 비밀번호·2차 인증 초기화, 권한 변경, 정지·재개를 할 수 있습니다.";

function statusBadges(account: AccountRow): string[] {
  const badges: string[] = [STATUS_LABELS[account.status]];
  if (account.locked)
    badges.push(
      account.lockReason === "inactive"
        ? "잠김(90일 미사용)"
        : `잠김(${account.failedLoginCount}회 실패)`,
    );
  if (account.status === "active" && account.mustChangePassword)
    badges.push("임시 비밀번호");
  else if (
    account.status === "active" &&
    passwordExpired(account.passwordChangedAt)
  )
    badges.push("비밀번호 만료");
  return badges;
}

export default async function AccountsPage() {
  const membership = await getMembershipWithRole(["owner"]);
  if (!membership) {
    return (
      <>
        <PageHeader title="계정 관리" description={DESCRIPTION} />
        <Forbidden description="계정 관리는 워크스페이스 소유자만 사용할 수 있습니다." />
      </>
    );
  }
  const actor = await getAuthUserId(await createClient());
  if (!actor) throw new Error("로그인 정보를 확인하지 못했습니다");

  const { data, error } = await createAdminClient().rpc("get_accounts", {
    p_actor: actor,
  });
  if (error) {
    console.error("계정 목록 조회 실패", error.code);
    throw new Error("계정 목록을 불러오지 못했습니다");
  }
  const accounts: AccountRow[] = data.map((row) => ({
    id: row.id,
    username: row.username,
    name: row.name,
    email: row.email,
    role: row.role,
    status: row.status,
    locked: row.locked,
    lockReason:
      row.lock_reason === "inactive" || row.lock_reason === "failed_attempts"
        ? row.lock_reason
        : null,
    failedLoginCount: row.failed_login_count,
    mustChangePassword: row.must_change_password,
    passwordChangedAt: row.password_changed_at || null,
    mfaEnabled: row.mfa_enabled,
    lastLoginAt: row.last_login_at || null,
    isSelf: row.is_self,
  }));

  return (
    <>
      <PageHeader
        title="계정 관리"
        description={DESCRIPTION}
        actions={<CreateAccountDialog />}
      />
      <p className="mb-3 text-caption text-muted-foreground">
        비밀번호 정책: 3종류 조합 8자 이상 또는 2종류 조합 10자 이상 · 5회 연속
        실패·90일 미접속 시 잠금 · 90일마다 변경 · 최근 4개 재사용 금지 · OTP
        2차 인증 필수
      </p>
      <div className="overflow-x-auto rounded-md border border-border">
        <table className="w-full min-w-[880px] text-left text-body">
          <caption className="sr-only">계정 목록 {accounts.length}개</caption>
          <thead className="bg-card text-muted-foreground">
            <tr>
              {[
                "아이디",
                "이름·이메일",
                "권한",
                "상태",
                "2차 인증",
                "비밀번호 변경",
                "최근 로그인",
                "",
              ].map((label, index) => (
                <th
                  key={label || index}
                  scope="col"
                  className="px-3 py-2 font-medium"
                >
                  {label || <span className="sr-only">관리</span>}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {accounts.map((account) => (
              <tr key={account.id}>
                <td className="px-3 py-2 font-mono">
                  {account.username}
                  {account.isSelf && (
                    <span className="ml-1 font-sans text-caption text-muted-foreground">
                      (본인)
                    </span>
                  )}
                </td>
                <td className="px-3 py-2">
                  <div>{account.name}</div>
                  <div className="break-all text-caption text-muted-foreground">
                    {account.email}
                  </div>
                </td>
                <td className="px-3 py-2">{ROLE_LABELS[account.role]}</td>
                <td className="px-3 py-2">
                  <ul className="flex flex-wrap gap-1">
                    {statusBadges(account).map((badge) => (
                      <li
                        key={badge}
                        className={`rounded-sm border px-1.5 text-caption ${
                          badge === "활성"
                            ? "border-border text-muted-foreground"
                            : "border-status-warning text-foreground"
                        }`}
                      >
                        {badge}
                      </li>
                    ))}
                  </ul>
                </td>
                <td className="px-3 py-2">
                  {account.mfaEnabled ? "등록" : "미등록"}
                </td>
                <td className="px-3 py-2 whitespace-nowrap">
                  {account.passwordChangedAt
                    ? formatSeoulDateTime(account.passwordChangedAt)
                    : "—"}
                </td>
                <td className="px-3 py-2 whitespace-nowrap">
                  {account.lastLoginAt
                    ? formatSeoulDateTime(account.lastLoginAt)
                    : "—"}
                </td>
                <td className="px-3 py-2 text-right">
                  <ManageAccountDialog account={account} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
