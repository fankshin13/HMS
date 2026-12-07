"use client";

import { LoaderCircle, Settings2 } from "lucide-react";
import { useActionState, useRef, useState } from "react";
import {
  type AccountActionState,
  resetAccountMfa,
  resetAccountPassword,
  setAccountActive,
  unlockAccount,
  updateAccount,
} from "@/app/(shell)/settings/accounts/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { Dialog } from "./dialog";
import { RoleOptions } from "./role-options";
import { TemporaryPassword } from "./temporary-password";
import type { AccountRow } from "./types";

const initialState: AccountActionState = { status: "idle" };

type Action = (
  prev: AccountActionState,
  formData: FormData,
) => Promise<AccountActionState>;

function Result({ state }: { state: AccountActionState }) {
  if (state.status === "error") return <ErrorAlert>{state.message}</ErrorAlert>;
  if (state.status === "done")
    return (
      <p role="status" className="text-body text-muted-foreground">
        {state.message}
      </p>
    );
  return null;
}

function Spinner({ show }: { show: boolean }) {
  return show ? (
    <LoaderCircle
      aria-hidden="true"
      className="size-4 motion-safe:animate-spin"
    />
  ) : null;
}

export function ManageAccountDialog({ account }: { account: AccountRow }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [formKey, setFormKey] = useState(0);
  const open = () => {
    setFormKey((key) => key + 1);
    dialogRef.current?.showModal();
  };
  return (
    <>
      <button
        type="button"
        className={buttonStyles.secondary}
        onClick={open}
        aria-haspopup="dialog"
        aria-label={`${account.name}(${account.username}) 계정 관리`}
      >
        <Settings2 aria-hidden="true" className="size-4" />
        관리
      </button>
      <Dialog dialogRef={dialogRef} title={`계정 관리 · ${account.username}`}>
        <div key={formKey} className="flex flex-col gap-6">
          <EditForm account={account} />
          <section className="flex flex-col gap-3 border-t border-border pt-4">
            <h3 className="text-h3">보안 조치</h3>
            {account.isSelf ? (
              <p className="text-body text-muted-foreground">
                본인 계정의 비밀번호는 내 계정 화면에서 바꾸고, 정지·2차 인증
                초기화는 다른 소유자가 해야 합니다.
              </p>
            ) : (
              <>
                {account.locked && (
                  <ActionButton
                    account={account}
                    action={unlockAccount}
                    label="잠금 해제"
                    confirm={`${account.name} 님의 로그인 잠금을 해제할까요?`}
                  />
                )}
                {account.status === "active" && (
                  <PasswordResetButton account={account} />
                )}
                {account.status === "active" && account.mfaEnabled && (
                  <ActionButton
                    account={account}
                    action={resetAccountMfa}
                    label="2차 인증 초기화"
                    confirm={`${account.name} 님의 OTP 등록을 지울까요? 다음 로그인 때 OTP 앱을 다시 등록합니다. 휴대폰 분실·교체 때 사용하세요.`}
                  />
                )}
                <ActionButton
                  account={account}
                  action={setAccountActive}
                  label={
                    account.status === "suspended" ? "계정 재개" : "계정 정지"
                  }
                  extra={{
                    active: account.status === "suspended" ? "true" : "false",
                  }}
                  confirm={
                    account.status === "suspended"
                      ? `${account.name} 님의 계정을 다시 사용하게 할까요?`
                      : `${account.name} 님의 계정을 정지할까요? 정지하면 로그인과 모든 업무 화면 접근이 막힙니다.`
                  }
                  danger={account.status !== "suspended"}
                />
              </>
            )}
          </section>
        </div>
      </Dialog>
    </>
  );
}

function EditForm({ account }: { account: AccountRow }) {
  const [state, formAction, pending] = useActionState(
    updateAccount,
    initialState,
  );
  const prefix = `edit-${account.id}`;
  return (
    <form action={formAction} className="flex flex-col gap-3">
      <input type="hidden" name="userId" value={account.id} />
      <input type="hidden" name="previousEmail" value={account.email} />
      <label htmlFor={`${prefix}-name`} className={labelStyles}>
        이름
      </label>
      <input
        id={`${prefix}-name`}
        name="name"
        required
        maxLength={100}
        defaultValue={account.name}
        className={inputStyles}
      />
      <label htmlFor={`${prefix}-email`} className={labelStyles}>
        이메일
      </label>
      <input
        id={`${prefix}-email`}
        name="email"
        type="email"
        required
        maxLength={255}
        defaultValue={account.email}
        className={inputStyles}
      />
      <label htmlFor={`${prefix}-role`} className={labelStyles}>
        권한
      </label>
      <select
        id={`${prefix}-role`}
        name="role"
        defaultValue={account.role}
        className={inputStyles}
      >
        <RoleOptions />
      </select>
      <Result state={state} />
      <button type="submit" disabled={pending} className={buttonStyles.primary}>
        <Spinner show={pending} />
        {pending ? "저장 중…" : "저장"}
      </button>
    </form>
  );
}

function ActionButton({
  account,
  action,
  label,
  confirm,
  extra = {},
  danger = false,
}: {
  account: AccountRow;
  action: Action;
  label: string;
  confirm: string;
  extra?: Record<string, string>;
  danger?: boolean;
}) {
  const [state, formAction, pending] = useActionState(action, initialState);
  return (
    <form
      action={formAction}
      className="flex flex-col gap-2"
      onSubmit={(event) => {
        if (!window.confirm(confirm)) event.preventDefault();
      }}
    >
      <input type="hidden" name="userId" value={account.id} />
      {Object.entries(extra).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      <button
        type="submit"
        disabled={pending}
        className={`${buttonStyles.secondary} ${danger ? "text-status-danger" : ""}`}
      >
        <Spinner show={pending} />
        {label}
      </button>
      <Result state={state} />
    </form>
  );
}

function PasswordResetButton({ account }: { account: AccountRow }) {
  const [state, formAction, pending] = useActionState(
    resetAccountPassword,
    initialState,
  );
  if (state.status === "password")
    return (
      <TemporaryPassword
        username={state.username}
        password={state.temporaryPassword}
      />
    );
  return (
    <form
      action={formAction}
      className="flex flex-col gap-2"
      onSubmit={(event) => {
        if (
          !window.confirm(
            `${account.name} 님의 비밀번호를 초기화하고 임시 비밀번호를 발급할까요? 지금 비밀번호는 더 이상 쓸 수 없고, 잠금도 함께 풀립니다.`,
          )
        )
          event.preventDefault();
      }}
    >
      <input type="hidden" name="userId" value={account.id} />
      <input type="hidden" name="username" value={account.username} />
      <button
        type="submit"
        disabled={pending}
        className={buttonStyles.secondary}
      >
        <Spinner show={pending} />
        비밀번호 초기화(임시 비밀번호 발급)
      </button>
      <Result state={state} />
    </form>
  );
}
