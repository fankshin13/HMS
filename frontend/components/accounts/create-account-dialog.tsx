"use client";

import { LoaderCircle, UserPlus } from "lucide-react";
import { useActionState, useRef, useState } from "react";
import {
  type AccountActionState,
  createAccount,
} from "@/app/(shell)/settings/accounts/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { Dialog } from "./dialog";
import { RoleOptions } from "./role-options";
import { TemporaryPassword } from "./temporary-password";

const initialState: AccountActionState = { status: "idle" };

export function CreateAccountDialog({
  label = "계정 추가",
}: {
  label?: string;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [formKey, setFormKey] = useState(0);
  const open = () => {
    setFormKey((key) => key + 1); // 열 때마다 이전 결과(임시 비밀번호)를 지운 새 폼
    dialogRef.current?.showModal();
  };
  return (
    <>
      <button
        type="button"
        className={buttonStyles.primary}
        onClick={open}
        aria-haspopup="dialog"
      >
        <UserPlus aria-hidden="true" className="size-4" />
        {label}
      </button>
      <Dialog dialogRef={dialogRef} title="계정 추가">
        <CreateForm key={formKey} />
      </Dialog>
    </>
  );
}

function CreateForm() {
  const [state, formAction, pending] = useActionState(
    createAccount,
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
    <form action={formAction} className="flex flex-col gap-3">
      <label htmlFor="create-username" className={labelStyles}>
        아이디
      </label>
      <input
        id="create-username"
        name="username"
        required
        minLength={3}
        maxLength={30}
        pattern="[a-z][a-z0-9._\-]{2,29}"
        autoCapitalize="none"
        spellCheck={false}
        aria-describedby="create-username-help"
        className={inputStyles}
      />
      <p
        id="create-username-help"
        className="text-caption text-muted-foreground"
      >
        영문 소문자로 시작하는 3~30자(영문 소문자·숫자·.·_·-). 만든 뒤에는 바꿀
        수 없습니다.
      </p>
      <label htmlFor="create-name" className={labelStyles}>
        이름
      </label>
      <input
        id="create-name"
        name="name"
        required
        maxLength={100}
        className={inputStyles}
      />
      <label htmlFor="create-email" className={labelStyles}>
        이메일 (비밀번호 찾기에 사용)
      </label>
      <input
        id="create-email"
        name="email"
        type="email"
        required
        maxLength={255}
        className={inputStyles}
      />
      <label htmlFor="create-role" className={labelStyles}>
        권한
      </label>
      <select
        id="create-role"
        name="role"
        defaultValue="operator"
        className={inputStyles}
      >
        <RoleOptions />
      </select>
      {state.status === "error" && <ErrorAlert>{state.message}</ErrorAlert>}
      <button
        type="submit"
        disabled={pending}
        className={`${buttonStyles.primary} mt-2`}
      >
        {pending && (
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
        )}
        {pending ? "만드는 중…" : "계정 만들고 임시 비밀번호 발급"}
      </button>
    </form>
  );
}
