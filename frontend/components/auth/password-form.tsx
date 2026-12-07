"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState } from "react";
import {
  type PasswordFormState,
  changePassword,
} from "@/app/auth/password/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { PASSWORD_RULE_TEXT } from "@/lib/auth/password-policy";

const initialState: PasswordFormState = { error: null };

export function PasswordForm({ askCurrent }: { askCurrent: boolean }) {
  const [state, formAction, pending] = useActionState(
    changePassword,
    initialState,
  );

  return (
    <form action={formAction} className="flex w-full flex-col gap-3 text-left">
      {askCurrent && (
        <>
          <label htmlFor="password-current" className={labelStyles}>
            현재 비밀번호
          </label>
          <input
            id="password-current"
            name="current"
            type="password"
            required
            autoComplete="current-password"
            className={inputStyles}
          />
        </>
      )}
      <label htmlFor="password-new" className={labelStyles}>
        새 비밀번호
      </label>
      <input
        id="password-new"
        name="password"
        type="password"
        required
        minLength={8}
        autoComplete="new-password"
        aria-describedby="password-rule"
        className={inputStyles}
      />
      <p id="password-rule" className="text-caption text-muted-foreground">
        {PASSWORD_RULE_TEXT}
      </p>
      <label htmlFor="password-confirm" className={labelStyles}>
        새 비밀번호 확인
      </label>
      <input
        id="password-confirm"
        name="confirm"
        type="password"
        required
        minLength={8}
        autoComplete="new-password"
        className={inputStyles}
      />
      {state.error && <ErrorAlert>{state.error}</ErrorAlert>}
      <button type="submit" disabled={pending} className={buttonStyles.primary}>
        {pending && (
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
        )}
        {pending ? "바꾸는 중…" : "비밀번호 변경"}
      </button>
    </form>
  );
}
