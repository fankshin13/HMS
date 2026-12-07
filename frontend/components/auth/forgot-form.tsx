"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState } from "react";
import {
  type ForgotFormState,
  requestPasswordReset,
} from "@/app/auth/forgot/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

const initialState: ForgotFormState = { error: null };

export function ForgotForm() {
  const [state, formAction, pending] = useActionState(
    requestPasswordReset,
    initialState,
  );
  return (
    <form action={formAction} className="flex w-full flex-col gap-3 text-left">
      <label htmlFor="forgot-username" className={labelStyles}>
        아이디
      </label>
      <input
        id="forgot-username"
        name="username"
        required
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={30}
        className={inputStyles}
      />
      <label htmlFor="forgot-email" className={labelStyles}>
        등록된 이메일
      </label>
      <input
        id="forgot-email"
        name="email"
        type="email"
        required
        autoComplete="email"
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
        {pending ? "보내는 중…" : "재설정 메일 받기"}
      </button>
    </form>
  );
}
