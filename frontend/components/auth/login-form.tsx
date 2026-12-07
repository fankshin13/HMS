"use client";

import { LoaderCircle } from "lucide-react";
import Link from "next/link";
import { useActionState } from "react";
import { type LoginFormState, login } from "@/app/auth/login/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

const initialState: LoginFormState = { error: null, username: "" };

export function LoginForm({ next }: { next?: string }) {
  const [state, formAction, pending] = useActionState(login, initialState);

  return (
    <form action={formAction} className="flex w-full flex-col gap-3 text-left">
      {next && <input type="hidden" name="next" value={next} />}
      <label htmlFor="login-username" className={labelStyles}>
        아이디
      </label>
      <input
        id="login-username"
        name="username"
        required
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={30}
        defaultValue={state.username}
        className={inputStyles}
      />
      <label htmlFor="login-password" className={labelStyles}>
        비밀번호
      </label>
      <input
        id="login-password"
        name="password"
        type="password"
        required
        autoComplete="current-password"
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
        {pending ? "확인 중…" : "로그인"}
      </button>
      <Link
        href="/auth/forgot"
        className="inline-flex min-h-11 items-center justify-center text-body text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
      >
        비밀번호를 잊으셨나요?
      </Link>
    </form>
  );
}
