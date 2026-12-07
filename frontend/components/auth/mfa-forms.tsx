"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useEffect, useState, useTransition } from "react";
import {
  type EnrollmentState,
  type MfaFormState,
  startEnrollment,
  verifyMfa,
} from "@/app/auth/mfa/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

const initialState: MfaFormState = { error: null };

function CodeForm({
  next,
  factorId,
  submitLabel,
}: {
  next?: string;
  factorId?: string;
  submitLabel: string;
}) {
  const [state, formAction, pending] = useActionState(verifyMfa, initialState);
  return (
    <form action={formAction} className="flex w-full flex-col gap-3 text-left">
      {next && <input type="hidden" name="next" value={next} />}
      {factorId && <input type="hidden" name="factorId" value={factorId} />}
      <label htmlFor="mfa-code" className={labelStyles}>
        OTP 앱의 6자리 인증 코드
      </label>
      <input
        id="mfa-code"
        name="code"
        required
        inputMode="numeric"
        pattern="[0-9]{6}"
        maxLength={6}
        autoComplete="one-time-code"
        autoFocus
        className={`${inputStyles} tracking-widest`}
      />
      {state.error && <ErrorAlert>{state.error}</ErrorAlert>}
      <button type="submit" disabled={pending} className={buttonStyles.primary}>
        {pending && (
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
        )}
        {pending ? "확인 중…" : submitLabel}
      </button>
    </form>
  );
}

export function MfaChallenge({ next }: { next?: string }) {
  return <CodeForm next={next} submitLabel="인증" />;
}

export function MfaEnrollment({ next }: { next?: string }) {
  const [enrollment, setEnrollment] = useState<EnrollmentState>({
    status: "idle",
    error: null,
  });
  const [pending, startTransition] = useTransition();

  const begin = () =>
    startTransition(async () => setEnrollment(await startEnrollment()));

  useEffect(() => {
    begin();
    // 화면을 열 때 한 번만 등록을 시작한다
  }, []);

  if (enrollment.status !== "ready") {
    return (
      <div className="flex w-full flex-col gap-3">
        {enrollment.error && <ErrorAlert>{enrollment.error}</ErrorAlert>}
        <button
          type="button"
          onClick={begin}
          disabled={pending}
          className={buttonStyles.secondary}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          {pending ? "준비 중…" : "다시 시도"}
        </button>
      </div>
    );
  }

  return (
    <div className="flex w-full flex-col gap-4 text-left">
      <ol className="list-decimal space-y-1 pl-5 text-body text-muted-foreground">
        <li>
          휴대폰에 OTP 앱(Google Authenticator, Microsoft Authenticator 등)을
          설치합니다.
        </li>
        <li>앱에서 아래 QR 코드를 찍거나 설정 키를 직접 입력합니다.</li>
        <li>앱에 표시된 6자리 숫자를 입력합니다.</li>
      </ol>
      {/* eslint-disable-next-line @next/next/no-img-element -- Supabase 가 만든 QR 코드(data: SVG) */}
      <img
        src={enrollment.qrCode}
        alt="OTP 앱 등록용 QR 코드"
        width={176}
        height={176}
        className="mx-auto rounded-md bg-white p-2"
      />
      <div className="flex flex-col gap-1">
        <span className="text-caption text-muted-foreground">
          설정 키(QR 코드를 찍을 수 없을 때)
        </span>
        <code className="break-all rounded-md border border-border bg-background px-3 py-2 font-mono text-body select-all">
          {enrollment.secret}
        </code>
      </div>
      <CodeForm
        next={next}
        factorId={enrollment.factorId}
        submitLabel="등록하고 인증"
      />
    </div>
  );
}
