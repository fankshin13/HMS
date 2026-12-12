"use client";

import { CheckCheck, LoaderCircle, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useRef, useState, useTransition } from "react";
import { completeWebAssessment } from "@/app/(shell)/assessments/web-actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";

/** 점검 완료: 확인 후 위험도 계산·조치 과제 생성. 완료 뒤에는 판정 변경으로만 판정을 바꾼다. */
export function WebCompleteButton({
  runId,
  vulnerable,
  unchecked,
}: {
  runId: string;
  vulnerable: number;
  unchecked: number;
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  const confirm = () =>
    startTransition(async () => {
      setError(null);
      const result = await completeWebAssessment(runId);
      if (!result.ok) {
        setError(result.message);
        return;
      }
      dialogRef.current?.close();
      router.push(`/assessments/${runId}`);
      router.refresh();
    });

  return (
    <>
      <button
        type="button"
        className={buttonStyles.primary}
        disabled={unchecked > 0}
        title={
          unchecked > 0
            ? `미점검 항목 ${unchecked.toLocaleString("ko-KR")}건을 모두 판정해야 완료할 수 있습니다`
            : undefined
        }
        onClick={() => {
          setError(null);
          dialogRef.current?.showModal();
        }}
      >
        <CheckCheck aria-hidden="true" className="size-4" />
        점검 완료
        {unchecked > 0 && ` (미점검 ${unchecked.toLocaleString("ko-KR")}건)`}
      </button>
      <dialog
        ref={dialogRef}
        aria-labelledby={titleId}
        className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-md border border-border bg-background p-0 text-foreground backdrop:bg-black/40"
      >
        <div className="flex flex-col gap-4 p-4">
          <div className="flex items-start justify-between gap-2">
            <h2 id={titleId} className="text-h3 font-semibold">
              웹 취약점 점검을 완료할까요?
            </h2>
            <button
              type="button"
              className="inline-flex size-11 items-center justify-center rounded-md hover:bg-border"
              aria-label="닫기"
              onClick={() => dialogRef.current?.close()}
            >
              <X aria-hidden="true" className="size-4" />
            </button>
          </div>
          <ul className="list-disc pl-5 text-body">
            <li>
              취약 {vulnerable.toLocaleString("ko-KR")}건의 위험도를 계산하고
              조치 과제를 만듭니다.
            </li>
            <li>
              완료한 뒤에는 대상 URL 을 바꿀 수 없고, 판정은 판정 변경(사유
              기록)으로만 바꿀 수 있습니다.
            </li>
            <li>
              발견 내용·화면 캡처와 이행점검 결과는 완료 뒤에도 고칠 수
              있습니다.
            </li>
          </ul>
          {error && <ErrorAlert>{error}</ErrorAlert>}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className={buttonStyles.secondary}
              onClick={() => dialogRef.current?.close()}
            >
              취소
            </button>
            <button
              type="button"
              className={buttonStyles.primary}
              disabled={pending}
              onClick={confirm}
            >
              {pending && (
                <LoaderCircle
                  aria-hidden="true"
                  className="size-4 animate-spin"
                />
              )}
              점검 완료
            </button>
          </div>
        </div>
      </dialog>
    </>
  );
}
