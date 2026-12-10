"use client";

import { LoaderCircle, Trash2, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useRef, useState, useTransition } from "react";
import { deleteBundle } from "@/app/(shell)/assessments/bundles/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";

/** 진단 묶음 삭제. 묶음과 묶음 보고서만 지우고 진단 차수·결과는 그대로 둔다. */
export function DeleteBundleButton({
  bundleId,
  title,
}: {
  bundleId: string;
  title: string;
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  const confirm = () =>
    startTransition(async () => {
      setError(null);
      const result = await deleteBundle(bundleId);
      if (!result.ok) {
        setError(result.message);
        return;
      }
      dialogRef.current?.close();
      router.push("/assessments/bundles");
      router.refresh();
    });

  return (
    <>
      <button
        type="button"
        className={buttonStyles.secondary}
        aria-haspopup="dialog"
        onClick={() => dialogRef.current?.showModal()}
      >
        <Trash2 aria-hidden="true" className="size-4" />
        묶음 삭제
      </button>
      <dialog
        ref={dialogRef}
        aria-labelledby={titleId}
        className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-md border border-border bg-card p-0 text-foreground backdrop:bg-background/80"
      >
        <div className="flex items-center justify-between border-b border-border px-4 py-2">
          <h2 id={titleId} className="text-h3">
            진단 묶음 삭제
          </h2>
          <button
            type="button"
            aria-label="닫기"
            onClick={() => dialogRef.current?.close()}
            className="inline-flex size-11 items-center justify-center rounded-md hover:bg-border"
          >
            <X aria-hidden="true" className="size-5" />
          </button>
        </div>
        <div className="flex flex-col gap-4 p-4">
          <p className="text-body">
            「{title}」 묶음을 삭제할까요? 묶음 보고서도 함께 지워집니다.
          </p>
          <p className="text-caption text-muted-foreground">
            묶은 진단 차수와 판정 결과는 그대로 남습니다.
          </p>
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
                  className="size-4 motion-safe:animate-spin"
                />
              )}
              삭제
            </button>
          </div>
        </div>
      </dialog>
    </>
  );
}
