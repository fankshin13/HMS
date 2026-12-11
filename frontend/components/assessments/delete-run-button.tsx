"use client";

import { LoaderCircle, Trash2, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useRef, useState, useTransition } from "react";
import {
  checkRunDelete,
  deleteRun,
} from "@/app/(shell)/assessments/[id]/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  BLOCKER_MESSAGES,
  type DeleteCheck,
  MAX_DELETE_REASON,
} from "@/lib/assessments/run-delete";

/** 진단 차수 삭제(삭제 표시). 사유를 받고, 연결된 작업이 있으면 이유를 보여 주고 막는다. */
export function DeleteRunButton({
  runId,
  title,
}: {
  runId: string;
  title: string;
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const reasonId = useId();
  const [check, setCheck] = useState<DeleteCheck | null>(null);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, startLoading] = useTransition();
  const [pending, startTransition] = useTransition();

  const open = () => {
    setError(null);
    setCheck(null);
    dialogRef.current?.showModal();
    startLoading(async () => {
      const result = await checkRunDelete(runId);
      if (!result.ok) setError(result.message);
      else setCheck(result.check);
    });
  };

  const confirm = () =>
    startTransition(async () => {
      setError(null);
      const result = await deleteRun({ runId, reason });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      dialogRef.current?.close();
      router.push("/assessments");
      router.refresh();
    });

  const blocked = check?.blocker ?? null;
  const canDelete =
    check !== null && blocked === null && reason.trim().length > 0;

  return (
    <>
      <button
        type="button"
        className={buttonStyles.secondary}
        aria-haspopup="dialog"
        onClick={open}
      >
        <Trash2 aria-hidden="true" className="size-4" />
        차수 삭제
      </button>
      <dialog
        ref={dialogRef}
        aria-labelledby={titleId}
        className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-md border border-border bg-card p-0 text-foreground backdrop:bg-background/80"
      >
        <div className="flex items-center justify-between border-b border-border px-4 py-2">
          <h2 id={titleId} className="text-h3">
            진단 차수 삭제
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
          <p className="text-body">「{title}」 차수를 삭제할까요?</p>
          {loading && (
            <p role="status" className="text-caption text-muted-foreground">
              연결된 작업을 확인하는 중입니다…
            </p>
          )}
          {check && (
            <ul className="list-disc pl-5 text-caption text-muted-foreground">
              <li>
                서버 {check.asset_count}대의 판정 {check.result_count}건이
                목록·대시보드·PC 현황판·비교에서 빠집니다. 감사 기록은 그대로
                남습니다.
              </li>
              <li>원본 로그와 이 차수의 보고서 파일은 영구 삭제됩니다.</li>
              {check.task_count > 0 && (
                <li>
                  연결된 조치 과제 {check.task_count}건은 남은 차수 판정
                  기준으로 다시 맞춥니다.
                </li>
              )}
              {check.bundle_count > 0 && (
                <li>진단 묶음 {check.bundle_count}개에서 이 차수를 뺍니다.</li>
              )}
            </ul>
          )}
          {blocked && <ErrorAlert>{BLOCKER_MESSAGES[blocked]}</ErrorAlert>}
          {check && !blocked && (
            <div className="flex flex-col gap-1">
              <label htmlFor={reasonId} className={labelStyles}>
                삭제 사유 (필수)
              </label>
              <textarea
                id={reasonId}
                value={reason}
                maxLength={MAX_DELETE_REASON}
                rows={3}
                onChange={(e) => setReason(e.target.value)}
                placeholder="예: 같은 PC를 두 번 올려 중복된 차수"
                className={inputStyles}
              />
            </div>
          )}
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
              disabled={!canDelete || pending}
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
