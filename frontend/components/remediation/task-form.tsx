"use client";

import { LoaderCircle } from "lucide-react";
import { startTransition, useActionState, useId, useState } from "react";
import {
  type TaskFormState,
  updateTask,
} from "@/app/(shell)/remediation/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  REMEDIATION_STATUS_LABELS,
  type RemediationStatus,
  SELECTABLE_STATUSES,
} from "@/lib/remediation/model";

const initial: TaskFormState = { status: "idle", message: "" };

/** 조치 과제 수정(상태·담당자·기한·메모). 위험 수용은 별도 요청·승인 절차로만 지정된다. */
export function TaskForm({
  taskId,
  label,
  status,
  assigneeId,
  dueDate,
  note,
  assignees,
}: {
  taskId: string;
  label: string;
  status: Exclude<RemediationStatus, "verified" | "merged">;
  assigneeId: string | null;
  dueDate: string;
  note: string | null;
  assignees: { id: string; name: string }[];
}) {
  const [state, action, pending] = useActionState(updateTask, initial);
  const [selected, setSelected] = useState<string>(status);
  const ids = {
    status: useId(),
    assignee: useId(),
    due: useId(),
    note: useId(),
  };
  const options: RemediationStatus[] =
    status === "risk_accepted"
      ? [...SELECTABLE_STATUSES, "risk_accepted"]
      : [...SELECTABLE_STATUSES];

  return (
    <form
      aria-label={`${label} 조치 정보`}
      className="flex flex-col gap-3"
      // action 속성 대신 직접 제출: 오류가 나도 입력값(특히 상태 선택)이 초기화되지 않게 한다
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="taskId" value={taskId} />
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="flex flex-col gap-1">
          <label htmlFor={ids.status} className={labelStyles}>
            상태
          </label>
          <select
            id={ids.status}
            name="status"
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
            className={inputStyles}
          >
            {options.map((s) => (
              <option key={s} value={s}>
                {REMEDIATION_STATUS_LABELS[s]}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={ids.assignee} className={labelStyles}>
            담당자
          </label>
          <select
            id={ids.assignee}
            name="assignee"
            defaultValue={assigneeId ?? ""}
            className={inputStyles}
          >
            <option value="">지정 안 함</option>
            {assignees.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={ids.due} className={labelStyles}>
            조치 기한
          </label>
          <input
            id={ids.due}
            name="dueDate"
            type="date"
            required
            defaultValue={dueDate}
            className={inputStyles}
          />
        </div>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.note} className={labelStyles}>
          조치 메모 (선택, 1000자 이하)
        </label>
        <textarea
          id={ids.note}
          name="note"
          rows={2}
          maxLength={1000}
          defaultValue={note ?? ""}
          className={`${inputStyles} min-h-20 py-2`}
        />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          저장
        </button>
        <p
          role="status"
          aria-live="polite"
          className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
        >
          {state.message}
        </p>
      </div>
      <p className="text-caption text-muted-foreground">
        완료는 다음 진단에서 같은 서버·같은 항목이 「양호」로 확인되면 자동으로
        지정됩니다.
        {status === "risk_accepted" && " 상태를 바꾸면 위험 수용이 종료됩니다."}
      </p>
    </form>
  );
}
