"use client";

import { LoaderCircle } from "lucide-react";
import { startTransition, useActionState, useId } from "react";
import {
  type ScheduleState,
  updateAssetSchedule,
} from "@/app/(shell)/assets/actions";
import { buttonStyles } from "@/components/common/button-styles";

const initial: ScheduleState = { status: "idle", message: "" };
const MONTHS = [1, 2, 3, 4, 6, 9, 12, 18, 24];

/** 서버별 진단 주기 예외(소유자). '기본'은 중요도별 주기를 따른다. */
export function ScheduleForm({
  assetId,
  hostname,
  intervalOverride,
  excluded,
  defaultLabel,
}: {
  assetId: string;
  hostname: string;
  intervalOverride: number | null;
  excluded: boolean;
  defaultLabel: string;
}) {
  const [state, action, pending] = useActionState(updateAssetSchedule, initial);
  const ids = { interval: useId(), excluded: useId() };
  const options =
    MONTHS.includes(intervalOverride ?? 0) || !intervalOverride
      ? MONTHS
      : [...MONTHS, intervalOverride].sort((a, b) => a - b);
  return (
    <form
      // 저장 후 서버 값이 바뀌면 새 기본값으로 다시 그린다
      key={`${intervalOverride ?? "default"}-${excluded}`}
      className="flex flex-col gap-1"
      aria-label={`${hostname} 진단 주기`}
      // action 속성 대신 직접 제출: 저장 뒤 폼이 예전 값으로 초기화되지 않게 한다
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="assetId" value={assetId} />
      <div className="flex flex-wrap items-end gap-2">
        <label
          htmlFor={ids.interval}
          className="flex flex-col gap-1 text-caption text-muted-foreground"
        >
          진단 주기
          <select
            id={ids.interval}
            name="interval"
            defaultValue={intervalOverride ? String(intervalOverride) : ""}
            className="min-h-11 rounded-md border border-muted-foreground bg-background px-2 text-body text-foreground"
          >
            <option value="">기본({defaultLabel})</option>
            {options.map((m) => (
              <option key={m} value={m}>
                {m}개월
              </option>
            ))}
          </select>
        </label>
        <label
          htmlFor={ids.excluded}
          className="flex min-h-11 items-center gap-2 text-body"
        >
          <input
            id={ids.excluded}
            type="checkbox"
            name="excluded"
            defaultChecked={excluded}
            className="size-5"
          />
          일정 관리 제외
        </label>
        <button
          type="submit"
          className={buttonStyles.secondary}
          disabled={pending}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          주기 저장
        </button>
      </div>
      <p
        role="status"
        aria-live="polite"
        className={`text-caption ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
      >
        {state.message}
      </p>
    </form>
  );
}
