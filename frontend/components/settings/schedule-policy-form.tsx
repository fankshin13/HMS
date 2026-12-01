"use client";

import { LoaderCircle } from "lucide-react";
import { startTransition, useActionState, useState } from "react";
import {
  type SchedulePolicyState,
  saveSchedulePolicy,
} from "@/app/(shell)/settings/schedule/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { type SchedulePolicy, bandsLabel } from "@/lib/schedule/model";

const initial: SchedulePolicyState = { status: "idle", message: "" };

/** 진단 주기 기준: 중요도 구간과 구간별 주기(개월) */
export function SchedulePolicyForm({ values }: { values: SchedulePolicy }) {
  const [state, action, pending] = useActionState(saveSchedulePolicy, initial);
  const [draft, setDraft] = useState(values);
  const bands = bandsLabel(draft);
  const set =
    (key: keyof SchedulePolicy) => (e: React.ChangeEvent<HTMLInputElement>) =>
      setDraft({ ...draft, [key]: Number(e.target.value) });
  const rows: {
    band: string;
    range: string;
    key: keyof SchedulePolicy;
    hint: string;
  }[] = [
    {
      band: "높음",
      range: bands.high,
      key: "highMonths",
      hint: "기본 3개월(분기)",
    },
    {
      band: "보통",
      range: bands.medium,
      key: "mediumMonths",
      hint: "기본 6개월(반기)",
    },
    {
      band: "낮음",
      range: bands.low,
      key: "lowMonths",
      hint: "기본 12개월(연 1회)",
    },
  ];
  return (
    <form
      className="flex max-w-2xl flex-col gap-5"
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <fieldset className="grid gap-3 sm:grid-cols-2">
        <legend className="mb-2 text-h3">중요도 구간 (3~9점)</legend>
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>높음: 이 점수 이상</span>
          <input
            type="number"
            name="highMinImportance"
            min={4}
            max={9}
            required
            value={draft.highMinImportance}
            onChange={set("highMinImportance")}
            className={inputStyles}
          />
        </label>
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>낮음: 이 점수 이하</span>
          <input
            type="number"
            name="lowMaxImportance"
            min={3}
            max={8}
            required
            value={draft.lowMaxImportance}
            onChange={set("lowMaxImportance")}
            className={inputStyles}
          />
        </label>
      </fieldset>
      <fieldset className="grid gap-3 sm:grid-cols-3">
        <legend className="mb-2 text-h3">진단 주기 (1~24개월)</legend>
        {rows.map((r) => (
          <label key={r.key} className="flex flex-col gap-1">
            <span className={labelStyles}>
              {r.band} ({r.range}점)
            </span>
            <input
              type="number"
              name={r.key}
              min={1}
              max={24}
              required
              value={draft[r.key]}
              onChange={set(r.key)}
              className={inputStyles}
            />
            <span className="text-caption text-muted-foreground">{r.hint}</span>
          </label>
        ))}
      </fieldset>
      <p className="text-caption text-muted-foreground">
        다음 진단 예정일 = 마지막 진단일 + 주기. 결과 파일을 올려 분석이 끝나면
        마지막 진단일이 바뀝니다.
      </p>
      <div className="flex flex-col items-start gap-2">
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
    </form>
  );
}
