"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState } from "react";
import {
  type IsmsMappingState,
  saveIsmsMapping,
} from "@/app/(shell)/settings/isms/actions";
import { buttonStyles } from "@/components/common/button-styles";

const initial: IsmsMappingState = { status: "idle", message: "" };

export interface ControlOption {
  code: string;
  name: string;
  domain: string;
}

/** 진단 항목 하나의 통제항목 선택(체크) — 저장, 기본으로 되돌리기 */
export function IsmsMappingForm({
  itemCode,
  selected,
  defaults,
  controls,
}: {
  itemCode: string;
  selected: string[];
  defaults: string[];
  controls: ControlOption[];
}) {
  const [state, action, pending] = useActionState(saveIsmsMapping, initial);
  const changed =
    [...selected].sort().join(",") !== [...defaults].sort().join(",");
  return (
    <form action={action} className="flex flex-col gap-3">
      <input type="hidden" name="itemCode" value={itemCode} />
      <fieldset className="grid gap-1 sm:grid-cols-2">
        <legend className="mb-1 text-caption text-muted-foreground">
          연결할 통제항목(최대 5개, 모두 해제하면 &quot;연계 안 함&quot;). 기본:{" "}
          {defaults.join(", ") || "없음"}
        </legend>
        {controls.map((control) => (
          <label
            key={control.code}
            className="flex min-h-11 items-center gap-2 text-body"
          >
            <input
              type="checkbox"
              name="controls"
              value={control.code}
              defaultChecked={selected.includes(control.code)}
              className="size-4"
            />
            <span className="font-mono text-caption">{control.code}</span>
            <span>{control.name}</span>
          </label>
        ))}
      </fieldset>
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="submit"
          name="mode"
          value="save"
          disabled={pending}
          className={buttonStyles.primary}
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          저장
        </button>
        {changed && (
          <button
            type="submit"
            name="mode"
            value="reset"
            disabled={pending}
            className={buttonStyles.secondary}
          >
            기본으로 되돌리기
          </button>
        )}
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
