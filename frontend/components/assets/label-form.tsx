"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useId } from "react";
import {
  type LabelState,
  updateAssetLabel,
} from "@/app/(shell)/assets/actions";
import { buttonStyles } from "@/components/common/button-styles";

const initial: LabelState = { status: "idle", message: "" };

/** 자산 라벨·태그 입력. IP 가 없는 클라우드 계정 등도 알아볼 수 있게 담당자가 붙인다. */
export function LabelForm({
  assetId,
  hostname,
  label,
  tags,
}: {
  assetId: string;
  hostname: string;
  label: string | null;
  tags: string[];
}) {
  const [state, action, pending] = useActionState(updateAssetLabel, initial);
  const labelId = useId();
  const tagsId = useId();
  const hintId = useId();
  return (
    <form
      action={action}
      className="flex flex-col gap-1"
      aria-label={`${hostname} 라벨·태그`}
    >
      <input type="hidden" name="assetId" value={assetId} />
      <div className="flex flex-wrap items-end gap-2">
        <label
          htmlFor={labelId}
          className="flex flex-col gap-1 text-caption text-muted-foreground"
        >
          라벨
          <input
            id={labelId}
            name="label"
            defaultValue={label ?? ""}
            autoComplete="off"
            maxLength={100}
            placeholder="예: 교촌 운영 AWS"
            className="min-h-11 w-48 rounded-md border border-muted-foreground bg-background px-2 text-body text-foreground"
          />
        </label>
        <label
          htmlFor={tagsId}
          className="flex flex-col gap-1 text-caption text-muted-foreground"
        >
          태그(쉼표로 구분)
          <input
            id={tagsId}
            name="tags"
            defaultValue={tags.join(", ")}
            autoComplete="off"
            spellCheck={false}
            maxLength={1200}
            aria-describedby={hintId}
            placeholder="예: csp:aws, env:prd"
            className="min-h-11 w-56 rounded-md border border-muted-foreground bg-background px-2 text-body text-foreground"
          />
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
          라벨 저장
        </button>
      </div>
      <p id={hintId} className="sr-only">
        태그는 20개까지, 각 50자 이하로 입력합니다.
      </p>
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
