"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useId } from "react";
import {
  type EnvironmentState,
  updateAssetEnvironment,
} from "@/app/(shell)/assets/actions";
import { buttonStyles } from "@/components/common/button-styles";

const initial: EnvironmentState = { status: "idle", message: "" };

/** 자산 운영/테스트 구분(소유자). 운영 자산은 능동 스캔 요청·실행이 막힌다. */
export function EnvironmentForm({
  assetId,
  hostname,
  environment,
}: {
  assetId: string;
  hostname: string;
  environment: string;
}) {
  const [state, action, pending] = useActionState(
    updateAssetEnvironment,
    initial,
  );
  const selectId = useId();
  return (
    <form
      action={action}
      className="flex flex-col gap-1"
      aria-label={`${hostname} 운영/테스트 구분`}
    >
      <input type="hidden" name="assetId" value={assetId} />
      <div className="flex flex-wrap items-end gap-2">
        <label
          htmlFor={selectId}
          className="flex flex-col gap-1 text-caption text-muted-foreground"
        >
          환경
          <select
            id={selectId}
            name="environment"
            defaultValue={environment === "test" ? "test" : "production"}
            className="min-h-11 rounded-md border border-muted-foreground bg-background px-2 text-body text-foreground"
          >
            <option value="production">운영</option>
            <option value="test">테스트</option>
          </select>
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
          환경 저장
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
