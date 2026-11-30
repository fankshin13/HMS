"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useId } from "react";
import { type IpState, updateAssetIp } from "@/app/(shell)/assets/actions";
import { buttonStyles } from "@/components/common/button-styles";

const initial: IpState = { status: "idle", message: "" };

/** 자산 IP 입력. 호스트명만으로 서버를 구분하기 어려울 때 담당자가 직접 넣는다. */
export function IpForm({
  assetId,
  hostname,
  ipAddress,
}: {
  assetId: string;
  hostname: string;
  ipAddress: string | null;
}) {
  const [state, action, pending] = useActionState(updateAssetIp, initial);
  const inputId = useId();
  return (
    <form
      action={action}
      className="flex flex-col gap-1"
      aria-label={`${hostname} IP`}
    >
      <input type="hidden" name="assetId" value={assetId} />
      <div className="flex flex-wrap items-end gap-2">
        <label
          htmlFor={inputId}
          className="flex flex-col gap-1 text-caption text-muted-foreground"
        >
          IP 주소
          <input
            id={inputId}
            name="ipAddress"
            defaultValue={ipAddress ?? ""}
            inputMode="decimal"
            autoComplete="off"
            spellCheck={false}
            maxLength={45}
            placeholder="예: 10.0.0.5"
            className="min-h-11 w-44 rounded-md border border-muted-foreground bg-background px-2 font-mono text-body text-foreground"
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
          IP 저장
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
