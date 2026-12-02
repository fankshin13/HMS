"use client";

import { LoaderCircle } from "lucide-react";
import { startTransition, useActionState, useId, useState } from "react";
import {
  type ReviewState,
  completeReview,
  decideItem,
  startReview,
} from "@/app/(shell)/settings/access-review/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { ROLE_LABELS } from "@/lib/access-review/model";

const idle: ReviewState = { status: "idle", message: "" };

function Status({ state }: { state: ReviewState }) {
  return (
    <p
      role="status"
      aria-live="polite"
      className={`text-caption ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
    >
      {state.message}
    </p>
  );
}

function Spinner({ show }: { show: boolean }) {
  return show ? (
    <LoaderCircle
      aria-hidden="true"
      className="size-4 motion-safe:animate-spin"
    />
  ) : null;
}

export function StartReviewButton({ label }: { label: string }) {
  const [state, action, pending] = useActionState(() => startReview(), idle);
  return (
    <form action={action} className="flex flex-col items-start gap-1">
      <button
        type="submit"
        className={buttonStyles.secondary}
        disabled={pending}
      >
        <Spinner show={pending} />
        {label}
      </button>
      <Status state={state} />
    </form>
  );
}

/** 계정 판정: 유지 / 역할 변경(역할 선택) / 비활성화. 변경·비활성화는 사유 필수 */
export function DecideForm({
  itemId,
  name,
  currentRole,
  self,
}: {
  itemId: string;
  name: string;
  currentRole: string;
  self: boolean;
}) {
  const [state, action, pending] = useActionState(decideItem, idle);
  const [decision, setDecision] = useState("keep");
  const ids = { decision: useId(), role: useId(), reason: useId() };
  const roles = ["owner", "operator", "viewer"].filter(
    (r) => r !== currentRole,
  );
  return (
    <form
      aria-label={`${name} 판정`}
      className="flex flex-col gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="itemId" value={itemId} />
      <div className="flex flex-wrap items-end gap-2">
        <label
          htmlFor={ids.decision}
          className="flex flex-col gap-1 text-caption"
        >
          판정
          <select
            id={ids.decision}
            name="decision"
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
            className={inputStyles}
          >
            <option value="keep">유지</option>
            {!self && <option value="change_role">역할 변경</option>}
            {!self && <option value="deactivate">비활성화</option>}
          </select>
        </label>
        {decision === "change_role" && (
          <label
            htmlFor={ids.role}
            className="flex flex-col gap-1 text-caption"
          >
            새 역할
            <select
              id={ids.role}
              name="newRole"
              required
              className={inputStyles}
            >
              <option value="">선택</option>
              {roles.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABELS[r]}
                </option>
              ))}
            </select>
          </label>
        )}
        <label
          htmlFor={ids.reason}
          className="flex min-w-48 flex-1 flex-col gap-1 text-caption"
        >
          사유{decision === "keep" ? " (선택)" : " (5자 이상)"}
          <input
            id={ids.reason}
            name="reason"
            maxLength={500}
            required={decision !== "keep"}
            minLength={decision === "keep" ? undefined : 5}
            placeholder={
              decision === "deactivate"
                ? "예: 90일 이상 미사용, 퇴사"
                : "예: 담당 업무 유지"
            }
            className={inputStyles}
          />
        </label>
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending}
        >
          <Spinner show={pending} />
          판정
        </button>
      </div>
      {self && (
        <p className="text-caption text-muted-foreground">
          본인 계정은 유지만 고를 수 있습니다. 변경이 필요하면 다른 소유자가
          판정합니다.
        </p>
      )}
      <Status state={state} />
    </form>
  );
}

export function CompleteForm({
  reviewId,
  remaining,
}: {
  reviewId: string;
  remaining: number;
}) {
  const [state, action, pending] = useActionState(completeReview, idle);
  const id = useId();
  return (
    <form
      aria-label="검토 완료"
      className="flex flex-col gap-2 rounded-md border border-border bg-card p-3"
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="reviewId" value={reviewId} />
      <label htmlFor={id} className={labelStyles}>
        검토 의견 (선택)
      </label>
      <textarea
        id={id}
        name="note"
        rows={2}
        maxLength={1000}
        placeholder="예: 퇴사자 1명 비활성화, 그 외 이상 없음"
        className={`${inputStyles} py-2`}
      />
      <p className="text-caption text-muted-foreground">
        완료한 검토는 고칠 수 없으며, 분기 조치 결과 보고서와 접속·작업 기록에
        남습니다.
      </p>
      <button
        type="submit"
        className={`${buttonStyles.primary} self-start`}
        disabled={pending || remaining > 0}
      >
        <Spinner show={pending} />
        {remaining > 0 ? `판정하지 않은 계정 ${remaining}명` : "검토 완료"}
      </button>
      <Status state={state} />
    </form>
  );
}
